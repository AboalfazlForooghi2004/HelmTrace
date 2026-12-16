package analyzer

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/helmtrace/helmtrace/internal/collector/manifest"
	"github.com/helmtrace/helmtrace/internal/findings"
)

// RBACAnalyzer performs static analysis of Role, ClusterRole, RoleBinding and
// ClusterRoleBinding manifests. It reports broad or highly privileged grants
// that are visible in the rendered chart/release manifest.
//
// It does not evaluate live authorization decisions, admission controllers, or
// effective permissions after aggregation; findings are static manifest
// observations.
type RBACAnalyzer struct{}

func NewRBACAnalyzer() *RBACAnalyzer { return &RBACAnalyzer{} }

func (a *RBACAnalyzer) Name() string { return "rbac-analysis" }

func (a *RBACAnalyzer) Analyze(_ context.Context, input Input) ([]findings.Finding, []findings.CheckResult, error) {
	if input.Inventory == nil {
		return nil, []findings.CheckResult{{Name: a.Name(), Status: findings.CheckFailed, VerificationMethod: findings.VerificationStatic, Reason: "missing manifest inventory", Error: "inventory is nil"}}, nil
	}

	var out []findings.Finding
	roles := map[string]manifest.Resource{}
	clusterRoles := map[string]manifest.Resource{}
	var roleCount, bindingCount int

	for _, r := range input.Inventory.Resources {
		switch strings.ToLower(r.Kind) {
		case "role":
			roles[r.Namespace+"/"+r.Name] = r
		case "clusterrole":
			clusterRoles[r.Name] = r
		}
	}

	for _, r := range input.Inventory.Resources {
		switch strings.ToLower(r.Kind) {
		case "role", "clusterrole":
			roleCount++
			out = append(out, analyzeRoleRules(r)...)
		case "rolebinding", "clusterrolebinding":
			bindingCount++
			out = append(out, analyzeBinding(r, roles, clusterRoles)...)
		}
	}

	sortFindingsByIDAndRef(out)
	return out, []findings.CheckResult{{
		Name: a.Name(), Status: findings.CheckCompleted, VerificationMethod: findings.VerificationStatic,
		Reason: fmt.Sprintf("analyzed %d RBAC role resources and %d bindings (static manifest analysis only)", roleCount, bindingCount),
	}}, nil
}

func analyzeRoleRules(r manifest.Resource) []findings.Finding {
	var out []findings.Finding
	rules, _ := r.Raw["rules"].([]any)
	clusterScoped := strings.EqualFold(r.Kind, "ClusterRole")
	for i, item := range rules {
		rule, ok := item.(map[string]any)
		if !ok {
			continue
		}
		apiGroups := stringSlice(rule["apiGroups"])
		resources := stringSlice(rule["resources"])
		verbs := stringSlice(rule["verbs"])
		nonResourceURLs := stringSlice(rule["nonResourceURLs"])

		wildcardResources := containsString(resources, "*")
		wildcardVerbs := containsString(verbs, "*")
		wildcardURLs := containsString(nonResourceURLs, "*")

		if (wildcardResources && wildcardVerbs) || wildcardURLs {
			out = append(out, rbacFinding("HT-RBAC-001", "RBAC rule grants wildcard permissions", findings.SeverityHigh, r,
				fmt.Sprintf("role=%s rule[%d] apiGroups=%s resources=%s verbs=%s nonResourceURLs=%s", manifestRef(r), i, formatList(apiGroups), formatList(resources), formatList(verbs), formatList(nonResourceURLs)),
				"Replace wildcard permissions with the specific API groups, resources, and verbs the workload needs."))
			continue
		}

		if roleGrantsSecrets(resources, verbs) {
			severity := findings.SeverityMedium
			if clusterScoped {
				severity = findings.SeverityHigh
			}
			out = append(out, rbacFinding("HT-RBAC-002", "RBAC role grants access to Secrets", severity, r,
				fmt.Sprintf("role=%s rule[%d] resources=%s verbs=%s scope=%s", manifestRef(r), i, formatList(resources), formatList(verbs), scopeFor(r)),
				"Grant Secret access only to the specific namespaces/roles that require it, and avoid list/watch where possible."))
		}

		if dangerous := dangerousRBACGrants(resources, verbs); len(dangerous) > 0 {
			out = append(out, rbacFinding("HT-RBAC-003", "RBAC role grants highly privileged permissions", findings.SeverityHigh, r,
				fmt.Sprintf("role=%s rule[%d] apiGroups=%s resources=%s verbs=%s privileged=%s scope=%s", manifestRef(r), i, formatList(apiGroups), formatList(resources), formatList(verbs), strings.Join(dangerous, ","), scopeFor(r)),
				"Remove escalation/impersonation/exec privileges or restrict them to tightly controlled subjects and resources."))
		}
	}
	return out
}

func analyzeBinding(b manifest.Resource, roles, clusterRoles map[string]manifest.Resource) []findings.Finding {
	var out []findings.Finding
	roleRef, _ := b.Raw["roleRef"].(map[string]any)
	roleKind := stringValue(roleRef["kind"])
	roleName := stringValue(roleRef["name"])
	subjects, _ := b.Raw["subjects"].([]any)

	var subjectRefs []string
	privilegedSubject := false
	for _, s := range subjects {
		sm, ok := s.(map[string]any)
		if !ok {
			continue
		}
		kind := stringValue(sm["kind"])
		name := stringValue(sm["name"])
		ns := stringValue(sm["namespace"])
		ref := kind + "/" + name
		if ns != "" {
			ref += " (ns=" + ns + ")"
		}
		subjectRefs = append(subjectRefs, ref)
		if strings.EqualFold(kind, "Group") && (name == "system:masters" || name == "system:authenticated" || name == "system:unauthenticated") {
			privilegedSubject = true
		}
	}
	sort.Strings(subjectRefs)

	clusterAdmin := strings.EqualFold(roleKind, "ClusterRole") && roleName == "cluster-admin"
	// Also catch a namespaced RoleBinding to cluster-admin (still grants admin in that namespace).
	if clusterAdmin || privilegedSubject {
		out = append(out, rbacFinding("HT-RBAC-004", "RBAC binding grants highly privileged access", findings.SeverityHigh, b,
			fmt.Sprintf("binding=%s roleRef=%s/%s subjects=%s privilegedSubject=%t", manifestRef(b), roleKind, roleName, strings.Join(subjectRefs, ","), privilegedSubject),
			"Bind cluster-admin or broad system groups only when strictly required; prefer narrowly scoped Roles/RoleBindings."))
	}

	// Report bindings that reference a role we did not see rendered. This is not
	// inherently insecure, but it is useful when reviewing release completeness.
	if roleKind != "" && roleName != "" {
		found := false
		if strings.EqualFold(roleKind, "Role") {
			_, found = roles[b.Namespace+"/"+roleName]
		} else if strings.EqualFold(roleKind, "ClusterRole") {
			_, found = clusterRoles[roleName]
		}
		if !found && !clusterAdmin {
			f := rbacFinding("HT-RBAC-005", "RBAC binding references a role not present in rendered manifests", findings.SeverityInfo, b,
				fmt.Sprintf("binding=%s roleRef=%s/%s renderedRoles=unknown", manifestRef(b), roleKind, roleName),
				"Confirm the referenced role is installed by another chart/release and intentionally granted to these subjects.")
			f.VerificationStatus = findings.StatusInferred
			f.Confidence = findings.ConfidenceMedium
			out = append(out, f)
		}
	}
	return out
}

func rbacFinding(ruleID, title string, severity findings.Severity, r manifest.Resource, evidence, recommendation string) findings.Finding {
	return findings.Finding{
		RuleID:             ruleID,
		Title:              title,
		Severity:           severity,
		Category:           findings.CategoryRBAC,
		Source:             "HelmTrace",
		VerificationMethod: findings.VerificationStatic,
		VerificationStatus: findings.StatusConfirmed,
		EvidenceSource:     evidenceSource(r),
		Resource:           resourceRef(r, ""),
		Description:        "Static analysis of rendered RBAC manifests. HelmTrace does not evaluate live authorization decisions or effective aggregated permissions.",
		Evidence:           evidence,
		Recommendation:     recommendation,
		Confidence:         findings.ConfidenceHigh,
	}
}

func roleGrantsSecrets(resources, verbs []string) bool {
	if !containsString(resources, "secrets") && !containsString(resources, "*") {
		return false
	}
	for _, v := range verbs {
		switch strings.ToLower(v) {
		case "get", "list", "watch", "*":
			return true
		}
	}
	return false
}

func dangerousRBACGrants(resources, verbs []string) []string {
	var out []string
	verbSet := map[string]bool{}
	for _, v := range verbs {
		verbSet[strings.ToLower(v)] = true
	}
	for _, verb := range []string{"escalate", "bind", "impersonate", "approve"} {
		if verbSet[verb] {
			out = append(out, "verb:"+verb)
		}
	}
	// nodes/proxy reaches the kubelet API: GET maps to the get verb and POST
	// (for example /exec and /run) to create, so either allows running
	// commands in any Pod on the node without pods/exec permission.
	for _, res := range []string{"pods/exec", "pods/attach", "pods/portforward", "serviceaccounts/token", "certificatesigningrequests", "nodes/proxy"} {
		if containsString(resources, res) && (verbSet["create"] || verbSet["*"] || verbSet["get"]) {
			out = append(out, "resource:"+res)
		}
	}
	sort.Strings(out)
	return out
}

func scopeFor(r manifest.Resource) string {
	if strings.EqualFold(r.Kind, "ClusterRole") {
		return "cluster-wide"
	}
	return "namespaced"
}

func stringSlice(v any) []string {
	list, ok := v.([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(list))
	for _, item := range list {
		if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
			out = append(out, s)
		}
	}
	return out
}

func formatList(v []string) string {
	if len(v) == 0 {
		return "[]"
	}
	return "[" + strings.Join(v, ",") + "]"
}
