package analyzer

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/helmtrace/helmtrace/internal/collector/manifest"
	"github.com/helmtrace/helmtrace/internal/findings"
)

// KubescapeControlAnalyzer evaluates a curated subset of Kubescape control
// semantics directly against rendered or collected manifests.
//
// This is a native engine: neither the Kubescape binary nor the Kubescape Go
// library is executed, and no Kubescape frameworks or artifacts are downloaded.
// It is implemented as an analyzer rather than a security.Scanner adapter
// because it is an in-process check with no external availability or binary
// lifecycle. Findings therefore carry HelmTrace attribution plus the
// originating Kubescape control ID and framework names so they can be mapped
// back to Kubescape reports. Controls already implemented by HelmTrace's own
// analyzers are not duplicated here.
type KubescapeControlAnalyzer struct{}

func NewKubescapeControlAnalyzer() *KubescapeControlAnalyzer {
	return &KubescapeControlAnalyzer{}
}

func (a *KubescapeControlAnalyzer) Name() string { return "kubescape-controls" }

// KubescapeLiveAnalyzer applies the same native control catalog to resources
// collected from the Kubernetes API. It is used only when no rendered or
// release-manifest inventory is available, so a single scan does not report the
// same control twice under different verification methods.
type KubescapeLiveAnalyzer struct{}

func NewKubescapeLiveAnalyzer() *KubescapeLiveAnalyzer {
	return &KubescapeLiveAnalyzer{}
}

func (a *KubescapeLiveAnalyzer) Name() string { return "kubescape-controls-live" }

type kubescapeControlMeta struct {
	ID           string
	Name         string
	FindingTitle string
	Severity     findings.Severity
	Category     findings.Category
	Frameworks   []string
	Description  string
	Remediation  string
}

// kubescapeControls is the fixed catalog this engine implements. IDs, names,
// severities and framework membership follow Kubescape's published control
// library. Extending the catalog is a code change: nothing is fetched at run
// time, so results are reproducible and offline-safe.
var kubescapeControls = []kubescapeControlMeta{
	{
		ID: "C-0017", Name: "Immutable container filesystem", FindingTitle: "Container root filesystem is not read-only", Severity: findings.SeverityLow, Category: findings.CategorySecurity,
		Frameworks:  []string{"NSA", "AllControls", "WorkloadScan"},
		Description: "Mutable container filesystems can be abused to inject malicious code or data into containers.",
		Remediation: "Set securityContext.readOnlyRootFilesystem=true and mount writable volumes only for directories the application must modify.",
	},
	{
		ID: "C-0018", Name: "Configured readiness probe", FindingTitle: "Readiness probe is not configured", Severity: findings.SeverityLow, Category: findings.CategoryReliability,
		Frameworks:  []string{"NSA", "AllControls"},
		Description: "A container without a readiness probe can receive traffic before it is able to serve it.",
		Remediation: "Define a readinessProbe appropriate for the container's application and listening port.",
	},
	{
		ID: "C-0034", Name: "Automatic mapping of service account", FindingTitle: "Service account token is mounted automatically", Severity: findings.SeverityMedium, Category: findings.CategorySecurity,
		Frameworks:  []string{"NSA", "AllControls"},
		Description: "Automatically mounted service account tokens give workloads API credentials they may not need.",
		Remediation: "Set automountServiceAccountToken=false on the pod or its ServiceAccount unless API access is required. An explicitly projected token volume is a separate, deliberate choice and is not the automatic mapping this control reports.",
	},
	{
		ID: "C-0044", Name: "Container hostPort", FindingTitle: "Container declares a host port", Severity: findings.SeverityMedium, Category: findings.CategoryNetwork,
		Frameworks:  []string{"NSA", "AllControls"},
		Description: "Host ports bind containers directly to the node network and can bypass network policy controls.",
		Remediation: "Remove hostPort and expose the workload through a Service; if hostPort is required, restrict who can deploy such workloads.",
	},
	{
		ID: "C-0056", Name: "Configured liveness probe", FindingTitle: "Liveness probe is not configured", Severity: findings.SeverityLow, Category: findings.CategoryReliability,
		Frameworks:  []string{"NSA", "AllControls"},
		Description: "A container without a liveness probe cannot be restarted automatically when its process is stuck.",
		Remediation: "Define a livenessProbe appropriate for the container's application.",
	},
	{
		ID: "C-0062", Name: "Sudo in container entrypoint", FindingTitle: "Container entrypoint invokes sudo", Severity: findings.SeverityMedium, Category: findings.CategorySecurity,
		Frameworks:  []string{"AllControls", "DevOpsBest"},
		Description: "Adding sudo to a container entrypoint can escalate process privileges and access forbidden resources.",
		Remediation: "Remove sudo from the command line and grant only the specific Linux capabilities the workload needs.",
	},
}

// KubescapeControlIDs returns the control IDs implemented by the native engine.
func KubescapeControlIDs() []string {
	ids := make([]string, 0, len(kubescapeControls))
	for _, c := range kubescapeControls {
		ids = append(ids, c.ID)
	}
	sort.Strings(ids)
	return ids
}

func (a *KubescapeControlAnalyzer) Analyze(_ context.Context, input Input) ([]findings.Finding, []findings.CheckResult, error) {
	return analyzeKubescapeInventory(a.Name(), input.Inventory, input.Namespace, findings.VerificationStatic, "manifest", "rendered")
}

func (a *KubescapeLiveAnalyzer) Analyze(_ context.Context, input Input) ([]findings.Finding, []findings.CheckResult, error) {
	if input.LiveInventory == nil {
		return nil, []findings.CheckResult{{
			Name: a.Name(), Status: findings.CheckNotApplicable, VerificationMethod: findings.VerificationKubernetesAPI,
			Reason: "no live inventory collected; live Kubescape-compatible controls were not evaluated",
		}}, nil
	}
	fs, cs, err := analyzeKubescapeInventory(a.Name(), input.LiveInventory, input.Namespace, findings.VerificationKubernetesAPI, "kubernetes-api", "live Kubernetes")
	if err != nil {
		return fs, cs, err
	}
	// A workload kind whose list call failed or was skipped (for example, the
	// identity cannot list Deployments) contributes no workloads. Reporting the
	// check as completed would present an unevaluated kind as clean, so keep
	// the findings that were produced and mark the check incomplete.
	if incomplete := incompleteLiveCollections(input.LiveChecks, kubescapeLiveWorkloadKinds); len(incomplete) > 0 {
		for i := range cs {
			if cs[i].Name == a.Name() && cs[i].Status == findings.CheckCompleted {
				cs[i].Status = findings.CheckSkipped
				cs[i].Reason = fmt.Sprintf("live Kubescape-compatible controls incomplete: collection not completed for %s; %s", strings.Join(incomplete, ", "), cs[i].Reason)
			}
		}
	}
	return fs, cs, nil
}

// kubescapeLiveWorkloadKinds are the live kinds whose Pod templates the
// Kubescape-compatible controls evaluate.
var kubescapeLiveWorkloadKinds = []string{"Pod", "Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob"}

// incompleteLiveCollections lists "<kind>=<status>" for each kind whose live
// collection check was recorded with a status other than completed. Kinds with
// no recorded collection check are not reported.
func incompleteLiveCollections(checks []findings.CheckResult, kinds []string) []string {
	var out []string
	for _, kind := range kinds {
		status, known := collectionStatusForKind(checks, kind)
		if known && status != findings.CheckCompleted {
			out = append(out, fmt.Sprintf("%s=%s", kind, status))
		}
	}
	return out
}

func analyzeKubescapeInventory(checkName string, inv *manifest.Inventory, defaultNS string, method findings.VerificationMethod, evidenceType, sourceLabel string) ([]findings.Finding, []findings.CheckResult, error) {
	if inv == nil {
		return nil, []findings.CheckResult{{
			Name: checkName, Status: findings.CheckFailed, VerificationMethod: method,
			Reason: "missing manifest inventory", Error: "inventory is nil",
		}}, nil
	}

	// ServiceAccount-level automount settings, keyed by namespace/name. A
	// present ServiceAccount with the field unset is distinct from one that is
	// absent from the inventory: Kubernetes defaults the field to true.
	saAutomount := map[string]saAutomountSetting{}
	for _, r := range inv.Resources {
		if !strings.EqualFold(r.Kind, "ServiceAccount") {
			continue
		}
		setting := saAutomountSetting{Present: true}
		if v, ok := boolValue(r.Raw["automountServiceAccountToken"]); ok {
			setting.Set = true
			setting.Value = v
		}
		saAutomount[namespaceFor(r, defaultNS)+"/"+r.Name] = setting
	}

	var out []findings.Finding
	checked := 0
	for _, r := range inv.Resources {
		pt, ok := extractPodTemplate(r)
		if !ok || !pt.IsWorkloadPod {
			continue
		}
		podSpec := podSpecFromResource(r)
		if podSpec == nil {
			continue
		}
		checked++
		ns := namespaceFor(r, defaultNS)

		// C-0034 (effective ServiceAccount token automount). Pod-level explicit
		// values take precedence, then an explicit ServiceAccount value, then the
		// Kubernetes default. An explicitly projected token volume is not the
		// automatic mapping this control reports, so it is never conflated with it.
		podAutomount, podAutomountSet := boolValue(podSpec["automountServiceAccountToken"])
		saName := stringValue(podSpec["serviceAccountName"])
		if saName == "" {
			saName = stringValue(podSpec["serviceAccount"])
		}
		if saName == "" {
			saName = "default"
		}
		sa, saKnown := saAutomount[ns+"/"+saName]
		projected := projectedServiceAccountTokenEvidence(podSpec, pt.Containers)
		projectedDetail := ""
		if len(projected) > 0 {
			projectedDetail = "; explicitProjectedTokenVolume=true (" + strings.Join(projected, "; ") + "); projected token volumes are deliberate mounts and are not automatic mapping"
		}
		switch {
		case podAutomountSet && !podAutomount:
			// Explicit pod-level false disables automatic mounting. Do not report
			// automatic mapping, even if an explicit projected token volume exists.
		case podAutomountSet && podAutomount:
			out = append(out, kubescapeFinding("C-0034", r, "", defaultNS,
				fmt.Sprintf("serviceAccount=%s pod.automountServiceAccountToken=true (pod-level override)%s", saName, projectedDetail),
				findings.StatusConfirmed, findings.ConfidenceHigh, method, evidenceType))
		case saKnown && sa.Set && sa.Value:
			out = append(out, kubescapeFinding("C-0034", r, "", defaultNS,
				fmt.Sprintf("serviceAccount=%s pod.automountServiceAccountToken=<unset> serviceAccount.automountServiceAccountToken=true%s", saName, projectedDetail),
				findings.StatusConfirmed, findings.ConfidenceHigh, method, evidenceType))
		case saKnown && !sa.Set:
			out = append(out, kubescapeFinding("C-0034", r, "", defaultNS,
				fmt.Sprintf("serviceAccount=%s pod.automountServiceAccountToken=<unset> serviceAccount.automountServiceAccountToken=<unset> effectiveAutomount=true (Kubernetes ServiceAccount default)%s", saName, projectedDetail),
				findings.StatusConfirmed, findings.ConfidenceHigh, method, evidenceType))
		case !saKnown:
			// The ServiceAccount is not part of this inventory (it may be
			// cluster-provided or the namespace default), so the effective value
			// is not observable from manifests. Kubernetes defaults it to true,
			// but an out-of-inventory change cannot be ruled out.
			out = append(out, kubescapeFinding("C-0034", r, "", defaultNS,
				fmt.Sprintf("serviceAccount=%s pod.automountServiceAccountToken=<unset> serviceAccountObject=<not in inventory> inferredDefaultAutomount=true (Kubernetes default unless changed outside the analyzed inventory)%s", saName, projectedDetail),
				findings.StatusInferred, findings.ConfidenceMedium, method, evidenceType))
		case saKnown && sa.Set && !sa.Value:
			// Explicit ServiceAccount false disables automatic mounting.
		}

		for _, c := range pt.Containers {
			// C-0017 applies to every container, including init containers.
			if ro, ok := boolValue(c.SecurityContext["readOnlyRootFilesystem"]); !ok || !ro {
				value := "false"
				if !ok {
					value = "<unset>"
				}
				out = append(out, kubescapeFinding("C-0017", r, c.Name, defaultNS,
					fmt.Sprintf("container=%s securityContext.readOnlyRootFilesystem=%s", c.Name, value),
					findings.StatusConfirmed, findings.ConfidenceHigh, method, evidenceType))
			}

			// C-0062 applies to entrypoint commands of every container.
			if idx, found := sudoArgIndex(c.Raw); found {
				out = append(out, kubescapeFinding("C-0062", r, c.Name, defaultNS,
					fmt.Sprintf("container=%s entrypoint argv[%d] invokes sudo (arguments not printed)", c.Name, idx),
					findings.StatusConfirmed, findings.ConfidenceHigh, method, evidenceType))
			}

			// Probes and hostPorts are only meaningful for regular containers.
			if c.Init || c.Ephemeral {
				continue
			}
			if _, ok := c.Raw["readinessProbe"].(map[string]any); !ok {
				out = append(out, kubescapeFinding("C-0018", r, c.Name, defaultNS,
					fmt.Sprintf("container=%s readinessProbe=<unset>", c.Name),
					findings.StatusConfirmed, findings.ConfidenceHigh, method, evidenceType))
			}
			if _, ok := c.Raw["livenessProbe"].(map[string]any); !ok {
				out = append(out, kubescapeFinding("C-0056", r, c.Name, defaultNS,
					fmt.Sprintf("container=%s livenessProbe=<unset>", c.Name),
					findings.StatusConfirmed, findings.ConfidenceHigh, method, evidenceType))
			}
			for _, ev := range hostPortEvidence(c) {
				out = append(out, kubescapeFinding("C-0044", r, c.Name, defaultNS, ev,
					findings.StatusConfirmed, findings.ConfidenceHigh, method, evidenceType))
			}
		}
	}

	sort.Slice(out, func(i, j int) bool {
		if out[i].RuleID != out[j].RuleID {
			return out[i].RuleID < out[j].RuleID
		}
		if out[i].Resource.Name != out[j].Resource.Name {
			return out[i].Resource.Name < out[j].Resource.Name
		}
		return out[i].Resource.Container < out[j].Resource.Container
	})

	return out, []findings.CheckResult{{
		Name: checkName, Status: findings.CheckCompleted, VerificationMethod: method,
		Reason: fmt.Sprintf("evaluated %d %s workloads against %d native Kubernetes security controls (Kubescape-compatible subset; Kubescape binary/library not executed, no framework download)", checked, sourceLabel, len(kubescapeControls)),
	}}, nil
}

func kubescapeFinding(controlID string, r manifest.Resource, container, defaultNS, evidence string, status findings.VerificationStatus, confidence findings.Confidence, method findings.VerificationMethod, evidenceType string) findings.Finding {
	meta, ok := kubescapeControl(controlID)
	if !ok {
		// Unreachable for the fixed catalog; return a zero finding rather than
		// silently attributing an unknown control.
		return findings.Finding{RuleID: "KS-" + controlID, Title: "Unknown Kubescape control", Severity: findings.SeverityInfo, Category: findings.CategorySecurity, Source: "HelmTrace"}
	}
	category := meta.Category
	if category == "" {
		category = findings.CategorySecurity
	}
	res := r.ToResourceRef()
	if res.Namespace == "" {
		res.Namespace = namespaceFor(r, defaultNS)
	}
	res.Container = container
	return findings.Finding{
		RuleID:             "KS-" + meta.ID,
		Title:              meta.FindingTitle,
		Severity:           meta.Severity,
		Category:           category,
		Source:             "HelmTrace",
		VerificationMethod: method,
		VerificationStatus: status,
		EvidenceSource: findings.EvidenceSource{
			Type:      evidenceType,
			Reference: manifestRef(r),
			Detail:    fmt.Sprintf("engine=helmtrace-native control=%s framework=%s", meta.ID, strings.Join(meta.Frameworks, ",")),
		},
		Resource:       res,
		Description:    fmt.Sprintf("HelmTrace native implementation of Kubescape control %s (%s). Kubescape was not executed for this finding. %s", meta.ID, meta.Name, meta.Description),
		Evidence:       evidence,
		Recommendation: meta.Remediation,
		Confidence:     confidence,
	}
}

func kubescapeControl(id string) (kubescapeControlMeta, bool) {
	for _, c := range kubescapeControls {
		if c.ID == id {
			return c, true
		}
	}
	return kubescapeControlMeta{}, false
}

type saAutomountSetting struct {
	Present bool
	Set     bool
	Value   bool
}

// projectedServiceAccountTokenEvidence records only safe metadata for explicitly
// declared projected ServiceAccount token volumes. Token contents are never
// read: only volume names, projection paths, audiences, expiration, and mount
// paths are reported.
func projectedServiceAccountTokenEvidence(podSpec map[string]any, containers []containerSpec) []string {
	volumes, _ := podSpec["volumes"].([]any)
	if len(volumes) == 0 {
		return nil
	}
	type tokenVolume struct {
		name, audience, path string
		expiration           int
	}
	tokens := map[string]tokenVolume{}
	for _, raw := range volumes {
		volume, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		projected, ok := volume["projected"].(map[string]any)
		if !ok {
			continue
		}
		sources, _ := projected["sources"].([]any)
		for _, rawSource := range sources {
			source, ok := rawSource.(map[string]any)
			if !ok {
				continue
			}
			token, ok := source["serviceAccountToken"].(map[string]any)
			if !ok {
				continue
			}
			tokens[stringValue(volume["name"])] = tokenVolume{
				name:       stringValue(volume["name"]),
				audience:   stringValue(token["audience"]),
				path:       stringValue(token["path"]),
				expiration: intValue(token["expirationSeconds"]),
			}
			break
		}
	}
	if len(tokens) == 0 {
		return nil
	}
	var out []string
	for _, c := range containers {
		mounts, _ := c.Raw["volumeMounts"].([]any)
		for _, rawMount := range mounts {
			mount, ok := rawMount.(map[string]any)
			if !ok {
				continue
			}
			tv, ok := tokens[stringValue(mount["name"])]
			if !ok {
				continue
			}
			out = append(out, fmt.Sprintf("container=%s volume=%s mountPath=%s readOnly=%t audience=%s expirationSeconds=%d tokenPath=%s",
				c.Name, tv.name, stringValue(mount["mountPath"]), boolTrue(mount["readOnly"]), valueOrUnknown(tv.audience), tv.expiration, valueOrUnknown(tv.path)))
		}
	}
	sort.Strings(out)
	return out
}

func valueOrUnknown(value string) string {
	if strings.TrimSpace(value) == "" {
		return "<unset>"
	}
	return value
}

func sudoArgIndex(raw map[string]any) (int, bool) {
	argv := make([]string, 0, 8)
	for _, field := range []string{"command", "args"} {
		list, _ := raw[field].([]any)
		for _, item := range list {
			argv = append(argv, stringValue(item))
		}
	}
	for i, arg := range argv {
		if arg == "sudo" || strings.HasPrefix(arg, "sudo ") {
			return i, true
		}
	}
	return 0, false
}

func hostPortEvidence(c containerSpec) []string {
	ports, _ := c.Raw["ports"].([]any)
	var out []string
	for _, p := range ports {
		pm, ok := p.(map[string]any)
		if !ok {
			continue
		}
		hostPort := intValue(pm["hostPort"])
		if hostPort <= 0 {
			continue
		}
		protocol := strings.ToUpper(stringValue(pm["protocol"]))
		if protocol == "" {
			protocol = "TCP"
		}
		out = append(out, fmt.Sprintf("container=%s hostPort=%d containerPort=%d protocol=%s", c.Name, hostPort, intValue(pm["containerPort"]), protocol))
	}
	return out
}
