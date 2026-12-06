package findings

import (
	"sort"
	"strings"
)

// AssignIDs assigns stable, deterministic IDs to findings. The ID is derived
// from the rule, resource identity, container, and verification method so it is
// stable across runs for the same observation.
func AssignIDs(in []Finding) []Finding {
	out := append([]Finding(nil), in...)
	for i := range out {
		out[i].ID = stableFindingID(out[i])
	}
	return out
}

// Correlate links findings that describe related conditions on the same
// Kubernetes resource. Relationships are intentionally narrow and rule-based;
// HelmTrace does not infer correlations from incidental text or severity.
func Correlate(in []Finding) []Finding {
	out := AssignIDs(in)
	byResource := map[string][]int{}
	for i := range out {
		key := correlationResourceKey(out[i].Resource)
		byResource[key] = append(byResource[key], i)
	}

	for i := range out {
		related := map[string]bool{}
		for _, id := range out[i].RelatedFindings {
			if id != "" {
				related[id] = true
			}
		}
		for _, targetRule := range correlatedRules[out[i].RuleID] {
			for _, j := range byResource[correlationResourceKey(out[i].Resource)] {
				if i == j || out[j].RuleID != targetRule {
					continue
				}
				if out[i].Resource.Container != "" && out[j].Resource.Container != "" && out[i].Resource.Container != out[j].Resource.Container {
					continue
				}
				related[out[j].ID] = true
			}
		}
		out[i].RelatedFindings = sortedSet(related)
	}
	return out
}

var correlatedRules = map[string][]string{
	// Privilege-related conditions on the same workload/container.
	"HT-SEC-001": {"HT-SEC-004", "HT-SEC-009"},
	"HT-SEC-004": {"HT-SEC-001", "HT-SEC-009"},
	"HT-SEC-009": {"HT-SEC-001", "HT-SEC-004"},
	// Node-access conditions on the same pod.
	"HT-SEC-005": {"HT-SEC-006", "HT-SEC-007", "HT-SEC-008"},
	"HT-SEC-006": {"HT-SEC-005", "HT-SEC-007", "HT-SEC-008"},
	"HT-SEC-007": {"HT-SEC-005", "HT-SEC-006", "HT-SEC-008"},
	"HT-SEC-008": {"HT-SEC-005", "HT-SEC-006", "HT-SEC-007"},
	// Selector overlap and multi-workload selection.
	"HT-SVC-003": {"HT-SVC-004"},
	"HT-SVC-004": {"HT-SVC-003"},
}

func stableFindingID(f Finding) string {
	parts := []string{
		f.RuleID,
		f.Resource.APIVersion,
		f.Resource.Kind,
		f.Resource.Namespace,
		f.Resource.Name,
		f.Resource.Container,
		string(f.VerificationMethod),
	}
	for i := range parts {
		parts[i] = sanitizeIDPart(parts[i])
	}
	return strings.Join(parts, ":")
}

func sanitizeIDPart(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return "_"
	}
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '-', r == '_':
			b.WriteRune(r)
		default:
			b.WriteByte('-')
		}
	}
	return b.String()
}

func correlationResourceKey(r ResourceRef) string {
	return r.APIVersion + "|" + r.Kind + "|" + r.Namespace + "|" + r.Name
}

func sortedSet(m map[string]bool) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
