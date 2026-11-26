package findings

import "sort"

// Deduplicate removes duplicate findings by a stable fingerprint.
// It preserves the first occurrence in severity-sorted order.
func Deduplicate(in []Finding) []Finding {
	if len(in) < 2 {
		return append([]Finding(nil), in...)
	}
	sorted := make([]Finding, len(in))
	copy(sorted, in)
	sort.SliceStable(sorted, func(i, j int) bool {
		return severityRank(sorted[i].Severity) > severityRank(sorted[j].Severity)
	})
	seen := map[string]bool{}
	out := make([]Finding, 0, len(sorted))
	for _, f := range sorted {
		k := fingerprint(f)
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, f)
	}
	return out
}

func fingerprint(f Finding) string {
	return string(f.RuleID) + "|" + string(f.VerificationMethod) + "|" + f.Resource.APIVersion + "|" + f.Resource.Kind + "|" + f.Resource.Namespace + "|" + f.Resource.Name + "|" + f.Resource.Container + "|" + f.Evidence
}
