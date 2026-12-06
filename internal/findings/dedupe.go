package findings

import (
	"sort"
	"strings"
)

// Deduplicate removes duplicate findings by a stable fingerprint.
// It preserves highest-severity finding and merges distinct evidence details.
func Deduplicate(in []Finding) []Finding {
	if len(in) < 2 {
		return append([]Finding(nil), in...)
	}
	sorted := make([]Finding, len(in))
	copy(sorted, in)
	sort.SliceStable(sorted, func(i, j int) bool {
		return severityRank(sorted[i].Severity) > severityRank(sorted[j].Severity)
	})
	seen := map[string]int{}
	out := make([]Finding, 0, len(sorted))
	for _, f := range sorted {
		k := fingerprint(f)
		if idx, ok := seen[k]; ok {
			out[idx] = mergeFinding(out[idx], f)
			continue
		}
		seen[k] = len(out)
		out = append(out, f)
	}
	return out
}

func fingerprint(f Finding) string {
	// Exclude evidence text to allow merging same finding from multiple sources.
	return f.RuleID + "|" + string(f.VerificationMethod) + "|" + f.Resource.APIVersion + "|" + f.Resource.Kind + "|" + f.Resource.Namespace + "|" + f.Resource.Name + "|" + f.Resource.Container + "|" + f.Title
}

func mergeFinding(primary, dup Finding) Finding {
	if dup.Evidence != "" && dup.Evidence != primary.Evidence && !strings.Contains(primary.Evidence, dup.Evidence) {
		primary.Evidence = primary.Evidence + " | " + dup.Evidence
	}
	if dup.EvidenceSource.Reference != "" && dup.EvidenceSource.Reference != primary.EvidenceSource.Reference && !strings.Contains(primary.EvidenceSource.Detail, dup.EvidenceSource.Reference) {
		if primary.EvidenceSource.Detail != "" {
			primary.EvidenceSource.Detail += "; also=" + dup.EvidenceSource.Reference
		} else {
			primary.EvidenceSource.Detail = "also=" + dup.EvidenceSource.Reference
		}
	}
	return primary
}
