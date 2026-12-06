package findings

// Summary provides aggregate counts for reporting.
type Summary struct {
	Critical int `json:"critical" yaml:"critical"`
	High     int `json:"high" yaml:"high"`
	Medium   int `json:"medium" yaml:"medium"`
	Low      int `json:"low" yaml:"low"`
	Info     int `json:"info" yaml:"info"`
}

// Summarize counts findings by severity.
func (r AnalysisResult) Summarize() Summary {
	var s Summary
	for _, f := range r.Findings {
		switch f.Severity {
		case SeverityCritical:
			s.Critical++
		case SeverityHigh:
			s.High++
		case SeverityMedium:
			s.Medium++
		case SeverityLow:
			s.Low++
		case SeverityInfo:
			s.Info++
		}
	}
	return s
}

// CheckCounts returns completed, skipped, failed, and notApplicable counts.
//
// Every check record contributes to exactly one bucket, so the accounting
// invariant is:
//
//	len(r.Checks) == completed + skipped + failed + notApplicable
//
// for every record whose status is one of the four defined check statuses.
// ChecksReconcile reports whether that holds for all records.
func (r AnalysisResult) CheckCounts() (completed, skipped, failed, notApplicable int) {
	for _, c := range r.Checks {
		switch c.Status {
		case CheckCompleted:
			completed++
		case CheckSkipped:
			skipped++
		case CheckFailed:
			failed++
		case CheckNotApplicable:
			notApplicable++
		}
	}
	return
}

// ChecksReconcile reports whether every check record has exactly one defined
// outcome. A record with an empty or unknown status is not counted above and
// makes this return false, so reporting can surface the anomaly instead of
// silently losing the record.
func (r AnalysisResult) ChecksReconcile() bool {
	completed, skipped, failed, notApplicable := r.CheckCounts()
	return completed+skipped+failed+notApplicable == len(r.Checks)
}
