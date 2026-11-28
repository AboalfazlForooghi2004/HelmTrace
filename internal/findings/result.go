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

// CheckCounts returns completed, skipped, failed, notApplicable counts.
func (r AnalysisResult) CheckCounts() (completed, skipped, failed int) {
	for _, c := range r.Checks {
		switch c.Status {
		case CheckCompleted:
			completed++
		case CheckSkipped:
			skipped++
		case CheckFailed:
			failed++
		case CheckNotApplicable:
			// not counted as skipped/failed; callers can derive from total.
		}
	}
	return
}
