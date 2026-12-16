package report

import (
	"encoding/json"
	"io"
	"time"

	"github.com/helmtrace/helmtrace/internal/findings"
)

// JSONSchemaVersion identifies the layout of the JSON report. Increase it when
// a field is removed or changes meaning; adding a field does not change it.
const JSONSchemaVersion = 1

// JSONReporter writes the analysis result as one JSON document for CI and
// other tools. Field names follow the findings model's JSON tags. Findings
// and checks are always arrays, never null, so consumers need no nil checks.
type JSONReporter struct {
	// Indent pretty-prints the document with two spaces when true.
	Indent bool
}

// NewJSONReporter creates a JSON reporter.
func NewJSONReporter(indent bool) *JSONReporter {
	return &JSONReporter{Indent: indent}
}

type jsonReport struct {
	SchemaVersion int                     `json:"schemaVersion"`
	ToolVersion   string                  `json:"toolVersion"`
	GeneratedAt   time.Time               `json:"generatedAt"`
	Target        findings.AnalysisTarget `json:"target"`
	Summary       jsonSummary             `json:"summary"`
	Findings      []findings.Finding      `json:"findings"`
	Checks        []findings.CheckResult  `json:"checks"`
}

type jsonSummary struct {
	// Result matches the terminal report: incomplete, findings or clean.
	Result     string         `json:"result"`
	Total      int            `json:"total"`
	BySeverity map[string]int `json:"bySeverity"`
	ByCategory map[string]int `json:"byCategory"`
}

var jsonSeverities = []findings.Severity{
	findings.SeverityCritical, findings.SeverityHigh, findings.SeverityMedium, findings.SeverityLow, findings.SeverityInfo,
}

// Render writes the JSON document followed by a newline.
func (r *JSONReporter) Render(w io.Writer, result findings.AnalysisResult) error {
	doc := jsonReport{
		SchemaVersion: JSONSchemaVersion,
		ToolVersion:   result.ToolVersion,
		GeneratedAt:   result.GeneratedAt,
		Target:        result.Target,
		Summary:       summarizeJSON(result),
		Findings:      result.Findings,
		Checks:        result.Checks,
	}
	if doc.Findings == nil {
		doc.Findings = []findings.Finding{}
	}
	if doc.Checks == nil {
		doc.Checks = []findings.CheckResult{}
	}
	enc := json.NewEncoder(w)
	// Evidence and descriptions are data, not HTML; keep <, > and & readable.
	enc.SetEscapeHTML(false)
	if r.Indent {
		enc.SetIndent("", "  ")
	}
	return enc.Encode(doc)
}

func summarizeJSON(result findings.AnalysisResult) jsonSummary {
	s := jsonSummary{
		Total:      len(result.Findings),
		BySeverity: make(map[string]int, len(jsonSeverities)),
		ByCategory: map[string]int{},
	}
	// Every severity is present, with 0 when there are none, so consumers can
	// read summary.bySeverity.High without a key check.
	for _, sev := range jsonSeverities {
		s.BySeverity[string(sev)] = 0
	}
	for _, f := range result.Findings {
		s.BySeverity[string(f.Severity)]++
		s.ByCategory[string(findings.Normalize(f.Category))]++
	}
	switch {
	case result.HasIncompleteOrFailedChecks():
		s.Result = "incomplete"
	case len(result.Findings) > 0:
		s.Result = "findings"
	default:
		s.Result = "clean"
	}
	return s
}
