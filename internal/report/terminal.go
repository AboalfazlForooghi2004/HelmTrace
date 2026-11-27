package report

import (
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/helmtrace/helmtrace/internal/findings"
)

type TerminalOptions struct {
	NoColor bool
	Compact bool
}

type TerminalReporter struct {
	opts TerminalOptions
}

func NewTerminalReporter(opts TerminalOptions) *TerminalReporter {
	return &TerminalReporter{opts: opts}
}

func (r *TerminalReporter) Render(w io.Writer, result findings.AnalysisResult) error {
	if r.opts.Compact {
		return r.renderCompact(w, result)
	}
	return r.renderFull(w, result)
}

func (r *TerminalReporter) renderFull(w io.Writer, result findings.AnalysisResult) error {
	fmt.Fprintf(w, "HelmTrace Scan Report\n")
	fmt.Fprintf(w, "Target: %s\n", targetString(result.Target))
	fmt.Fprintf(w, "Mode: %s\n", valueOrDefault(result.Target.Mode, "unknown"))
	fmt.Fprintf(w, "Verification: static/local analysis; live/runtime checks reported by check status\n")
	fmt.Fprintf(w, "Generated: %s\n\n", result.GeneratedAt.Format("2006-01-02T15:04:05Z07:00"))

	s := result.Summarize()
	fmt.Fprintf(w, "Summary: Critical=%d High=%d Medium=%d Low=%d Info=%d Findings=%d\n", s.Critical, s.High, s.Medium, s.Low, s.Info, len(result.Findings))
	completed, skipped, failed := result.CheckCounts()
	fmt.Fprintf(w, "Checks: completed=%d skipped=%d failed=%d total=%d\n\n", completed, skipped, failed, len(result.Checks))

	if len(result.Findings) == 0 {
		fmt.Fprintln(w, "Findings: none")
	} else {
		fmt.Fprintln(w, "Findings:")
		sorted := sortFindings(result.Findings)
		for i, f := range sorted {
			fmt.Fprintf(w, "%d) [%s] %s (%s)\n", i+1, f.Severity, f.Title, f.RuleID)
			fmt.Fprintf(w, "   Category: %s | Source: %s | Verification: %s/%s\n", f.Category, f.Source, f.VerificationMethod, f.VerificationStatus)
			fmt.Fprintf(w, "   Resource: %s\n", formatResource(f.Resource))
			fmt.Fprintf(w, "   EvidenceSource: %s\n", formatEvidenceSource(f.EvidenceSource))
			if f.Description != "" {
				fmt.Fprintf(w, "   Description: %s\n", sanitize(f.Description))
			}
			if f.Evidence != "" {
				fmt.Fprintf(w, "   Evidence: %s\n", sanitize(f.Evidence))
			}
			if f.Recommendation != "" {
				fmt.Fprintf(w, "   Recommendation: %s\n", sanitize(f.Recommendation))
			}
			if i != len(sorted)-1 {
				fmt.Fprintln(w)
			}
		}
	}

	fmt.Fprintln(w, "\nCheck Status:")
	if len(result.Checks) == 0 {
		fmt.Fprintln(w, "- none")
	} else {
		for _, c := range sortChecks(result.Checks) {
			line := fmt.Sprintf("- %s: %s", c.Name, c.Status)
			if c.VerificationMethod != "" {
				line += fmt.Sprintf(" [%s]", c.VerificationMethod)
			}
			if c.Reason != "" {
				line += " - " + sanitize(c.Reason)
			}
			if c.Error != "" {
				line += " (error: " + sanitize(c.Error) + ")"
			}
			fmt.Fprintln(w, line)
		}
	}
	if result.HasIncompleteChecks() {
		fmt.Fprintln(w, "\nResult: INCOMPLETE - required checks were skipped or failed; this is not a clean scan.")
	} else if len(result.Findings) > 0 {
		fmt.Fprintln(w, "\nResult: COMPLETED WITH FINDINGS")
	} else {
		fmt.Fprintln(w, "\nResult: COMPLETED - no findings in completed checks")
	}
	return nil
}

func (r *TerminalReporter) renderCompact(w io.Writer, result findings.AnalysisResult) error {
	s := result.Summarize()
	completed, skipped, failed := result.CheckCounts()
	fmt.Fprintf(w, "target=%s findings=%d critical=%d high=%d medium=%d low=%d info=%d checks=%d completed=%d skipped=%d failed=%d\n",
		targetString(result.Target), len(result.Findings), s.Critical, s.High, s.Medium, s.Low, s.Info, len(result.Checks), completed, skipped, failed)
	for _, f := range sortFindings(result.Findings) {
		fmt.Fprintf(w, "finding severity=%s rule=%s resource=%s verification=%s/%s title=%q\n", f.Severity, f.RuleID, formatResource(f.Resource), f.VerificationMethod, f.VerificationStatus, sanitize(f.Title))
	}
	for _, c := range sortChecks(result.Checks) {
		fmt.Fprintf(w, "check name=%s status=%s verification=%s reason=%q\n", c.Name, c.Status, c.VerificationMethod, sanitize(c.Reason))
	}
	if result.HasIncompleteChecks() {
		fmt.Fprintln(w, "result=incomplete")
	} else if len(result.Findings) > 0 {
		fmt.Fprintln(w, "result=findings")
	} else {
		fmt.Fprintln(w, "result=clean")
	}
	return nil
}

func sortFindings(in []findings.Finding) []findings.Finding {
	out := append([]findings.Finding(nil), in...)
	sort.Slice(out, func(i, j int) bool {
		if severityRank(out[i].Severity) != severityRank(out[j].Severity) {
			return severityRank(out[i].Severity) > severityRank(out[j].Severity)
		}
		if out[i].RuleID != out[j].RuleID {
			return out[i].RuleID < out[j].RuleID
		}
		ri, rj := formatResource(out[i].Resource), formatResource(out[j].Resource)
		if ri != rj {
			return ri < rj
		}
		return out[i].Title < out[j].Title
	})
	return out
}

func sortChecks(in []findings.CheckResult) []findings.CheckResult {
	out := append([]findings.CheckResult(nil), in...)
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func severityRank(s findings.Severity) int {
	switch s {
	case findings.SeverityCritical:
		return 5
	case findings.SeverityHigh:
		return 4
	case findings.SeverityMedium:
		return 3
	case findings.SeverityLow:
		return 2
	case findings.SeverityInfo:
		return 1
	default:
		return 0
	}
}

func targetString(t findings.AnalysisTarget) string {
	if t.ChartPath != "" && t.Namespace != "" {
		return t.ChartPath + " (ns=" + t.Namespace + ")"
	}
	if t.ChartPath != "" {
		return t.ChartPath
	}
	if t.Release != "" && t.Namespace != "" {
		return "release=" + t.Release + " (ns=" + t.Namespace + ")"
	}
	if t.Release != "" {
		return t.Release
	}
	return "unknown"
}

func formatResource(r findings.ResourceRef) string {
	ns := r.Namespace
	if ns == "" {
		ns = "_cluster"
	}
	name := r.Name
	if name == "" {
		name = "<unnamed>"
	}
	base := fmt.Sprintf("%s/%s %s/%s", valueOrDefault(r.APIVersion, "v1"), valueOrDefault(r.Kind, "Unknown"), ns, name)
	if r.Container != "" {
		base += " container=" + r.Container
	}
	return base
}

func formatEvidenceSource(es findings.EvidenceSource) string {
	parts := []string{}
	if es.Type != "" {
		parts = append(parts, "type="+es.Type)
	}
	if es.Reference != "" {
		parts = append(parts, "ref="+es.Reference)
	}
	if es.Detail != "" {
		parts = append(parts, "detail="+sanitize(es.Detail))
	}
	if len(parts) == 0 {
		return "unknown"
	}
	return strings.Join(parts, " ")
}

func valueOrDefault(v, def string) string {
	if strings.TrimSpace(v) == "" {
		return def
	}
	return v
}

func sanitize(s string) string {
	// Conservative redaction for common secret-like patterns in evidence/descriptions.
	replacer := strings.NewReplacer("\n", " ", "\r", " ", "\t", " ")
	s = replacer.Replace(s)
	// Mask obvious key=value secret material.
	lower := strings.ToLower(s)
	for _, k := range []string{"password=", "token=", "secret=", "apikey=", "api_key="} {
		if idx := strings.Index(lower, k); idx >= 0 {
			// mask until whitespace or end
			start := idx + len(k)
			end := start
			for end < len(s) && !strings.ContainsRune(" ,;)", rune(s[end])) {
				end++
			}
			if end > start {
				s = s[:start] + "[REDACTED]" + s[end:]
				lower = strings.ToLower(s)
			}
		}
	}
	return strings.TrimSpace(s)
}
