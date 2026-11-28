package report

import (
	"fmt"
	"io"
	"os"
	"sort"
	"strings"

	"github.com/helmtrace/helmtrace/internal/findings"
	"golang.org/x/term"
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
	color := r.useColor(w)
	width := wrapWidthFor(w)
	header := paint("HelmTrace Scan Report", ansiBold, color)
	fmt.Fprintf(w, "%s\n", header)
	if result.ToolVersion != "" {
		fmt.Fprintf(w, "HelmTrace: %s\n", result.ToolVersion)
	}
	fmt.Fprintf(w, "Target: %s\n", targetString(result.Target))
	fmt.Fprintf(w, "Namespace: %s\n", valueOrDefault(result.Target.Namespace, "default"))
	fmt.Fprintf(w, "Mode: %s\n", valueOrDefault(result.Target.Mode, "unknown"))
	if result.Target.ChartVersion != "" {
		fmt.Fprintf(w, "Chart version: %s\n", sanitize(result.Target.ChartVersion))
	}
	if len(result.Target.ValuesFiles) > 0 {
		fmt.Fprintf(w, "Values files: %s\n", sanitize(strings.Join(result.Target.ValuesFiles, ", ")))
	}
	if result.Target.SetOverrides > 0 {
		fmt.Fprintf(w, "Set overrides: %d (values not printed)\n", result.Target.SetOverrides)
	}
	fmt.Fprintf(w, "Verification: %s\n", verificationSummary(result))
	fmt.Fprintf(w, "Runtime evidence: %s\n", runtimeEvidenceSummary(result))
	fmt.Fprintf(w, "Generated: %s\n\n", result.GeneratedAt.Format("2006-01-02T15:04:05Z07:00"))

	s := result.Summarize()
	fmt.Fprintf(w, "Summary: Critical=%d High=%d Medium=%d Low=%d Info=%d Findings=%d\n", s.Critical, s.High, s.Medium, s.Low, s.Info, len(result.Findings))
	if cats := categorySummary(result.Findings); cats != "" {
		fmt.Fprintf(w, "Categories: %s\n", cats)
	}
	completed, skipped, failed := result.CheckCounts()
	notApplicable := len(result.Checks) - completed - skipped - failed
	fmt.Fprintf(w, "Checks: completed=%d skipped=%d failed=%d not_applicable=%d total=%d\n\n", completed, skipped, failed, notApplicable, len(result.Checks))

	if len(result.Findings) == 0 {
		fmt.Fprintln(w, "Findings: none")
	} else {
		fmt.Fprintln(w, "Findings:")
		sorted := sortFindings(result.Findings)
		for i, f := range sorted {
			sev := paint(fmt.Sprintf("[%s]", f.Severity), severityColor(f.Severity), color)
			fmt.Fprintf(w, "%d) %s %s (%s)\n", i+1, sev, sanitize(f.Title), f.RuleID)
			if f.ID != "" {
				fmt.Fprintf(w, "   ID: %s\n", f.ID)
			}
			fmt.Fprintf(w, "   Category: %s | Source: %s | Verification: %s/%s\n", f.Category, f.Source, f.VerificationMethod, f.VerificationStatus)
			fmt.Fprintf(w, "   Resource: %s\n", formatResource(f.Resource))
			fmt.Fprintf(w, "   EvidenceSource: %s\n", formatEvidenceSource(f.EvidenceSource))
			if f.Description != "" {
				writeWrapped(w, "   Description: ", sanitize(f.Description), width)
			}
			if f.Evidence != "" {
				writeWrapped(w, "   Evidence: ", sanitize(f.Evidence), width)
			}
			if f.Recommendation != "" {
				writeWrapped(w, "   Recommendation: ", sanitize(f.Recommendation), width)
			}
			if len(f.RelatedFindings) > 0 {
				fmt.Fprintf(w, "   Related: %s\n", strings.Join(f.RelatedFindings, ", "))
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
	if result.HasIncompleteOrFailedChecks() {
		fmt.Fprintln(w, "\nResult: INCOMPLETE - required checks were skipped/failed or a selected check failed; this is not a clean result.")
	} else if len(result.Findings) > 0 {
		fmt.Fprintln(w, "\nResult: COMPLETED WITH FINDINGS")
	} else {
		fmt.Fprintln(w, "\nResult: COMPLETED - no findings in completed checks")
	}
	return nil
}

const (
	ansiReset   = "\033[0m"
	ansiBold    = "\033[1m"
	ansiRed     = "\033[31m"
	ansiBoldRed = "\033[1;31m"
	ansiYellow  = "\033[33m"
	ansiCyan    = "\033[36m"
	ansiBlue    = "\033[34m"
)

func (r *TerminalReporter) useColor(w io.Writer) bool {
	if r.opts.NoColor {
		return false
	}
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	info, err := f.Stat()
	if err != nil {
		return false
	}
	return info.Mode()&os.ModeCharDevice != 0
}

func paint(s, code string, enabled bool) string {
	if !enabled || code == "" {
		return s
	}
	return code + s + ansiReset
}

func severityColor(s findings.Severity) string {
	switch s {
	case findings.SeverityCritical:
		return ansiBoldRed
	case findings.SeverityHigh:
		return ansiRed
	case findings.SeverityMedium:
		return ansiYellow
	case findings.SeverityLow:
		return ansiCyan
	case findings.SeverityInfo:
		return ansiBlue
	default:
		return ""
	}
}

func verificationSummary(result findings.AnalysisResult) string {
	set := map[string]bool{}
	for _, f := range result.Findings {
		if f.VerificationMethod != "" {
			set[string(f.VerificationMethod)] = true
		}
	}
	for _, c := range result.Checks {
		if c.Status == findings.CheckCompleted && c.VerificationMethod != "" {
			set[string(c.VerificationMethod)] = true
		}
	}
	if len(set) == 0 {
		return "none"
	}
	methods := make([]string, 0, len(set))
	for m := range set {
		methods = append(methods, m)
	}
	sort.Strings(methods)
	return strings.Join(methods, ", ")
}

func runtimeEvidenceSummary(result findings.AnalysisResult) string {
	for _, f := range result.Findings {
		if f.VerificationMethod == findings.VerificationRuntime {
			return "collected"
		}
	}
	for _, c := range result.Checks {
		if c.Status == findings.CheckCompleted && c.VerificationMethod == findings.VerificationRuntime {
			return "collected"
		}
	}
	return "not collected"
}

func categorySummary(in []findings.Finding) string {
	counts := map[string]int{}
	for _, f := range in {
		counts[string(f.Category)]++
	}
	if len(counts) == 0 {
		return ""
	}
	keys := make([]string, 0, len(counts))
	for k := range counts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s=%d", k, counts[k]))
	}
	return strings.Join(parts, " ")
}

// wrapWidthFor returns a wrap width based on the terminal attached to w when
// there is one, falling back to 100 columns for files, pipes, and buffers.
// Extremely narrow or wide terminal sizes are clamped to keep output readable.
func wrapWidthFor(w io.Writer) int {
	const (
		fallback = 100
		minWidth = 60
		maxWidth = 160
	)
	f, ok := w.(*os.File)
	if !ok {
		return fallback
	}
	width, _, err := term.GetSize(int(f.Fd()))
	if err != nil || width <= 0 {
		return fallback
	}
	if width < minWidth {
		return minWidth
	}
	if width > maxWidth {
		return maxWidth
	}
	return width
}

func writeWrapped(w io.Writer, prefix, value string, width int) {
	if width <= len(prefix)+10 {
		fmt.Fprintf(w, "%s%s\n", prefix, value)
		return
	}
	words := strings.Fields(value)
	if len(words) == 0 {
		return
	}
	line := prefix
	for _, word := range words {
		if len(line) > len(prefix) && len(line)+1+len(word) > width {
			fmt.Fprintln(w, line)
			line = strings.Repeat(" ", len(prefix)) + word
			continue
		}
		if len(line) > len(prefix) {
			line += " "
		}
		line += word
	}
	fmt.Fprintln(w, line)
}

func (r *TerminalReporter) renderCompact(w io.Writer, result findings.AnalysisResult) error {
	s := result.Summarize()
	completed, skipped, failed := result.CheckCounts()
	notApplicable := len(result.Checks) - completed - skipped - failed
	fmt.Fprintf(w, "target=%s chart_version=%q values_files=%d set_overrides=%d findings=%d critical=%d high=%d medium=%d low=%d info=%d checks=%d completed=%d skipped=%d failed=%d not_applicable=%d\n",
		targetString(result.Target), sanitize(result.Target.ChartVersion), len(result.Target.ValuesFiles), result.Target.SetOverrides, len(result.Findings), s.Critical, s.High, s.Medium, s.Low, s.Info, len(result.Checks), completed, skipped, failed, notApplicable)
	for _, f := range sortFindings(result.Findings) {
		fmt.Fprintf(w, "finding severity=%s rule=%s resource=%s verification=%s/%s title=%q\n", f.Severity, f.RuleID, formatResource(f.Resource), f.VerificationMethod, f.VerificationStatus, sanitize(f.Title))
	}
	for _, c := range sortChecks(result.Checks) {
		fmt.Fprintf(w, "check name=%s status=%s verification=%s reason=%q\n", c.Name, c.Status, c.VerificationMethod, sanitize(c.Reason))
	}
	if result.HasIncompleteOrFailedChecks() {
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
	var out string
	switch {
	case t.ChartPath != "" && t.Release != "":
		out = "chart=" + t.ChartPath + " release=" + t.Release
	case t.ChartPath != "":
		out = t.ChartPath
	case t.Release != "":
		out = "release=" + t.Release
	default:
		return "unknown"
	}
	if t.Namespace != "" {
		out += " (ns=" + t.Namespace + ")"
	}
	return out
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
