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
	Verbose bool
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

	fmt.Fprintln(w, paint("HelmTrace Scan Report", ansiBold, color))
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
	fmt.Fprintf(w, "Generated: %s\n", result.GeneratedAt.Format("2006-01-02T15:04:05Z07:00"))

	writeSeveritySummary(w, result, color)
	writeCategorySummary(w, result)

	if len(result.Findings) == 0 {
		fmt.Fprintln(w, "\nFindings: none")
	} else {
		sorted := sortFindings(result.Findings)
		fmt.Fprintf(w, "\nFindings (%d)\n", len(sorted))
		if !writeFindingsTable(w, sorted, width, color) {
			writeStackedFindings(w, sorted, width, color)
		}
		writeFindingDetails(w, sorted, width, color)
	}

	writeCheckStatus(w, result, r.opts.Verbose)
	writeResult(w, result)
	return nil
}

type severityCount struct {
	label string
	count int
}

func writeSeveritySummary(w io.Writer, result findings.AnalysisResult, color bool) {
	s := result.Summarize()
	rows := []severityCount{
		{"CRITICAL", s.Critical},
		{"HIGH", s.High},
		{"MEDIUM", s.Medium},
		{"LOW", s.Low},
		{"INFO", s.Info},
	}
	fmt.Fprintln(w, "\nSummary")
	for _, row := range rows {
		label := padRight(row.label, 8)
		if color {
			label = paint(label, severityColorForLabel(row.label), true)
		}
		fmt.Fprintf(w, "  %s %d\n", label, row.count)
	}
	fmt.Fprintf(w, "  %s %d\n", padRight("TOTAL", 8), len(result.Findings))
}

func writeCategorySummary(w io.Writer, result findings.AnalysisResult) {
	if len(result.Findings) == 0 {
		return
	}
	counts := map[findings.Category]int{}
	for _, f := range result.Findings {
		counts[findings.Normalize(f.Category)]++
	}
	keys := make([]findings.Category, 0, len(counts))
	for c := range counts {
		keys = append(keys, c)
	}
	keys = findings.SortCategories(keys)

	width := len("CATEGORY")
	for _, c := range keys {
		if n := runeLen(c.Label()); n > width {
			width = n
		}
	}
	fmt.Fprintln(w, "\nFindings by category")
	for _, c := range keys {
		fmt.Fprintf(w, "  %s %d\n", padRight(c.Label(), width), counts[c])
	}
	if s := result.Summarize(); s.Info > 0 {
		fmt.Fprintf(w, "  INFO findings are informational and are not counted as security vulnerabilities (%d).\n", s.Info)
	}
}

func writeFindingsTable(w io.Writer, in []findings.Finding, width int, color bool) bool {
	columns := []tableColumn{
		{header: "SEVERITY", min: len("CRITICAL"), flex: false},
		{header: "ID", min: 12, flex: true},
		{header: "CATEGORY", min: len("VULNERABILITY"), flex: true},
		{header: "RESOURCE", min: 16, flex: true},
		{header: "TITLE", min: 16, flex: true},
	}
	rows := make([][]string, 0, len(in))
	for _, f := range in {
		rows = append(rows, []string{
			severityLabel(f.Severity),
			valueOrDefault(f.RuleID, "-"),
			f.Category.Label(),
			tableResource(f.Resource),
			sanitize(f.Title),
		})
	}
	style := func(col int, text string, header bool) string {
		if !color {
			return text
		}
		if header {
			trimmed := strings.TrimRight(text, " ")
			return paint(trimmed, ansiBold, true) + strings.Repeat(" ", len(text)-len(trimmed))
		}
		if col == 0 {
			return paint(text, severityColorForLabel(strings.TrimSpace(text)), true)
		}
		return text
	}
	return renderTable(w, columns, rows, width, style)
}

// writeStackedFindings is the narrow-terminal fallback. It keeps every value
// visible (wrapped, never truncated) when a five-column table cannot fit.
func writeStackedFindings(w io.Writer, in []findings.Finding, width int, color bool) {
	for _, f := range in {
		sev := paint(severityLabel(f.Severity), severityColor(f.Severity), color)
		fmt.Fprintf(w, "%s  %s  %s\n", sev, valueOrDefault(f.RuleID, "-"), f.Category.Label())
		writeWrapped(w, "  Resource: ", tableResource(f.Resource), width)
		writeWrapped(w, "  Title:    ", sanitize(f.Title), width)
		fmt.Fprintln(w)
	}
}

func writeFindingDetails(w io.Writer, sorted []findings.Finding, width int, color bool) {
	fmt.Fprintln(w, "\nFinding Details")
	for i, f := range sorted {
		sev := paint("["+severityLabel(f.Severity)+"]", severityColor(f.Severity), color)
		fmt.Fprintf(w, "\n%d) %s %s  %s\n", i+1, sev, valueOrDefault(f.RuleID, "unknown rule"), sanitize(f.Title))
		if f.ID != "" {
			fmt.Fprintf(w, "   ID:              %s\n", f.ID)
		}
		fmt.Fprintf(w, "   Resource:        %s\n", formatResource(f.Resource))
		fmt.Fprintf(w, "   Namespace:       %s\n", valueOrDefault(f.Resource.Namespace, "(cluster)"))
		fmt.Fprintf(w, "   Category:        %s\n", f.Category.Label())
		fmt.Fprintf(w, "   Source:          %s\n", valueOrDefault(f.Source, "unknown"))
		fmt.Fprintf(w, "   Rule:            %s\n", valueOrDefault(f.RuleID, "unknown"))
		fmt.Fprintf(w, "   Verification:    %s / %s\n", valueOrDefault(string(f.VerificationMethod), "unknown"), valueOrDefault(string(f.VerificationStatus), "unknown"))
		fmt.Fprintf(w, "   Confidence:      %s\n", valueOrDefault(string(f.Confidence), "unknown"))
		fmt.Fprintf(w, "   Evidence source: %s\n", formatEvidenceSource(f.EvidenceSource))
		writeWrapped(w, "   Description:     ", sanitize(f.Description), width)
		writeWrapped(w, "   Evidence:        ", sanitize(f.Evidence), width)
		writeWrapped(w, "   Recommendation:  ", sanitize(f.Recommendation), width)
		if len(f.RelatedFindings) > 0 {
			writeWrapped(w, "   Related:         ", strings.Join(f.RelatedFindings, ", "), width)
		}
	}
}

type checkSummaryItem struct {
	label  string
	reason string
}

// writeCheckStatus renders a compact check summary by default and the full
// per-check detail when verbose output is requested.
func writeCheckStatus(w io.Writer, result findings.AnalysisResult, verbose bool) {
	completed, skipped, failed := result.CheckCounts()
	fmt.Fprintf(w, "\nChecks: %d completed · %d skipped · %d failed\n", completed, skipped, failed)
	if verbose {
		writeCheckStatusDetails(w, result)
		return
	}
	if items := summarizeChecks(result.Checks, findings.CheckSkipped); len(items) > 0 {
		fmt.Fprintln(w, "\nSkipped:")
		for _, item := range items {
			fmt.Fprintf(w, "  • %s — %s\n", item.label, item.reason)
		}
	}
	if items := summarizeChecks(result.Checks, findings.CheckFailed); len(items) > 0 {
		fmt.Fprintln(w, "\nFailed:")
		for _, item := range items {
			fmt.Fprintf(w, "  • %s — %s\n", item.label, item.reason)
		}
	}
}

func writeCheckStatusDetails(w io.Writer, result findings.AnalysisResult) {
	if len(result.Checks) == 0 {
		fmt.Fprintln(w, "\nCheck Status")
		fmt.Fprintln(w, "- none")
		return
	}
	fmt.Fprintln(w, "\nCheck Status")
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

// summarizeChecks groups checks with the same user-facing label so the default
// report stays short even when many low-level checks share one prerequisite.
func summarizeChecks(checks []findings.CheckResult, status findings.CheckStatus) []checkSummaryItem {
	var out []checkSummaryItem
	seen := map[string]bool{}
	for _, c := range sortChecks(checks) {
		if c.Status != status {
			continue
		}
		if status == findings.CheckSkipped && !isImportantSkippedCheck(c) {
			continue
		}
		label := checkSummaryLabel(c)
		if seen[label] {
			continue
		}
		seen[label] = true
		reason := sanitize(c.Reason)
		if reason == "" {
			reason = string(status)
		}
		if status == findings.CheckFailed && c.Error != "" {
			reason += " (" + sanitize(c.Error) + ")"
		}
		out = append(out, checkSummaryItem{label: label, reason: reason})
	}
	return out
}

// isImportantSkippedCheck hides low-level coverage limitations from the default
// summary. Required skips and optional integrations/live/runtime prerequisites
// remain visible because they affect how the result should be interpreted.
func isImportantSkippedCheck(c findings.CheckResult) bool {
	if c.Required {
		return true
	}
	switch c.Name {
	case "hooks-coverage", "crds-coverage", "selector-live-backends", "port-runtime-listening", "helm-render":
		return false
	}
	if c.Name == "drift-analysis" || strings.HasPrefix(c.Name, "drift-kind-") || strings.HasPrefix(c.Name, "chart-release-drift") {
		return false
	}
	return true
}

func checkSummaryLabel(c findings.CheckResult) string {
	name := c.Name
	switch {
	case name == "kubescape-controls" || strings.HasPrefix(name, "kubescape-controls-"):
		return "Native Kubernetes Security Controls"
	case name == "trivy" || name == "trivy-install" || name == "trivy-database" || strings.HasPrefix(name, "trivy:") || strings.HasPrefix(name, "trivy-image:"):
		return "Trivy"
	case name == "drift-analysis" || strings.HasPrefix(name, "drift-kind-"):
		return "Drift analysis"
	case strings.HasPrefix(name, "chart-release-"):
		return "Chart vs release"
	case name == "helm-release":
		return "Helm release"
	case name == "release-manifest":
		return "Release manifest"
	case c.VerificationMethod == findings.VerificationRuntime || name == "runtime-observation" || strings.Contains(name, "runtime"):
		return "Runtime checks"
	case c.VerificationMethod == findings.VerificationKubernetesAPI || strings.HasPrefix(name, "kubernetes-") || strings.HasPrefix(name, "live-") || strings.HasPrefix(name, "release-live-"):
		return "Live Kubernetes checks"
	default:
		return humanizeCheckName(name)
	}
}

func humanizeCheckName(name string) string {
	name = strings.TrimSpace(name)
	if name == "" {
		return "check"
	}
	words := strings.Split(name, "-")
	for i, word := range words {
		if word == "" {
			continue
		}
		words[i] = strings.ToUpper(word[:1]) + word[1:]
	}
	return strings.Join(words, " ")
}

func writeResult(w io.Writer, result findings.AnalysisResult) {
	if result.HasIncompleteOrFailedChecks() {
		fmt.Fprintln(w, "\nResult: INCOMPLETE - required checks were skipped/failed or a selected check failed; this is not a clean result.")
	} else if len(result.Findings) > 0 {
		fmt.Fprintln(w, "\nResult: COMPLETED WITH FINDINGS")
	} else {
		fmt.Fprintln(w, "\nResult: COMPLETED - no findings in completed checks")
	}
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

func severityLabel(s findings.Severity) string {
	label := strings.ToUpper(strings.TrimSpace(string(s)))
	if label == "" {
		return "UNKNOWN"
	}
	return label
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

func severityColorForLabel(label string) string {
	switch strings.ToUpper(strings.TrimSpace(label)) {
	case strings.ToUpper(string(findings.SeverityCritical)):
		return ansiBoldRed
	case strings.ToUpper(string(findings.SeverityHigh)):
		return ansiRed
	case strings.ToUpper(string(findings.SeverityMedium)):
		return ansiYellow
	case strings.ToUpper(string(findings.SeverityLow)):
		return ansiCyan
	case strings.ToUpper(string(findings.SeverityInfo)):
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
	if value == "" {
		return
	}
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
		fmt.Fprintf(w, "finding severity=%s rule=%s category=%s resource=%s namespace=%s verification=%s/%s title=%q\n",
			f.Severity, f.RuleID, f.Category.Label(), tableResource(f.Resource), valueOrDefault(f.Resource.Namespace, "_cluster"), f.VerificationMethod, f.VerificationStatus, sanitize(f.Title))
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

// tableResource is the compact resource identifier used in the findings table.
// The namespace is reported separately (Finding Details and compact output) so
// long namespace names do not force the resource column to wrap.
func tableResource(r findings.ResourceRef) string {
	kind := valueOrDefault(r.Kind, "Unknown")
	name := valueOrDefault(r.Name, "<unnamed>")
	return kind + "/" + name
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
