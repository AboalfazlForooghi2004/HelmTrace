package report

import (
	"fmt"
	"io"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"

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
	fmt.Fprintf(w, "Generated: %s\n", formatLocalTimestamp(result.GeneratedAt))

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
	writeTrivyImageTable(w, result, color)
	writeResult(w, result, color)
	writeCheckExplanations(w, result, color, r.opts.Verbose)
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
	count  int
	names  []string
}

// writeCheckStatus renders a compact check summary by default and the full
// per-check detail when verbose output is requested.
//
// The header always reports every outcome, including not_applicable, so the
// printed counts reconcile with the underlying result records.
func writeCheckStatus(w io.Writer, result findings.AnalysisResult, verbose bool) {
	completed, skipped, failed, notApplicable := result.CheckCounts()
	fmt.Fprintf(w, "\nChecks: %d completed · %d skipped · %d failed · %d not applicable (total %d)\n", completed, skipped, failed, notApplicable, len(result.Checks))
	if !result.ChecksReconcile() {
		unaccounted := len(result.Checks) - completed - skipped - failed - notApplicable
		fmt.Fprintf(w, "Checks: WARNING %d record(s) have an unrecognized status and are not counted above\n", unaccounted)
	}
	if verbose {
		writeCheckStatusDetails(w, result)
		return
	}
	if items := summarizeChecks(result.Checks, findings.CheckSkipped, verbose); len(items) > 0 {
		fmt.Fprintln(w, "\nSkipped:")
		for _, item := range items {
			fmt.Fprintf(w, "  • %s — %s\n", checkSummaryText(item), item.reason)
		}
	}
	if items := summarizeChecks(result.Checks, findings.CheckFailed, verbose); len(items) > 0 {
		fmt.Fprintln(w, "\nFailed:")
		for _, item := range items {
			fmt.Fprintf(w, "  • %s — %s\n", checkSummaryText(item), item.reason)
		}
	}
	if items := summarizeChecks(result.Checks, findings.CheckNotApplicable, verbose); len(items) > 0 {
		fmt.Fprintln(w, "\nNot applicable:")
		for _, item := range items {
			fmt.Fprintf(w, "  • %s — %s\n", checkSummaryText(item), item.reason)
		}
	}
}

// checkSummaryText keeps grouped checks traceable: a label that covers more
// than one record always lists the individual check names and the count.
func checkSummaryText(item checkSummaryItem) string {
	if item.count <= 1 {
		return item.label
	}
	return fmt.Sprintf("%s (%d checks: %s)", item.label, item.count, strings.Join(item.names, ", "))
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

// summarizeChecks groups checks that share both a user-facing label and a
// reason. Checks with different reasons are never collapsed together, so the
// distinct causes (not requested, not supplied, unavailable, unsafe, unsupported
// field) stay individually readable.
func summarizeChecks(checks []findings.CheckResult, status findings.CheckStatus, verbose bool) []checkSummaryItem {
	var out []checkSummaryItem
	index := map[string]int{}
	for _, c := range sortChecks(checks) {
		if c.Status != status {
			continue
		}
		if status == findings.CheckSkipped && !isImportantSkippedCheck(c) {
			continue
		}
		label := checkSummaryLabel(c)
		reason := sanitize(c.Reason)
		if reason == "" {
			reason = string(status)
		}
		if status == findings.CheckFailed && c.Error != "" && verbose {
			reason += " (" + sanitize(c.Error) + ")"
		}
		key := label + "\x00" + reason
		if i, ok := index[key]; ok {
			out[i].count++
			out[i].names = append(out[i].names, c.Name)
			continue
		}
		index[key] = len(out)
		out = append(out, checkSummaryItem{label: label, reason: reason, count: 1, names: []string{c.Name}})
	}
	return out
}

// isImportantSkippedCheck hides only internal per-resource detail records from
// the default summary. Scope reductions (chart render, live backends, runtime
// listening) and every other skipped check stay visible, because hiding them
// changes how the result should be interpreted.
func isImportantSkippedCheck(c findings.CheckResult) bool {
	if c.Required {
		return true
	}
	switch c.Name {
	case "hooks-coverage", "crds-coverage":
		return false
	}
	if strings.HasPrefix(c.Name, "drift-kind-") || strings.HasPrefix(c.Name, "chart-release-drift-kind-") {
		return false
	}
	return true
}

func checkSummaryLabel(c findings.CheckResult) string {
	name := c.Name
	for _, prefix := range []string{"release-live-", "chart-release-"} {
		if strings.HasPrefix(name, prefix) && !isCompareOnlyCheck(name) {
			name = strings.TrimPrefix(name, prefix)
		}
	}
	switch name {
	case "kubescape-controls", "kubescape-controls-live", "kubescape-controls-manifest":
		return "Native Kubernetes Security Controls"
	case "trivy", "trivy-install", "trivy-database":
		return "Trivy"
	case "drift-analysis":
		return "Drift analysis"
	case "helm-release":
		return "Helm release"
	case "release-manifest":
		return "Release manifest"
	case "helm-render":
		return "Chart render"
	case "selector-live-backends":
		return "Live selector backends"
	case "port-runtime-listening":
		return "Runtime listening ports"
	case "live-networkpolicy-enforcement":
		return "NetworkPolicy enforcement (CNI datapath)"
	case "runtime-evidence":
		return "Runtime evidence"
	case "runtime-port-analysis":
		return "Runtime port analysis"
	case "runtime-port-missing-listeners":
		return "Runtime declared-port listeners"
	case "runtime-port-dynamics":
		return "Runtime listener changes"
	case "runtime-native", "runtime-native-capabilities", "runtime-native-coverage":
		return "Native runtime collection"
	case "runtime-observation":
		return "Runtime checks"
	}
	switch {
	case strings.HasPrefix(name, "trivy:") || strings.HasPrefix(name, "trivy-image:"):
		return "Trivy"
	case strings.HasPrefix(name, "drift-kind-"):
		return "Drift analysis"
	case strings.HasPrefix(name, "chart-release-"):
		return "Chart vs release"
	case c.VerificationMethod == findings.VerificationRuntime:
		return "Runtime checks"
	case c.VerificationMethod == findings.VerificationKubernetesAPI || strings.HasPrefix(name, "kubernetes-") || strings.HasPrefix(name, "live-") || strings.HasPrefix(name, "release-live-"):
		return "Live Kubernetes checks"
	default:
		return humanizeCheckName(name)
	}
}

// isCompareOnlyCheck reports chart-vs-release comparison records, whose names
// already carry the comparison prefix and must not be stripped before labeling.
func isCompareOnlyCheck(name string) bool {
	return strings.HasPrefix(name, "chart-release-drift") || strings.HasPrefix(name, "chart-release-manifest-")
}

func checkCountLabel(n int) string {
	if n == 1 {
		return "1 check"
	}
	return fmt.Sprintf("%d checks", n)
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

// writeTrivyImageTable renders a compact Markdown table summarizing per-image
// Trivy scan results, followed by per-image scan execution status and security
// outcome. It is emitted whenever at least one trivy-image check exists, so
// images that were discovered and scanned (or failed/skipped) are never
// silently omitted from the report.
func writeTrivyImageTable(w io.Writer, result findings.AnalysisResult, color bool) {
	var checks []findings.CheckResult
	for _, c := range result.Checks {
		if strings.HasPrefix(c.Name, "trivy-image:") {
			checks = append(checks, c)
		}
	}
	if len(checks) == 0 {
		return
	}
	sort.Slice(checks, func(i, j int) bool { return checks[i].Name < checks[j].Name })

	counts := map[string][5]int{}
	for _, f := range result.Findings {
		if f.Resource.Kind != "ContainerImage" {
			continue
		}
		img := f.Resource.Name
		if img == "" {
			continue
		}
		c := counts[img]
		switch f.Severity {
		case findings.SeverityCritical:
			c[0]++
		case findings.SeverityHigh:
			c[1]++
		case findings.SeverityMedium:
			c[2]++
		case findings.SeverityLow:
			c[3]++
		default:
			c[4]++
		}
		counts[img] = c
	}

	fmt.Fprintln(w, "\nIMAGE VULNERABILITY SCAN")
	fmt.Fprintln(w)

	columns := []tableColumn{
		{header: "Image", min: len("Image"), flex: true, align: "left"},
		{header: "Critical", min: len("Critical"), flex: false, align: "right"},
		{header: "High", min: len("High"), flex: false, align: "right"},
		{header: "Medium", min: len("Medium"), flex: false, align: "right"},
		{header: "Low", min: len("Low"), flex: false, align: "right"},
		{header: "Unknown", min: len("Unknown"), flex: false, align: "right"},
		{header: "Total", min: len("Total"), flex: false, align: "right"},
	}
	rows := make([][]string, 0, len(checks))
	for _, c := range checks {
		img := strings.TrimPrefix(c.Name, "trivy-image:")
		cnt := counts[img]
		total := cnt[0] + cnt[1] + cnt[2] + cnt[3] + cnt[4]
		if c.Status != findings.CheckCompleted {
			rows = append(rows, []string{
				img,
				"N/A", "N/A", "N/A", "N/A", "N/A", "N/A",
			})
			continue
		}
		rows = append(rows, []string{
			img,
			formatNumber(cnt[0]),
			formatNumber(cnt[1]),
			formatNumber(cnt[2]),
			formatNumber(cnt[3]),
			formatNumber(cnt[4]),
			formatNumber(total),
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
		switch col {
		case 1:
			return paint(text, ansiBoldRed, true)
		case 2:
			return paint(text, ansiRed, true)
		case 3:
			return paint(text, ansiYellow, true)
		case 4:
			return paint(text, ansiCyan, true)
		}
		return text
	}
	width := wrapWidthFor(w)
	renderTable(w, columns, rows, width, style)

	single := len(checks) == 1
	for _, c := range checks {
		img := strings.TrimPrefix(c.Name, "trivy-image:")
		scanStatus := trivyImageScanStatusLabel(c)
		securityResult := trivyImageSecurityResult(c, counts[img])
		if single {
			fmt.Fprintf(w, "\nScan status: %s\n", scanStatus)
			fmt.Fprintf(w, "Security result: %s\n", securityResult)
		} else {
			fmt.Fprintf(w, "\n%s: Scan status: %s\n", img, scanStatus)
			fmt.Fprintf(w, "%s: Security result: %s\n", img, securityResult)
		}
		if c.Status != findings.CheckCompleted {
			if single {
				fmt.Fprintf(w, "Reason: Unable to retrieve the image from available registries.\n")
			} else {
				fmt.Fprintf(w, "%s: Reason: Unable to retrieve the image from available registries.\n", img)
			}
			if single {
				fmt.Fprintln(w, "Vulnerability results: N/A")
			} else {
				fmt.Fprintf(w, "%s: Vulnerability results: N/A\n", img)
			}
		}
	}
}

func trivyImageScanStatusLabel(c findings.CheckResult) string {
	switch c.Status {
	case findings.CheckCompleted:
		if strings.Contains(strings.ToLower(c.Reason), "partial") {
			return "Partial"
		}
		return "Completed"
	case findings.CheckFailed:
		return "Failed"
	case findings.CheckSkipped:
		return "Skipped"
	case findings.CheckNotApplicable:
		return "Not applicable"
	default:
		if c.Status == "" {
			return "Unknown"
		}
		return strings.ToUpper(string(c.Status)[:1]) + string(c.Status)[1:]
	}
}

func trivyImageSecurityResult(c findings.CheckResult, cnt [5]int) string {
	total := cnt[0] + cnt[1] + cnt[2] + cnt[3] + cnt[4]
	switch c.Status {
	case findings.CheckCompleted:
		if total > 0 {
			return "Findings detected"
		}
		return "No findings detected"
	case findings.CheckFailed:
		return "Scan failed"
	case findings.CheckSkipped:
		return "Skipped"
	case findings.CheckNotApplicable:
		return "Not applicable"
	default:
		return "Unknown"
	}
}

func formatNumber(n int) string {
	if n < 0 {
		return "-" + formatNumber(-n)
	}
	s := fmt.Sprintf("%d", n)
	if len(s) <= 3 {
		return s
	}
	var b strings.Builder
	first := len(s) % 3
	if first == 0 {
		first = 3
	}
	b.WriteString(s[:first])
	for i := first; i < len(s); i += 3 {
		b.WriteByte(',')
		b.WriteString(s[i : i+3])
	}
	return b.String()
}

func writeResult(w io.Writer, result findings.AnalysisResult, color bool) {
	if result.HasIncompleteOrFailedChecks() {
		line := "\nResult: INCOMPLETE - required checks were skipped/failed or a selected check failed; this is not a clean result."
		fmt.Fprintln(w, paint(line, ansiYellow, color))
	} else if len(result.Findings) > 0 {
		fmt.Fprintln(w, paint("\nResult: COMPLETED WITH FINDINGS", ansiYellow, color))
	} else {
		fmt.Fprintln(w, paint("\nResult: COMPLETED - no findings in completed checks", ansiGreen, color))
	}
}

const ansiGreen = "\033[32m"

func writeCheckExplanations(w io.Writer, result findings.AnalysisResult, color bool, verbose bool) {
	var failedItems []findings.CheckResult
	for _, c := range sortChecks(result.Checks) {
		if c.Status == findings.CheckFailed {
			failedItems = append(failedItems, c)
		}
	}
	if len(failedItems) == 0 && len(summarizeChecks(result.Checks, findings.CheckSkipped, verbose)) == 0 {
		return
	}
	fmt.Fprintln(w)
	heading := "CHECK EXPLANATIONS"
	if result.HasIncompleteOrFailedChecks() {
		heading = "WHY IS THIS RESULT INCOMPLETE?"
	}
	fmt.Fprintln(w, paint(heading, ansiBold, color))
	fmt.Fprintln(w)
	for _, c := range failedItems {
		reason := sanitize(c.Reason)
		if !verbose && strings.HasPrefix(c.Name, "trivy") {
			reason = "Unable to retrieve the image from available registries."
		}
		fmt.Fprintf(w, "%s (%s)\n", c.Name, c.Status)
		if reason != "" {
			fmt.Fprintf(w, "  What happened: %s\n", reason)
		}
		if c.Error != "" && verbose {
			fmt.Fprintf(w, "  Error: %s\n", sanitize(c.Error))
		}
		if strings.HasPrefix(c.Name, "trivy") {
			fmt.Fprintln(w, "  This does not mean vulnerable images were detected; image vulnerability status could not be verified.")
		}
		fmt.Fprintln(w, "  Impact: required security assurance could not be established.")
	}
	if groups := summarizeChecks(result.Checks, findings.CheckSkipped, verbose); len(groups) > 0 {
		fmt.Fprintln(w, "\nSkipped checks (summarized):")
		for _, g := range groups {
			fmt.Fprintf(w, "  • %s — %s\n", checkSummaryText(g), g.reason)
		}
	}
	fmt.Fprintln(w)
	fmt.Fprintln(w, paint("RECOMMENDED ACTION", ansiBold, color))
	fmt.Fprintln(w, "Review the failed or skipped checks and their errors above.")
	fmt.Fprintln(w, "Resolve connectivity, permissions, or configuration issues, then rerun the scan.")
	fmt.Fprintln(w, "Use --verbose for additional diagnostic details.")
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
	if v := os.Getenv("NO_COLOR"); v != "" {
		return false
	}
	if os.Getenv("TERM") == "dumb" {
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

// verificationSummary reports one entry per verification mode. A flat list of
// mode names implied that every listed mode had run, even when a mode only
// produced skipped records; per-mode state makes scope and limitations explicit.
func verificationSummary(result findings.AnalysisResult) string {
	type modeState struct {
		completed     int
		failed        int
		skipped       int
		notApplicable int
		findings      int
	}
	modes := map[findings.VerificationMethod]*modeState{}
	stateFor := func(m findings.VerificationMethod) *modeState {
		s := modes[m]
		if s == nil {
			s = &modeState{}
			modes[m] = s
		}
		return s
	}
	for _, c := range result.Checks {
		if c.VerificationMethod == "" {
			continue
		}
		s := stateFor(c.VerificationMethod)
		switch c.Status {
		case findings.CheckCompleted:
			s.completed++
		case findings.CheckFailed:
			s.failed++
		case findings.CheckSkipped:
			s.skipped++
		case findings.CheckNotApplicable:
			s.notApplicable++
		}
	}
	for _, f := range result.Findings {
		if f.VerificationMethod != "" {
			stateFor(f.VerificationMethod).findings++
		}
	}
	if len(modes) == 0 {
		return "none"
	}

	var parts []string
	for _, m := range []findings.VerificationMethod{findings.VerificationStatic, findings.VerificationKubernetesAPI, findings.VerificationRuntime} {
		s := modes[m]
		switch {
		case s == nil:
			parts = append(parts, string(m)+"=not performed")
		case s.completed > 0:
			parts = append(parts, fmt.Sprintf("%s=completed (%s)", m, checkCountLabel(s.completed)))
		case s.findings > 0:
			parts = append(parts, fmt.Sprintf("%s=completed (findings only)", m))
		case s.failed > 0:
			parts = append(parts, string(m)+"=failed")
		case s.skipped > 0:
			parts = append(parts, string(m)+"=not verified")
		default:
			parts = append(parts, string(m)+"=not applicable")
		}
	}
	for _, c := range result.Checks {
		if c.Name == "live-networkpolicy-enforcement" && c.Status != findings.CheckCompleted {
			parts = append(parts, "dataplane-enforcement=not verified")
			break
		}
	}
	return strings.Join(parts, ", ")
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
	completed, skipped, failed, notApplicable := result.CheckCounts()
	fmt.Fprintf(w, "target=%s chart_version=%q values_files=%d set_overrides=%d findings=%d critical=%d high=%d medium=%d low=%d info=%d checks=%d completed=%d skipped=%d failed=%d not_applicable=%d\n",
		targetString(result.Target), sanitize(result.Target.ChartVersion), len(result.Target.ValuesFiles), result.Target.SetOverrides, len(result.Findings), s.Critical, s.High, s.Medium, s.Low, s.Info, len(result.Checks), completed, skipped, failed, notApplicable)
	for _, f := range sortFindings(result.Findings) {
		fmt.Fprintf(w, "finding severity=%s rule=%s category=%s resource=%s namespace=%s verification=%s/%s title=%q\n",
			f.Severity, f.RuleID, f.Category.Label(), tableResource(f.Resource), valueOrDefault(f.Resource.Namespace, "_cluster"), f.VerificationMethod, f.VerificationStatus, sanitize(f.Title))
	}
	for _, c := range sortChecks(result.Checks) {
		if c.Error != "" {
			fmt.Fprintf(w, "check name=%s status=%s verification=%s reason=%q error=%q\n", c.Name, c.Status, c.VerificationMethod, sanitize(c.Reason), sanitize(c.Error))
			continue
		}
		fmt.Fprintf(w, "check name=%s status=%s verification=%s reason=%q\n", c.Name, c.Status, c.VerificationMethod, sanitize(c.Reason))
	}
	if !result.ChecksReconcile() {
		fmt.Fprintf(w, "checks_warning unrecognized_status_records=%d\n", len(result.Checks)-completed-skipped-failed-notApplicable)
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

// formatLocalTimestamp renders a time in the system's local timezone using a
// readable layout with a dynamically computed UTC offset. Internal timestamps
// remain UTC; only this presentation is localized.
func formatLocalTimestamp(t time.Time) string {
	if t.IsZero() {
		return "unknown"
	}
	local := t.Local()
	_, offsetSec := local.Zone()
	sign := "+"
	if offsetSec < 0 {
		sign = "-"
		offsetSec = -offsetSec
	}
	hours := offsetSec / 3600
	minutes := (offsetSec % 3600) / 60
	return fmt.Sprintf("%s (UTC%s%02d:%02d)", local.Format("2006-01-02 15:04:05"), sign, hours, minutes)
}

var (
	// Match complete credential key names, not arbitrary substrings. The key
	// boundary prevents unrelated camelCase fields such as
	// automountServiceAccountToken from being treated as a token credential,
	// while still matching underscore-delimited names such as db_password.
	sensitiveAssignmentPattern = regexp.MustCompile(`(?i)(^|[^A-Za-z0-9])(password|passwd|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|private[_-]?key|auth[_-]?token|client[_-]?secret|secret[_-]?key)(["']?\s*[:=]\s*)("[^"]*"|'[^']*'|[^\s,;)\]}]+)`)
	authorizationPattern       = regexp.MustCompile(`(?i)(\bauthorization\s*[:=]\s*)([^\r\n,;]+)`)
)

func sanitize(s string) string {
	// Conservative redaction for common secret-like patterns in evidence/descriptions.
	replacer := strings.NewReplacer("\n", " ", "\r", " ", "\t", " ")
	s = replacer.Replace(s)
	s = authorizationPattern.ReplaceAllStringFunc(s, func(match string) string {
		parts := authorizationPattern.FindStringSubmatch(match)
		if len(parts) < 3 || isSafeRedactionValue(parts[2]) {
			return match
		}
		return parts[1] + "[REDACTED]"
	})
	s = sensitiveAssignmentPattern.ReplaceAllStringFunc(s, func(match string) string {
		parts := sensitiveAssignmentPattern.FindStringSubmatch(match)
		if len(parts) < 5 {
			return match
		}
		value := strings.TrimSpace(parts[4])
		if isSafeRedactionValue(value) {
			return match
		}
		quote := ""
		switch {
		case strings.HasPrefix(value, `"`) && strings.HasSuffix(value, `"`):
			quote = `"`
		case strings.HasPrefix(value, `'`) && strings.HasSuffix(value, `'`):
			quote = `'`
		}
		return parts[1] + parts[2] + parts[3] + quote + "[REDACTED]" + quote
	})
	return strings.TrimSpace(s)
}

// isSafeRedactionValue keeps configuration booleans and explicit unset markers
// visible. They are not credential material, and hiding them distorts evidence
// such as automountServiceAccountToken=false.
func isSafeRedactionValue(value string) bool {
	value = strings.TrimSpace(strings.Trim(value, `"'`))
	switch strings.ToLower(value) {
	case "", "true", "false", "<unset>", "unset", "null", "nil", "none", "-":
		return true
	}
	return value == "[REDACTED]" || strings.HasPrefix(value, "[REDACTED")
}
