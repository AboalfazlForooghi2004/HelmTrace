package cli

import (
	"fmt"
	"strings"

	"github.com/helmtrace/helmtrace/internal/report"
	"github.com/spf13/cobra"
)

const (
	outputText = "text"
	outputJSON = "json"
)

// outputFormat reads and validates the global --output flag. It is called
// before any analysis so that an invalid value fails fast with a usage error.
func outputFormat(cmd *cobra.Command) (string, error) {
	v, _ := cmd.Flags().GetString("output")
	switch f := strings.ToLower(strings.TrimSpace(v)); f {
	case "", outputText:
		return outputText, nil
	case outputJSON:
		return outputJSON, nil
	default:
		return "", fmt.Errorf("invalid --output %q: must be one of text, json", v)
	}
}

// newReporter returns the reporter for a validated output format. JSON ignores
// the terminal-only --no-color, --compact and --verbose flags.
func newReporter(format string, opts report.TerminalOptions) report.Reporter {
	if format == outputJSON {
		return report.NewJSONReporter(true)
	}
	return report.NewTerminalReporter(opts)
}
