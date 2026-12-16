package cli

import (
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/helmtrace/helmtrace/internal/findings"
	"github.com/spf13/cobra"
)

const toolVersion = "v0.1.0"

// Options holds CLI wiring dependencies.
type Options struct {
	Version string
}

// Execute runs the CLI and returns a process exit code.
func Execute(args []string, stdout, stderr io.Writer) int {
	opts := Options{Version: toolVersion}
	cmd := NewRootCommand(opts)
	cmd.SetArgs(args)
	cmd.SetOut(stdout)
	cmd.SetErr(stderr)
	cmd.SilenceUsage = true
	cmd.SilenceErrors = true

	if err := cmd.Execute(); err != nil {
		var ee *exitError
		if errors.As(err, &ee) {
			if msg := ee.Error(); msg != "" {
				fmt.Fprintln(stderr, msg)
			}
			return ee.ExitCode()
		}
		fmt.Fprintln(stderr, err)
		return ExitUsage
	}
	return ExitSuccess
}

// analyzerCheckRequirement is the product assurance policy for an analyzer
// check that the selected mode could not perform. Requiredness is explicit and
// never inferred from the mere fact that a check was skipped: a capability or
// mode limitation must not turn an otherwise complete analysis into INCOMPLETE.
type analyzerCheckRequirement int

const (
	// checkRequirementDeclared keeps whatever the analyzer declared.
	checkRequirementDeclared analyzerCheckRequirement = iota
	// checkRequirementRequired marks a check whose skip means the selected mode
	// could not perform a required evaluation (for example missing API access to
	// Pods, EndpointSlices, or NetworkPolicies).
	checkRequirementRequired
	// checkRequirementOptional marks a check that reports a scope or
	// observability limitation rather than a required evaluation.
	checkRequirementOptional
)

// analyzerCheckPolicy maps a check name to its requiredness policy. Only checks
// listed here are promoted or demoted; everything else keeps the requiredness
// the analyzer declared.
func analyzerCheckPolicy(name string) analyzerCheckRequirement {
	base := name
	for _, prefix := range []string{"release-live-", "chart-release-"} {
		base = strings.TrimPrefix(base, prefix)
	}
	switch {
	case base == "live-networkpolicy-enforcement":
		// CNI dataplane enforcement is not observable through the Kubernetes
		// API. Declared policy inspection and Pod selection remain required; the
		// packet path is an unverified optional capability.
		return checkRequirementOptional
	case base == "drift-analysis" || strings.HasPrefix(base, "drift-kind-"):
		// Drift needs a release baseline; analyze --release provides it, and scan
		// mode never establishes release ownership.
		return checkRequirementOptional
	case base == "live-selector-analysis", base == "live-networkpolicy-analysis", base == "kubescape-controls-live":
		// These evaluate Kubernetes API state and are required whenever the mode
		// selected them.
		return checkRequirementRequired
	default:
		return checkRequirementDeclared
	}
}

// applyAnalyzerCheckPolicy sets Required from the declared policy. Failed
// analyzer checks always stay required; a skipped check is required only when
// the policy says the selected mode could not perform a required evaluation.
func applyAnalyzerCheckPolicy(c *findings.CheckResult) {
	if c.Status == findings.CheckFailed {
		c.Required = true
		return
	}
	if c.Status != findings.CheckSkipped {
		return
	}
	switch analyzerCheckPolicy(c.Name) {
	case checkRequirementRequired:
		c.Required = true
	case checkRequirementOptional:
		c.Required = false
	}
}

// NewRootCommand builds the root cobra command.
func NewRootCommand(opts Options) *cobra.Command {
	if opts.Version == "" {
		opts.Version = toolVersion
	}

	var noColor bool
	var compact bool
	var verbose bool

	root := &cobra.Command{
		Use:           "helmtrace",
		Short:         "HelmTrace - Kubernetes assurance CLI",
		Long:          "HelmTrace analyzes Helm charts and releases for security and configuration issues.",
		SilenceUsage:  true,
		SilenceErrors: true,
	}

	root.PersistentFlags().BoolVar(&noColor, "no-color", false, "Disable colored output")
	root.PersistentFlags().BoolVar(&compact, "compact", false, "Use compact output")
	root.PersistentFlags().BoolVar(&verbose, "verbose", false, "Show detailed per-check status")
	root.PersistentFlags().StringP("output", "o", outputText, "Report format for scan, analyze and compare: text or json (json goes to stdout; warnings and prompts stay on stderr)")

	// HelmTrace provides its own completion command, which includes automatic
	// installation and a curated command order.
	root.CompletionOptions.DisableDefaultCmd = true

	root.AddCommand(newVersionCommand(opts.Version))
	root.AddCommand(newScanCommand(opts))
	root.AddCommand(newAnalyzeCommand(opts))
	root.AddCommand(newDoctorCommand(opts.Version))
	root.AddCommand(newCompareCommand(opts))
	root.AddCommand(newCompletionCommand(root))

	root.SetFlagErrorFunc(func(cmd *cobra.Command, err error) error {
		return &exitError{code: ExitUsage, err: fmt.Errorf("%w\nRun '%s --help' for usage.", err, cmd.CommandPath())}
	})

	return root
}
