package cli

import (
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/helmtrace/helmtrace/internal/findings"
	"github.com/spf13/cobra"
)

const toolVersion = "0.2.0-dev"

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

func shouldPromoteAnalyzerCheck(c findings.CheckResult) bool {
	if c.Status == findings.CheckFailed {
		return true
	}
	if c.Status != findings.CheckSkipped {
		return false
	}
	name := c.Name
	for _, prefix := range []string{"release-live-", "chart-release-"} {
		name = strings.TrimPrefix(name, prefix)
	}
	if name == "drift-analysis" || strings.HasPrefix(name, "drift-kind-") {
		return false
	}
	return true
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
		cmd.PrintErrln(err)
		cmd.PrintErrf("Run '%s --help' for usage.\n", cmd.CommandPath())
		return &exitError{code: ExitUsage, err: err}
	})

	return root
}
