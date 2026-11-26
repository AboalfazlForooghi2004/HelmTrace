package cli

import (
	"fmt"
	"io"

	"github.com/spf13/cobra"
)

const toolVersion = "0.1.0-dev"

// Options holds CLI wiring dependencies.
type Options struct {
	Version string
}

// Execute runs the CLI and returns a process exit code.
func Execute(args []string, stdout, stderr io.Writer) int {
	cmd := NewRootCommand(Options{Version: toolVersion})
	cmd.SetArgs(args)
	cmd.SetOut(stdout)
	cmd.SetErr(stderr)
	cmd.SilenceUsage = true
	cmd.SilenceErrors = true

	if err := cmd.Execute(); err != nil {
		fmt.Fprintln(stderr, err)
		return ExitUsage
	}
	return ExitSuccess
}

// NewRootCommand builds the root cobra command.
func NewRootCommand(opts Options) *cobra.Command {
	if opts.Version == "" {
		opts.Version = toolVersion
	}

	var noColor bool
	var compact bool

	root := &cobra.Command{
		Use:           "helmtrace",
		Short:         "HelmTrace - Kubernetes assurance CLI",
		Long:          "HelmTrace analyzes Helm charts and releases for security and configuration issues.",
		SilenceUsage:  true,
		SilenceErrors: true,
	}

	root.PersistentFlags().BoolVar(&noColor, "no-color", false, "Disable colored output")
	root.PersistentFlags().BoolVar(&compact, "compact", false, "Use compact output")

	root.AddCommand(newVersionCommand(opts.Version))
	root.AddCommand(newScanCommand())
	root.AddCommand(newAnalyzeCommand())
	root.AddCommand(newDoctorCommand(opts.Version))
	root.AddCommand(newCompareCommand())

	root.SetFlagErrorFunc(func(cmd *cobra.Command, err error) error {
		cmd.PrintErrln(err)
		cmd.PrintErrf("Run '%s --help' for usage.\n", cmd.CommandPath())
		return err
	})

	return root
}
