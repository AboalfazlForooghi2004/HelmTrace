package cli

import (
	"fmt"

	"github.com/spf13/cobra"
)

func newDoctorCommand(version string) *cobra.Command {
	return &cobra.Command{
		Use:   "doctor",
		Short: "Check HelmTrace environment and integrations",
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) > 0 {
				return fmt.Errorf("doctor does not accept arguments")
			}
			fmt.Fprintf(cmd.OutOrStdout(), "HelmTrace doctor\n")
			fmt.Fprintf(cmd.OutOrStdout(), "Version: %s\n", version)
			fmt.Fprintln(cmd.OutOrStdout(), "Kubernetes: not checked in Gate 1")
			fmt.Fprintln(cmd.OutOrStdout(), "Scanners: not checked in Gate 1")
			fmt.Fprintln(cmd.OutOrStdout(), "Runtime collectors: not checked in Gate 1")
			return nil
		},
	}
}
