package cli

import (
	"fmt"

	"github.com/spf13/cobra"
)

func newVersionCommand(version string) *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print HelmTrace version",
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) > 0 {
				return fmt.Errorf("version does not accept arguments")
			}
			fmt.Fprintf(cmd.OutOrStdout(), "helmtrace %s\n", version)
			return nil
		},
	}
}
