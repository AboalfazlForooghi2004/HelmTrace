package cli

import (
	"fmt"

	"github.com/spf13/cobra"
)

func newScanCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "scan [chart-path]",
		Short: "Scan a local Helm chart (Gate 1 scaffold)",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return fmt.Errorf("scan is not implemented in Gate 1; foundation only")
		},
	}
	cmd.Flags().StringArrayP("values", "f", nil, "Specify values files (planned)")
	cmd.Flags().StringArray("set", nil, "Set values on the command line (planned)")
	return cmd
}
