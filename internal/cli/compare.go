package cli

import (
	"fmt"

	"github.com/spf13/cobra"
)

func newCompareCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "compare [chart-path]",
		Short: "Compare chart with installed release (planned, not implemented in Gate 2)",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return fmt.Errorf("compare is not implemented in Gate 2; use scan for local chart analysis")
		},
	}
	cmd.Flags().String("release", "", "Helm release name (planned)")
	cmd.Flags().StringP("namespace", "n", "", "Kubernetes namespace (planned)")
	return cmd
}
