package cli

import (
	"fmt"

	"github.com/spf13/cobra"
)

func newCompareCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "compare [chart-path]",
		Short: "Compare chart with installed release (planned)",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return fmt.Errorf("compare is not implemented in Gate 1; foundation only")
		},
	}
	cmd.Flags().String("release", "", "Helm release name (planned)")
	cmd.Flags().StringP("namespace", "n", "", "Kubernetes namespace (planned)")
	return cmd
}
