package cli

import (
	"fmt"

	"github.com/spf13/cobra"
)

func newAnalyzeCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "analyze",
		Short: "Analyze an installed Helm release (planned, not implemented in Gate 2)",
		RunE: func(cmd *cobra.Command, args []string) error {
			return fmt.Errorf("analyze is not implemented in Gate 2; use scan for local chart analysis")
		},
	}
	cmd.Flags().String("release", "", "Helm release name (planned)")
	cmd.Flags().StringP("namespace", "n", "", "Kubernetes namespace (planned)")
	return cmd
}
