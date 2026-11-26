package cli

import (
	"fmt"

	"github.com/helmtrace/helmtrace/internal/helm"
	"github.com/spf13/cobra"
)

func newScanCommand() *cobra.Command {
	var namespace string
	cmd := &cobra.Command{
		Use:   "scan [chart-path]",
		Short: "Render and inventory a local Helm chart (Gate 2 Part 1 scaffold)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			valuesFiles, _ := cmd.Flags().GetStringArray("values")
			setValues, _ := cmd.Flags().GetStringArray("set")
			r := helm.NewRenderer()
			result, inv, warnings, err := r.RenderAndInventory(helm.RenderOptions{
				ChartPath:   args[0],
				Namespace:   namespace,
				ValuesFiles: valuesFiles,
				SetValues:   setValues,
			})
			if err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Rendered chart: %s (%s)\n", result.ChartName, result.ChartVersion)
			fmt.Fprintf(cmd.OutOrStdout(), "Namespace: %s\n", result.Namespace)
			fmt.Fprintf(cmd.OutOrStdout(), "Resources: %d\n", len(inv.Resources))
			for _, w := range warnings {
				fmt.Fprintf(cmd.ErrOrStderr(), "warning: %s\n", w)
			}
			fmt.Fprintln(cmd.OutOrStdout(), "Verification: static (local render only)")
			return nil
		},
	}
	cmd.Flags().StringArrayP("values", "f", nil, "Specify values files")
	cmd.Flags().StringArray("set", nil, "Set values on the command line")
	cmd.Flags().StringVarP(&namespace, "namespace", "n", "default", "Namespace for rendering")
	return cmd
}
