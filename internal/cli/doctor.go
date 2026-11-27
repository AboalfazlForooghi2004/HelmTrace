package cli

import (
	"context"
	"fmt"

	"github.com/helmtrace/helmtrace/internal/collector/kubernetes"
	"github.com/helmtrace/helmtrace/internal/security/trivy"
	"github.com/spf13/cobra"
)

func newDoctorCommand(version string) *cobra.Command {
	var kubeContext string
	var kubeconfig string
	cmd := &cobra.Command{
		Use:   "doctor",
		Short: "Check HelmTrace environment and integrations",
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) > 0 {
				return fmt.Errorf("doctor does not accept arguments")
			}
			fmt.Fprintf(cmd.OutOrStdout(), "HelmTrace doctor\n")
			fmt.Fprintf(cmd.OutOrStdout(), "Version: %s\n", version)

			// Kubernetes connectivity (read-only config/client init check)
			client, _, err := kubernetes.NewClient(kubernetes.ClientConfig{KubeContext: kubeContext, Kubeconfig: kubeconfig})
			if err != nil {
				fmt.Fprintf(cmd.OutOrStdout(), "Kubernetes: unavailable (%s)\n", err.Error())
			} else {
				_, sErr := client.Discovery().ServerVersion()
				if sErr != nil {
					fmt.Fprintf(cmd.OutOrStdout(), "Kubernetes: configured but unreachable (%s)\n", sErr.Error())
				} else {
					fmt.Fprintln(cmd.OutOrStdout(), "Kubernetes: reachable (read-only)")
				}
			}

			adapter := trivy.NewAdapter("trivy")
			ok, ver, tErr := adapter.Available(context.Background())
			if !ok || tErr != nil {
				fmt.Fprintln(cmd.OutOrStdout(), "Trivy: unavailable")
			} else {
				fmt.Fprintf(cmd.OutOrStdout(), "Trivy: available (%s)\n", ver)
			}
			fmt.Fprintln(cmd.OutOrStdout(), "Runtime collectors: not implemented in Gate 3")
			return nil
		},
	}
	cmd.Flags().StringVar(&kubeContext, "context", "", "Kubeconfig context")
	cmd.Flags().StringVar(&kubeconfig, "kubeconfig", "", "Path to kubeconfig file")
	return cmd
}
