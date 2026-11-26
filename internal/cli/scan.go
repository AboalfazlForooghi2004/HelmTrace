package cli

import (
	"fmt"
	"time"

	"github.com/helmtrace/helmtrace/internal/analyzer"
	"github.com/helmtrace/helmtrace/internal/findings"
	"github.com/helmtrace/helmtrace/internal/helm"
	"github.com/helmtrace/helmtrace/internal/report"
	"github.com/spf13/cobra"
)

func newScanCommand(opts Options) *cobra.Command {
	var namespace string
	cmd := &cobra.Command{
		Use:   "scan [chart-path]",
		Short: "Scan a local Helm chart for configuration and security issues",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			valuesFiles, _ := cmd.Flags().GetStringArray("values")
			setValues, _ := cmd.Flags().GetStringArray("set")
			noColor, _ := cmd.Flags().GetBool("no-color")
			compact, _ := cmd.Flags().GetBool("compact")

			result := findings.AnalysisResult{
				ToolVersion: opts.Version,
				Target: findings.AnalysisTarget{
					ChartPath: args[0],
					Namespace: namespace,
					Mode:      "scan",
				},
				GeneratedAt: time.Now().UTC(),
			}

			r := helm.NewRenderer()
			renderRes, inv, warnings, err := r.RenderAndInventory(helm.RenderOptions{
				ChartPath:   args[0],
				Namespace:   namespace,
				ValuesFiles: valuesFiles,
				SetValues:   setValues,
			})
			if err != nil {
				return &exitError{code: ExitOperational, err: err}
			}
			result.Target.Namespace = renderRes.Namespace

			// Coverage warnings: hooks/crds already included by service; also explicit check statuses.
			result.Checks = append(result.Checks, findings.CheckResult{
				Name: "helm-render", Status: findings.CheckCompleted, VerificationMethod: findings.VerificationStatic,
				Reason: fmt.Sprintf("rendered chart %s (%s) with %d resources", renderRes.ChartName, renderRes.ChartVersion, len(inv.Resources)),
			})
			result.Checks = append(result.Checks, findings.CheckResult{
				Name: "hooks-coverage", Status: findings.CheckSkipped, VerificationMethod: findings.VerificationStatic,
				Reason: "hooks are not rendered in Gate 2; hook resources are not analyzed",
			})
			result.Checks = append(result.Checks, findings.CheckResult{
				Name: "crds-coverage", Status: findings.CheckSkipped, VerificationMethod: findings.VerificationStatic,
				Reason: "CRDs are not included in Gate 2 render; CRD resources may be unverified",
			})

			for _, w := range warnings {
				// keep warnings visible; they also reinforce incomplete coverage but checks already capture this.
				fmt.Fprintf(cmd.ErrOrStderr(), "warning: %s\n", w)
			}

			analyzers := []analyzer.Analyzer{
				analyzer.NewCoreSecurityAnalyzer(),
				analyzer.NewSelectorAnalyzer(),
				analyzer.NewPortConsistencyAnalyzer(),
			}
			aInput := analyzer.Input{ChartPath: renderRes.ChartPath, Namespace: renderRes.Namespace, Inventory: inv}
			for _, a := range analyzers {
				fs, cs, aerr := a.Analyze(cmd.Context(), aInput)
				if aerr != nil {
					result.Checks = append(result.Checks, findings.CheckResult{Name: a.Name(), Status: findings.CheckFailed, VerificationMethod: findings.VerificationStatic, Reason: "analyzer error", Error: aerr.Error()})
					continue
				}
				result.Findings = append(result.Findings, fs...)
				result.Checks = append(result.Checks, cs...)
			}
			result.Findings = findings.Deduplicate(result.Findings)

			// Explicit not-verified checks required by plan for static scan boundaries.
			result.Checks = append(result.Checks,
				findings.CheckResult{Name: "kubernetes-api-live-state", Status: findings.CheckSkipped, VerificationMethod: findings.VerificationKubernetesAPI, Reason: "live Kubernetes API verification not performed in static scan"},
				findings.CheckResult{Name: "runtime-observation", Status: findings.CheckSkipped, VerificationMethod: findings.VerificationRuntime, Reason: "runtime evidence not collected in static scan"},
			)

			rep := report.NewTerminalReporter(report.TerminalOptions{NoColor: noColor, Compact: compact})
			if err := rep.Render(cmd.OutOrStdout(), result); err != nil {
				return &exitError{code: ExitOperational, err: fmt.Errorf("render report: %w", err)}
			}

			code := ExitCodeForResult(result, findings.SeverityMedium)
			if code != ExitSuccess {
				return &exitError{code: code, err: errExitCode}
			}
			return nil
		},
	}
	cmd.Flags().StringArrayP("values", "f", nil, "Specify values files")
	cmd.Flags().StringArray("set", nil, "Set values on the command line")
	cmd.Flags().StringVarP(&namespace, "namespace", "n", "default", "Namespace for rendering")
	return cmd
}
