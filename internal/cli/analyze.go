package cli

import (
	"fmt"
	"time"

	"github.com/helmtrace/helmtrace/internal/analyzer"
	"github.com/helmtrace/helmtrace/internal/collector/kubernetes"
	"github.com/helmtrace/helmtrace/internal/collector/manifest"
	"github.com/helmtrace/helmtrace/internal/findings"
	"github.com/helmtrace/helmtrace/internal/helm"
	"github.com/helmtrace/helmtrace/internal/report"
	"github.com/spf13/cobra"
)

func newAnalyzeCommand(opts Options) *cobra.Command {
	var namespace string
	var release string
	var kubeContext string
	var kubeconfig string
	cmd := &cobra.Command{
		Use:   "analyze [chart-path]",
		Short: "Analyze rendered chart against live Kubernetes state (read-only)",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			noColor, _ := cmd.Flags().GetBool("no-color")
			compact, _ := cmd.Flags().GetBool("compact")
			valuesFiles, _ := cmd.Flags().GetStringArray("values")
			setValues, _ := cmd.Flags().GetStringArray("set")

			result := findings.AnalysisResult{ToolVersion: opts.Version, Target: findings.AnalysisTarget{Namespace: namespace, Mode: "analyze", Release: release}, GeneratedAt: time.Now().UTC()}
			if len(args) > 0 {
				result.Target.ChartPath = args[0]
			}

			var renderedInv *manifest.Inventory
			if len(args) > 0 {
				r := helm.NewRenderer()
				renderRes, inv, warnings, err := r.RenderAndInventory(helm.RenderOptions{ChartPath: args[0], Namespace: namespace, ValuesFiles: valuesFiles, SetValues: setValues})
				if err != nil {
					return &exitError{code: ExitOperational, err: err}
				}
				renderedInv = inv
				result.Target.Namespace = renderRes.Namespace
				result.Checks = append(result.Checks, findings.CheckResult{Name: "helm-render", Status: findings.CheckCompleted, VerificationMethod: findings.VerificationStatic, Reason: fmt.Sprintf("rendered chart %s (%s) with %d resources", renderRes.ChartName, renderRes.ChartVersion, len(inv.Resources))})
				result.Checks = append(result.Checks, findings.CheckResult{Name: "hooks-coverage", Status: findings.CheckSkipped, VerificationMethod: findings.VerificationStatic, Reason: "hooks are not rendered in Gate 3; hook resources are not analyzed"})
				result.Checks = append(result.Checks, findings.CheckResult{Name: "crds-coverage", Status: findings.CheckSkipped, VerificationMethod: findings.VerificationStatic, Reason: "CRDs are not included in Gate 3 render; CRD resources may be unverified"})
				for _, w := range warnings {
					fmt.Fprintf(cmd.ErrOrStderr(), "warning: %s\n", w)
				}
				// Run static analyzers on rendered inventory
				staticAnalyzers := []analyzer.Analyzer{analyzer.NewCoreSecurityAnalyzer(), analyzer.NewSelectorAnalyzer(), analyzer.NewPortConsistencyAnalyzer()}
				aInput := analyzer.Input{ChartPath: renderRes.ChartPath, Namespace: renderRes.Namespace, Inventory: inv, RenderedInventory: inv}
				for _, a := range staticAnalyzers {
					fs, cs, aerr := a.Analyze(cmd.Context(), aInput)
					if aerr != nil {
						result.Checks = append(result.Checks, findings.CheckResult{Name: a.Name(), Status: findings.CheckFailed, VerificationMethod: findings.VerificationStatic, Reason: "analyzer error", Error: aerr.Error()})
						continue
					}
					result.Findings = append(result.Findings, fs...)
					result.Checks = append(result.Checks, cs...)
				}
			} else {
				result.Checks = append(result.Checks, findings.CheckResult{Name: "helm-render", Status: findings.CheckSkipped, VerificationMethod: findings.VerificationStatic, Reason: "no chart path provided; static render checks not performed"})
			}

			// Release resolution
			if release != "" {
				rr := kubernetes.NewReleaseResolver()
				rel, err := rr.Resolve(cmd.Context(), release, namespace, kubeContext, kubeconfig)
				if err != nil {
					result.Checks = append(result.Checks, findings.CheckResult{Name: "helm-release", Status: findings.CheckFailed, VerificationMethod: findings.VerificationKubernetesAPI, Reason: "failed to resolve installed release", Error: err.Error()})
				} else {
					result.Checks = append(result.Checks, findings.CheckResult{Name: "helm-release", Status: findings.CheckCompleted, VerificationMethod: findings.VerificationKubernetesAPI, Reason: fmt.Sprintf("resolved release %s in %s", rel.Name, rel.Namespace)})
					if renderedInv == nil {
						inv, _, invErr := kubernetes.ManifestToInventory("", rel.Namespace, rel.Manifest)
						if invErr != nil {
							result.Checks = append(result.Checks, findings.CheckResult{Name: "release-manifest", Status: findings.CheckFailed, VerificationMethod: findings.VerificationStatic, Reason: "failed to parse release manifest", Error: invErr.Error()})
						} else {
							renderedInv = inv
							result.Checks = append(result.Checks, findings.CheckResult{Name: "release-manifest", Status: findings.CheckCompleted, VerificationMethod: findings.VerificationStatic, Reason: fmt.Sprintf("parsed %d resources from release manifest", len(inv.Resources))})
						}
					}
				}
			}

			// Live K8s collection
			client, _, err := kubernetes.NewClient(kubernetes.ClientConfig{KubeContext: kubeContext, Kubeconfig: kubeconfig})
			if err != nil {
				result.Checks = append(result.Checks, findings.CheckResult{Name: "kubernetes-client", Status: findings.CheckSkipped, VerificationMethod: findings.VerificationKubernetesAPI, Reason: "kubernetes client unavailable; live checks not verified", Error: err.Error()})
			} else {
				col := kubernetes.NewCollector(client)
				liveRes, colErr := col.Collect(cmd.Context(), kubernetes.Options{Namespace: namespace})
				if colErr != nil {
					result.Checks = append(result.Checks, findings.CheckResult{Name: "kubernetes-collect", Status: findings.CheckFailed, VerificationMethod: findings.VerificationKubernetesAPI, Reason: "live collection failed", Error: colErr.Error()})
				} else {
					result.Checks = append(result.Checks, liveRes.Checks...)
					aInput := analyzer.Input{Namespace: namespace, Inventory: renderedInv, RenderedInventory: renderedInv, LiveInventory: liveRes.Inventory, LiveChecks: liveRes.Checks}
					for _, a := range []analyzer.Analyzer{analyzer.NewDriftAnalyzer(), analyzer.NewLiveSelectorAnalyzer()} {
						fs, cs, aerr := a.Analyze(cmd.Context(), aInput)
						if aerr != nil {
							result.Checks = append(result.Checks, findings.CheckResult{Name: a.Name(), Status: findings.CheckFailed, VerificationMethod: findings.VerificationKubernetesAPI, Reason: "analyzer error", Error: aerr.Error()})
							continue
						}
						result.Findings = append(result.Findings, fs...)
						result.Checks = append(result.Checks, cs...)
					}
				}
			}

			// Runtime still not verified in Gate 3
			result.Checks = append(result.Checks, findings.CheckResult{Name: "runtime-observation", Status: findings.CheckSkipped, VerificationMethod: findings.VerificationRuntime, Reason: "runtime evidence not collected in Gate 3"})
			result.Findings = findings.Deduplicate(result.Findings)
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
	cmd.Flags().StringVar(&release, "release", "", "Installed Helm release name")
	cmd.Flags().StringVarP(&namespace, "namespace", "n", "default", "Kubernetes namespace")
	cmd.Flags().StringVar(&kubeContext, "context", "", "Kubeconfig context")
	cmd.Flags().StringVar(&kubeconfig, "kubeconfig", "", "Path to kubeconfig file")
	cmd.Flags().StringArrayP("values", "f", nil, "Specify values files for chart rendering")
	cmd.Flags().StringArray("set", nil, "Set values for chart rendering")
	return cmd
}
