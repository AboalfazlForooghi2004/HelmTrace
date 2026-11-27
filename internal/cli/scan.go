package cli

import (
	"fmt"
	"time"

	"github.com/helmtrace/helmtrace/internal/analyzer"
	"github.com/helmtrace/helmtrace/internal/collector/kubernetes"
	"github.com/helmtrace/helmtrace/internal/findings"
	"github.com/helmtrace/helmtrace/internal/helm"
	"github.com/helmtrace/helmtrace/internal/report"
	"github.com/helmtrace/helmtrace/internal/security/trivy"
	"github.com/spf13/cobra"
)

func newScanCommand(opts Options) *cobra.Command {
	var namespace string
	var enableTrivy bool
	var trivyBinary string
	var kubeContext string
	var kubeconfig string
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
				Target:      findings.AnalysisTarget{ChartPath: args[0], Namespace: namespace, Mode: "scan"},
				GeneratedAt: time.Now().UTC(),
			}

			r := helm.NewRenderer()
			renderRes, inv, warnings, err := r.RenderAndInventory(helm.RenderOptions{ChartPath: args[0], Namespace: namespace, ValuesFiles: valuesFiles, SetValues: setValues})
			if err != nil {
				return &exitError{code: ExitOperational, err: err}
			}
			result.Target.Namespace = renderRes.Namespace

			result.Checks = append(result.Checks, findings.CheckResult{Name: "helm-render", Status: findings.CheckCompleted, VerificationMethod: findings.VerificationStatic, Reason: fmt.Sprintf("rendered chart %s (%s) with %d resources", renderRes.ChartName, renderRes.ChartVersion, len(inv.Resources))})
			result.Checks = append(result.Checks, findings.CheckResult{Name: "hooks-coverage", Status: findings.CheckSkipped, VerificationMethod: findings.VerificationStatic, Reason: "hooks are not rendered in Gate 3; hook resources are not analyzed"})
			result.Checks = append(result.Checks, findings.CheckResult{Name: "crds-coverage", Status: findings.CheckSkipped, VerificationMethod: findings.VerificationStatic, Reason: "CRDs are not included in Gate 3 render; CRD resources may be unverified"})
			for _, w := range warnings {
				fmt.Fprintf(cmd.ErrOrStderr(), "warning: %s\n", w)
			}

			analyzers := []analyzer.Analyzer{analyzer.NewCoreSecurityAnalyzer(), analyzer.NewSelectorAnalyzer(), analyzer.NewPortConsistencyAnalyzer()}
			aInput := analyzer.Input{ChartPath: renderRes.ChartPath, Namespace: renderRes.Namespace, Inventory: inv, RenderedInventory: inv}
			for _, a := range analyzers {
				fs, cs, aerr := a.Analyze(cmd.Context(), aInput)
				if aerr != nil {
					result.Checks = append(result.Checks, findings.CheckResult{Name: a.Name(), Status: findings.CheckFailed, VerificationMethod: findings.VerificationStatic, Reason: "analyzer error", Error: aerr.Error()})
					continue
				}
				result.Findings = append(result.Findings, fs...)
				result.Checks = append(result.Checks, cs...)
			}

			// Optional Trivy image scanning (Gate 3). Never silently downloads DB.
			if enableTrivy {
				adapter := trivy.NewAdapter(trivyBinary)
				images := analyzer.CollectImages(inv)
				if len(images) == 0 {
					result.Checks = append(result.Checks, findings.CheckResult{Name: "trivy", Status: findings.CheckNotApplicable, VerificationMethod: findings.VerificationStatic, Reason: "no container images found for scanning"})
				} else {
					for _, img := range images {
						fs, check := adapter.ScanImage(cmd.Context(), img)
						result.Checks = append(result.Checks, check)
						result.Findings = append(result.Findings, fs...)
					}
				}
			} else {
				result.Checks = append(result.Checks, findings.CheckResult{Name: "trivy", Status: findings.CheckSkipped, VerificationMethod: findings.VerificationStatic, Reason: "trivy scanning disabled; enable with --enable-trivy"})
			}

			// Optional live K8s checks in scan mode: if kube context/config provided, attempt read-only live checks.
			liveAttempted := cmd.Flags().Changed("context") || cmd.Flags().Changed("kubeconfig") || cmd.Flags().Changed("live")
			live, _ := cmd.Flags().GetBool("live")
			if liveAttempted || live {
				client, _, kerr := kubernetes.NewClient(kubernetes.ClientConfig{KubeContext: kubeContext, Kubeconfig: kubeconfig})
				if kerr != nil {
					result.Checks = append(result.Checks, findings.CheckResult{Name: "kubernetes-client", Status: findings.CheckSkipped, VerificationMethod: findings.VerificationKubernetesAPI, Reason: "kubernetes client unavailable; live checks not verified", Error: kerr.Error()})
				} else {
					col := kubernetes.NewCollector(client)
					liveRes, cerr := col.Collect(cmd.Context(), kubernetes.Options{Namespace: renderRes.Namespace})
					if cerr != nil {
						result.Checks = append(result.Checks, findings.CheckResult{Name: "kubernetes-collect", Status: findings.CheckFailed, VerificationMethod: findings.VerificationKubernetesAPI, Reason: "live collection failed", Error: cerr.Error()})
					} else {
						result.Checks = append(result.Checks, liveRes.Checks...)
						aInput.RenderedInventory = inv
						aInput.LiveInventory = liveRes.Inventory
						aInput.LiveChecks = liveRes.Checks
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
			} else {
				result.Checks = append(result.Checks,
					findings.CheckResult{Name: "kubernetes-api-live-state", Status: findings.CheckSkipped, VerificationMethod: findings.VerificationKubernetesAPI, Reason: "live Kubernetes API verification not performed in static scan"},
					findings.CheckResult{Name: "runtime-observation", Status: findings.CheckSkipped, VerificationMethod: findings.VerificationRuntime, Reason: "runtime evidence not collected in Gate 3 static scan"},
				)
			}
			if liveAttempted || live {
				result.Checks = append(result.Checks, findings.CheckResult{Name: "runtime-observation", Status: findings.CheckSkipped, VerificationMethod: findings.VerificationRuntime, Reason: "runtime evidence not collected in Gate 3"})
			}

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
	cmd.Flags().StringArrayP("values", "f", nil, "Specify values files")
	cmd.Flags().StringArray("set", nil, "Set values on the command line")
	cmd.Flags().StringVarP(&namespace, "namespace", "n", "default", "Namespace for rendering")
	cmd.Flags().BoolVar(&enableTrivy, "enable-trivy", false, "Enable Trivy image scanning (requires trivy binary)")
	cmd.Flags().StringVar(&trivyBinary, "trivy-binary", "trivy", "Path to trivy binary")
	cmd.Flags().Bool("live", false, "Attempt read-only live Kubernetes checks using kubeconfig")
	cmd.Flags().StringVar(&kubeContext, "context", "", "Kubeconfig context for live checks")
	cmd.Flags().StringVar(&kubeconfig, "kubeconfig", "", "Path to kubeconfig for live checks")
	return cmd
}
