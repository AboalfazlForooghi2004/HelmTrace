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
	var enableKubescape bool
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
			failOn, _ := cmd.Flags().GetString("fail-on")
			threshold, perr := ParseFailOn(failOn)
			if perr != nil {
				return &exitError{code: ExitUsage, err: perr}
			}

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
			result.Target.ChartVersion = renderRes.ChartVersion
			result.Target.ValuesFiles = valuesFiles
			result.Target.SetOverrides = len(setValues)

			result.Checks = append(result.Checks, findings.CheckResult{Name: "helm-render", Status: findings.CheckCompleted, VerificationMethod: findings.VerificationStatic, Required: true, Reason: fmt.Sprintf("rendered chart %s (%s) with %d resources", renderRes.ChartName, renderRes.ChartVersion, len(inv.Resources))})
			result.Checks = append(result.Checks, findings.CheckResult{Name: "hooks-coverage", Status: findings.CheckSkipped, VerificationMethod: findings.VerificationStatic, Required: false, Reason: "hooks are not rendered in local scan; hook resources are not analyzed"})
			result.Checks = append(result.Checks, findings.CheckResult{Name: "crds-coverage", Status: findings.CheckSkipped, VerificationMethod: findings.VerificationStatic, Required: false, Reason: "CRDs are not included in local render; CRD resources may be unverified"})
			for _, w := range warnings {
				fmt.Fprintf(cmd.ErrOrStderr(), "warning: %s\n", w)
			}

			aInput := analyzer.Input{ChartPath: renderRes.ChartPath, Namespace: renderRes.Namespace, Inventory: inv, RenderedInventory: inv}
			fs, cs := runStaticAnalyzers(cmd.Context(), aInput, enableKubescape)
			result.Findings = append(result.Findings, fs...)
			result.Checks = append(result.Checks, cs...)

			// Optional Trivy image scanning. Never silently downloads DB.
			if enableTrivy {
				adapter := trivy.NewAdapter(trivyBinary)
				images := analyzer.CollectImages(inv)
				if len(images) == 0 {
					result.Checks = append(result.Checks, findings.CheckResult{Name: "trivy", Status: findings.CheckNotApplicable, VerificationMethod: findings.VerificationStatic, Required: false, Reason: "no container images found for scanning"})
				} else {
					for _, img := range images {
						fs, check := adapter.ScanImage(cmd.Context(), img)
						check.Required = true // user enabled this integration
						result.Checks = append(result.Checks, check)
						result.Findings = append(result.Findings, fs...)
					}
				}
			} else {
				result.Checks = append(result.Checks, findings.CheckResult{Name: "trivy", Status: findings.CheckSkipped, VerificationMethod: findings.VerificationStatic, Required: false, Reason: "trivy scanning disabled; enable with --enable-trivy"})
			}

			// Optional live K8s checks in scan mode: if kube context/config provided, attempt read-only live checks.
			liveAttempted := cmd.Flags().Changed("context") || cmd.Flags().Changed("kubeconfig") || cmd.Flags().Changed("live")
			live, _ := cmd.Flags().GetBool("live")
			if liveAttempted || live {
				client, _, kerr := kubernetes.NewClient(kubernetes.ClientConfig{KubeContext: kubeContext, Kubeconfig: kubeconfig})
				if kerr != nil {
					result.Checks = append(result.Checks, findings.CheckResult{Name: "kubernetes-client", Status: findings.CheckSkipped, VerificationMethod: findings.VerificationKubernetesAPI, Required: true, Reason: "kubernetes client unavailable; live checks not verified", Error: kerr.Error()})
				} else {
					col := kubernetes.NewCollector(client)
					liveRes, cerr := col.Collect(cmd.Context(), kubernetes.Options{Namespace: renderRes.Namespace})
					if cerr != nil {
						result.Checks = append(result.Checks, findings.CheckResult{Name: "kubernetes-collect", Status: findings.CheckFailed, VerificationMethod: findings.VerificationKubernetesAPI, Required: true, Reason: "live collection failed", Error: cerr.Error()})
					} else {
						for i := range liveRes.Checks {
							liveRes.Checks[i].Required = true
						}
						result.Checks = append(result.Checks, liveRes.Checks...)
						aInput.RenderedInventory = inv
						aInput.LiveInventory = liveRes.Inventory
						aInput.LiveChecks = liveRes.Checks
						// Scan does not establish release ownership, so a live-only
						// resource cannot be attributed to this chart. Run only the
						// ownership-aware live selector analysis.
						result.Checks = append(result.Checks, findings.CheckResult{Name: "drift-analysis", Status: findings.CheckSkipped, VerificationMethod: findings.VerificationKubernetesAPI, Required: false, Reason: "scan mode does not establish release ownership; drift comparison not performed (use analyze --release)"})
						for _, a := range []analyzer.Analyzer{analyzer.NewLiveSelectorAnalyzer()} {
							fs, cs, aerr := a.Analyze(cmd.Context(), aInput)
							for i := range cs {
								if shouldPromoteAnalyzerCheck(cs[i]) {
									cs[i].Required = true
								}
							}
							if aerr != nil {
								result.Checks = append(result.Checks, findings.CheckResult{Name: a.Name(), Status: findings.CheckFailed, VerificationMethod: findings.VerificationKubernetesAPI, Required: true, Reason: "analyzer error", Error: aerr.Error()})
								continue
							}
							result.Findings = append(result.Findings, fs...)
							result.Checks = append(result.Checks, cs...)
						}
					}
				}
			} else {
				result.Checks = append(result.Checks,
					findings.CheckResult{Name: "kubernetes-api-live-state", Status: findings.CheckSkipped, VerificationMethod: findings.VerificationKubernetesAPI, Required: false, Reason: "live Kubernetes API verification not performed in static scan"},
					findings.CheckResult{Name: "runtime-observation", Status: findings.CheckSkipped, VerificationMethod: findings.VerificationRuntime, Required: false, Reason: "runtime evidence not collected in static scan"},
				)
			}
			if liveAttempted || live {
				result.Checks = append(result.Checks, findings.CheckResult{Name: "runtime-observation", Status: findings.CheckSkipped, VerificationMethod: findings.VerificationRuntime, Required: false, Reason: "runtime evidence not collected; runtime collector not integrated"})
			}

			result.Findings = normalizeFindings(result.Findings)
			rep := report.NewTerminalReporter(report.TerminalOptions{NoColor: noColor, Compact: compact})
			if err := rep.Render(cmd.OutOrStdout(), result); err != nil {
				return &exitError{code: ExitOperational, err: fmt.Errorf("render report: %w", err)}
			}
			code := ExitCodeForResult(result, threshold)
			if code != ExitSuccess {
				return &exitError{code: code, err: errExitCode}
			}
			return nil
		},
	}
	cmd.Flags().StringArrayP("values", "f", nil, "Specify values files")
	cmd.Flags().StringArray("set", nil, "Set values on the command line")
	cmd.Flags().StringVarP(&namespace, "namespace", "n", "default", "Namespace for rendering")
	cmd.Flags().String("fail-on", "medium", "Minimum severity that causes exit code 1 (critical, high, medium, low, info, none)")
	cmd.Flags().BoolVar(&enableTrivy, "enable-trivy", false, "Enable optional Trivy image scanning (requires an existing trivy binary; no install or DB download)")
	cmd.Flags().BoolVar(&enableKubescape, "enable-kubescape", false, "Enable native Kubescape-compatible control checks (no Kubescape binary, library, or framework download)")
	cmd.Flags().StringVar(&trivyBinary, "trivy-binary", "trivy", "Path to trivy binary")
	cmd.Flags().Bool("live", false, "Attempt read-only live Kubernetes checks using kubeconfig")
	cmd.Flags().StringVar(&kubeContext, "context", "", "Kubeconfig context for live checks")
	cmd.Flags().StringVar(&kubeconfig, "kubeconfig", "", "Path to kubeconfig for live checks")
	return cmd
}
