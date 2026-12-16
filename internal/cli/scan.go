package cli

import (
	"fmt"
	"io"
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
	var imageScan bool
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
			kubeVersion, _ := cmd.Flags().GetString("kube-version")
			noColor, _ := cmd.Flags().GetBool("no-color")
			compact, _ := cmd.Flags().GetBool("compact")
			verbose, _ := cmd.Flags().GetBool("verbose")
			failOn, _ := cmd.Flags().GetString("fail-on")
			threshold, perr := ParseFailOn(failOn)
			if perr != nil {
				return &exitError{code: ExitUsage, err: perr}
			}
			format, ferr := outputFormat(cmd)
			if ferr != nil {
				return &exitError{code: ExitUsage, err: ferr}
			}

			result := findings.AnalysisResult{
				ToolVersion: opts.Version,
				Target:      findings.AnalysisTarget{ChartPath: args[0], Namespace: namespace, Mode: "scan"},
				GeneratedAt: time.Now().UTC(),
			}

			r := helm.NewRenderer()
			renderRes, inv, warnings, err := r.RenderAndInventory(helm.RenderOptions{ChartPath: args[0], Namespace: namespace, ValuesFiles: valuesFiles, SetValues: setValues, KubeVersion: kubeVersion})
			if err != nil {
				return &exitError{code: ExitOperational, err: err}
			}
			result.Target.Namespace = renderRes.Namespace
			result.Target.ChartVersion = renderRes.ChartVersion
			result.Target.ValuesFiles = valuesFiles
			result.Target.SetOverrides = len(setValues)

			result.Checks = append(result.Checks, findings.CheckResult{Name: "helm-render", Status: findings.CheckCompleted, VerificationMethod: findings.VerificationStatic, Required: true, Reason: fmt.Sprintf("rendered chart %s (%s) with %d resources", renderRes.ChartName, renderRes.ChartVersion, len(inv.Resources))})
			result.Checks = append(result.Checks, renderCoverageChecks(inv)...)
			for _, w := range warnings {
				fmt.Fprintf(cmd.ErrOrStderr(), "warning: %s\n", w)
			}

			aInput := analyzer.Input{ChartPath: renderRes.ChartPath, Namespace: renderRes.Namespace, Inventory: inv, RenderedInventory: inv}
			fs, cs := runStaticAnalyzers(cmd.Context(), aInput)
			result.Findings = append(result.Findings, fs...)
			result.Checks = append(result.Checks, cs...)

			// Trivy image scanning is requested explicitly with --image-scan.
			// Without it, Trivy is never invoked and nothing is installed or
			// downloaded. Images are discovered before any install/DB preflight so
			// a chart with no images is reported not_applicable without side effects.
			if imageScan {
				images := analyzer.CollectImages(inv)
				if len(images) == 0 {
					result.Checks = append(result.Checks, findings.CheckResult{Name: "trivy", Status: findings.CheckNotApplicable, VerificationMethod: findings.VerificationStatic, Required: false, Reason: "no container images found in rendered manifests; image scan not applicable"})
				} else {
					mgr := trivy.NewManager()
					mgr.Binary = trivyBinary
					mgr.Interactive = trivy.IsInteractive(cmd.InOrStdin())
					mgr.Prompter = trivy.NewTerminalPrompter(cmd.InOrStdin(), cmd.ErrOrStderr())
					prep, perr := mgr.Prepare(cmd.Context())
					result.Checks = append(result.Checks, prep.Checks...)
					for _, w := range prep.Warnings {
						fmt.Fprintf(cmd.ErrOrStderr(), "warning: %s\n", w)
					}
					if perr != nil {
						result.Checks = append(result.Checks, findings.CheckResult{Name: "trivy", Status: findings.CheckFailed, VerificationMethod: findings.VerificationStatic, Required: true, Reason: perr.Error()})
					} else {
						adapter := trivy.NewAdapter(prep.BinaryPath)
						adapter.CacheDir = prep.CacheDir
						if verbose {
							adapter.Progress = cmd.ErrOrStderr()
						} else {
							adapter.Progress = io.Discard
						}
						for _, img := range images {
							fs, check := adapter.ScanImage(cmd.Context(), img)
							result.Checks = append(result.Checks, check)
							result.Findings = append(result.Findings, fs...)
						}
					}
				}
			} else {
				result.Checks = append(result.Checks, findings.CheckResult{Name: "trivy", Status: findings.CheckSkipped, VerificationMethod: findings.VerificationStatic, Required: false, Reason: "image scan not requested; use --image-scan to scan container images with Trivy"})
			}

			// Optional live K8s checks in scan mode: if kube context/config provided, attempt read-only live checks.
			live, _ := cmd.Flags().GetBool("live")
			liveAttempted := cmd.Flags().Changed("context") || cmd.Flags().Changed("kubeconfig") || live
			if liveAttempted {
				client, _, kerr := kubernetes.NewClient(kubernetes.ClientConfig{KubeContext: kubeContext, Kubeconfig: kubeconfig})
				if kerr != nil {
					result.Checks = append(result.Checks, findings.CheckResult{Name: "kubernetes-client", Status: findings.CheckSkipped, VerificationMethod: findings.VerificationKubernetesAPI, Required: true, Reason: "kubernetes client unavailable; live checks not verified (provide a valid --kubeconfig or --context)", Error: kerr.Error()})
				} else {
					col := kubernetes.NewCollector(client)
					liveRes, cerr := col.Collect(cmd.Context(), kubernetes.Options{Namespace: renderRes.Namespace})
					if cerr != nil {
						result.Checks = append(result.Checks, findings.CheckResult{Name: "kubernetes-collect", Status: findings.CheckFailed, VerificationMethod: findings.VerificationKubernetesAPI, Required: true, Reason: "live collection failed", Error: cerr.Error()})
					} else {
						for i := range liveRes.Checks {
							if liveRes.Checks[i].Name == "kubernetes-api-namespaces" {
								continue
							}
							liveRes.Checks[i].Required = true
						}
						result.Checks = append(result.Checks, liveRes.Checks...)
						aInput.RenderedInventory = inv
						aInput.LiveInventory = liveRes.Inventory
						aInput.LiveAllResources = liveRes.Inventory.Resources
						aInput.LiveChecks = liveRes.Checks
						// Scan does not establish release ownership, so a live-only
						// resource cannot be attributed to this chart. Run only the
						// ownership-aware live selector analysis.
						result.Checks = append(result.Checks, findings.CheckResult{Name: "drift-analysis", Status: findings.CheckSkipped, VerificationMethod: findings.VerificationKubernetesAPI, Required: false, Reason: "scan mode does not establish release ownership; drift comparison not performed (use analyze --release)"})
						for _, a := range []analyzer.Analyzer{analyzer.NewLiveSelectorAnalyzer(), analyzer.NewLiveNetworkPolicyAnalyzer()} {
							fs, cs, aerr := a.Analyze(cmd.Context(), aInput)
							for i := range cs {
								applyAnalyzerCheckPolicy(&cs[i])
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
					findings.CheckResult{Name: "kubernetes-api-live-state", Status: findings.CheckSkipped, VerificationMethod: findings.VerificationKubernetesAPI, Required: false, Reason: "live Kubernetes API verification not performed in static scan; requires a live cluster (use --live, --context, or --kubeconfig)"},
				)
			}

			// Runtime listening-socket correlation. Evidence is only ever loaded
			// from an exported document produced by a node-level runtime source;
			// when it is unavailable the analyzer reports skipped checks with the
			// exact requirement rather than a clean result.
			runtimeEvidence, runtimeReason, runtimeChecks := collectRuntimeEvidence(cmd, runtimeEvidenceRequest{Namespace: result.Target.Namespace})
			result.Checks = append(result.Checks, runtimeChecks...)
			aInput.RuntimeEvidence = runtimeEvidence
			aInput.RuntimeReason = runtimeReason
			if rtFindings, rtChecks, rerr := analyzer.NewRuntimePortAnalyzer().Analyze(cmd.Context(), aInput); rerr != nil {
				result.Checks = append(result.Checks, findings.CheckResult{Name: "runtime-port-analysis", Status: findings.CheckFailed, VerificationMethod: findings.VerificationRuntime, Required: false, Reason: "runtime port analysis failed", Error: rerr.Error()})
			} else {
				result.Findings = append(result.Findings, rtFindings...)
				result.Checks = append(result.Checks, rtChecks...)
			}

			result.Checks = dropSupersededStaticChecks(result.Checks)
			result.Findings = analyzer.CorrelateLiveEvidence(result.Findings, aInput.LiveAllResources, result.Target.Namespace)
			result.Findings = normalizeFindings(result.Findings)
			rep := newReporter(format, report.TerminalOptions{NoColor: noColor, Compact: compact, Verbose: verbose})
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
	cmd.Flags().String("kube-version", "", "Kubernetes version used for chart rendering and kubeVersion checks, like helm template --kube-version (default: "+helm.DefaultKubeVersion()+")")
	cmd.Flags().StringVarP(&namespace, "namespace", "n", "default", "Namespace for rendering")
	cmd.Flags().String("fail-on", "medium", "Minimum severity that causes exit code 1 (critical, high, medium, low, info, none)")
	cmd.Flags().BoolVar(&imageScan, "image-scan", false, "Discover container images in rendered manifests and scan them with Trivy")
	cmd.Flags().StringVar(&trivyBinary, "trivy-binary", "", "Optional path to an existing Trivy binary (defaults to PATH or a HelmTrace-managed install)")
	cmd.Flags().Bool("live", false, "Attempt read-only live Kubernetes checks using kubeconfig")
	cmd.Flags().StringVar(&kubeContext, "context", "", "Kubeconfig context for live checks")
	cmd.Flags().StringVar(&kubeconfig, "kubeconfig", "", "Path to kubeconfig for live checks")
	addRuntimeFlags(cmd)
	return cmd
}
