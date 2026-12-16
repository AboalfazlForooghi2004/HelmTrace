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
			verbose, _ := cmd.Flags().GetBool("verbose")
			valuesFiles, _ := cmd.Flags().GetStringArray("values")
			setValues, _ := cmd.Flags().GetStringArray("set")
			kubeVersion, _ := cmd.Flags().GetString("kube-version")
			failOn, _ := cmd.Flags().GetString("fail-on")
			threshold, perr := ParseFailOn(failOn)
			if perr != nil {
				return &exitError{code: ExitUsage, err: perr}
			}
			format, ferr := outputFormat(cmd)
			if ferr != nil {
				return &exitError{code: ExitUsage, err: ferr}
			}

			result := findings.AnalysisResult{ToolVersion: opts.Version, Target: findings.AnalysisTarget{Namespace: namespace, Mode: "analyze", Release: release}, GeneratedAt: time.Now().UTC()}
			chartProvided := len(args) > 0
			if chartProvided {
				result.Target.ChartPath = args[0]
			}

			var renderedInv *manifest.Inventory
			if chartProvided {
				r := helm.NewRenderer()
				renderRes, inv, warnings, err := r.RenderAndInventory(helm.RenderOptions{ChartPath: args[0], Namespace: namespace, ReleaseName: release, ValuesFiles: valuesFiles, SetValues: setValues, KubeVersion: kubeVersion})
				if err != nil {
					return &exitError{code: ExitOperational, err: err}
				}
				renderedInv = inv
				result.Target.Namespace = renderRes.Namespace
				result.Target.ChartVersion = renderRes.ChartVersion
				result.Target.ValuesFiles = valuesFiles
				result.Target.SetOverrides = len(setValues)
				result.Checks = append(result.Checks, findings.CheckResult{Name: "helm-render", Status: findings.CheckCompleted, VerificationMethod: findings.VerificationStatic, Required: true, Reason: fmt.Sprintf("rendered chart %s (%s) with %d resources", renderRes.ChartName, renderRes.ChartVersion, len(inv.Resources))})
				result.Checks = append(result.Checks, renderCoverageChecks(inv)...)
				for _, w := range warnings {
					fmt.Fprintf(cmd.ErrOrStderr(), "warning: %s\n", w)
				}
				// Run static analyzers on rendered inventory
				aInput := analyzer.Input{ChartPath: renderRes.ChartPath, Namespace: renderRes.Namespace, ReleaseName: release, Inventory: inv, RenderedInventory: inv}
				fs, cs := runStaticAnalyzers(cmd.Context(), aInput)
				result.Findings = append(result.Findings, fs...)
				result.Checks = append(result.Checks, cs...)
			} else {
				result.Checks = append(result.Checks, findings.CheckResult{Name: "helm-render", Status: findings.CheckSkipped, VerificationMethod: findings.VerificationStatic, Required: false, Reason: "no chart path provided; static render checks not performed"})
			}

			// Release resolution
			if release != "" {
				rr := kubernetes.NewReleaseResolver()
				rel, err := rr.Resolve(cmd.Context(), release, namespace, kubeContext, kubeconfig)
				if err != nil {
					result.Checks = append(result.Checks, findings.CheckResult{Name: "helm-release", Status: findings.CheckFailed, VerificationMethod: findings.VerificationKubernetesAPI, Required: true, Reason: "failed to resolve installed release", Error: err.Error()})
				} else {
					result.Checks = append(result.Checks, findings.CheckResult{Name: "helm-release", Status: findings.CheckCompleted, VerificationMethod: findings.VerificationKubernetesAPI, Required: true, Reason: fmt.Sprintf("resolved release %s in %s", rel.Name, rel.Namespace)})
					if result.Target.ChartVersion == "" {
						result.Target.ChartVersion = rel.Version
					}
					if renderedInv == nil {
						inv, invWarnings, invErr := kubernetes.ManifestToInventory("", rel.Namespace, rel.Manifest)
						if invErr != nil {
							result.Checks = append(result.Checks, findings.CheckResult{Name: "release-manifest", Status: findings.CheckFailed, VerificationMethod: findings.VerificationStatic, Required: true, Reason: "failed to parse release manifest", Error: invErr.Error()})
						} else {
							renderedInv = inv
							for _, w := range invWarnings {
								fmt.Fprintf(cmd.ErrOrStderr(), "warning: release manifest: %s\n", w)
							}
							result.Checks = append(result.Checks, findings.CheckResult{Name: "release-manifest", Status: findings.CheckCompleted, VerificationMethod: findings.VerificationStatic, Required: true, Reason: fmt.Sprintf("parsed %d resources from release manifest", len(inv.Resources))})
						}
					}
				}
			}

			// When analyzing a release without a local chart, run the static
			// HelmTrace analyzers against the release manifest. Without this the
			// primary `analyze --release` workflow would skip security, selector,
			// port, NetworkPolicy, RBAC, and image checks entirely.
			if !chartProvided && renderedInv != nil {
				aInput := analyzer.Input{Namespace: result.Target.Namespace, ReleaseName: release, Inventory: renderedInv, RenderedInventory: renderedInv}
				fs, cs := runStaticAnalyzers(cmd.Context(), aInput)
				result.Findings = append(result.Findings, fs...)
				result.Checks = append(result.Checks, cs...)
			}

			// Live K8s collection is required for analyze mode.
			var liveAllResources []manifest.Resource
			var liveChecks []findings.CheckResult
			var collectedLiveInventory *manifest.Inventory
			client, _, err := kubernetes.NewClient(kubernetes.ClientConfig{KubeContext: kubeContext, Kubeconfig: kubeconfig})
			if err != nil {
				result.Checks = append(result.Checks, findings.CheckResult{Name: "kubernetes-client", Status: findings.CheckSkipped, VerificationMethod: findings.VerificationKubernetesAPI, Required: true, Reason: "kubernetes client unavailable; live checks not verified (provide a valid --kubeconfig or --context)", Error: err.Error()})
			} else {
				col := kubernetes.NewCollector(client)
				allLive, colErr := col.CollectAll(cmd.Context(), namespace)
				if colErr != nil {
					result.Checks = append(result.Checks, findings.CheckResult{Name: "kubernetes-collect", Status: findings.CheckFailed, VerificationMethod: findings.VerificationKubernetesAPI, Required: true, Reason: "live collection failed", Error: colErr.Error()})
				} else {
					for i := range allLive.Checks {
						// Namespace labels are cluster-scoped and optional: when RBAC
						// denies the list, NetworkPolicy namespaceSelector peers are
						// reported as unresolved instead of making the whole run fail.
						if allLive.Checks[i].Name == "kubernetes-api-namespaces" {
							continue
						}
						allLive.Checks[i].Required = true
					}
					result.Checks = append(result.Checks, allLive.Checks...)
					liveResources := allLive.AllResources
					if release != "" {
						releaseLive, _, _ := kubernetes.ClassifyReleaseOwnership(allLive.AllResources, release)
						liveResources = releaseLive
					}
					liveAllResources = allLive.AllResources
					liveChecks = allLive.Checks
					collectedLiveInventory = &manifest.Inventory{Namespace: namespace, Resources: liveResources}
					aInput := analyzer.Input{Namespace: namespace, ReleaseName: release, Inventory: renderedInv, RenderedInventory: renderedInv, LiveInventory: collectedLiveInventory, LiveAllResources: liveAllResources, LiveChecks: liveChecks}
					liveAnalyzers := []analyzer.Analyzer{analyzer.NewLiveSelectorAnalyzer(), analyzer.NewLiveNetworkPolicyAnalyzer()}
					// Native Kubernetes security controls always run. Use the live form
					// only when no rendered or release-manifest inventory exists, so the
					// same resources are not reported under two verification methods.
					if renderedInv == nil {
						liveAnalyzers = append(liveAnalyzers, analyzer.NewKubescapeLiveAnalyzer())
					}
					if release != "" {
						liveAnalyzers = append([]analyzer.Analyzer{analyzer.NewDriftAnalyzer()}, liveAnalyzers...)
					} else {
						result.Checks = append(result.Checks, findings.CheckResult{Name: "drift-analysis", Status: findings.CheckSkipped, VerificationMethod: findings.VerificationKubernetesAPI, Required: false, Reason: "release name not provided; release ownership is unknown so drift comparison was not performed"})
					}
					for _, a := range liveAnalyzers {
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

			// Runtime listening-socket correlation. Kubernetes API data alone is not
			// treated as socket evidence; runtime checks stay skipped with the exact
			// requirement when no exported evidence is available.
			runtimeEvidence, runtimeReason, runtimeChecks := collectRuntimeEvidence(cmd, runtimeEvidenceRequest{Namespace: result.Target.Namespace})
			result.Checks = append(result.Checks, runtimeChecks...)
			runtimeInput := analyzer.Input{
				Namespace: namespace, ReleaseName: release,
				Inventory: renderedInv, RenderedInventory: renderedInv,
				LiveInventory: collectedLiveInventory, LiveAllResources: liveAllResources, LiveChecks: liveChecks,
				RuntimeEvidence: runtimeEvidence, RuntimeReason: runtimeReason,
			}
			if rtFindings, rtChecks, rerr := analyzer.NewRuntimePortAnalyzer().Analyze(cmd.Context(), runtimeInput); rerr != nil {
				result.Checks = append(result.Checks, findings.CheckResult{Name: "runtime-port-analysis", Status: findings.CheckFailed, VerificationMethod: findings.VerificationRuntime, Required: false, Reason: "runtime port analysis failed", Error: rerr.Error()})
			} else {
				result.Findings = append(result.Findings, rtFindings...)
				result.Checks = append(result.Checks, rtChecks...)
			}
			result.Checks = dropSupersededStaticChecks(result.Checks)
			result.Findings = analyzer.CorrelateLiveEvidence(result.Findings, liveAllResources, result.Target.Namespace)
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
	cmd.Flags().String("fail-on", "medium", "Minimum severity that causes exit code 1 (critical, high, medium, low, info, none)")
	cmd.Flags().StringVar(&release, "release", "", "Installed Helm release name")
	cmd.Flags().StringVarP(&namespace, "namespace", "n", "default", "Kubernetes namespace")
	cmd.Flags().StringVar(&kubeContext, "context", "", "Kubeconfig context")
	cmd.Flags().StringVar(&kubeconfig, "kubeconfig", "", "Path to kubeconfig file")
	cmd.Flags().StringArrayP("values", "f", nil, "Specify values files for chart rendering")
	cmd.Flags().StringArray("set", nil, "Set values for chart rendering")
	cmd.Flags().String("kube-version", "", "Kubernetes version used for chart rendering and kubeVersion checks, like helm template --kube-version (default: "+helm.DefaultKubeVersion()+")")
	addRuntimeFlags(cmd)
	return cmd
}
