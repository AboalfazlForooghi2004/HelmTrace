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
	var enableKubescape bool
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
			failOn, _ := cmd.Flags().GetString("fail-on")
			threshold, perr := ParseFailOn(failOn)
			if perr != nil {
				return &exitError{code: ExitUsage, err: perr}
			}

			result := findings.AnalysisResult{ToolVersion: opts.Version, Target: findings.AnalysisTarget{Namespace: namespace, Mode: "analyze", Release: release}, GeneratedAt: time.Now().UTC()}
			chartProvided := len(args) > 0
			if chartProvided {
				result.Target.ChartPath = args[0]
			}

			var renderedInv *manifest.Inventory
			if chartProvided {
				r := helm.NewRenderer()
				renderRes, inv, warnings, err := r.RenderAndInventory(helm.RenderOptions{ChartPath: args[0], Namespace: namespace, ValuesFiles: valuesFiles, SetValues: setValues})
				if err != nil {
					return &exitError{code: ExitOperational, err: err}
				}
				renderedInv = inv
				result.Target.Namespace = renderRes.Namespace
				result.Target.ChartVersion = renderRes.ChartVersion
				result.Target.ValuesFiles = valuesFiles
				result.Target.SetOverrides = len(setValues)
				result.Checks = append(result.Checks, findings.CheckResult{Name: "helm-render", Status: findings.CheckCompleted, VerificationMethod: findings.VerificationStatic, Required: true, Reason: fmt.Sprintf("rendered chart %s (%s) with %d resources", renderRes.ChartName, renderRes.ChartVersion, len(inv.Resources))})
				result.Checks = append(result.Checks, findings.CheckResult{Name: "hooks-coverage", Status: findings.CheckSkipped, VerificationMethod: findings.VerificationStatic, Required: false, Reason: "hooks are not rendered in local render; hook resources are not analyzed"})
				result.Checks = append(result.Checks, findings.CheckResult{Name: "crds-coverage", Status: findings.CheckSkipped, VerificationMethod: findings.VerificationStatic, Required: false, Reason: "CRDs are not included in local render; CRD resources may be unverified"})
				for _, w := range warnings {
					fmt.Fprintf(cmd.ErrOrStderr(), "warning: %s\n", w)
				}
				// Run static analyzers on rendered inventory
				aInput := analyzer.Input{ChartPath: renderRes.ChartPath, Namespace: renderRes.Namespace, Inventory: inv, RenderedInventory: inv}
				fs, cs := runStaticAnalyzers(cmd.Context(), aInput, enableKubescape)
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
				fs, cs := runStaticAnalyzers(cmd.Context(), aInput, enableKubescape)
				result.Findings = append(result.Findings, fs...)
				result.Checks = append(result.Checks, cs...)
			}

			// Live K8s collection is required for analyze mode.
			client, _, err := kubernetes.NewClient(kubernetes.ClientConfig{KubeContext: kubeContext, Kubeconfig: kubeconfig})
			if err != nil {
				result.Checks = append(result.Checks, findings.CheckResult{Name: "kubernetes-client", Status: findings.CheckSkipped, VerificationMethod: findings.VerificationKubernetesAPI, Required: true, Reason: "kubernetes client unavailable; live checks not verified", Error: err.Error()})
			} else {
				col := kubernetes.NewCollector(client)
				allLive, colErr := col.CollectAll(cmd.Context(), namespace)
				if colErr != nil {
					result.Checks = append(result.Checks, findings.CheckResult{Name: "kubernetes-collect", Status: findings.CheckFailed, VerificationMethod: findings.VerificationKubernetesAPI, Required: true, Reason: "live collection failed", Error: colErr.Error()})
				} else {
					for i := range allLive.Checks {
						allLive.Checks[i].Required = true
					}
					result.Checks = append(result.Checks, allLive.Checks...)
					liveResources := allLive.AllResources
					if release != "" {
						releaseLive, _, _ := kubernetes.ClassifyReleaseOwnership(allLive.AllResources, release)
						liveResources = releaseLive
					}
					liveInv := &manifest.Inventory{Namespace: namespace, Resources: liveResources}
					aInput := analyzer.Input{Namespace: namespace, ReleaseName: release, Inventory: renderedInv, RenderedInventory: renderedInv, LiveInventory: liveInv, LiveAllResources: allLive.AllResources, LiveChecks: allLive.Checks}
					liveAnalyzers := []analyzer.Analyzer{analyzer.NewLiveSelectorAnalyzer()}
					// Run live Kubescape-compatible controls only when no rendered or
					// release-manifest inventory exists, avoiding duplicate findings under
					// different verification methods for the same resources.
					if enableKubescape && renderedInv == nil {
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

			result.Checks = append(result.Checks, findings.CheckResult{Name: "runtime-observation", Status: findings.CheckSkipped, VerificationMethod: findings.VerificationRuntime, Required: false, Reason: "runtime evidence not collected; runtime collector not integrated"})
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
	cmd.Flags().String("fail-on", "medium", "Minimum severity that causes exit code 1 (critical, high, medium, low, info, none)")
	cmd.Flags().StringVar(&release, "release", "", "Installed Helm release name")
	cmd.Flags().BoolVar(&enableKubescape, "enable-kubescape", false, "Enable native Kubescape-compatible control checks (no Kubescape binary, library, or framework download)")
	cmd.Flags().StringVarP(&namespace, "namespace", "n", "default", "Kubernetes namespace")
	cmd.Flags().StringVar(&kubeContext, "context", "", "Kubeconfig context")
	cmd.Flags().StringVar(&kubeconfig, "kubeconfig", "", "Path to kubeconfig file")
	cmd.Flags().StringArrayP("values", "f", nil, "Specify values files for chart rendering")
	cmd.Flags().StringArray("set", nil, "Set values for chart rendering")
	return cmd
}
