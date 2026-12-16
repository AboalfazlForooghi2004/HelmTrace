package cli

import (
	"fmt"
	"strings"
	"time"

	"github.com/helmtrace/helmtrace/internal/analyzer"
	"github.com/helmtrace/helmtrace/internal/collector/kubernetes"
	"github.com/helmtrace/helmtrace/internal/collector/manifest"
	"github.com/helmtrace/helmtrace/internal/findings"
	"github.com/helmtrace/helmtrace/internal/helm"
	"github.com/helmtrace/helmtrace/internal/report"
	"github.com/spf13/cobra"
)

func newCompareCommand(opts Options) *cobra.Command {
	var namespace string
	var release string
	var kubeContext string
	var kubeconfig string
	cmd := &cobra.Command{
		Use:   "compare [chart-path]",
		Short: "Compare rendered chart with installed Helm release and live state (read-only)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if release == "" {
				return &exitError{code: ExitUsage, err: fmt.Errorf("--release is required for compare")}
			}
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
			chartPath := args[0]

			result := findings.AnalysisResult{
				ToolVersion: opts.Version,
				Target:      findings.AnalysisTarget{ChartPath: chartPath, Namespace: namespace, Release: release, Mode: "compare"},
				GeneratedAt: time.Now().UTC(),
			}

			// Render chart
			r := helm.NewRenderer()
			renderRes, renderedInv, warnings, err := r.RenderAndInventory(helm.RenderOptions{ChartPath: chartPath, Namespace: namespace, ReleaseName: release, ValuesFiles: valuesFiles, SetValues: setValues, KubeVersion: kubeVersion})
			if err != nil {
				return &exitError{code: ExitOperational, err: err}
			}
			result.Target.Namespace = renderRes.Namespace
			result.Target.ChartVersion = renderRes.ChartVersion
			result.Target.ValuesFiles = valuesFiles
			result.Target.SetOverrides = len(setValues)
			result.Checks = append(result.Checks, findings.CheckResult{Name: "helm-render", Status: findings.CheckCompleted, VerificationMethod: findings.VerificationStatic, Required: true, Reason: fmt.Sprintf("rendered chart %s (%s) with %d resources", renderRes.ChartName, renderRes.ChartVersion, len(renderedInv.Resources))})
			result.Checks = append(result.Checks, renderCoverageChecks(renderedInv)...)
			for _, w := range warnings {
				fmt.Fprintf(cmd.ErrOrStderr(), "warning: %s\n", w)
			}

			// Static analyzers on rendered chart
			staticInput := analyzer.Input{ChartPath: renderRes.ChartPath, Namespace: renderRes.Namespace, ReleaseName: release, Inventory: renderedInv, RenderedInventory: renderedInv}
			fs, cs := runStaticAnalyzers(cmd.Context(), staticInput)
			result.Findings = append(result.Findings, fs...)
			result.Checks = append(result.Checks, cs...)

			// Resolve installed release manifest
			rr := kubernetes.NewReleaseResolver()
			rel, err := rr.Resolve(cmd.Context(), release, result.Target.Namespace, kubeContext, kubeconfig)
			var releaseInv *manifest.Inventory
			if err != nil {
				result.Checks = append(result.Checks, findings.CheckResult{Name: "helm-release", Status: findings.CheckFailed, VerificationMethod: findings.VerificationKubernetesAPI, Required: true, Reason: "failed to resolve installed release", Error: err.Error()})
			} else {
				result.Checks = append(result.Checks, findings.CheckResult{Name: "helm-release", Status: findings.CheckCompleted, VerificationMethod: findings.VerificationKubernetesAPI, Required: true, Reason: fmt.Sprintf("resolved release %s in %s", rel.Name, rel.Namespace)})
				inv, _, invErr := kubernetes.ManifestToInventory(renderRes.ChartPath, rel.Namespace, rel.Manifest)
				if invErr != nil {
					result.Checks = append(result.Checks, findings.CheckResult{Name: "release-manifest", Status: findings.CheckFailed, VerificationMethod: findings.VerificationStatic, Required: true, Reason: "failed to parse release manifest", Error: invErr.Error()})
				} else {
					releaseInv = inv
					result.Checks = append(result.Checks, findings.CheckResult{Name: "release-manifest", Status: findings.CheckCompleted, VerificationMethod: findings.VerificationStatic, Required: true, Reason: fmt.Sprintf("parsed %d resources from release manifest", len(inv.Resources))})
					// Chart vs release manifest drift
					fs, cs, derr := analyzer.NewDriftAnalyzer().Analyze(cmd.Context(), analyzer.Input{Namespace: result.Target.Namespace, RenderedInventory: renderedInv, LiveInventory: releaseInv, LiveChecks: manifestAsCompletedChecks(releaseInv)})
					for i := range cs {
						cs[i].Name = "chart-release-" + cs[i].Name
						cs[i].VerificationMethod = findings.VerificationStatic
						// Chart-vs-release comparison is static manifest comparison. Coverage/collection
						// semantics from drift analyzer do not represent missing live API access here.
						if strings.HasPrefix(cs[i].Name, "chart-release-kubernetes-api-") {
							cs[i].Name = strings.Replace(cs[i].Name, "chart-release-kubernetes-api-", "chart-release-manifest-", 1)
						}
						if strings.HasPrefix(cs[i].Name, "chart-release-drift-kind-") || cs[i].Name == "chart-release-drift-analysis" {
							cs[i].Required = false
						}
					}
					for i := range fs {
						fs[i].EvidenceSource.Type = "manifest-compare"
						fs[i].VerificationMethod = findings.VerificationStatic
						if fs[i].VerificationStatus == findings.StatusConfirmed {
							fs[i].Description = "Observed difference between rendered chart and installed Helm release manifest. " + fs[i].Description
						}
					}
					if derr != nil {
						result.Checks = append(result.Checks, findings.CheckResult{Name: "chart-release-drift", Status: findings.CheckFailed, VerificationMethod: findings.VerificationStatic, Required: true, Reason: "chart-release comparison failed", Error: derr.Error()})
					} else {
						result.Findings = append(result.Findings, fs...)
						result.Checks = append(result.Checks, cs...)
					}
				}
			}

			// Live cluster comparison against rendered chart/release intent
			var liveAllResources []manifest.Resource
			var liveChecks []findings.CheckResult
			var collectedLiveInventory *manifest.Inventory
			client, _, kerr := kubernetes.NewClient(kubernetes.ClientConfig{KubeContext: kubeContext, Kubeconfig: kubeconfig})
			if kerr != nil {
				result.Checks = append(result.Checks, findings.CheckResult{Name: "kubernetes-client", Status: findings.CheckSkipped, VerificationMethod: findings.VerificationKubernetesAPI, Required: true, Reason: "kubernetes client unavailable; live checks not verified (provide a valid --kubeconfig or --context)", Error: kerr.Error()})
			} else {
				col := kubernetes.NewCollector(client)
				allLive, cerr := col.CollectAll(cmd.Context(), result.Target.Namespace)
				if cerr != nil {
					result.Checks = append(result.Checks, findings.CheckResult{Name: "kubernetes-collect", Status: findings.CheckFailed, VerificationMethod: findings.VerificationKubernetesAPI, Required: true, Reason: "live collection failed", Error: cerr.Error()})
				} else {
					for i := range allLive.Checks {
						if allLive.Checks[i].Name == "kubernetes-api-namespaces" {
							continue
						}
						allLive.Checks[i].Required = true
					}
					result.Checks = append(result.Checks, allLive.Checks...)
					releaseLive, _, _ := kubernetes.ClassifyReleaseOwnership(allLive.AllResources, release)
					liveAllResources = allLive.AllResources
					liveChecks = allLive.Checks
					collectedLiveInventory = &manifest.Inventory{Namespace: result.Target.Namespace, Resources: releaseLive}
					baseInv := renderedInv
					if releaseInv != nil {
						baseInv = releaseInv // prefer release manifest as live-comparison baseline when available
					}
					liveInput := analyzer.Input{Namespace: result.Target.Namespace, ReleaseName: release, RenderedInventory: baseInv, LiveInventory: collectedLiveInventory, LiveAllResources: liveAllResources, LiveChecks: liveChecks}
					for _, a := range []analyzer.Analyzer{analyzer.NewDriftAnalyzer(), analyzer.NewLiveSelectorAnalyzer(), analyzer.NewLiveNetworkPolicyAnalyzer()} {
						fs, cs, aerr := a.Analyze(cmd.Context(), liveInput)
						for i := range cs {
							applyAnalyzerCheckPolicy(&cs[i])
							cs[i].Name = "release-live-" + cs[i].Name
						}
						if aerr != nil {
							result.Checks = append(result.Checks, findings.CheckResult{Name: "release-live-" + a.Name(), Status: findings.CheckFailed, VerificationMethod: findings.VerificationKubernetesAPI, Required: true, Reason: "analyzer error", Error: aerr.Error()})
							continue
						}
						result.Findings = append(result.Findings, fs...)
						result.Checks = append(result.Checks, cs...)
					}
				}
			}

			// Runtime listening-socket correlation against the rendered/release intent.
			runtimeEvidence, runtimeReason, runtimeChecks := collectRuntimeEvidence(cmd, runtimeEvidenceRequest{Namespace: result.Target.Namespace})
			result.Checks = append(result.Checks, runtimeChecks...)
			runtimeBaseline := renderedInv
			if releaseInv != nil {
				runtimeBaseline = releaseInv
			}
			runtimeInput := analyzer.Input{
				Namespace: result.Target.Namespace, ReleaseName: release,
				Inventory: renderedInv, RenderedInventory: runtimeBaseline,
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
	cmd.Flags().StringVar(&release, "release", "", "Installed Helm release name (required)")
	cmd.Flags().StringVarP(&namespace, "namespace", "n", "default", "Kubernetes namespace")
	cmd.Flags().StringVar(&kubeContext, "context", "", "Kubeconfig context")
	cmd.Flags().StringVar(&kubeconfig, "kubeconfig", "", "Path to kubeconfig file")
	cmd.Flags().StringArrayP("values", "f", nil, "Specify values files for chart rendering")
	cmd.Flags().StringArray("set", nil, "Set values for chart rendering")
	cmd.Flags().String("kube-version", "", "Kubernetes version used for chart rendering and kubeVersion checks, like helm template --kube-version (default: "+helm.DefaultKubeVersion()+")")
	addRuntimeFlags(cmd)
	return cmd
}

func manifestAsCompletedChecks(inv *manifest.Inventory) []findings.CheckResult {
	if inv == nil {
		return nil
	}
	kinds := map[string]bool{}
	for _, r := range inv.Resources {
		kinds[r.Kind] = true
	}
	var checks []findings.CheckResult
	for k := range kinds {
		name := collectionCheckNameForKindPublic(k)
		if name != "" {
			checks = append(checks, findings.CheckResult{Name: name, Status: findings.CheckCompleted, VerificationMethod: findings.VerificationStatic})
		}
	}
	return checks
}

func collectionCheckNameForKindPublic(kind string) string {
	switch strings.ToLower(kind) {
	case "namespace", "namespaces":
		return "kubernetes-api-namespaces"
	case "pod", "pods":
		return "kubernetes-api-pods"
	case "service", "services":
		return "kubernetes-api-services"
	case "endpointslice", "endpointslices":
		return "kubernetes-api-endpointslices"
	case "deployment", "deployments":
		return "kubernetes-api-deployments"
	case "statefulset", "statefulsets":
		return "kubernetes-api-statefulsets"
	case "daemonset", "daemonsets":
		return "kubernetes-api-daemonsets"
	case "replicaset", "replicasets":
		return "kubernetes-api-replicasets"
	case "horizontalpodautoscaler", "horizontalpodautoscalers":
		return "kubernetes-api-horizontalpodautoscalers"
	case "job", "jobs":
		return "kubernetes-api-jobs"
	case "cronjob", "cronjobs":
		return "kubernetes-api-cronjobs"
	case "networkpolicy", "networkpolicies":
		return "kubernetes-api-networkpolicies"
	case "serviceaccount", "serviceaccounts":
		return "kubernetes-api-serviceaccounts"
	case "role", "roles":
		return "kubernetes-api-roles"
	case "rolebinding", "rolebindings":
		return "kubernetes-api-rolebindings"
	default:
		return ""
	}
}
