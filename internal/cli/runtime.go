package cli

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/helmtrace/helmtrace/internal/collector/kubernetes"
	"github.com/helmtrace/helmtrace/internal/collector/runtime"
	"github.com/helmtrace/helmtrace/internal/findings"
	"github.com/spf13/cobra"
)

const (
	runtimeEvidenceFlag = "runtime-evidence"
	runtimeNativeFlag   = "runtime-native"
	runtimeSamplesFlag  = "runtime-samples"
	runtimeIntervalFlag = "runtime-interval"
)

// addRuntimeFlags registers the file-based evidence source and the opt-in
// native collector. --runtime-evidence remains the file-based source;
// --runtime-native performs read-only collection through pods/exec.
func addRuntimeFlags(cmd *cobra.Command) {
	cmd.Flags().String(runtimeEvidenceFlag, "", "Path to an exported runtime socket evidence file (JSON/YAML) from Tetragon, Falco, or an equivalent node-level source")
	cmd.Flags().Bool(runtimeNativeFlag, false, "Collect runtime listening-socket evidence natively using read-only pods/exec into existing Pods (opt-in; requires pods/exec permission; does not create or delete Kubernetes resources)")
	cmd.Flags().Int(runtimeSamplesFlag, 2, "Number of time-separated native runtime sampling rounds (1-10); ignored for imported evidence")
	cmd.Flags().Duration(runtimeIntervalFlag, 5*time.Second, "Delay between consecutive native runtime sampling rounds (1s-5m); ignored for imported evidence")
}

// runtimeEvidenceRequest describes the target for exported evidence correlation.
type runtimeEvidenceRequest struct {
	Namespace string
	PodUIDs   []string
}

// collectRuntimeEvidence resolves runtime evidence from one supported source:
// an exported evidence file or the opt-in native collector. Missing evidence is
// always reported as skipped with an actionable reason; it is never treated as
// proof that no listener exists.
func collectRuntimeEvidence(cmd *cobra.Command, req runtimeEvidenceRequest) (*runtime.Evidence, string, []findings.CheckResult) {
	path, _ := cmd.Flags().GetString(runtimeEvidenceFlag)
	path = strings.TrimSpace(path)
	native, _ := cmd.Flags().GetBool(runtimeNativeFlag)

	if path != "" {
		evidence, reason, checks := collectRuntimeEvidenceFile(cmd, path, req.Namespace)
		if native {
			checks = append(checks, findings.CheckResult{
				Name: "runtime-native", Status: findings.CheckSkipped, VerificationMethod: findings.VerificationRuntime,
				Reason: "native runtime collection was not run because --runtime-evidence was provided; exported evidence takes precedence",
			})
		}
		return evidence, reason, checks
	}

	if native {
		ns := strings.TrimSpace(req.Namespace)
		if ns == "" {
			ns = "default"
		}
		samples, err := cmd.Flags().GetInt(runtimeSamplesFlag)
		if err != nil {
			reason := fmt.Sprintf("native runtime collection could not start: %s", sanitizeRuntimeError(err))
			return nil, reason, []findings.CheckResult{{
				Name: "runtime-native", Status: findings.CheckFailed, VerificationMethod: findings.VerificationRuntime,
				Required: false, Reason: reason, Error: sanitizeRuntimeError(err),
			}}
		}
		interval, err := cmd.Flags().GetDuration(runtimeIntervalFlag)
		if err != nil {
			reason := fmt.Sprintf("native runtime collection could not start: %s", sanitizeRuntimeError(err))
			return nil, reason, []findings.CheckResult{{
				Name: "runtime-native", Status: findings.CheckFailed, VerificationMethod: findings.VerificationRuntime,
				Required: false, Reason: reason, Error: sanitizeRuntimeError(err),
			}}
		}
		if samples < 1 || samples > 10 {
			reason := "native runtime collection could not start: --runtime-samples must be between 1 and 10"
			return nil, reason, []findings.CheckResult{{
				Name: "runtime-native", Status: findings.CheckFailed, VerificationMethod: findings.VerificationRuntime,
				Required: false, Reason: reason, Error: reason,
			}}
		}
		if interval < time.Second || interval > 5*time.Minute {
			reason := "native runtime collection could not start: --runtime-interval must be between 1s and 5m"
			return nil, reason, []findings.CheckResult{{
				Name: "runtime-native", Status: findings.CheckFailed, VerificationMethod: findings.VerificationRuntime,
				Required: false, Reason: reason, Error: reason,
			}}
		}
		client, restCfg, err := kubernetes.NewClient(kubernetes.ClientConfig{
			KubeContext: func() string { v, _ := cmd.Flags().GetString("context"); return v }(),
			Kubeconfig:  func() string { v, _ := cmd.Flags().GetString("kubeconfig"); return v }(),
		})
		if err != nil {
			reason := fmt.Sprintf("native runtime collection could not start: %s", sanitizeRuntimeError(err))
			return nil, reason, []findings.CheckResult{{
				Name: "runtime-native", Status: findings.CheckFailed, VerificationMethod: findings.VerificationRuntime,
				Required: false, Reason: reason, Error: sanitizeRuntimeError(err),
			}}
		}
		collector := runtime.NewNativeCollector(client, restCfg, ns)
		collector.Samples = samples
		collector.Interval = interval
		baseCtx := cmd.Context()
		if baseCtx == nil {
			baseCtx = context.Background()
		}
		timeout := 60*time.Second + time.Duration(samples-1)*interval
		ctx, cancel := context.WithTimeout(baseCtx, timeout)
		defer cancel()
		ev, err := collector.CollectEvidence(ctx, runtime.Target{Namespace: ns, PodUIDs: req.PodUIDs})
		if err != nil {
			reason := fmt.Sprintf("native runtime collection failed: %s", sanitizeRuntimeError(err))
			return nil, reason, []findings.CheckResult{{
				Name: "runtime-native", Status: findings.CheckFailed, VerificationMethod: findings.VerificationRuntime,
				Required: false, Reason: reason, Error: sanitizeRuntimeError(err),
			}}
		}
		pods := 0
		containers := 0
		completeContainers := 0
		partialContainers := 0
		failedContainers := 0
		listeners := ev.ListenerCount()
		clients := ev.ClientCount()
		for _, sample := range ev.Samples {
			seenPods := map[string]bool{}
			for _, coverage := range sample.Coverage {
				containers++
				if coverage.EffectiveStatus() == runtime.CoverageInspected {
					completeContainers++
				} else if coverage.EffectiveStatus() == runtime.CoveragePartial {
					partialContainers++
				} else if coverage.EffectiveStatus() == runtime.CoverageFailed {
					failedContainers++
				}
				if !seenPods[coverage.Namespace+"/"+coverage.PodName] {
					seenPods[coverage.Namespace+"/"+coverage.PodName] = true
					pods++
				}
			}
		}
		// pods is counted per sample; report unique-ish total container coverage.
		first, last := ev.Samples[0].ObservedAt, ev.Samples[len(ev.Samples)-1].ObservedAt
		for _, s := range ev.Samples {
			if s.ObservedAt.Before(first) {
				first = s.ObservedAt
			}
			if s.ObservedAt.After(last) {
				last = s.ObservedAt
			}
		}
		reason := fmt.Sprintf("collected %d runtime sample(s) natively from %s (source=%s method=%s interval=%s firstSample=%s lastSample=%s pods=%d containers=%d completeContainers=%d partialContainers=%d failedContainers=%d listenerObservations=%d clientObservations=%d); collection uses read-only pods/exec and creates no Kubernetes resources",
			len(ev.Samples), ns, ev.Source, ev.CollectionMethod, interval, first.UTC().Format(time.RFC3339), last.UTC().Format(time.RFC3339), pods, containers, completeContainers, partialContainers, failedContainers, listeners, clients)
		checks := []findings.CheckResult{
			{Name: "runtime-native", Status: findings.CheckCompleted, VerificationMethod: findings.VerificationRuntime, Reason: reason},
			{Name: "runtime-native-cleanup", Status: findings.CheckCompleted, VerificationMethod: findings.VerificationRuntime, Reason: "no temporary Kubernetes resources were created by native collection; nothing to clean up"},
		}
		return ev, "", checks
	}

	reason := "no runtime evidence source configured; listening-socket checks need an exported socket snapshot passed with --runtime-evidence <file> or --runtime-native (opt-in native collection via pods/exec)"
	return nil, reason, []findings.CheckResult{{
		Name: "runtime-evidence", Status: findings.CheckSkipped, VerificationMethod: findings.VerificationRuntime, Reason: reason,
	}}
}

// collectRuntimeEvidenceFile keeps the original exported-evidence behavior
// unchanged, including warnings and unknown-timestamp handling.
func collectRuntimeEvidenceFile(cmd *cobra.Command, path, namespace string) (*runtime.Evidence, string, []findings.CheckResult) {
	collector := runtime.NewFileCollector(path)
	ok, reason, err := collector.Available(cmd.Context())
	if !ok {
		check := findings.CheckResult{Name: "runtime-evidence", Status: findings.CheckSkipped, VerificationMethod: findings.VerificationRuntime, Reason: reason}
		if err != nil {
			check.Error = sanitizeRuntimeError(err)
		}
		return nil, reason, []findings.CheckResult{check}
	}

	evidence, warnings, err := runtime.LoadEvidenceFile(path)
	if err != nil {
		reason := fmt.Sprintf("runtime evidence file %s could not be used: %s", path, sanitizeRuntimeError(err))
		return nil, reason, []findings.CheckResult{{Name: "runtime-evidence", Status: findings.CheckSkipped, VerificationMethod: findings.VerificationRuntime, Reason: reason}}
	}
	for _, warning := range warnings {
		fmt.Fprintf(cmd.ErrOrStderr(), "warning: runtime evidence: %s\n", warning)
	}

	note := ""
	if namespace != "" {
		note = fmt.Sprintf("; observations are correlated only with live Pods in namespace %s", namespace)
	}
	return evidence, "", []findings.CheckResult{{
		Name: "runtime-evidence", Status: findings.CheckCompleted, VerificationMethod: findings.VerificationRuntime,
		Reason: fmt.Sprintf("loaded %d runtime sample(s) from %s (source=%s method=%s listenerObservations=%d clientObservations=%d)%s",
			len(evidence.Samples), path, evidence.Source, evidence.CollectionMethod, evidence.ListenerCount(), evidence.ClientCount(), note),
	}}
}

// sanitizeRuntimeError keeps collector errors useful without dumping file
// contents. File-system, API, and parse errors are safe to surface; the
// evidence document itself is never echoed.
func sanitizeRuntimeError(err error) string {
	if err == nil {
		return ""
	}
	msg := err.Error()
	if len(msg) > 300 {
		msg = msg[:300] + "..."
	}
	msg = strings.ReplaceAll(msg, "\n", " ")
	return msg
}
