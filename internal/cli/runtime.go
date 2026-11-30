package cli

import (
	"fmt"
	"strings"

	"github.com/helmtrace/helmtrace/internal/collector/runtime"
	"github.com/helmtrace/helmtrace/internal/findings"
	"github.com/spf13/cobra"
)

const runtimeEvidenceFlag = "runtime-evidence"

func addRuntimeEvidenceFlag(cmd *cobra.Command) {
	cmd.Flags().String(runtimeEvidenceFlag, "", "Path to an exported runtime socket evidence file (JSON/YAML) from Tetragon, Falco, or an equivalent node-level source; enables runtime listening-port correlation")
}

// collectRuntimeEvidence loads exported runtime evidence through the read-only
// runtime collector interface.
//
// HelmTrace never installs agents, deploys privileged DaemonSets, mutates the
// cluster, or reads sockets through pods/exec. When no evidence source is
// configured or the file cannot be used, this returns nil evidence and an
// actionable reason so the runtime checks are reported as skipped instead of
// silently passing.
func collectRuntimeEvidence(cmd *cobra.Command, namespace string) (*runtime.Evidence, string, []findings.CheckResult) {
	path, _ := cmd.Flags().GetString(runtimeEvidenceFlag)
	path = strings.TrimSpace(path)
	if path == "" {
		reason := "no runtime evidence source configured; listening-socket checks need an exported socket snapshot from a node-level runtime source (Tetragon, Falco, or equivalent) passed with --runtime-evidence <file>"
		return nil, reason, []findings.CheckResult{{
			Name: "runtime-evidence", Status: findings.CheckSkipped, VerificationMethod: findings.VerificationRuntime, Reason: reason,
		}}
	}

	collector := runtime.NewFileCollector(path)
	ok, reason, err := collector.Available(cmd.Context())
	if !ok {
		check := findings.CheckResult{Name: "runtime-evidence", Status: findings.CheckSkipped, VerificationMethod: findings.VerificationRuntime, Reason: reason}
		if err != nil {
			check.Error = sanitizeRuntimeError(err)
		}
		return nil, reason, []findings.CheckResult{check}
	}

	ev, warnings, err := runtime.LoadEvidenceFile(path)
	if err != nil {
		reason := fmt.Sprintf("runtime evidence file %s could not be used: %s", path, sanitizeRuntimeError(err))
		return nil, reason, []findings.CheckResult{{Name: "runtime-evidence", Status: findings.CheckSkipped, VerificationMethod: findings.VerificationRuntime, Reason: reason}}
	}
	for _, w := range warnings {
		fmt.Fprintf(cmd.ErrOrStderr(), "warning: runtime evidence: %s\n", w)
	}

	note := ""
	if namespace != "" {
		note = fmt.Sprintf("; observations are correlated only with live Pods in namespace %s", namespace)
	}
	return ev, "", []findings.CheckResult{{
		Name: "runtime-evidence", Status: findings.CheckCompleted, VerificationMethod: findings.VerificationRuntime,
		Reason: fmt.Sprintf("loaded %d runtime sample(s) from %s (source=%s method=%s listenerObservations=%d clientObservations=%d)%s",
			len(ev.Samples), path, ev.Source, ev.CollectionMethod, ev.ListenerCount(), ev.ClientCount(), note),
	}}
}

// sanitizeRuntimeError keeps collector errors useful without dumping file
// contents. File-system and parse errors are safe to surface; the evidence
// document itself is never echoed.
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
