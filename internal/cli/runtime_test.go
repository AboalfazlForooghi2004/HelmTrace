package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/helmtrace/helmtrace/internal/findings"
	"github.com/spf13/cobra"
)

const cliRuntimeEvidenceYAML = `source: tetragon-export
collectionMethod: tetragon-json-export
samples:
  - id: sample-1
    observedAt: 2026-11-30T10:00:00Z
    observations:
      - namespace: ns
        podName: web-1
        container: web
        protocol: TCP
        port: 8080
        state: LISTEN
        process: nginx
      - namespace: ns
        podName: web-1
        container: web
        protocol: TCP
        port: 54321
        state: ESTABLISHED
`

func runtimeEvidenceCommand(t *testing.T, path string) *cobra.Command {
	t.Helper()
	cmd := &cobra.Command{Use: "test"}
	cmd.Flags().String("context", "", "context")
	cmd.Flags().String("kubeconfig", "", "kubeconfig")
	addRuntimeFlags(cmd)
	if path != "" {
		if err := cmd.Flags().Set(runtimeEvidenceFlag, path); err != nil {
			t.Fatal(err)
		}
	}
	return cmd
}

func TestCollectRuntimeEvidenceUnavailableWithoutSource(t *testing.T) {
	ev, reason, checks := collectRuntimeEvidence(runtimeEvidenceCommand(t, ""), runtimeEvidenceRequest{Namespace: "ns"})
	if ev != nil {
		t.Fatalf("no source must not produce evidence: %+v", ev)
	}
	if !strings.Contains(reason, "--runtime-evidence") || !strings.Contains(reason, "--runtime-native") {
		t.Fatalf("reason must name the supported source and the disabled one: %s", reason)
	}
	if !strings.Contains(reason, "pods/exec") && !strings.Contains(reason, "runtime-evidence") {
		t.Fatalf("reason must name supported sources: %s", reason)
	}
	if len(checks) != 1 || checks[0].Status != findings.CheckSkipped || checks[0].VerificationMethod != findings.VerificationRuntime {
		t.Fatalf("unexpected checks: %+v", checks)
	}
}

func TestCollectRuntimeEvidenceLoadsExportedFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "evidence.yaml")
	if err := os.WriteFile(path, []byte(cliRuntimeEvidenceYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	ev, reason, checks := collectRuntimeEvidence(runtimeEvidenceCommand(t, path), runtimeEvidenceRequest{Namespace: "ns"})
	if ev == nil {
		t.Fatalf("expected evidence, reason=%q checks=%+v", reason, checks)
	}
	if ev.ListenerCount() != 1 || ev.ClientCount() != 1 {
		t.Fatalf("listener=%d client=%d", ev.ListenerCount(), ev.ClientCount())
	}
	if len(checks) != 1 || checks[0].Status != findings.CheckCompleted {
		t.Fatalf("unexpected checks: %+v", checks)
	}
	if !strings.Contains(checks[0].Reason, "listenerObservations=1") || !strings.Contains(checks[0].Reason, "clientObservations=1") {
		t.Fatalf("check reason should report observation counts: %s", checks[0].Reason)
	}
}

func TestCollectRuntimeEvidenceMissingFileIsSkipped(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing.yaml")
	ev, reason, checks := collectRuntimeEvidence(runtimeEvidenceCommand(t, path), runtimeEvidenceRequest{Namespace: "ns"})
	if ev != nil {
		t.Fatalf("missing file must not produce evidence: %+v", ev)
	}
	if reason == "" {
		t.Fatal("expected an actionable reason")
	}
	if len(checks) != 1 || checks[0].Status != findings.CheckSkipped {
		t.Fatalf("unexpected checks: %+v", checks)
	}
	if checks[0].Error == "" {
		t.Fatalf("missing file should retain a sanitized error: %+v", checks[0])
	}
}

// The native helper-Pod path must be rejected before any Kubernetes call, so it
// can neither create resources nor claim collection.
func TestCollectRuntimeEvidenceNativeRequiresKubeconfig(t *testing.T) {
	cmd := runtimeEvidenceCommand(t, "")
	if err := cmd.Flags().Set("kubeconfig", "/definitely/missing/kubeconfig"); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Flags().Set(runtimeNativeFlag, "true"); err != nil {
		t.Fatal(err)
	}
	ev, reason, checks := collectRuntimeEvidence(cmd, runtimeEvidenceRequest{Namespace: "ns"})
	if ev != nil {
		t.Fatalf("native collection must not return evidence without a cluster: %+v", ev)
	}
	if reason == "" {
		t.Fatal("expected an actionable reason")
	}
	if len(checks) != 1 || checks[0].Name != "runtime-native" || checks[0].Status != findings.CheckFailed {
		t.Fatalf("unexpected checks: %+v", checks)
	}
}

// The rejection does not depend on cluster availability or a helper image.
func TestCollectRuntimeEvidenceNativeRejectedWithoutClientOrImage(t *testing.T) {
	cmd := runtimeEvidenceCommand(t, "")
	if err := cmd.Flags().Set("kubeconfig", "/definitely/missing/kubeconfig"); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Flags().Set(runtimeNativeFlag, "true"); err != nil {
		t.Fatal(err)
	}
	ev, reason, checks := collectRuntimeEvidence(cmd, runtimeEvidenceRequest{Namespace: "ns"})
	if ev != nil {
		t.Fatalf("expected failure, ev=%+v reason=%q", ev, reason)
	}
	if len(checks) != 1 || checks[0].Name != "runtime-native" || checks[0].Status != findings.CheckFailed {
		t.Fatalf("unexpected checks: %+v", checks)
	}
}

func TestCollectRuntimeEvidenceFileTakesPrecedenceOverNative(t *testing.T) {
	path := filepath.Join(t.TempDir(), "evidence.yaml")
	if err := os.WriteFile(path, []byte(cliRuntimeEvidenceYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	cmd := runtimeEvidenceCommand(t, path)
	if err := cmd.Flags().Set(runtimeNativeFlag, "true"); err != nil {
		t.Fatal(err)
	}
	ev, _, checks := collectRuntimeEvidence(cmd, runtimeEvidenceRequest{Namespace: "ns"})
	if ev == nil {
		t.Fatal("file evidence should still load")
	}
	var nativeSkipped bool
	for _, check := range checks {
		if check.Name == "runtime-native" && check.Status == findings.CheckSkipped {
			nativeSkipped = true
		}
	}
	if !nativeSkipped {
		t.Fatalf("native collection should be skipped when a file is supplied: %+v", checks)
	}
}

func TestRuntimeFlagsRegisteredOnAllModes(t *testing.T) {
	for name, cmd := range map[string]*cobra.Command{
		"scan":    newScanCommand(Options{}),
		"analyze": newAnalyzeCommand(Options{}),
		"compare": newCompareCommand(Options{}),
	} {
		for _, flag := range []string{runtimeEvidenceFlag, runtimeNativeFlag} {
			if cmd.Flags().Lookup(flag) == nil {
				t.Fatalf("%s command is missing --%s", name, flag)
			}
		}
	}
}

// Help text must not recommend native collection as a read-only method.
func TestRuntimeNativeFlagHelpDescribesOptInCollection(t *testing.T) {
	cmd := runtimeEvidenceCommand(t, "")
	native := cmd.Flags().Lookup(runtimeNativeFlag)
	if native == nil {
		t.Fatal("missing --runtime-native flag")
	}
	if !strings.Contains(strings.ToLower(native.Usage), "opt-in") {
		t.Fatalf("--runtime-native help must describe opt-in collection: %s", native.Usage)
	}
	for _, retired := range []string{"runtime-helper-image", "runtime-helper-namespace", "runtime-helper-timeout"} {
		if cmd.Flags().Lookup(retired) != nil {
			t.Fatalf("retired helper-Pod flag --%s must not be registered", retired)
		}
	}
}
