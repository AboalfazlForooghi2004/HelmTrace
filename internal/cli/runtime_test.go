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
	addRuntimeEvidenceFlag(cmd)
	if path != "" {
		if err := cmd.Flags().Set(runtimeEvidenceFlag, path); err != nil {
			t.Fatal(err)
		}
	}
	return cmd
}

func TestCollectRuntimeEvidenceUnavailableWithoutSource(t *testing.T) {
	ev, reason, checks := collectRuntimeEvidence(runtimeEvidenceCommand(t, ""), "ns")
	if ev != nil {
		t.Fatalf("no source must not produce evidence: %+v", ev)
	}
	if !strings.Contains(reason, "--runtime-evidence") {
		t.Fatalf("reason must name the requirement: %s", reason)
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
	ev, reason, checks := collectRuntimeEvidence(runtimeEvidenceCommand(t, path), "ns")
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
	ev, reason, checks := collectRuntimeEvidence(runtimeEvidenceCommand(t, path), "ns")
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

func TestRuntimeEvidenceFlagRegisteredOnAllModes(t *testing.T) {
	for name, cmd := range map[string]*cobra.Command{
		"scan":    newScanCommand(Options{}),
		"analyze": newAnalyzeCommand(Options{}),
		"compare": newCompareCommand(Options{}),
	} {
		if cmd.Flags().Lookup(runtimeEvidenceFlag) == nil {
			t.Fatalf("%s command is missing --%s", name, runtimeEvidenceFlag)
		}
	}
}
