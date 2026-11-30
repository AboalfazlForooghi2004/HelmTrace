package runtime

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

const listenerEvidenceYAML = `source: tetragon-export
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
        localAddress: 0.0.0.0
        state: LISTEN
        process: nginx
        pid: 42
      - namespace: ns
        podName: web-1
        container: web
        protocol: TCP
        port: 54321
        state: ESTABLISHED
      - namespace: other
        podName: db-1
        container: db
        protocol: TCP
        port: 5432
        kind: listener
`

func TestParseEvidenceClassifiesListenersAndClients(t *testing.T) {
	ev, warnings, err := ParseEvidence([]byte(listenerEvidenceYAML), "testdata/runtime.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if len(warnings) != 0 {
		t.Fatalf("unexpected warnings: %v", warnings)
	}
	if len(ev.Samples) != 1 {
		t.Fatalf("samples=%d", len(ev.Samples))
	}
	if ev.ListenerCount() != 2 || ev.ClientCount() != 1 {
		t.Fatalf("listener=%d client=%d", ev.ListenerCount(), ev.ClientCount())
	}
	var listenObs, clientObs Observation
	for _, o := range ev.Observations() {
		if o.Port == 8080 {
			listenObs = o
		}
		if o.Port == 54321 {
			clientObs = o
		}
	}
	if !listenObs.IsListener() || listenObs.SampleID != "sample-1" {
		t.Fatalf("listener observation not normalized: %+v", listenObs)
	}
	if listenObs.EvidenceSource.Type != "runtime" || listenObs.EvidenceSource.Reference != "testdata/runtime.yaml" {
		t.Fatalf("evidence source not populated: %+v", listenObs.EvidenceSource)
	}
	if clientObs.IsListener() {
		t.Fatalf("client socket must not be classified as a listener: %+v", clientObs)
	}
	if clientObs.State != "ESTABLISHED" {
		t.Fatalf("client state=%q", clientObs.State)
	}
	// Snapshot defaults.
	if ev.Source != "tetragon-export" || ev.CollectionMethod != "tetragon-json-export" {
		t.Fatalf("source fields=%q/%q", ev.Source, ev.CollectionMethod)
	}
}

func TestParseEvidenceSkipsAmbiguousSocketState(t *testing.T) {
	doc := `samples:
  - id: s1
    observedAt: 2026-11-30T10:00:00Z
    observations:
      - podName: web-1
        namespace: ns
        port: 9000
        protocol: TCP
        state: UNKNOWN
      - podName: ""
        namespace: ns
        port: 9001
        state: LISTEN
`
	ev, warnings, err := ParseEvidence([]byte(doc), "evidence.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if len(ev.Observations()) != 0 {
		t.Fatalf("ambiguous observations must be skipped: %+v", ev.Observations())
	}
	if len(warnings) < 2 {
		t.Fatalf("expected warnings for ambiguous and unnamed observations, got %v", warnings)
	}
}

func TestParseEvidenceRejectsEmptySamples(t *testing.T) {
	if _, _, err := ParseEvidence([]byte("source: test\n"), "empty.yaml"); err == nil {
		t.Fatal("expected error for evidence without samples")
	}
}

func TestFileCollectorUnavailable(t *testing.T) {
	ctx := context.Background()
	if ok, reason, _ := NewFileCollector("").Available(ctx); ok || reason == "" {
		t.Fatalf("empty path must be unavailable, got ok=%t reason=%q", ok, reason)
	}
	missing := filepath.Join(t.TempDir(), "missing.yaml")
	if ok, reason, err := NewFileCollector(missing).Available(ctx); ok || err == nil || reason == "" {
		t.Fatalf("missing file must be unavailable with an error, got ok=%t reason=%q err=%v", ok, reason, err)
	}
}

func TestFileCollectorCollectFiltersNamespace(t *testing.T) {
	path := filepath.Join(t.TempDir(), "evidence.yaml")
	if err := os.WriteFile(path, []byte(listenerEvidenceYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	col := NewFileCollector(path)
	ok, reason, err := col.Available(context.Background())
	if err != nil || !ok {
		t.Fatalf("available ok=%t reason=%q err=%v", ok, reason, err)
	}
	obs, err := col.Collect(context.Background(), Target{Namespace: "ns"})
	if err != nil {
		t.Fatal(err)
	}
	if len(obs) != 2 {
		t.Fatalf("expected only ns observations, got %+v", obs)
	}
	for _, o := range obs {
		if o.Namespace != "ns" {
			t.Fatalf("namespace filter leaked %q", o.Namespace)
		}
	}
}

func TestLoadEvidenceFileMissing(t *testing.T) {
	if _, _, err := LoadEvidenceFile(filepath.Join(t.TempDir(), "nope.yaml")); err == nil {
		t.Fatal("expected error for missing evidence file")
	}
}
