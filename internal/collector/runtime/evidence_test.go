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

func TestParseEvidenceNormalizesIPv4MappedAddresses(t *testing.T) {
	ev, _, err := ParseEvidence([]byte(`source: test
samples:
  - id: s1
    observations:
      - podName: app
        port: 8080
        kind: listener
        localAddress: "::ffff:127.0.0.1"
      - podName: app
        port: 8080
        kind: listener
        localAddress: "127.0.0.1"
`), "test")
	if err != nil {
		t.Fatal(err)
	}
	obs := ev.Observations()
	if len(obs) != 1 {
		t.Fatalf("IPv4-mapped duplicate must collapse, got %+v", obs)
	}
	if obs[0].LocalAddress != "127.0.0.1" {
		t.Fatalf("expected canonical IPv4 address, got %q", obs[0].LocalAddress)
	}
}

func TestParseEvidenceKeepsDuplicateSampleIDsDistinct(t *testing.T) {
	ev, warnings, err := ParseEvidence([]byte(`source: test
samples:
  - id: s1
    observations:
      - podName: app
        port: 8080
        kind: listener
  - id: s1
    observations:
      - podName: app
        port: 9090
        kind: listener
`), "test")
	if err != nil {
		t.Fatal(err)
	}
	if len(ev.Samples) != 2 || ev.Samples[0].ID == ev.Samples[1].ID {
		t.Fatalf("duplicate sample ids must be made distinct: %+v", ev.Samples)
	}
	if len(warnings) == 0 {
		t.Fatal("duplicate sample id should produce a warning")
	}
	for _, s := range ev.Samples {
		if len(s.Observations) != 1 {
			t.Fatalf("expected one observation per sample, got %+v", s)
		}
		if s.Observations[0].SampleID != s.ID {
			t.Fatalf("observation must use its sample's unique id: sample=%q observation=%+v", s.ID, s.Observations[0])
		}
	}
}

func TestClassifySocketExplicitClientWinsOverListenState(t *testing.T) {
	if kind, ok := classifySocket(SocketClient, "LISTEN"); !ok || kind != SocketClient {
		t.Fatalf("explicit client kind must win, got %q %v", kind, ok)
	}
	if kind, ok := classifySocket("", "LISTEN"); !ok || kind != SocketListener {
		t.Fatalf("state LISTEN with no kind must be a listener, got %q %v", kind, ok)
	}
	if _, ok := classifySocket("", "UNKNOWN"); ok {
		t.Fatal("ambiguous observation must be skipped")
	}
}

func TestEvidenceUniqueCountsAcrossRepeatedSamples(t *testing.T) {
	ev := &Evidence{Samples: []Sample{{ID: "sample-1"}, {ID: "sample-2"}}}
	for sampleIndex := 0; sampleIndex < 2; sampleIndex++ {
		for podIndex := 0; podIndex < 8; podIndex++ {
			ev.Samples[sampleIndex].Coverage = append(ev.Samples[sampleIndex].Coverage, Coverage{
				SampleID:  ev.Samples[sampleIndex].ID,
				PodUID:    "pod-uid-" + string(rune('a'+podIndex)),
				PodName:   "pod-" + string(rune('a'+podIndex)),
				Namespace: "ns",
				Container: "app",
				Inspected: true,
				Status:    CoverageInspected,
			})
		}
	}
	if got := ev.UniquePods(); got != 8 {
		t.Fatalf("uniquePods=%d, want 8", got)
	}
	if got := ev.UniqueContainers(); got != 8 {
		t.Fatalf("uniqueContainers=%d, want 8", got)
	}
	if got := ev.PodObservations(); got != 16 {
		t.Fatalf("podObservations=%d, want 16", got)
	}
	if got := ev.ContainerObservations(); got != 16 {
		t.Fatalf("containerObservations=%d, want 16", got)
	}
}
