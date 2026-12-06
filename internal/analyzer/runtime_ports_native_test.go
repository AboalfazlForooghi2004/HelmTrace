package analyzer

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/helmtrace/helmtrace/internal/collector/runtime"
	"github.com/helmtrace/helmtrace/internal/findings"
)

func TestRuntimePortAnalyzer_CoverageAllowsMissingListenerClaim(t *testing.T) {
	at := time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC)
	pod := runtimePodResource("web-1", "ns", map[string]string{"app": "web"}, false, runtimeContainer("web", "TCP", 8080))
	input := runtimeTestInput(pod)
	input.RuntimeEvidence = runtimeTestEvidence(runtime.Sample{
		ID: "native-1", ObservedAt: at,
		Coverage: []runtime.Coverage{{
			SampleID: "native-1", ObservedAt: at, Namespace: "ns", PodName: "web-1", Container: "web",
			Scope: runtime.CoverageScopeContainer, Status: runtime.CoverageInspected, Inspected: true,
		}},
	})

	fs, checks, err := NewRuntimePortAnalyzer().Analyze(context.Background(), input)
	if err != nil {
		t.Fatal(err)
	}
	f := findRule(fs, "HT-PORT-005")
	if f == nil {
		t.Fatalf("a fully inspected container with no listener must produce HT-PORT-005, got %+v", fs)
	}
	if f.Resource.Container != "web" {
		t.Fatalf("unexpected resource: %+v", f.Resource)
	}
	assertCheckStatus(t, checks, "runtime-port-missing-listeners", findings.CheckCompleted)
}

func TestRuntimePortAnalyzer_FailedCoverageDoesNotClaimAbsence(t *testing.T) {
	at := time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC)
	pod := runtimePodResource("web-1", "ns", map[string]string{"app": "web"}, false, runtimeContainer("web", "TCP", 8080))
	input := runtimeTestInput(pod)
	input.RuntimeEvidence = runtimeTestEvidence(runtime.Sample{
		ID: "native-1", ObservedAt: at,
		Coverage: []runtime.Coverage{{
			SampleID: "native-1", ObservedAt: at, Namespace: "ns", PodName: "web-1", Container: "web",
			Scope: runtime.CoverageScopeContainer, Status: runtime.CoveragePartial, Inspected: false,
			Reason: "partial inspection", Error: "permission denied reading /proc/1/fd",
		}},
	})

	fs, checks, err := NewRuntimePortAnalyzer().Analyze(context.Background(), input)
	if err != nil {
		t.Fatal(err)
	}
	if hasRule(fs, "HT-PORT-005") {
		t.Fatalf("partial coverage must not claim listener absence: %+v", fs)
	}
	var reason string
	for _, check := range checks {
		if check.Name == "runtime-port-missing-listeners" {
			reason = check.Reason
		}
	}
	if !strings.Contains(reason, "not evaluated") || !strings.Contains(reason, "partial") {
		t.Fatalf("check reason must explain the coverage gap: %q", reason)
	}
}

func TestRuntimePortAnalyzer_UDPBoundSocketIsUndeclaredListener(t *testing.T) {
	at := time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC)
	pod := runtimePodResource("dns-1", "ns", map[string]string{"app": "dns"}, false, runtimeContainer("dns", "TCP", 8080))
	input := runtimeTestInput(pod)
	input.RuntimeEvidence = runtimeTestEvidence(runtimeTestSample("native-1", at, runtime.Observation{
		Namespace: "ns", PodName: "dns-1", Container: "dns", Protocol: "UDP", Port: 5353,
		LocalAddress: "::", SocketKind: runtime.SocketListener, State: "UNCONNECTED", SocketInode: "9",
	}))

	fs, _, err := NewRuntimePortAnalyzer().Analyze(context.Background(), input)
	if err != nil {
		t.Fatal(err)
	}
	f := findRule(fs, "HT-PORT-004")
	if f == nil {
		t.Fatalf("bound UDP socket must be reported as an undeclared listener: %+v", fs)
	}
	if !strings.Contains(f.Evidence, "::") || !strings.Contains(f.Evidence, "5353/UDP") {
		t.Fatalf("UDP evidence must keep IPv6 address and protocol: %s", f.Evidence)
	}
}

func TestRuntimePortAnalyzer_DynamicListenerRequiresStablePodIdentity(t *testing.T) {
	t1 := time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC)
	t2 := t1.Add(30 * time.Second)
	pod := runtimePodResource("web-1", "ns", map[string]string{"app": "web"}, false, runtimeContainer("web", "TCP", 8080))
	input := runtimeTestInput(pod)

	listener := runtimeListener("ns", "web-1", "web", 8080, "TCP", "nginx")
	listener.PodUID = "uid-a"
	second := runtimeClient("ns", "web-1", "web", 54321)
	second.PodUID = "uid-b"

	input.RuntimeEvidence = runtimeTestEvidence(
		runtimeTestSample("native-1", t1, listener),
		runtimeTestSample("native-2", t2, second),
	)

	fs, checks, err := NewRuntimePortAnalyzer().Analyze(context.Background(), input)
	if err != nil {
		t.Fatal(err)
	}
	if hasRule(fs, "HT-PORT-006") {
		t.Fatalf("listener churn must not be claimed across different Pod UIDs: %+v", fs)
	}
	var reason string
	for _, check := range checks {
		if check.Name == "runtime-port-dynamics" {
			reason = check.Reason
		}
	}
	if !strings.Contains(reason, "Pod UID changed") {
		t.Fatalf("check reason must explain the identity change: %q", reason)
	}
}

func TestRuntimePortAnalyzer_DynamicListenerRequiresValidSamples(t *testing.T) {
	t1 := time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC)
	t2 := t1.Add(30 * time.Second)
	pod := runtimePodResource("web-1", "ns", map[string]string{"app": "web"}, false, runtimeContainer("web", "TCP", 8080))
	input := runtimeTestInput(pod)
	input.RuntimeEvidence = runtimeTestEvidence(
		runtimeTestSample("native-1", t1, runtimeListener("ns", "web-1", "web", 8080, "TCP", "nginx")),
		runtime.Sample{ID: "native-2", ObservedAt: t2, Coverage: []runtime.Coverage{{
			SampleID: "native-2", ObservedAt: t2, Namespace: "ns", PodName: "web-1", Container: "web",
			Scope: runtime.CoverageScopeContainer, Status: runtime.CoverageFailed, Reason: "node scan failed",
		}}},
	)

	fs, checks, err := NewRuntimePortAnalyzer().Analyze(context.Background(), input)
	if err != nil {
		t.Fatal(err)
	}
	if hasRule(fs, "HT-PORT-006") {
		t.Fatalf("listener churn must not be claimed from one valid sample: %+v", fs)
	}
	var reason string
	for _, check := range checks {
		if check.Name == "runtime-port-dynamics" {
			reason = check.Reason
		}
	}
	if !strings.Contains(reason, "fewer than 2 valid samples") {
		t.Fatalf("check reason must explain insufficient samples: %q", reason)
	}
}

func TestRuntimePortAnalyzer_PodLevelListenerPreventsMissingClaim(t *testing.T) {
	at := time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC)
	pod := runtimePodResource("web-1", "ns", map[string]string{"app": "web"}, false, runtimeContainer("web", "TCP", 8080))
	input := runtimeTestInput(pod)
	input.RuntimeEvidence = runtimeTestEvidence(runtime.Sample{
		ID: "native-1", ObservedAt: at,
		Observations: []runtime.Observation{{
			SampleID: "native-1", ObservedAt: at, Namespace: "ns", PodName: "web-1",
			Protocol: "TCP", Port: 8080, LocalAddress: "0.0.0.0", SocketKind: runtime.SocketListener, State: "LISTEN",
		}},
		Coverage: []runtime.Coverage{{
			SampleID: "native-1", ObservedAt: at, Namespace: "ns", PodName: "web-1", Container: "web",
			Scope: runtime.CoverageScopeContainer, Status: runtime.CoverageInspected, Inspected: true,
		}},
	})

	fs, _, err := NewRuntimePortAnalyzer().Analyze(context.Background(), input)
	if err != nil {
		t.Fatal(err)
	}
	if hasRule(fs, "HT-PORT-005") {
		t.Fatalf("a Pod-level listener must prevent a false missing-listener claim: %+v", fs)
	}
}

func TestRuntimePortAnalyzer_PartialSamplePreventsMissingClaim(t *testing.T) {
	t1 := time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC)
	t2 := t1.Add(30 * time.Second)
	pod := runtimePodResource("web-1", "ns", map[string]string{"app": "web"}, false, runtimeContainer("web", "TCP", 8080))
	input := runtimeTestInput(pod)
	input.RuntimeEvidence = runtimeTestEvidence(
		runtime.Sample{ID: "native-1", ObservedAt: t1, Coverage: []runtime.Coverage{{
			SampleID: "native-1", ObservedAt: t1, Namespace: "ns", PodName: "web-1", Container: "web",
			Scope: runtime.CoverageScopeContainer, Status: runtime.CoverageInspected, Inspected: true,
		}}},
		runtime.Sample{ID: "native-2", ObservedAt: t2, Coverage: []runtime.Coverage{{
			SampleID: "native-2", ObservedAt: t2, Namespace: "ns", PodName: "web-1", Container: "web",
			Scope: runtime.CoverageScopeContainer, Status: runtime.CoveragePartial, Inspected: false,
		}}},
	)

	fs, _, err := NewRuntimePortAnalyzer().Analyze(context.Background(), input)
	if err != nil {
		t.Fatal(err)
	}
	if hasRule(fs, "HT-PORT-005") {
		t.Fatalf("absence must not be claimed when any sample has incomplete container coverage: %+v", fs)
	}
}

func TestRuntimePortAnalyzer_CoveragePodUIDChangePreventsChurn(t *testing.T) {
	t1 := time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC)
	t2 := t1.Add(30 * time.Second)
	pod := runtimePodResource("web-1", "ns", map[string]string{"app": "web"}, false, runtimeContainer("web", "TCP", 8080))
	input := runtimeTestInput(pod)

	listener := runtimeListener("ns", "web-1", "web", 8080, "TCP", "nginx")
	listener.PodUID = "uid-a"
	input.RuntimeEvidence = runtimeTestEvidence(
		runtime.Sample{
			ID: "native-1", ObservedAt: t1, Observations: []runtime.Observation{listener},
			Coverage: []runtime.Coverage{{
				SampleID: "native-1", ObservedAt: t1, Namespace: "ns", PodName: "web-1", PodUID: "uid-a", Container: "web",
				Scope: runtime.CoverageScopeContainer, Status: runtime.CoverageInspected, Inspected: true,
			}},
		},
		runtime.Sample{
			ID: "native-2", ObservedAt: t2,
			Coverage: []runtime.Coverage{{
				SampleID: "native-2", ObservedAt: t2, Namespace: "ns", PodName: "web-1", PodUID: "uid-b", Container: "web",
				Scope: runtime.CoverageScopeContainer, Status: runtime.CoverageInspected, Inspected: true,
			}},
		},
	)

	fs, checks, err := NewRuntimePortAnalyzer().Analyze(context.Background(), input)
	if err != nil {
		t.Fatal(err)
	}
	if hasRule(fs, "HT-PORT-006") {
		t.Fatalf("listener churn must not be claimed when coverage shows a Pod UID change: %+v", fs)
	}
	var reason string
	for _, check := range checks {
		if check.Name == "runtime-port-dynamics" {
			reason = check.Reason
		}
	}
	if !strings.Contains(reason, "Pod UID changed") {
		t.Fatalf("check reason must explain the identity change: %q", reason)
	}
}

func TestRuntimePortAnalyzer_OldPodUIDCoverageDoesNotProveAbsence(t *testing.T) {
	at := time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC)
	pod := runtimePodResource("web-1", "ns", map[string]string{"app": "web"}, false, runtimeContainer("web", "TCP", 8080))
	pod.Raw["metadata"].(map[string]any)["uid"] = "live-uid"
	input := runtimeTestInput(pod)
	input.RuntimeEvidence = runtimeTestEvidence(runtime.Sample{
		ID: "native-1", ObservedAt: at,
		Coverage: []runtime.Coverage{{
			SampleID: "native-1", ObservedAt: at, Namespace: "ns", PodName: "web-1", PodUID: "old-uid", Container: "web",
			Scope: runtime.CoverageScopeContainer, Status: runtime.CoverageInspected, Inspected: true,
		}},
	})

	fs, _, err := NewRuntimePortAnalyzer().Analyze(context.Background(), input)
	if err != nil {
		t.Fatal(err)
	}
	if hasRule(fs, "HT-PORT-005") {
		t.Fatalf("coverage for a different Pod UID must not prove absence for the live Pod: %+v", fs)
	}
}
