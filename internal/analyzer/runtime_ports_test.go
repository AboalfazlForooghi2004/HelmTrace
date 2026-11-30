package analyzer

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/helmtrace/helmtrace/internal/collector/manifest"
	"github.com/helmtrace/helmtrace/internal/collector/runtime"
	"github.com/helmtrace/helmtrace/internal/findings"
)

func runtimeTestInput(resources ...manifest.Resource) Input {
	return Input{
		Namespace:     "ns",
		LiveInventory: &manifest.Inventory{Namespace: "ns", Resources: resources},
		LiveChecks: []findings.CheckResult{
			{Name: "kubernetes-api-pods", Status: findings.CheckCompleted, VerificationMethod: findings.VerificationKubernetesAPI},
			{Name: "kubernetes-api-services", Status: findings.CheckCompleted, VerificationMethod: findings.VerificationKubernetesAPI},
		},
	}
}

func runtimeTestEvidence(samples ...runtime.Sample) *runtime.Evidence {
	return &runtime.Evidence{Source: "tetragon-export", CollectionMethod: "tetragon-json-export", Reference: "testdata/runtime/tetragon.json", Samples: samples}
}

func runtimeTestSample(id string, at time.Time, obs ...runtime.Observation) runtime.Sample {
	for i := range obs {
		obs[i].SampleID = id
		if obs[i].ObservedAt.IsZero() {
			obs[i].ObservedAt = at
		}
	}
	return runtime.Sample{ID: id, ObservedAt: at, Observations: obs}
}

func runtimeListener(ns, pod, container string, port int, protocol, process string) runtime.Observation {
	return runtime.Observation{Namespace: ns, PodName: pod, Container: container, Port: port, Protocol: protocol,
		SocketKind: runtime.SocketListener, State: "LISTEN", Process: process, PID: 42, LocalAddress: "0.0.0.0"}
}

func runtimeClient(ns, pod, container string, port int) runtime.Observation {
	return runtime.Observation{Namespace: ns, PodName: pod, Container: container, Port: port, Protocol: "TCP",
		SocketKind: runtime.SocketClient, State: "ESTABLISHED", LocalAddress: "10.0.0.5"}
}

func runtimePodResource(name, ns string, labels map[string]string, hostNetwork bool, containers ...map[string]any) manifest.Resource {
	spec := map[string]any{"containers": []any{}}
	if hostNetwork {
		spec["hostNetwork"] = true
	}
	for _, c := range containers {
		spec["containers"] = append(spec["containers"].([]any), c)
	}
	return manifest.Resource{
		APIVersion: "v1", Kind: "Pod", Namespace: ns, Name: name, Labels: labels,
		Source: manifest.SourceRef{TemplatePath: "kubernetes-api"},
		Raw: map[string]any{
			"apiVersion": "v1", "kind": "Pod",
			"metadata": map[string]any{
				"name": name, "namespace": ns,
				"ownerReferences": []any{map[string]any{"kind": "ReplicaSet", "name": name + "-abc"}},
			},
			"spec": spec,
		},
	}
}

func runtimeContainer(name, protocol string, ports ...int) map[string]any {
	var declared []any
	for _, p := range ports {
		declared = append(declared, map[string]any{"containerPort": p, "protocol": protocol})
	}
	m := map[string]any{"name": name, "image": "example/app:1.0"}
	if len(declared) > 0 {
		m["ports"] = declared
	}
	return m
}

func TestRuntimePortAnalyzer_UndeclaredListener(t *testing.T) {
	at := time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC)
	pod := runtimePodResource("web-1", "ns", map[string]string{"app": "web"}, false, runtimeContainer("web", "TCP"))
	input := runtimeTestInput(pod)
	input.RuntimeEvidence = runtimeTestEvidence(runtimeTestSample("s1", at, runtimeListener("ns", "web-1", "web", 8081, "TCP", "debugd")))

	fs, checks, err := NewRuntimePortAnalyzer().Analyze(context.Background(), input)
	if err != nil {
		t.Fatal(err)
	}
	f := findRule(fs, "HT-PORT-004")
	if f == nil {
		t.Fatalf("expected HT-PORT-004, got %+v", fs)
	}
	if f.VerificationMethod != findings.VerificationRuntime || f.VerificationStatus != findings.StatusConfirmed {
		t.Fatalf("runtime finding must be runtime/Confirmed: %+v", f)
	}
	if f.Resource.Kind != "Pod" || f.Resource.Name != "web-1" || f.Resource.Container != "web" {
		t.Fatalf("finding resource identity missing: %+v", f.Resource)
	}
	for _, want := range []string{"observedListener=0.0.0.0:8081/TCP", "process=debugd", "pid=42", "observedAt=2026-11-30T10:00:00Z", "workload=ReplicaSet/web-1-abc", "classification=application-listener", "serviceTargets=[]"} {
		if !strings.Contains(f.Evidence, want) {
			t.Fatalf("evidence missing %q: %s", want, f.Evidence)
		}
	}
	if strings.Contains(f.Description, "externally exposed") || strings.Contains(f.Evidence, "exposed=true") {
		t.Fatalf("listener must not be reported as externally exposed: %+v", f)
	}
	assertCheckStatus(t, checks, "runtime-port-analysis", findings.CheckCompleted)
}

func TestRuntimePortAnalyzer_DeclaredListenerNotReported(t *testing.T) {
	at := time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC)
	pod := runtimePodResource("web-1", "ns", map[string]string{"app": "web"}, false, runtimeContainer("web", "TCP", 8080))
	input := runtimeTestInput(pod)
	input.RuntimeEvidence = runtimeTestEvidence(runtimeTestSample("s1", at, runtimeListener("ns", "web-1", "web", 8080, "TCP", "nginx")))

	fs, _, err := NewRuntimePortAnalyzer().Analyze(context.Background(), input)
	if err != nil {
		t.Fatal(err)
	}
	if hasRule(fs, "HT-PORT-004") || hasRule(fs, "HT-PORT-005") {
		t.Fatalf("declared and observed listener must not produce findings: %+v", fs)
	}
}

func TestRuntimePortAnalyzer_ClientEphemeralPortNotListener(t *testing.T) {
	at := time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC)
	pod := runtimePodResource("web-1", "ns", map[string]string{"app": "web"}, false, runtimeContainer("web", "TCP", 8080))
	input := runtimeTestInput(pod)
	input.RuntimeEvidence = runtimeTestEvidence(runtimeTestSample("s1", at,
		runtimeListener("ns", "web-1", "web", 8080, "TCP", "nginx"),
		runtimeClient("ns", "web-1", "web", 54321),
	))

	fs, checks, err := NewRuntimePortAnalyzer().Analyze(context.Background(), input)
	if err != nil {
		t.Fatal(err)
	}
	if hasRule(fs, "HT-PORT-004") {
		t.Fatalf("ephemeral client port must not be reported as a listener: %+v", fs)
	}
	for _, c := range checks {
		if c.Name == "runtime-port-analysis" && !strings.Contains(c.Reason, "client-side socket observations") {
			t.Fatalf("check reason should expose client socket count: %s", c.Reason)
		}
	}
}

func TestRuntimePortAnalyzer_ServiceTargetedPortWithoutListener(t *testing.T) {
	at := time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC)
	pod := runtimePodResource("web-1", "ns", map[string]string{"app": "web"}, false,
		runtimeContainer("web", "TCP", 8080),
		runtimeContainer("sidecar", "TCP", 9090),
	)
	svc := svcWithPorts("web", "ns", map[string]string{"app": "web"}, []any{map[string]any{"port": 80, "targetPort": 8080, "protocol": "TCP"}})
	input := runtimeTestInput(pod, svc)
	input.RuntimeEvidence = runtimeTestEvidence(runtimeTestSample("s1", at,
		runtimeListener("ns", "web-1", "sidecar", 9090, "TCP", "envoy"),
		runtimeClient("ns", "web-1", "web", 54321),
	))

	fs, checks, err := NewRuntimePortAnalyzer().Analyze(context.Background(), input)
	if err != nil {
		t.Fatal(err)
	}
	f := findRule(fs, "HT-PORT-005")
	if f == nil {
		t.Fatalf("expected HT-PORT-005 for declared Service target port without listener, got %+v", fs)
	}
	if f.Resource.Container != "web" {
		t.Fatalf("expected web container finding, got %+v", f.Resource)
	}
	for _, want := range []string{"declaredPort=8080/TCP", "serviceTarget=true", "services=v1/Service ns/web", "observedListenersInContainer=[]"} {
		if !strings.Contains(f.Evidence, want) {
			t.Fatalf("evidence missing %q: %s", want, f.Evidence)
		}
	}
	if hasRule(fs, "HT-PORT-004") {
		t.Fatalf("declared sidecar listener must not be undeclared: %+v", fs)
	}
	assertCheckStatus(t, checks, "runtime-port-missing-listeners", findings.CheckCompleted)
}

func TestRuntimePortAnalyzer_DeclaredPortWithoutCoverageNotClaimed(t *testing.T) {
	pod := runtimePodResource("web-1", "ns", map[string]string{"app": "web"}, false, runtimeContainer("web", "TCP", 8080))
	svc := svcWithPorts("web", "ns", map[string]string{"app": "web"}, []any{map[string]any{"port": 80, "targetPort": 8080, "protocol": "TCP"}})
	input := runtimeTestInput(pod, svc)
	// Only another Pod is sampled, so this Pod has no runtime coverage.
	input.RuntimeEvidence = runtimeTestEvidence(runtimeTestSample("s1", time.Now().UTC(),
		runtimeListener("ns", "other-pod", "web", 8080, "TCP", "nginx")))

	fs, checks, err := NewRuntimePortAnalyzer().Analyze(context.Background(), input)
	if err != nil {
		t.Fatal(err)
	}
	if hasRule(fs, "HT-PORT-005") {
		t.Fatalf("listener absence must not be claimed without Pod coverage: %+v", fs)
	}
	for _, c := range checks {
		if c.Name == "runtime-port-missing-listeners" && !strings.Contains(c.Reason, "not evaluated") {
			t.Fatalf("check should report unevaluated ports: %s", c.Reason)
		}
	}
}

func TestRuntimePortAnalyzer_UDPDeclaredPortSkipped(t *testing.T) {
	at := time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC)
	pod := runtimePodResource("dns-1", "ns", map[string]string{"app": "dns"}, false, runtimeContainer("dns", "UDP", 53))
	input := runtimeTestInput(pod)
	input.RuntimeEvidence = runtimeTestEvidence(runtimeTestSample("s1", at, runtimeClient("ns", "dns-1", "dns", 40000)))

	fs, checks, err := NewRuntimePortAnalyzer().Analyze(context.Background(), input)
	if err != nil {
		t.Fatal(err)
	}
	if hasRule(fs, "HT-PORT-005") {
		t.Fatalf("UDP declared ports must not be reported as missing listeners: %+v", fs)
	}
	for _, c := range checks {
		if c.Name == "runtime-port-missing-listeners" && !strings.Contains(c.Reason, "UDP/SCTP") {
			t.Fatalf("check should explain UDP exclusion: %s", c.Reason)
		}
	}
}

func TestRuntimePortAnalyzer_HostNetworkSkipped(t *testing.T) {
	at := time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC)
	pod := runtimePodResource("node-agent", "ns", map[string]string{"app": "agent"}, true, runtimeContainer("agent", "TCP", 9100))
	input := runtimeTestInput(pod)
	input.RuntimeEvidence = runtimeTestEvidence(runtimeTestSample("s1", at, runtimeListener("ns", "node-agent", "agent", 9999, "TCP", "agent")))

	fs, checks, err := NewRuntimePortAnalyzer().Analyze(context.Background(), input)
	if err != nil {
		t.Fatal(err)
	}
	if hasRule(fs, "HT-PORT-005") {
		t.Fatalf("host-network Pods must not produce missing-listener findings: %+v", fs)
	}
	for _, c := range checks {
		if c.Name == "runtime-port-missing-listeners" && !strings.Contains(c.Reason, "host-network") {
			t.Fatalf("check should explain host-network exclusion: %s", c.Reason)
		}
	}
}

func TestRuntimePortAnalyzer_MultipleContainers(t *testing.T) {
	at := time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC)
	pod := runtimePodResource("web-1", "ns", map[string]string{"app": "web"}, false,
		runtimeContainer("app", "TCP", 8080),
		runtimeContainer("sidecar", "TCP", 9090),
	)
	input := runtimeTestInput(pod)
	input.RuntimeEvidence = runtimeTestEvidence(runtimeTestSample("s1", at,
		runtimeListener("ns", "web-1", "sidecar", 9090, "TCP", "envoy"),
		runtimeListener("ns", "web-1", "app", 8081, "TCP", "app"),
	))

	fs, _, err := NewRuntimePortAnalyzer().Analyze(context.Background(), input)
	if err != nil {
		t.Fatal(err)
	}
	undeclared := findRule(fs, "HT-PORT-004")
	if undeclared == nil || undeclared.Resource.Container != "app" {
		t.Fatalf("expected undeclared listener in app container, got %+v", fs)
	}
	missing := findRule(fs, "HT-PORT-005")
	if missing == nil || missing.Resource.Container != "app" {
		t.Fatalf("expected missing listener for app:8080, got %+v", fs)
	}
	for _, f := range fs {
		if f.Resource.Container == "sidecar" {
			t.Fatalf("sidecar declared listener 9090 should not produce a finding: %+v", f)
		}
	}
}

func TestRuntimePortAnalyzer_DynamicListenerAcrossSamples(t *testing.T) {
	t1 := time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC)
	t2 := t1.Add(30 * time.Second)
	pod := runtimePodResource("web-1", "ns", map[string]string{"app": "web"}, false, runtimeContainer("web", "TCP", 8080))
	input := runtimeTestInput(pod)
	input.RuntimeEvidence = runtimeTestEvidence(
		runtimeTestSample("s1", t1, runtimeListener("ns", "web-1", "web", 8080, "TCP", "nginx")),
		runtimeTestSample("s2", t2, runtimeClient("ns", "web-1", "web", 54321)),
	)

	fs, checks, err := NewRuntimePortAnalyzer().Analyze(context.Background(), input)
	if err != nil {
		t.Fatal(err)
	}
	f := findRule(fs, "HT-PORT-006")
	if f == nil {
		t.Fatalf("expected HT-PORT-006 listener change, got %+v", fs)
	}
	for _, want := range []string{"samplesPresent=[s1]", "samplesAbsent=[s2]", "allSamples=[s1, s2]", "client-side ephemeral ports are excluded"} {
		if !strings.Contains(f.Evidence, want) {
			t.Fatalf("evidence missing %q: %s", want, f.Evidence)
		}
	}
	if hasRule(fs, "HT-PORT-004") {
		t.Fatalf("declared listener must not be undeclared: %+v", fs)
	}
	assertCheckStatus(t, checks, "runtime-port-dynamics", findings.CheckCompleted)
}

func TestRuntimePortAnalyzer_SingleSampleDynamicsSkipped(t *testing.T) {
	at := time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC)
	pod := runtimePodResource("web-1", "ns", map[string]string{"app": "web"}, false, runtimeContainer("web", "TCP", 8080))
	input := runtimeTestInput(pod)
	input.RuntimeEvidence = runtimeTestEvidence(runtimeTestSample("s1", at, runtimeListener("ns", "web-1", "web", 8080, "TCP", "nginx")))

	_, checks, err := NewRuntimePortAnalyzer().Analyze(context.Background(), input)
	if err != nil {
		t.Fatal(err)
	}
	assertCheckStatus(t, checks, "runtime-port-dynamics", findings.CheckSkipped)
}

func TestRuntimePortAnalyzer_NoEvidenceReportsRequirement(t *testing.T) {
	input := runtimeTestInput(runtimePodResource("web-1", "ns", map[string]string{"app": "web"}, false, runtimeContainer("web", "TCP", 8080)))
	fs, checks, err := NewRuntimePortAnalyzer().Analyze(context.Background(), input)
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 0 {
		t.Fatalf("no evidence must not produce findings: %+v", fs)
	}
	if len(checks) != 3 {
		t.Fatalf("expected 3 skipped runtime checks, got %+v", checks)
	}
	for _, c := range checks {
		if c.Status != findings.CheckSkipped || c.VerificationMethod != findings.VerificationRuntime {
			t.Fatalf("check must be runtime/skipped: %+v", c)
		}
		if !strings.Contains(c.Reason, "--runtime-evidence") {
			t.Fatalf("reason must name the requirement: %s", c.Reason)
		}
	}
}

func TestRuntimePortAnalyzer_LocalScanReason(t *testing.T) {
	fs, checks, err := NewRuntimePortAnalyzer().Analyze(context.Background(), Input{Namespace: "ns", Inventory: &manifest.Inventory{Namespace: "ns"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 0 {
		t.Fatalf("static scan must not invent runtime findings: %+v", fs)
	}
	for _, c := range checks {
		if !strings.Contains(c.Reason, "local static scan has no live cluster access") {
			t.Fatalf("local scan reason should explain missing cluster access: %s", c.Reason)
		}
	}
}

func TestRuntimePortAnalyzer_MissingEvidenceMentionsPresentAgent(t *testing.T) {
	ds := manifest.Resource{APIVersion: "apps/v1", Kind: "DaemonSet", Namespace: "kube-system", Name: "tetragon",
		Labels: map[string]string{"app.kubernetes.io/name": "tetragon"},
		Raw: map[string]any{"spec": map[string]any{"template": map[string]any{"spec": map[string]any{
			"containers": []any{map[string]any{"name": "tetragon", "image": "quay.io/cilium/tetragon:v1"}},
		}}}}}
	input := runtimeTestInput(ds)
	_, checks, err := NewRuntimePortAnalyzer().Analyze(context.Background(), input)
	if err != nil {
		t.Fatal(err)
	}
	if len(checks) == 0 || !strings.Contains(checks[0].Reason, "tetragon") {
		t.Fatalf("reason should name the detected runtime agent: %+v", checks)
	}
}

func TestRuntimePortAnalyzer_EvidenceWithoutLivePodsSkipped(t *testing.T) {
	input := Input{Namespace: "ns", RuntimeEvidence: runtimeTestEvidence(runtimeTestSample("s1", time.Now().UTC(), runtimeListener("ns", "web-1", "web", 8080, "TCP", "nginx")))}
	fs, checks, err := NewRuntimePortAnalyzer().Analyze(context.Background(), input)
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 0 {
		t.Fatalf("no Pod inventory means no correlation findings: %+v", fs)
	}
	for _, c := range checks {
		if c.Status != findings.CheckSkipped || !strings.Contains(c.Reason, "no live Pod inventory") {
			t.Fatalf("unexpected check: %+v", c)
		}
	}
}

func TestRuntimePortAnalyzer_UndeclaredListenerDedupedAcrossSamples(t *testing.T) {
	t1 := time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC)
	t2 := t1.Add(30 * time.Second)
	pod := runtimePodResource("web-1", "ns", map[string]string{"app": "web"}, false, runtimeContainer("web", "TCP"))
	input := runtimeTestInput(pod)
	input.RuntimeEvidence = runtimeTestEvidence(
		runtimeTestSample("s1", t1, runtimeListener("ns", "web-1", "web", 8081, "TCP", "debugd")),
		runtimeTestSample("s2", t2, runtimeListener("ns", "web-1", "web", 8081, "TCP", "debugd")),
	)

	fs, checks, err := NewRuntimePortAnalyzer().Analyze(context.Background(), input)
	if err != nil {
		t.Fatal(err)
	}
	var undeclared []findings.Finding
	for _, f := range fs {
		if f.RuleID == "HT-PORT-004" {
			undeclared = append(undeclared, f)
		}
	}
	if len(undeclared) != 1 {
		t.Fatalf("listener observed in both samples must produce exactly one finding, got %+v", fs)
	}
	for _, want := range []string{"samples=[s1, s2]", "observedListener=0.0.0.0:8081/TCP"} {
		if !strings.Contains(undeclared[0].Evidence, want) {
			t.Fatalf("evidence missing %q: %s", want, undeclared[0].Evidence)
		}
	}
	if hasRule(fs, "HT-PORT-006") {
		t.Fatalf("listener present in every sample must not be reported as changed: %+v", fs)
	}
	assertCheckStatus(t, checks, "runtime-port-dynamics", findings.CheckCompleted)
}

func TestRuntimePortAnalyzer_ChangingClientPortsAreNotDynamicListeners(t *testing.T) {
	t1 := time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC)
	t2 := t1.Add(30 * time.Second)
	pod := runtimePodResource("web-1", "ns", map[string]string{"app": "web"}, false, runtimeContainer("web", "TCP", 8080))
	input := runtimeTestInput(pod)
	input.RuntimeEvidence = runtimeTestEvidence(
		runtimeTestSample("s1", t1,
			runtimeListener("ns", "web-1", "web", 8080, "TCP", "nginx"),
			runtimeClient("ns", "web-1", "web", 54321)),
		runtimeTestSample("s2", t2,
			runtimeListener("ns", "web-1", "web", 8080, "TCP", "nginx"),
			runtimeClient("ns", "web-1", "web", 54322)),
	)

	fs, _, err := NewRuntimePortAnalyzer().Analyze(context.Background(), input)
	if err != nil {
		t.Fatal(err)
	}
	if hasRule(fs, "HT-PORT-004") || hasRule(fs, "HT-PORT-006") {
		t.Fatalf("ephemeral client source ports must never produce listener findings: %+v", fs)
	}
}
