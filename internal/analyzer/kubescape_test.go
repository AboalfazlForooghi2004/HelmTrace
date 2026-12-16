package analyzer

import (
	"context"
	"strings"
	"testing"

	"github.com/helmtrace/helmtrace/internal/collector/manifest"
	"github.com/helmtrace/helmtrace/internal/findings"
)

func kubescapeInsecureDeployment() manifest.Resource {
	return deployWithPodSpec("dep", "ns", map[string]any{
		"automountServiceAccountToken": true,
		"containers": []any{map[string]any{
			"name":    "app",
			"image":   "nginx:1.25",
			"command": []any{"sudo", "/bin/sh"},
			"ports": []any{map[string]any{
				"containerPort": 80,
				"hostPort":      8080,
			}},
			"securityContext": map[string]any{"readOnlyRootFilesystem": false},
		}},
	})
}

func TestKubescapeControlAnalyzerReportsCatalogFindings(t *testing.T) {
	r := kubescapeInsecureDeployment()
	fs, cs, err := NewKubescapeControlAnalyzer().Analyze(context.Background(), Input{
		Namespace: "ns",
		Inventory: &manifest.Inventory{Resources: []manifest.Resource{r}},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	for _, rule := range []string{"KS-C-0017", "KS-C-0018", "KS-C-0034", "KS-C-0044", "KS-C-0056", "KS-C-0062"} {
		if !hasRule(fs, rule) {
			t.Fatalf("missing %s in %+v", rule, fs)
		}
	}
	f := findRule(fs, "KS-C-0017")
	if f == nil {
		t.Fatal("missing KS-C-0017")
	}
	if f.Source != "HelmTrace" || f.VerificationMethod != findings.VerificationStatic {
		t.Fatalf("unexpected attribution: %+v", f)
	}
	if f.Resource.Namespace != "ns" || f.Resource.Kind != "Deployment" || f.Resource.Name != "dep" {
		t.Fatalf("unexpected resource: %+v", f.Resource)
	}
	if !strings.Contains(f.EvidenceSource.Detail, "control=C-0017") ||
		!strings.Contains(f.EvidenceSource.Detail, "framework=") {
		t.Fatalf("control/framework metadata missing from evidence: %+v", f.EvidenceSource)
	}
	if f.Recommendation == "" {
		t.Fatal("expected remediation recommendation")
	}
	assertCheckStatus(t, cs, "kubescape-controls", findings.CheckCompleted)
}

func TestKubescapeControlAnalyzerInfersUnknownServiceAccount(t *testing.T) {
	r := deployWithPodSpec("dep", "ns", map[string]any{
		"serviceAccountName": "app-sa",
		"containers":         []any{map[string]any{"name": "app", "image": "nginx:1.25"}},
	})
	fs, _, _ := NewKubescapeControlAnalyzer().Analyze(context.Background(), Input{
		Namespace: "ns",
		Inventory: &manifest.Inventory{Resources: []manifest.Resource{r}},
	})
	f := findRule(fs, "KS-C-0034")
	if f == nil {
		t.Fatalf("expected KS-C-0034, got %+v", fs)
	}
	if f.VerificationStatus != findings.StatusInferred || f.Confidence != findings.ConfidenceMedium {
		t.Fatalf("expected inferred/medium for unknown ServiceAccount, got %+v", f)
	}
}

func TestKubescapeLiveAnalyzerUsesKubernetesAPIVerification(t *testing.T) {
	r := kubescapeInsecureDeployment()
	fs, cs, err := NewKubescapeLiveAnalyzer().Analyze(context.Background(), Input{
		Namespace:     "ns",
		LiveInventory: &manifest.Inventory{Resources: []manifest.Resource{r}},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	f := findRule(fs, "KS-C-0017")
	if f == nil {
		t.Fatalf("expected live KS-C-0017, got %+v", fs)
	}
	if f.VerificationMethod != findings.VerificationKubernetesAPI {
		t.Fatalf("expected kubernetes-api verification, got %s", f.VerificationMethod)
	}
	if f.EvidenceSource.Type != "kubernetes-api" {
		t.Fatalf("expected kubernetes-api evidence, got %+v", f.EvidenceSource)
	}
	assertCheckStatus(t, cs, "kubescape-controls-live", findings.CheckCompleted)
}

func TestKubescapeLiveAnalyzerFailedWorkloadCollectionIsNotCompleted(t *testing.T) {
	r := kubescapeInsecureDeployment()
	fs, cs, err := NewKubescapeLiveAnalyzer().Analyze(context.Background(), Input{
		Namespace:     "ns",
		LiveInventory: &manifest.Inventory{Resources: []manifest.Resource{r}},
		LiveChecks: []findings.CheckResult{
			{Name: "kubernetes-api-deployments", Status: findings.CheckCompleted},
			{Name: "kubernetes-api-statefulsets", Status: findings.CheckFailed},
			{Name: "kubernetes-api-cronjobs", Status: findings.CheckSkipped},
		},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if findRule(fs, "KS-C-0017") == nil {
		t.Fatalf("findings from collected workloads must be kept, got %+v", fs)
	}
	assertCheckStatus(t, cs, "kubescape-controls-live", findings.CheckSkipped)
	for _, c := range cs {
		if c.Name == "kubescape-controls-live" &&
			(!strings.Contains(c.Reason, "StatefulSet=failed") || !strings.Contains(c.Reason, "CronJob=skipped")) {
			t.Fatalf("reason should name the incomplete kinds: %q", c.Reason)
		}
	}
}

func TestKubescapeLiveAnalyzerAllCollectionsCompleted(t *testing.T) {
	_, cs, err := NewKubescapeLiveAnalyzer().Analyze(context.Background(), Input{
		Namespace:     "ns",
		LiveInventory: &manifest.Inventory{Resources: []manifest.Resource{kubescapeInsecureDeployment()}},
		LiveChecks: []findings.CheckResult{
			{Name: "kubernetes-api-pods", Status: findings.CheckCompleted},
			{Name: "kubernetes-api-deployments", Status: findings.CheckCompleted},
		},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	assertCheckStatus(t, cs, "kubescape-controls-live", findings.CheckCompleted)
}

func TestKubescapeLiveAnalyzerWithoutInventoryIsNotApplicable(t *testing.T) {
	_, cs, err := NewKubescapeLiveAnalyzer().Analyze(context.Background(), Input{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	assertCheckStatus(t, cs, "kubescape-controls-live", findings.CheckNotApplicable)
}

func TestKubescapeControlIDsAreSorted(t *testing.T) {
	ids := KubescapeControlIDs()
	if len(ids) != len(kubescapeControls) {
		t.Fatalf("expected %d IDs, got %d", len(kubescapeControls), len(ids))
	}
	for i := 1; i < len(ids); i++ {
		if ids[i-1] >= ids[i] {
			t.Fatalf("IDs not sorted: %v", ids)
		}
	}
}

func TestKubescapeControlFindingTitlesDescribeViolation(t *testing.T) {
	r := kubescapeInsecureDeployment()
	fs, _, _ := NewKubescapeControlAnalyzer().Analyze(context.Background(), Input{
		Namespace: "ns",
		Inventory: &manifest.Inventory{Resources: []manifest.Resource{r}},
	})
	for rule, title := range map[string]string{
		"KS-C-0017": "Container root filesystem is not read-only",
		"KS-C-0018": "Readiness probe is not configured",
		"KS-C-0034": "Service account token is mounted automatically",
		"KS-C-0044": "Container declares a host port",
		"KS-C-0056": "Liveness probe is not configured",
		"KS-C-0062": "Container entrypoint invokes sudo",
	} {
		f := findRule(fs, rule)
		if f == nil {
			t.Fatalf("missing %s: %+v", rule, fs)
		}
		if f.Title != title {
			t.Fatalf("%s title = %q, want %q", rule, f.Title, title)
		}
		controlName := map[string]string{
			"KS-C-0017": "Immutable container filesystem",
			"KS-C-0018": "Configured readiness probe",
			"KS-C-0034": "Automatic mapping of service account",
			"KS-C-0044": "Container hostPort",
			"KS-C-0056": "Configured liveness probe",
			"KS-C-0062": "Sudo in container entrypoint",
		}[rule]
		if !strings.Contains(f.Description, controlName) {
			t.Fatalf("%s description must preserve original control name %q: %s", rule, controlName, f.Description)
		}
	}
}

// A container that satisfies every curated control must produce none of the
// KS-C findings. This is the negative control for C-0017/C-0018/C-0044/C-0056/
// C-0062 (and C-0034 via explicit automount=false).
func TestKubescapeControlAnalyzerHealthyContainerProducesNoControlFindings(t *testing.T) {
	pod := map[string]any{
		"automountServiceAccountToken": false,
		"containers": []any{map[string]any{
			"name":  "app",
			"image": "nginx:1.25",
			"ports": []any{map[string]any{"containerPort": 80}},
			"securityContext": map[string]any{
				"readOnlyRootFilesystem":   true,
				"runAsNonRoot":             true,
				"allowPrivilegeEscalation": false,
			},
			"readinessProbe": map[string]any{"httpGet": map[string]any{"path": "/ready", "port": 80}},
			"livenessProbe":  map[string]any{"httpGet": map[string]any{"path": "/live", "port": 80}},
		}},
	}
	fs, _, err := NewKubescapeControlAnalyzer().Analyze(context.Background(), Input{
		Namespace: "ns",
		Inventory: &manifest.Inventory{Resources: []manifest.Resource{deployWithPodSpec("dep", "ns", pod)}},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	for _, rule := range []string{"KS-C-0017", "KS-C-0018", "KS-C-0034", "KS-C-0044", "KS-C-0056", "KS-C-0062"} {
		if hasRule(fs, rule) {
			t.Fatalf("healthy container must not produce %s: %+v", rule, fs)
		}
	}
}

func kubescapeServiceAccount(name, ns string, automount any) manifest.Resource {
	raw := map[string]any{"apiVersion": "v1", "kind": "ServiceAccount", "metadata": map[string]any{"name": name, "namespace": ns}}
	if automount != nil {
		raw["automountServiceAccountToken"] = automount
	}
	return manifest.Resource{APIVersion: "v1", Kind: "ServiceAccount", Namespace: ns, Name: name, Raw: raw}
}

func TestKubescapeServiceAccountAutomountPrecedence(t *testing.T) {
	tests := []struct {
		name       string
		pod        map[string]any
		sa         *manifest.Resource
		want       bool
		wantStatus findings.VerificationStatus
		evidence   string
	}{
		{
			name: "pod true overrides service account false",
			pod: map[string]any{"serviceAccountName": "app-sa", "automountServiceAccountToken": true,
				"containers": []any{map[string]any{"name": "app", "image": "nginx:1.25"}}},
			sa:         ptrResource(kubescapeServiceAccount("app-sa", "ns", false)),
			want:       true,
			wantStatus: findings.StatusConfirmed,
			evidence:   "pod.automountServiceAccountToken=true (pod-level override)",
		},
		{
			name: "pod false overrides service account true",
			pod: map[string]any{"serviceAccountName": "app-sa", "automountServiceAccountToken": false,
				"containers": []any{map[string]any{"name": "app", "image": "nginx:1.25"}}},
			sa:   ptrResource(kubescapeServiceAccount("app-sa", "ns", true)),
			want: false,
		},
		{
			name: "service account true applies when pod unset",
			pod: map[string]any{"serviceAccountName": "app-sa",
				"containers": []any{map[string]any{"name": "app", "image": "nginx:1.25"}}},
			sa:         ptrResource(kubescapeServiceAccount("app-sa", "ns", true)),
			want:       true,
			wantStatus: findings.StatusConfirmed,
			evidence:   "serviceAccount.automountServiceAccountToken=true",
		},
		{
			name: "service account false applies when pod unset",
			pod: map[string]any{"serviceAccountName": "app-sa",
				"containers": []any{map[string]any{"name": "app", "image": "nginx:1.25"}}},
			sa:   ptrResource(kubescapeServiceAccount("app-sa", "ns", false)),
			want: false,
		},
		{
			name: "present service account with unset field uses default true",
			pod: map[string]any{"serviceAccountName": "app-sa",
				"containers": []any{map[string]any{"name": "app", "image": "nginx:1.25"}}},
			sa:         ptrResource(kubescapeServiceAccount("app-sa", "ns", nil)),
			want:       true,
			wantStatus: findings.StatusConfirmed,
			evidence:   "effectiveAutomount=true (Kubernetes ServiceAccount default)",
		},
		{
			name: "deprecated serviceAccount alias resolves the service account",
			pod: map[string]any{"serviceAccount": "legacy-sa",
				"containers": []any{map[string]any{"name": "app", "image": "nginx:1.25"}}},
			sa:   ptrResource(kubescapeServiceAccount("legacy-sa", "ns", false)),
			want: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resources := []manifest.Resource{deployWithPodSpec("dep", "ns", tt.pod)}
			if tt.sa != nil {
				resources = append(resources, *tt.sa)
			}
			fs, _, _ := NewKubescapeControlAnalyzer().Analyze(context.Background(), Input{
				Namespace: "ns", Inventory: &manifest.Inventory{Resources: resources},
			})
			f := findRule(fs, "KS-C-0034")
			if tt.want && f == nil {
				t.Fatalf("expected KS-C-0034, got %+v", fs)
			}
			if !tt.want && f != nil {
				t.Fatalf("unexpected KS-C-0034: %+v", f)
			}
			if f == nil {
				return
			}
			if f.VerificationStatus != tt.wantStatus {
				t.Fatalf("verification status = %s, want %s", f.VerificationStatus, tt.wantStatus)
			}
			if !strings.Contains(f.Evidence, tt.evidence) {
				t.Fatalf("evidence %q missing %q", f.Evidence, tt.evidence)
			}
		})
	}
}

func TestKubescapeProjectedTokenIsNotAutomaticAutomount(t *testing.T) {
	pod := map[string]any{
		"automountServiceAccountToken": false,
		"containers": []any{map[string]any{
			"name": "app", "image": "nginx:1.25",
			"volumeMounts": []any{map[string]any{"name": "token", "mountPath": "/var/run/token", "readOnly": true}},
		}},
		"volumes": []any{map[string]any{
			"name": "token",
			"projected": map[string]any{"sources": []any{map[string]any{
				"serviceAccountToken": map[string]any{"audience": "api", "expirationSeconds": int64(3600), "path": "token"},
			}}},
		}},
	}
	fs, _, _ := NewKubescapeControlAnalyzer().Analyze(context.Background(), Input{
		Namespace: "ns",
		Inventory: &manifest.Inventory{Resources: []manifest.Resource{deployWithPodSpec("dep", "ns", pod)}},
	})
	if f := findRule(fs, "KS-C-0034"); f != nil {
		t.Fatalf("explicit projected token with automatic mounting disabled must not be reported as automatic mapping: %+v", f)
	}
}

func TestKubescapeProjectedTokenEvidenceKeepsSafeMetadata(t *testing.T) {
	pod := map[string]any{
		"automountServiceAccountToken": true,
		"serviceAccountName":           "app-sa",
		"containers": []any{map[string]any{
			"name": "app", "image": "nginx:1.25",
			"volumeMounts": []any{map[string]any{"name": "token", "mountPath": "/var/run/token", "readOnly": true}},
		}},
		"volumes": []any{map[string]any{
			"name": "token",
			"projected": map[string]any{"sources": []any{map[string]any{
				"serviceAccountToken": map[string]any{"audience": "api", "expirationSeconds": int64(3600), "path": "token"},
			}}},
		}},
	}
	fs, _, _ := NewKubescapeControlAnalyzer().Analyze(context.Background(), Input{
		Namespace: "ns",
		Inventory: &manifest.Inventory{Resources: []manifest.Resource{deployWithPodSpec("dep", "ns", pod)}},
	})
	f := findRule(fs, "KS-C-0034")
	if f == nil {
		t.Fatalf("expected automatic token finding, got %+v", fs)
	}
	for _, want := range []string{"explicitProjectedTokenVolume=true", "volume=token", "mountPath=/var/run/token", "readOnly=true", "audience=api", "expirationSeconds=3600", "tokenPath=token"} {
		if !strings.Contains(f.Evidence, want) {
			t.Fatalf("projected token evidence missing %q: %s", want, f.Evidence)
		}
	}
}

func ptrResource(r manifest.Resource) *manifest.Resource { return &r }
