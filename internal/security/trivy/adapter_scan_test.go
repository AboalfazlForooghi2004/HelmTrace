package trivy

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/helmtrace/helmtrace/internal/collector/manifest"
	"github.com/helmtrace/helmtrace/internal/findings"
	"github.com/helmtrace/helmtrace/internal/security"
)

func TestScanScansInputImages(t *testing.T) {
	a := NewAdapter("trivy")
	var scanned []string
	a.Run = func(ctx context.Context, name string, args ...string) ([]byte, []byte, error) {
		image := args[len(args)-1]
		scanned = append(scanned, image)
		out := `{"Results":[{"Target":"` + image + `","Vulnerabilities":[{"VulnerabilityID":"CVE-2026-0002","PkgName":"lib","InstalledVersion":"1.0","FixedVersion":"1.1","Severity":"LOW","Title":"t"}]}]}`
		return []byte(out), nil, nil
	}
	fs, err := a.Scan(context.Background(), security.ScanInput{Images: []string{"a:1", "b:2"}})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(scanned) != 2 || scanned[0] != "a:1" || scanned[1] != "b:2" {
		t.Fatalf("expected both images scanned, got %v", scanned)
	}
	if len(fs) != 2 {
		t.Fatalf("expected 2 findings, got %d", len(fs))
	}
}

func TestScanReportsPerImageFailure(t *testing.T) {
	a := NewAdapter("trivy")
	a.Run = func(ctx context.Context, name string, args ...string) ([]byte, []byte, error) {
		if args[len(args)-1] == "bad:1" {
			return nil, []byte("DB error: failed to download vulnerability DB"), errors.New("exit 1")
		}
		return []byte(`{"Results":[]}`), nil, nil
	}
	fs, err := a.Scan(context.Background(), security.ScanInput{Images: []string{"ok:1", "bad:1"}})
	if err == nil {
		t.Fatal("expected joined error for failed image")
	}
	if !strings.Contains(err.Error(), "bad:1") {
		t.Fatalf("expected failing image in error, got %v", err)
	}
	if len(fs) != 0 {
		t.Fatalf("expected no findings, got %d", len(fs))
	}
}

func TestScanNoImagesIsNoOp(t *testing.T) {
	a := NewAdapter("trivy")
	a.Run = func(ctx context.Context, name string, args ...string) ([]byte, []byte, error) {
		t.Fatal("scanner should not run when no images are supplied")
		return nil, nil, nil
	}
	fs, err := a.Scan(context.Background(), security.ScanInput{})
	if err != nil || len(fs) != 0 {
		t.Fatalf("expected clean no-op, got fs=%d err=%v", len(fs), err)
	}
}

func TestScanInventoryImagesScansAllUniqueImages(t *testing.T) {
	inv := &manifest.Inventory{Resources: []manifest.Resource{{
		APIVersion: "apps/v1", Kind: "Deployment", Namespace: "ns", Name: "dep",
		Raw: map[string]any{
			"apiVersion": "apps/v1", "kind": "Deployment",
			"metadata": map[string]any{"name": "dep", "namespace": "ns"},
			"spec": map[string]any{"template": map[string]any{
				"metadata": map[string]any{"labels": map[string]any{"app": "dep"}},
				"spec": map[string]any{"containers": []any{
					map[string]any{"name": "a", "image": "busybox:1.36"},
					map[string]any{"name": "b", "image": "nginx:1.25"},
					map[string]any{"name": "c", "image": "busybox:1.36"},
				}},
			}},
		},
	}}}
	a := NewAdapter("trivy")
	var scanned []string
	a.Run = func(ctx context.Context, name string, args ...string) ([]byte, []byte, error) {
		scanned = append(scanned, args[len(args)-1])
		return []byte(`{"Results":[]}`), nil, nil
	}
	fs, checks := a.ScanInventoryImages(context.Background(), inv)
	if len(fs) != 0 {
		t.Fatalf("expected no findings, got %d", len(fs))
	}
	if len(checks) != 2 {
		t.Fatalf("expected 2 per-image checks, got %d: %+v", len(checks), checks)
	}
	if len(scanned) != 2 || scanned[0] != "busybox:1.36" || scanned[1] != "nginx:1.25" {
		t.Fatalf("expected both unique images scanned, got %v", scanned)
	}
}

func TestScanInventoryImagesReportsFailuresAndZeroVulns(t *testing.T) {
	inv := &manifest.Inventory{Resources: []manifest.Resource{{
		APIVersion: "apps/v1", Kind: "Deployment", Namespace: "ns", Name: "dep",
		Raw: map[string]any{
			"apiVersion": "apps/v1", "kind": "Deployment",
			"metadata": map[string]any{"name": "dep", "namespace": "ns"},
			"spec": map[string]any{"template": map[string]any{
				"metadata": map[string]any{"labels": map[string]any{"app": "dep"}},
				"spec": map[string]any{"containers": []any{
					map[string]any{"name": "a", "image": "clean:1"},
					map[string]any{"name": "b", "image": "bad:1"},
				}},
			}},
		},
	}}}
	a := NewAdapter("trivy")
	a.Run = func(ctx context.Context, name string, args ...string) ([]byte, []byte, error) {
		if args[len(args)-1] == "bad:1" {
			return nil, []byte("DB error"), errors.New("exit 1")
		}
		return []byte(`{"Results":[]}`), nil, nil
	}
	fs, checks := a.ScanInventoryImages(context.Background(), inv)
	if len(fs) != 0 {
		t.Fatalf("expected no findings, got %d", len(fs))
	}
	if len(checks) != 2 {
		t.Fatalf("expected 2 checks, got %d", len(checks))
	}
	var failed int
	for _, c := range checks {
		if c.Status != findings.CheckCompleted && c.Name == "trivy-image:clean:1" {
			t.Fatalf("clean image should complete: %+v", c)
		}
		if c.Name == "trivy-image:bad:1" && c.Status != findings.CheckFailed {
			t.Fatalf("bad image should fail: %+v", c)
		}
		if c.Status == findings.CheckFailed {
			failed++
		}
	}
	if failed != 1 {
		t.Fatalf("expected one failed scan, got %d", failed)
	}
}

func TestCacheStatusHonorsEnv(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("TRIVY_CACHE_DIR", dir)
	a := NewAdapter("trivy")
	gotDir, present := a.CacheStatus()
	if gotDir != dir || present {
		t.Fatalf("expected empty cache at %s, got dir=%s present=%v", dir, gotDir, present)
	}
}
