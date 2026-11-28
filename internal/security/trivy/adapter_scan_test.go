package trivy

import (
	"context"
	"errors"
	"strings"
	"testing"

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

func TestCacheStatusHonorsEnv(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("TRIVY_CACHE_DIR", dir)
	a := NewAdapter("trivy")
	gotDir, present := a.CacheStatus()
	if gotDir != dir || present {
		t.Fatalf("expected empty cache at %s, got dir=%s present=%v", dir, gotDir, present)
	}
}
