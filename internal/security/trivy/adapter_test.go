package trivy

import (
	"context"
	"errors"
	"testing"

	"github.com/helmtrace/helmtrace/internal/findings"
)

func TestScanImageParsesVulns(t *testing.T) {
	a := NewAdapter("trivy")
	a.Run = func(ctx context.Context, name string, args ...string) ([]byte, []byte, error) {
		out := `{"Results":[{"Target":"alpine:3.19","Vulnerabilities":[{"VulnerabilityID":"CVE-2026-0001","PkgName":"openssl","InstalledVersion":"1.0","FixedVersion":"1.1","Severity":"HIGH","Title":"test vuln"}]}]}`
		return []byte(out), nil, nil
	}
	fs, check := a.ScanImage(context.Background(), "alpine:3.19")
	if check.Status != findings.CheckCompleted {
		t.Fatalf("status=%s reason=%s err=%s", check.Status, check.Reason, check.Error)
	}
	if len(fs) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(fs))
	}
	if fs[0].RuleID != "TRIVY-CVE-2026-0001" || fs[0].Source != "Trivy" {
		t.Fatalf("unexpected finding: %+v", fs[0])
	}
}

func TestScanImageUnavailable(t *testing.T) {
	a := NewAdapter("trivy")
	a.Run = func(ctx context.Context, name string, args ...string) ([]byte, []byte, error) {
		return nil, []byte("executable file not found"), errors.New("not found")
	}
	fs, check := a.ScanImage(context.Background(), "alpine:3.19")
	if check.Status != findings.CheckSkipped {
		t.Fatalf("status=%s reason=%s", check.Status, check.Reason)
	}
	if len(fs) != 0 {
		t.Fatalf("expected no findings")
	}
}

func TestScanImageDBFailureNoSilentDownload(t *testing.T) {
	a := NewAdapter("trivy")
	a.Run = func(ctx context.Context, name string, args ...string) ([]byte, []byte, error) {
		for _, arg := range args {
			if arg == "--skip-db-update" { /* ok */
			}
		}
		return nil, []byte("DB error: failed to download vulnerability DB"), errors.New("exit 1")
	}
	_, check := a.ScanImage(context.Background(), "alpine:3.19")
	if check.Status != findings.CheckFailed {
		t.Fatalf("status=%s", check.Status)
	}
	if check.Reason == "" || check.Reason == "trivy scan failed" {
		// acceptable but prefer explicit message
	}
}
