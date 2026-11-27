package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestExecuteScanWithFakeTrivy(t *testing.T) {
	dir := t.TempDir()
	script := filepath.Join(dir, "trivy")
	content := "#!/usr/bin/env bash\nif [[ \"$1\" == \"version\" ]]; then echo '{\"Version\":\"test\"}'; exit 0; fi\nif [[ \"$1\" == \"image\" ]]; then echo '{\"Results\":[{\"Vulnerabilities\":[{\"VulnerabilityID\":\"CVE-TEST-1\",\"PkgName\":\"lib\",\"InstalledVersion\":\"1\",\"FixedVersion\":\"2\",\"Severity\":\"HIGH\",\"Title\":\"Test vuln\"}]}]}'; exit 0; fi\nexit 1\n"
	if err := os.WriteFile(script, []byte(content), 0755); err != nil {
		t.Fatal(err)
	}
	var out, errBuf strings.Builder
	code := Execute([]string{"scan", "../../testdata/charts/gate2", "--enable-trivy", "--trivy-binary", script}, &out, &errBuf)
	if code != ExitChecksIncomplete {
		t.Fatalf("code=%d stdout=%s stderr=%s", code, out.String(), errBuf.String())
	}
	if !strings.Contains(out.String(), "TRIVY-CVE-TEST-1") {
		t.Fatalf("expected trivy finding, got %s", out.String())
	}
	if !strings.Contains(out.String(), "trivy-image:nginx:latest: completed [static]") {
		t.Fatalf("expected trivy completed check, got %s", out.String())
	}
}
