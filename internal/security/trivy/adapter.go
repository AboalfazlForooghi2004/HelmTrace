package trivy

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/helmtrace/helmtrace/internal/findings"
)

// CommandRunner allows test injection.
type CommandRunner func(ctx context.Context, name string, args ...string) ([]byte, []byte, error)

func defaultRunner(ctx context.Context, name string, args ...string) ([]byte, []byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	return stdout.Bytes(), stderr.Bytes(), err
}

// Adapter runs Trivy CLI as an external scanner. It never silently downloads
// DBs: scans always pass --skip-db-update.
type Adapter struct {
	Binary   string
	CacheDir string
	Run      CommandRunner
}

func NewAdapter(binary string) *Adapter {
	if strings.TrimSpace(binary) == "" {
		binary = "trivy"
	}
	return &Adapter{Binary: binary, Run: defaultRunner}
}

func (a *Adapter) Name() string { return "trivy" }

func (a *Adapter) Available(ctx context.Context) (bool, string, error) {
	stdout, stderr, err := a.run(ctx, "version", "--format", "json")
	if err != nil {
		return false, "", fmt.Errorf("trivy unavailable: %s", strings.TrimSpace(string(stderr)))
	}
	var v struct {
		Version string `json:"Version"`
	}
	if err := json.Unmarshal(stdout, &v); err == nil && v.Version != "" {
		return true, v.Version, nil
	}
	return true, strings.TrimSpace(string(stdout)), nil
}

// ScanImage scans a container image and normalizes vulnerabilities/misconfig findings.
func (a *Adapter) ScanImage(ctx context.Context, image string) ([]findings.Finding, findings.CheckResult) {
	check := findings.CheckResult{Name: "trivy-image:" + image, VerificationMethod: findings.VerificationStatic}
	if strings.TrimSpace(image) == "" {
		check.Status = findings.CheckFailed
		check.Reason = "image reference is empty"
		return nil, check
	}
	args := []string{"image", "--quiet", "--format", "json", "--scanners", "vuln,misconfig", "--skip-db-update", "--skip-java-db-update"}
	if strings.TrimSpace(a.CacheDir) != "" {
		args = append(args, "--cache-dir", a.CacheDir)
	}
	args = append(args, image)
	stdout, stderr, err := a.run(ctx, args...)
	if err != nil {
		check.Status = classifyTrivyError(err, stderr)
		check.Reason = trivyReason(check.Status, stderr)
		check.Error = sanitize(string(stderr))
		return nil, check
	}
	findingsOut, parseErr := parseTrivyReport(stdout, image)
	if parseErr != nil {
		check.Status = findings.CheckFailed
		check.Reason = "failed to parse trivy JSON output"
		check.Error = sanitize(parseErr.Error())
		return nil, check
	}
	check.Status = findings.CheckCompleted
	check.Reason = fmt.Sprintf("scanned image %s; findings=%d", image, len(findingsOut))
	return findingsOut, check
}

func (a *Adapter) run(ctx context.Context, args ...string) ([]byte, []byte, error) {
	if a.Run == nil {
		a.Run = defaultRunner
	}
	return a.Run(ctx, a.Binary, args...)
}

func classifyTrivyError(err error, stderr []byte) findings.CheckStatus {
	msg := strings.ToLower(string(stderr))
	if strings.Contains(msg, "db") || strings.Contains(msg, "database") || strings.Contains(msg, "cache") || strings.Contains(msg, "download") {
		return findings.CheckFailed
	}
	if strings.Contains(msg, "executable file not found") || (strings.Contains(msg, "not found") && strings.Contains(msg, "trivy")) {
		return findings.CheckSkipped
	}
	if err != nil && strings.Contains(strings.ToLower(err.Error()), "executable file not found") {
		return findings.CheckSkipped
	}
	return findings.CheckFailed
}

func trivyReason(status findings.CheckStatus, stderr []byte) string {
	msg := strings.ToLower(string(stderr))
	switch {
	case status == findings.CheckSkipped:
		return "trivy scanner unavailable or skipped; image scanning requires a usable Trivy installation"
	case strings.Contains(msg, "db") || strings.Contains(msg, "database") || strings.Contains(msg, "cache") || strings.Contains(msg, "download"):
		return "trivy database/cache unavailable; image-scan preflight did not produce a usable database. Run interactively with --image-scan to initialize or update it, or provide a populated Trivy cache."
	default:
		return "trivy scan failed: " + sanitize(string(stderr))
	}
}

func sanitize(s string) string { return strings.TrimSpace(strings.ReplaceAll(s, "\n", " ")) }

// Trivy JSON subset structures.
type trivyReport struct {
	Results []trivyResult `json:"Results"`
}
type trivyResult struct {
	Target            string           `json:"Target"`
	Type              string           `json:"Type"`
	Vulnerabilities   []trivyVuln      `json:"Vulnerabilities"`
	Misconfigurations []trivyMisconfig `json:"Misconfigurations"`
}
type trivyVuln struct {
	VulnerabilityID  string `json:"VulnerabilityID"`
	PkgName          string `json:"PkgName"`
	InstalledVersion string `json:"InstalledVersion"`
	FixedVersion     string `json:"FixedVersion"`
	Severity         string `json:"Severity"`
	Title            string `json:"Title"`
	Description      string `json:"Description"`
	PrimaryURL       string `json:"PrimaryURL"`
}
type trivyMisconfig struct {
	ID          string `json:"ID"`
	Title       string `json:"Title"`
	Description string `json:"Description"`
	Severity    string `json:"Severity"`
	Message     string `json:"Message"`
	Resolution  string `json:"Resolution"`
	PrimaryURL  string `json:"PrimaryURL"`
}

func parseTrivyReport(data []byte, image string) ([]findings.Finding, error) {
	var report trivyReport
	if err := json.Unmarshal(data, &report); err != nil {
		return nil, err
	}
	var out []findings.Finding
	for _, r := range report.Results {
		for _, v := range r.Vulnerabilities {
			out = append(out, findings.Finding{
				RuleID:             "TRIVY-" + v.VulnerabilityID,
				Title:              firstNonEmpty(v.Title, v.VulnerabilityID+" in "+v.PkgName),
				Severity:           mapTrivySeverity(v.Severity),
				Category:           findings.CategoryVulnerability,
				Source:             "Trivy",
				VerificationMethod: findings.VerificationStatic,
				VerificationStatus: findings.StatusConfirmed,
				EvidenceSource:     findings.EvidenceSource{Type: "scanner", Reference: "trivy", Detail: "image=" + image},
				Resource:           findings.ResourceRef{Kind: "ContainerImage", Name: image},
				Description:        firstNonEmpty(v.Description, v.Title),
				Evidence:           fmt.Sprintf("image=%s pkg=%s installed=%s fixed=%s vuln=%s", image, v.PkgName, v.InstalledVersion, v.FixedVersion, v.VulnerabilityID),
				Recommendation:     firstNonEmpty(fixedRec(v.FixedVersion), v.PrimaryURL, "Review vulnerability and upgrade affected package/image."),
				Confidence:         findings.ConfidenceHigh,
			})
		}
		for _, m := range r.Misconfigurations {
			out = append(out, findings.Finding{
				RuleID:             "TRIVY-" + m.ID,
				Title:              firstNonEmpty(m.Title, m.ID),
				Severity:           mapTrivySeverity(m.Severity),
				Category:           findings.CategoryMisconfig,
				Source:             "Trivy",
				VerificationMethod: findings.VerificationStatic,
				VerificationStatus: findings.StatusConfirmed,
				EvidenceSource:     findings.EvidenceSource{Type: "scanner", Reference: "trivy", Detail: "image=" + image},
				Resource:           findings.ResourceRef{Kind: "ContainerImage", Name: image},
				Description:        firstNonEmpty(m.Description, m.Message),
				Evidence:           fmt.Sprintf("image=%s id=%s message=%s", image, m.ID, sanitize(m.Message)),
				Recommendation:     firstNonEmpty(m.Resolution, m.PrimaryURL, "Review misconfiguration finding."),
				Confidence:         findings.ConfidenceHigh,
			})
		}
	}
	return out, nil
}

func mapTrivySeverity(s string) findings.Severity {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "CRITICAL":
		return findings.SeverityCritical
	case "HIGH":
		return findings.SeverityHigh
	case "MEDIUM":
		return findings.SeverityMedium
	case "LOW":
		return findings.SeverityLow
	default:
		return findings.SeverityInfo
	}
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}
func fixedRec(fixed string) string {
	if strings.TrimSpace(fixed) == "" {
		return ""
	}
	return "Upgrade to fixed version: " + fixed
}

// CacheStatus reports whether a local Trivy database cache appears present.
// It is a read-only filesystem check: no update or download is performed.
// The directory is TRIVY_CACHE_DIR when set, otherwise the platform user cache
// directory joined with "trivy" (Trivy's own default).
func (a *Adapter) CacheStatus() (dir string, dbPresent bool) {
	dir = strings.TrimSpace(os.Getenv("TRIVY_CACHE_DIR"))
	if dir == "" {
		base, err := os.UserCacheDir()
		if err != nil {
			return "", false
		}
		dir = filepath.Join(base, "trivy")
	}
	for _, rel := range []string{"db/trivy.db", "db/metadata.json"} {
		if info, err := os.Stat(filepath.Join(dir, rel)); err == nil && !info.IsDir() {
			return dir, true
		}
	}
	return dir, false
}
