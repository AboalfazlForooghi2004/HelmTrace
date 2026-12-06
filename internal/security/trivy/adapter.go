package trivy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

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

	// Registry fallback configuration.
	RegistryMappings    map[string]string
	RegistryConfig      RegistryConfig
	Registries          []string
	LocalImageAvailable func(runtime, image string) bool
	Progress            io.Writer
	Timeout             time.Duration

	// RegistryMirrors optionally overrides Trivy's native registry mirror
	// configuration. The default configures ArvanCloud and Liara as Docker Hub
	// mirrors. TrivyConfigPath may point at an existing trivy.yaml instead.
	RegistryMirrors map[string][]string
	TrivyConfigPath string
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
// It performs automatic registry fallback using explicit mappings and reports
// per-source progress to a.Progress (or stderr).
func (a *Adapter) ScanImage(ctx context.Context, image string) ([]findings.Finding, findings.CheckResult) {
	check := findings.CheckResult{Name: "trivy-image:" + image, VerificationMethod: findings.VerificationStatic}
	if strings.TrimSpace(image) == "" {
		check.Status = findings.CheckFailed
		check.Reason = "image reference is empty"
		return nil, check
	}

	pw := a.progressWriter()
	fmt.Fprintf(pw, "IMAGE: %s\n\n", image)

	// Remote-only mode: Trivy is invoked with --image-src remote, so image
	// manifests, metadata, and layers are retrieved directly from the registry
	// over HTTPS. No local Docker/containerd/Podman image store is used,
	// inspected, or required.
	fmt.Fprintf(pw, "- Image source: remote registry only (--image-src remote)\n")

	original, perr := ParseImageReference(image)
	if perr != nil {
		check.Status = findings.CheckFailed
		check.Reason = "invalid image reference: " + perr.Error()
		return nil, check
	}

	// Build remote attempts: original first, then explicit mapped fallbacks.
	type remoteAttempt struct {
		label string
		host  string
		image string
	}
	var attempts []remoteAttempt
	// Original / primary.
	attempts = append(attempts, remoteAttempt{
		label: registryDisplayName(original.Registry),
		host:  original.Registry,
		image: image,
	})
	for _, c := range resolveMappingCandidates(original, a.allRegistryMappings(), a.RegistryConfig.ImageMappings, a.userConfiguredRegistries()) {
		cr, err := ParseImageReference(c.Image)
		if err != nil {
			continue
		}
		attempts = append(attempts, remoteAttempt{
			label: c.Source,
			host:  cr.Registry,
			image: c.Image,
		})
	}
	// Dedup by image.
	dedup := []remoteAttempt{}
	seenImg := map[string]bool{}
	for _, at := range attempts {
		if seenImg[at.image] {
			continue
		}
		seenImg[at.image] = true
		dedup = append(dedup, at)
	}
	attempts = dedup

	// Status tracking for standard registries and user-configured.
	statusByHost := map[string]string{}
	for _, h := range standardRegistries {
		statusByHost[h] = "Skipped — no verified mapping"
	}
	userStatus := "Skipped — no verified mapping"
	userAttempted := false

	var lastErr error
	var lastStderr []byte
	var succeeded bool
	var usedSource string
	var resolvedDigest string
	var findingsOut []findings.Finding

	for _, at := range attempts {
		// Digest equivalence check.
		candRef, err := ParseImageReference(at.image)
		if err != nil {
			statusByHost[at.host] = "Failed — invalid reference"
			if !isStandardRegistry(at.host) {
				userStatus = "Failed — invalid reference"
				userAttempted = true
			}
			lastErr = err
			continue
		}
		// Carry the original digest when the candidate omits it.
		if candRef.Digest == "" && original.Digest != "" {
			candRef.Digest = original.Digest
		}
		if !DigestEquivalent(original, candRef) {
			msg := "Skipped — digest mismatch"
			if statusByHost[at.host] != "" {
				statusByHost[at.host] = msg
			}
			if !isStandardRegistry(at.host) {
				userStatus = msg
				userAttempted = true
			}
			continue
		}
		// Ensure digest carried in the scanned reference.
		scanRef := at.image
		if original.Digest != "" && !strings.Contains(at.image, "@") {
			scanRef = at.image + "@" + original.Digest
		}

		fs, c, kind := a.scanImageRef(ctx, image, scanRef)
		_ = kind
		if c.Status == findings.CheckCompleted {
			succeeded = true
			usedSource = at.label
			resolvedDigest = candRef.Digest
			findingsOut = fs
			statusByHost[at.host] = "Success"
			if !isStandardRegistry(at.host) {
				userStatus = "Success"
				userAttempted = true
			}
			break
		}
		// Failed.
		reason := c.Reason
		if reason == "" {
			reason = sanitize(string(lastStderr))
		}
		// Progress-friendly failure reason.
		failReason := progressFailureReason(c, lastStderr)
		line := "Failed — " + failReason
		if _, ok := statusByHost[at.host]; ok {
			statusByHost[at.host] = line
		} else {
			statusByHost[at.host] = line
		}
		if !isStandardRegistry(at.host) {
			userStatus = line
			userAttempted = true
		}
		lastErr = errors.New(c.Reason)
		if c.Error != "" {
			lastErr = errors.New(c.Reason + ": " + c.Error)
		}
		lastStderr = []byte(c.Error)
		_ = reason
	}

	// Print standard registry lines in fixed order.
	for _, h := range standardRegistries {
		name := standardRegistryNames[h]
		st := statusByHost[h]
		if st == "" {
			st = "Skipped — no verified mapping"
		}
		// If a registry was the primary host and not attempted? it has status.
		fmt.Fprintf(pw, "- %s: %s\n", name, st)
	}
	// User-configured registries line.
	if len(a.userConfiguredRegistries()) > 0 || userAttempted {
		if !userAttempted {
			userStatus = "Skipped — no verified mapping"
		}
		fmt.Fprintf(pw, "- User-configured registries: %s\n", userStatus)
	}

	if succeeded {
		check.Status = findings.CheckCompleted
		check.Reason = fmt.Sprintf("scanned image %s via %s; resolved_digest=%s; findings=%d", image, usedSource, resolvedDigest, len(findingsOut))
		return findingsOut, check
	}

	// Determine final status.
	finalStatus := findings.CheckFailed
	if lastErr == nil {
		// no attempts?
	}
	// If trivy binary missing, classify as skipped.
	if lastStderr != nil {
		if classifyTrivyError(errors.New("x"), lastStderr) == findings.CheckSkipped {
			finalStatus = findings.CheckSkipped
		}
	}
	// Also handle unavailable via kind: if all attempts skipped due to missing binary.
	check.Status = finalStatus
	if lastErr != nil && strings.Contains(strings.ToLower(lastErr.Error()), "executable file not found") {
		check.Status = findings.CheckSkipped
	}
	check.Reason = "No verified accessible image source was available."
	if lastErr != nil {
		check.Error = sanitize(lastErr.Error())
	}
	return nil, check
}

func (a *Adapter) scanImageRef(ctx context.Context, originalImage, scanRef string) ([]findings.Finding, findings.CheckResult, RegistryErrorKind) {
	check := findings.CheckResult{Name: "trivy-image:" + originalImage, VerificationMethod: findings.VerificationStatic}
	args := []string{"image", "--quiet", "--format", "json", "--scanners", "vuln,misconfig", "--image-src", "remote", "--skip-db-update", "--skip-java-db-update"}
	if strings.TrimSpace(a.CacheDir) != "" {
		args = append(args, "--cache-dir", a.CacheDir)
	}
	// Isolated image-layer cleanup: Trivy stores remote image layers under the
	// cache directory's fanal subtree. Remove that subtree after scanning so
	// extracted image contents are never silently retained. The vulnerability
	// database and other cache contents are preserved.
	if strings.TrimSpace(a.CacheDir) != "" {
		defer func() { _ = os.RemoveAll(filepath.Join(a.CacheDir, "fanal")) }()
	}
	// Use Trivy's native registry mirror support. Docker Hub mirrors are tried
	// before the source registry, while the original image reference is kept.
	if configPath, cleanup, err := a.writeTrivyMirrorConfig(); err == nil {
		args = append(args, "--config", configPath)
		defer cleanup()
	}
	args = append(args, scanRef)
	stdout, stderr, err := a.run(ctx, args...)
	if err != nil {
		check.Status = classifyTrivyError(err, stderr)
		check.Reason = trivyReason(check.Status, stderr)
		check.Error = sanitize(string(stderr))
		return nil, check, ClassifyRegistryError(err, stderr)
	}
	findingsOut, parseErr := parseTrivyReport(stdout, originalImage)
	if parseErr != nil {
		check.Status = findings.CheckFailed
		check.Reason = "failed to parse trivy JSON output"
		check.Error = sanitize(parseErr.Error())
		return nil, check, ErrRegistryUnknown
	}
	check.Status = findings.CheckCompleted
	check.Reason = fmt.Sprintf("scanned image %s; findings=%d", originalImage, len(findingsOut))
	return findingsOut, check, ""
}

func progressFailureReason(c findings.CheckResult, stderr []byte) string {
	msg := strings.ToLower(string(stderr))
	if c.Error != "" {
		msg = strings.ToLower(c.Error)
	}
	if msg == "" {
		msg = strings.ToLower(c.Reason)
	}
	if strings.Contains(msg, "403") {
		return "HTTP 403"
	}
	if strings.Contains(msg, "404") {
		return "HTTP 404"
	}
	if strings.Contains(msg, "timeout") || strings.Contains(msg, "deadline") {
		return "timeout"
	}
	if strings.Contains(msg, "no such host") || strings.Contains(msg, "dns") {
		return "DNS failure"
	}
	if strings.Contains(msg, "certificate") || strings.Contains(msg, "tls") || strings.Contains(msg, "x509") {
		return "TLS/certificate failure"
	}
	if strings.Contains(msg, "401") || strings.Contains(msg, "unauthorized") || strings.Contains(msg, "authentication") {
		return "authentication failure"
	}
	if strings.Contains(msg, "429") || strings.Contains(msg, "rate limit") {
		return "rate limited"
	}
	if strings.Contains(msg, "platform") || strings.Contains(msg, "architecture") {
		return "unsupported platform"
	}
	if strings.Contains(msg, "digest") {
		return "manifest or digest mismatch"
	}
	if strings.TrimSpace(c.Reason) != "" {
		// Try to extract HTTP status.
		if strings.Contains(c.Reason, "HTTP ") {
			return strings.TrimSpace(c.Reason)
		}
	}
	if c.Error != "" {
		return sanitize(c.Error)
	}
	return "failed"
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

// writeTrivyMirrorConfig creates a temporary Trivy configuration file enabling
// native registry mirrors. The caller must invoke the returned cleanup function
// after Trivy has finished.
func (a *Adapter) writeTrivyMirrorConfig() (string, func(), error) {
	if path := strings.TrimSpace(a.TrivyConfigPath); path != "" {
		return path, func() {}, nil
	}
	mirrors := a.RegistryMirrors
	if mirrors == nil {
		mirrors = map[string][]string{
			"index.docker.io": {"docker.arvancloud.ir", "docker-mirror.liara.ir"},
		}
	}
	var hosts []string
	for host := range mirrors {
		hosts = append(hosts, host)
	}
	sort.Strings(hosts)
	var b strings.Builder
	b.WriteString("registry:\n  mirrors:\n")
	for _, host := range hosts {
		b.WriteString("    " + host + ":\n")
		for _, mirror := range mirrors[host] {
			b.WriteString("      - " + strings.TrimSpace(mirror) + "\n")
		}
	}
	f, err := os.CreateTemp("", "helmtrace-trivy-*.yaml")
	if err != nil {
		return "", func() {}, err
	}
	if _, err := f.WriteString(b.String()); err != nil {
		_ = f.Close()
		_ = os.Remove(f.Name())
		return "", func() {}, err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(f.Name())
		return "", func() {}, err
	}
	return f.Name(), func() { _ = os.Remove(f.Name()) }, nil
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
