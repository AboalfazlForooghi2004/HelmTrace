package trivy

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/Masterminds/semver/v3"

	"github.com/helmtrace/helmtrace/internal/findings"
	"golang.org/x/term"
)

// Prompter asks a yes/no question. Callers must only invoke a Prompter when
// Manager.Interactive is true, so non-interactive execution never blocks.
type Prompter interface {
	Confirm(message string) (bool, error)
}

// TerminalPrompter reads confirmations from a terminal (or any reader). It
// keeps a persistent buffered reader so consecutive questions do not lose
// buffered input.
type TerminalPrompter struct {
	In     io.Reader
	Out    io.Writer
	reader *bufio.Reader
}

func NewTerminalPrompter(in io.Reader, out io.Writer) *TerminalPrompter {
	return &TerminalPrompter{In: in, Out: out}
}

func (p *TerminalPrompter) Confirm(message string) (bool, error) {
	if p.Out != nil {
		fmt.Fprintf(p.Out, "%s [y/N] ", message)
	}
	if p.reader == nil {
		in := p.In
		if in == nil {
			in = os.Stdin
		}
		p.reader = bufio.NewReader(in)
	}
	line, err := p.reader.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return false, fmt.Errorf("failed to read confirmation: %w", err)
	}
	answer := strings.ToLower(strings.TrimSpace(line))
	return answer == "y" || answer == "yes", nil
}

// IsInteractive reports whether in is a terminal. Piped input, CI, and
// non-file readers are treated as non-interactive.
func IsInteractive(in io.Reader) bool {
	f, ok := in.(*os.File)
	if !ok {
		return false
	}
	return term.IsTerminal(int(f.Fd()))
}

// DatabaseState describes the local vulnerability database preflight result.
type DatabaseState string

const (
	DatabaseCurrent  DatabaseState = "current"
	DatabaseOutdated DatabaseState = "outdated"
	DatabaseMissing  DatabaseState = "missing"
)

// DatabaseStatus is the Trivy vulnerability DB metadata reported by
// `trivy version --format json`.
type DatabaseStatus struct {
	State        DatabaseState
	Version      int
	UpdatedAt    time.Time
	NextUpdate   time.Time
	DownloadedAt time.Time
}

// Preparation describes the resolved Trivy installation and database state.
type Preparation struct {
	BinaryPath       string
	BinarySource     string
	Version          string
	CacheDir         string
	LatestVersion    string
	UpdateAvailable  bool
	TrivyDownloadURL string
	VersionCheck     *VersionCheck
	Database         DatabaseStatus
	// DBUpdated is true when the vulnerability database was downloaded or
	// updated during this invocation.
	DBUpdated bool
	// UsedOutdatedDatabase is true when an existing database was used even
	// though Trivy's own metadata says a newer database is available.
	UsedOutdatedDatabase bool
	// Warnings are user-facing, non-fatal messages (for example, an outdated
	// database used after a declined update).
	Warnings []string
	// DBRepository is the repository that successfully initialized or updated
	// the vulnerability database.
	DBRepository string
	// DBRepositoryAttempts records every repository attempted during a database
	// download, together with its error.
	DBRepositoryAttempts []DatabaseRepositoryAttempt
	// Checks reports installation and database status. Failed setup checks are
	// required so a requested image scan never appears clean.
	Checks []findings.CheckResult
}

// Manager resolves or installs Trivy and prepares its vulnerability database.
// Every side-effecting dependency is injectable so tests never download real
// artifacts, execute real installers, or touch the user's cache.
type Manager struct {
	// Binary is an optional explicit Trivy binary path/name.
	Binary     string
	CacheDir   string
	InstallDir string

	Run      CommandRunner
	LookPath func(string) (string, error)
	Download func(context.Context, string) ([]byte, error)
	Prompter Prompter

	Interactive bool
	GOOS        string
	GOARCH      string
	Now         func() time.Time

	ReleaseAPIURL string

	// DBRepository is an optional primary database repository override.
	DBRepository string
	// DBRepositories is an optional ordered list of database repositories to
	// attempt. When empty, DatabaseRepositories and then the built-in defaults
	// are used.
	DBRepositories []string
	// DatabaseRepositories is an alias for DBRepositories, accepted for
	// configuration compatibility.
	DatabaseRepositories []string

	// ProxyURL optionally overrides the HTTP/HTTPS proxy used for HelmTrace's
	// own downloads. When empty, standard HTTP_PROXY/HTTPS_PROXY/NO_PROXY
	// environment variables are honored.
	ProxyURL string
	// DownloadTimeout optionally overrides the timeout for HelmTrace's own
	// downloads. Zero means the default of five minutes.
	DownloadTimeout time.Duration
}

const (
	defaultReleaseAPIURL = "https://api.github.com/repos/aquasecurity/trivy/releases/latest"

	installPromptText = `HelmTrace uses Trivy for container image vulnerability scanning.

Trivy is not installed (~50 MB download).

Would you like HelmTrace to download and install Trivy
and initialize its vulnerability database?`
)

// DatabaseRepositoryAttempt records one repository attempt during a database
// download.
type DatabaseRepositoryAttempt struct {
	Repository string `json:"repository"`
	Error      string `json:"error,omitempty"`
}

// defaultDBRepositories contains only the GitHub-hosted (GHCR) Trivy
// vulnerability database repository. Trivy's other published locations
// (Docker Hub, AWS ECR, Google's mirror) are not used by default so that
// HelmTrace's database access stays on GitHub-hosted resources; users may
// override the list through HELMTRACE_TRIVY_DB_REPOSITORIES.
var defaultDBRepositories = []string{
	"ghcr.io/aquasecurity/trivy-db:2",
}

// NewManager returns a Manager with production defaults.
func NewManager() *Manager {
	m := &Manager{
		Run:           defaultRunner,
		LookPath:      exec.LookPath,
		Prompter:      NewTerminalPrompter(os.Stdin, os.Stderr),
		Interactive:   IsInteractive(os.Stdin),
		GOOS:          runtime.GOOS,
		GOARCH:        runtime.GOARCH,
		Now:           time.Now,
		ReleaseAPIURL: defaultReleaseAPIURL,
	}
	// Environment-based configuration. These are optional and never override
	// an explicitly assigned field; they keep official sources as defaults.
	if v := strings.TrimSpace(os.Getenv("HELMTRACE_TRIVY_BINARY_URL")); v != "" {
		m.ReleaseAPIURL = v
	}
	if v := strings.TrimSpace(os.Getenv("HELMTRACE_TRIVY_DB_REPOSITORIES")); v != "" {
		m.DBRepositories = splitRepositoryList(v)
	}
	if v := strings.TrimSpace(os.Getenv("HELMTRACE_DOWNLOAD_PROXY")); v != "" {
		m.ProxyURL = v
	}
	if v := strings.TrimSpace(os.Getenv("HELMTRACE_DOWNLOAD_TIMEOUT")); v != "" {
		if d, err := time.ParseDuration(v); err == nil && d > 0 {
			m.DownloadTimeout = d
		}
	}
	return m
}

// Prepare resolves Trivy, installs it (only with explicit interactive
// confirmation), inspects the vulnerability database, and prompts before any
// database download or update. It never silently installs or downloads.
func (m *Manager) Prepare(ctx context.Context) (*Preparation, error) {
	p := &Preparation{CacheDir: m.cacheDir()}

	binary, source, version, err := m.resolveBinary(ctx)
	installedNow := false
	if err != nil {
		if !m.Interactive {
			reason := "Trivy is not installed; interactive installation is unavailable in non-interactive execution."
			p.Checks = append(p.Checks, failedCheck("trivy-install", reason))
			return p, errors.New(reason)
		}
		ok, promptErr := m.confirm(installPromptText)
		if promptErr != nil {
			reason := "Trivy installation failed: " + promptErr.Error()
			p.Checks = append(p.Checks, failedCheck("trivy-install", reason))
			return p, errors.New(reason)
		}
		if !ok {
			reason := "Trivy installation declined by user."
			p.Checks = append(p.Checks, failedCheck("trivy-install", reason))
			return p, errors.New(reason)
		}
		binary, version, err = m.install(ctx)
		if err != nil {
			reason := "Trivy installation failed: " + err.Error()
			p.Checks = append(p.Checks, failedCheck("trivy-install", reason))
			return p, errors.New(reason)
		}
		installedNow = true
		source = "HelmTrace-managed"
		p.Checks = append(p.Checks, completedCheck("trivy-install",
			fmt.Sprintf("installed Trivy %s to %s (official checksum verified)", valueOrUnknown(version), binary)))
		// A fresh install is already the latest release; record a current
		// version check without any additional download.
		p.LatestVersion = version
		p.UpdateAvailable = false
		p.VersionCheck = &VersionCheck{
			InstalledVersion: version,
			LatestVersion:    version,
			Status:           "up to date",
		}
		p.Checks = append(p.Checks, completedCheck("trivy-version",
			fmt.Sprintf("TRIVY VERSION CHECK\n\nInstalled version: %s\nLatest version: %s\nStatus: Up to date", valueOrUnknown(version), valueOrUnknown(version))))
	} else {
		p.Checks = append(p.Checks, completedCheck("trivy-install",
			fmt.Sprintf("Trivy %s available (%s: %s)", valueOrUnknown(version), source, binary)))
		// Check for a newer stable release and optionally update with consent.
		newBinary, newVersion, uerr := m.checkAndUpdateBinary(ctx, binary, version, p)
		if uerr != nil {
			reason := uerr.Error()
			p.Checks = append(p.Checks, failedCheck("trivy-update", reason))
			return p, errors.New(reason)
		}
		if newBinary != "" && newBinary != binary {
			binary = newBinary
			version = newVersion
			source = "HelmTrace-managed"
		}
	}
	p.BinaryPath = binary
	p.BinarySource = source
	p.Version = version

	if err := m.prepareDatabase(ctx, binary, p, installedNow); err != nil {
		return p, err
	}
	return p, nil
}

// checkAndUpdateBinary compares an installed Trivy version with the latest stable
// GitHub release and, with explicit consent, downloads and installs it. It
// never updates silently. The existing binary is preserved if any step fails.
func (m *Manager) checkAndUpdateBinary(ctx context.Context, binary, installedVersion string, p *Preparation) (string, string, error) {
	rel, err := m.LatestRelease(ctx)
	if err != nil {
		p.Warnings = append(p.Warnings, "Trivy version check failed: "+err.Error())
		return binary, installedVersion, nil
	}
	latestVersion := strings.TrimPrefix(rel.TagName, "v")

	archiveName, archiveURL, err := pickArchive(rel, m.goos(), m.goarch())
	if err != nil {
		p.Warnings = append(p.Warnings, "Trivy update unavailable: "+err.Error())
		p.LatestVersion = latestVersion
		p.VersionCheck = &VersionCheck{
			InstalledVersion: installedVersion,
			LatestVersion:    latestVersion,
			Status:           "unsupported platform",
		}
		p.Checks = append(p.Checks, completedCheck("trivy-version",
			fmt.Sprintf("TRIVY VERSION CHECK\n\nInstalled version: %s\nLatest version: %s\nStatus: Unsupported platform", valueOrUnknown(installedVersion), valueOrUnknown(latestVersion))))
		return binary, installedVersion, nil
	}

	updateAvailable := CompareVersions(installedVersion, latestVersion) < 0
	p.LatestVersion = latestVersion
	p.UpdateAvailable = updateAvailable
	p.TrivyDownloadURL = archiveURL
	statusText := "Up to date"
	if updateAvailable {
		statusText = "Update available"
	}
	p.VersionCheck = &VersionCheck{
		InstalledVersion: installedVersion,
		LatestVersion:    latestVersion,
		Status:           strings.ToLower(strings.ReplaceAll(statusText, " ", "_")),
		DownloadURL:      archiveURL,
	}
	p.Checks = append(p.Checks, completedCheck("trivy-version",
		fmt.Sprintf("TRIVY VERSION CHECK\n\nInstalled version: %s\nLatest version: %s\nStatus: %s", valueOrUnknown(installedVersion), valueOrUnknown(latestVersion), statusText)))

	if !updateAvailable {
		return binary, installedVersion, nil
	}

	if !m.Interactive {
		p.Warnings = append(p.Warnings,
			fmt.Sprintf("Trivy update available (%s -> %s); non-interactive execution continues with the installed version. Download URL: %s", installedVersion, latestVersion, archiveURL))
		return binary, installedVersion, nil
	}

	message := fmt.Sprintf("Trivy update available.\nInstalled version: %s\nLatest version: %s\nDownload URL: %s\n\nUpdate Trivy now?", installedVersion, latestVersion, archiveURL)
	ok, promptErr := m.confirm(message)
	if promptErr != nil {
		return binary, installedVersion, promptErr
	}
	if !ok {
		p.Warnings = append(p.Warnings,
			fmt.Sprintf("Trivy update declined by user; using installed version %s", installedVersion))
		return binary, installedVersion, nil
	}

	newBinary, newVersion, err := m.install(ctx)
	if err != nil {
		reason := fmt.Sprintf("Trivy update failed: %s (existing binary preserved)", err.Error())
		// Best-effort mention of the archive that was attempted.
		_ = archiveName
		return binary, installedVersion, errors.New(reason)
	}
	p.Checks = append(p.Checks, completedCheck("trivy-update",
		fmt.Sprintf("updated Trivy from %s to %s", installedVersion, newVersion)))
	return newBinary, newVersion, nil
}

func (m *Manager) confirm(message string) (bool, error) {
	if m.Prompter == nil {
		return false, errors.New("confirmation prompt is not configured")
	}
	return m.Prompter.Confirm(message)
}

func (m *Manager) goos() string {
	if strings.TrimSpace(m.GOOS) != "" {
		return m.GOOS
	}
	return runtime.GOOS
}

func (m *Manager) goarch() string {
	if strings.TrimSpace(m.GOARCH) != "" {
		return m.GOARCH
	}
	return runtime.GOARCH
}

func (m *Manager) now() time.Time {
	if m.Now != nil {
		return m.Now()
	}
	return time.Now()
}

func (m *Manager) run(ctx context.Context, binary string, args ...string) ([]byte, []byte, error) {
	run := m.Run
	if run == nil {
		run = defaultRunner
	}
	return run(ctx, binary, args...)
}

func (m *Manager) cacheDir() string {
	if dir := strings.TrimSpace(m.CacheDir); dir != "" {
		return dir
	}
	if dir := strings.TrimSpace(os.Getenv("TRIVY_CACHE_DIR")); dir != "" {
		return dir
	}
	base, err := os.UserCacheDir()
	if err != nil {
		base = os.TempDir()
	}
	return filepath.Join(base, "trivy")
}

func (m *Manager) installDir() string {
	if dir := strings.TrimSpace(m.InstallDir); dir != "" {
		return dir
	}
	base, err := os.UserCacheDir()
	if err != nil {
		base = os.TempDir()
	}
	return filepath.Join(base, "helmtrace", "bin")
}

func (m *Manager) managedBinaryPath() string {
	return filepath.Join(m.installDir(), binaryName(m.goos()))
}

// ManagedBinaryPath returns the filesystem location of the HelmTrace-managed
// Trivy binary. It is exported for diagnostics and PATH integration helpers.
func (m *Manager) ManagedBinaryPath() string { return m.managedBinaryPath() }

// ManagedBinaryInstalled reports whether a HelmTrace-managed Trivy binary is
// present at the managed location.
func (m *Manager) ManagedBinaryInstalled() bool {
	info, err := os.Stat(m.managedBinaryPath())
	return err == nil && !info.IsDir()
}

// ManagedBinaryIsSymlink reports whether the managed Trivy path is a symlink.
// A symlink is treated as a potential conflict rather than a normal install.
func (m *Manager) ManagedBinaryIsSymlink() bool {
	info, err := os.Lstat(m.managedBinaryPath())
	return err == nil && info.Mode()&os.ModeSymlink != 0
}

// TrivyOnPATH resolves a trivy executable through the current PATH.
func (m *Manager) TrivyOnPATH() (string, bool) {
	path, err := m.lookPath("trivy")
	if err != nil {
		return "", false
	}
	return path, true
}

// ManagedTrivyOnPATH reports whether the trivy executable resolved from PATH
// is the HelmTrace-managed binary (following symlinks).
func (m *Manager) ManagedTrivyOnPATH() bool {
	path, ok := m.TrivyOnPATH()
	if !ok {
		return false
	}
	managed := m.managedBinaryPath()
	if sameManagedPath(path, managed) {
		return true
	}
	rp, err := filepath.EvalSymlinks(path)
	if err != nil {
		return false
	}
	rm, err := filepath.EvalSymlinks(managed)
	if err != nil {
		return false
	}
	return rp == rm
}

// ManagedBinaryVersion probes the managed binary without downloading anything.
func (m *Manager) ManagedBinaryVersion(ctx context.Context) (string, error) {
	if !m.ManagedBinaryInstalled() || m.ManagedBinaryIsSymlink() {
		return "", errors.New("managed Trivy binary is not installed")
	}
	return m.probe(ctx, m.managedBinaryPath())
}

func sameManagedPath(a, b string) bool {
	if a == b {
		return true
	}
	if filepath.Clean(a) == filepath.Clean(b) {
		return true
	}
	return filepath.Dir(a) == filepath.Dir(b) && filepath.Base(a) == filepath.Base(b)
}

func binaryName(goos string) string {
	if goos == "windows" {
		return "trivy.exe"
	}
	return "trivy"
}

// resolveBinary finds a usable Trivy binary from the explicit override, PATH,
// or a previous HelmTrace-managed installation.
func (m *Manager) resolveBinary(ctx context.Context) (path, source, version string, err error) {
	if explicit := strings.TrimSpace(m.Binary); explicit != "" {
		ver, probeErr := m.probe(ctx, explicit)
		if probeErr != nil {
			return "", "", "", fmt.Errorf("configured Trivy binary %q is not usable: %w", explicit, probeErr)
		}
		return explicit, "configured", ver, nil
	}
	if path, lookErr := m.lookPath("trivy"); lookErr == nil {
		if ver, probeErr := m.probe(ctx, path); probeErr == nil {
			return path, "PATH", ver, nil
		}
	}
	managed := m.managedBinaryPath()
	if info, statErr := os.Stat(managed); statErr == nil && !info.IsDir() {
		if ver, probeErr := m.probe(ctx, managed); probeErr == nil {
			return managed, "HelmTrace-managed", ver, nil
		}
	}
	return "", "", "", errors.New("Trivy is not installed")
}

func (m *Manager) lookPath(name string) (string, error) {
	look := m.LookPath
	if look == nil {
		look = exec.LookPath
	}
	return look(name)
}

func (m *Manager) probe(ctx context.Context, binary string) (string, error) {
	stdout, stderr, err := m.run(ctx, binary, "version", "--format", "json", "--cache-dir", m.cacheDir())
	if err != nil {
		return "", fmt.Errorf("%s", failureDetail(err, stderr))
	}
	var info trivyVersionInfo
	if err := json.Unmarshal(stdout, &info); err != nil {
		return "", fmt.Errorf("failed to parse `trivy version` output: %w", err)
	}
	return info.Version, nil
}

func (m *Manager) download(ctx context.Context, url string) ([]byte, error) {
	dl := m.Download
	if dl == nil {
		proxyURL := m.ProxyURL
		timeout := m.DownloadTimeout
		dl = func(c context.Context, u string) ([]byte, error) {
			return defaultDownload(c, u, proxyURL, timeout)
		}
	}
	return dl(ctx, url)
}

func defaultDownload(ctx context.Context, url string, proxyURL ...any) ([]byte, error) {
	// Backward-compatible wrapper: callers may pass proxy URL and timeout as
	// optional arguments, but the canonical implementation is below.
	_ = proxyURL
	// Delegate to the typed implementation using zero values unless overridden.
	var p string
	var t time.Duration
	if len(proxyURL) > 0 {
		if v, ok := proxyURL[0].(string); ok {
			p = v
		}
	}
	if len(proxyURL) > 1 {
		if v, ok := proxyURL[1].(time.Duration); ok {
			t = v
		}
	}
	return defaultDownloadImpl(ctx, url, p, t)
}

func defaultDownloadImpl(ctx context.Context, url string, proxyURL string, timeout time.Duration) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "helmtrace")
	if timeout <= 0 {
		timeout = 5 * time.Minute
	}
	transport := &http.Transport{}
	if strings.TrimSpace(proxyURL) != "" {
		if pu, perr := parseProxyURL(proxyURL); perr == nil {
			transport.Proxy = http.ProxyURL(pu)
		} else {
			return nil, perr
		}
	} else {
		transport.Proxy = http.ProxyFromEnvironment
	}
	client := &http.Client{Timeout: timeout, Transport: transport}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %s from %s", resp.Status, url)
	}
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("failed to read %s: %w", url, err)
	}
	return data, nil
}

func parseProxyURL(raw string) (*url.URL, error) {
	return url.Parse(strings.TrimSpace(raw))
}

// Release is the subset of the GitHub Releases API response that HelmTrace
// uses for Trivy version management.
type Release struct {
	TagName    string         `json:"tag_name"`
	Draft      bool           `json:"draft"`
	Prerelease bool           `json:"prerelease"`
	Assets     []ReleaseAsset `json:"assets"`
}

// ReleaseAsset is a downloadable file attached to a GitHub release.
type ReleaseAsset struct {
	Name               string `json:"name"`
	BrowserDownloadURL string `json:"browser_download_url"`
}

// VersionCheck summarizes an installed-vs-latest Trivy comparison.
type VersionCheck struct {
	InstalledVersion string `json:"installed_version"`
	LatestVersion    string `json:"latest_version"`
	Status           string `json:"status"`
	DownloadURL      string `json:"download_url,omitempty"`
}

// install downloads, checksum-verifies, and installs Trivy into a user-local
// HelmTrace-managed directory. It never uses sudo or system package managers.
func (m *Manager) install(ctx context.Context) (string, string, error) {
	goos, goarch := m.goos(), m.goarch()

	raw, err := m.download(ctx, m.releaseURL())
	if err != nil {
		return "", "", fmt.Errorf("failed to fetch official Trivy release metadata: %w", err)
	}
	var release Release
	if err := json.Unmarshal(raw, &release); err != nil {
		return "", "", fmt.Errorf("failed to parse official Trivy release metadata: %w", err)
	}
	if strings.TrimSpace(release.TagName) == "" {
		return "", "", errors.New("official Trivy release metadata did not include a version")
	}

	archiveName, archiveURL, err := pickArchive(release, goos, goarch)
	if err != nil {
		return "", "", err
	}
	checksumName, checksumURL, err := pickChecksums(release)
	if err != nil {
		return "", "", err
	}

	archive, err := m.download(ctx, archiveURL)
	if err != nil {
		return "", "", fmt.Errorf("failed to download %s: %w", archiveName, err)
	}
	checksums, err := m.download(ctx, checksumURL)
	if err != nil {
		return "", "", fmt.Errorf("failed to download %s: %w", checksumName, err)
	}
	want, err := checksumFor(checksums, archiveName)
	if err != nil {
		return "", "", err
	}
	got := sha256Hex(archive)
	if !strings.EqualFold(want, got) {
		return "", "", fmt.Errorf("checksum verification failed for %s: expected %s, got %s", archiveName, want, got)
	}

	binaryData, err := extractBinary(archive, goos)
	if err != nil {
		return "", "", fmt.Errorf("failed to extract %s: %w", archiveName, err)
	}
	dir := m.installDir()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", "", fmt.Errorf("failed to create HelmTrace-managed install directory %s: %w", dir, err)
	}
	dest := filepath.Join(dir, binaryName(goos))

	// Preserve any existing installation before replacing it, so an interrupted
	// or failed update can be rolled back to the previous binary.
	var backup string
	if info, statErr := os.Stat(dest); statErr == nil && !info.IsDir() {
		bf, berr := os.CreateTemp(dir, ".trivy-backup-*")
		if berr == nil {
			backup = bf.Name()
			_ = bf.Close()
			_ = os.Remove(backup)
			if rerr := os.Rename(dest, backup); rerr != nil {
				backup = ""
			}
		}
	}
	restoreBackup := func() {
		if backup == "" {
			return
		}
		_ = os.Rename(backup, dest)
		backup = ""
	}

	tmp, err := os.CreateTemp(dir, ".trivy-install-*")
	if err != nil {
		restoreBackup()
		return "", "", fmt.Errorf("failed to create temporary install file: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := func() { _ = os.Remove(tmpName) }
	if _, err := tmp.Write(binaryData); err != nil {
		_ = tmp.Close()
		cleanup()
		restoreBackup()
		return "", "", fmt.Errorf("failed to write Trivy binary: %w", err)
	}
	if err := tmp.Chmod(0o755); err != nil {
		_ = tmp.Close()
		cleanup()
		restoreBackup()
		return "", "", fmt.Errorf("failed to make Trivy binary executable: %w", err)
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		restoreBackup()
		return "", "", fmt.Errorf("failed to close Trivy binary: %w", err)
	}
	if err := os.Rename(tmpName, dest); err != nil {
		cleanup()
		restoreBackup()
		return "", "", fmt.Errorf("failed to install Trivy binary to %s: %w", dest, err)
	}

	version, err := m.probe(ctx, dest)
	if err != nil {
		_ = os.Remove(dest)
		restoreBackup()
		return "", "", fmt.Errorf("installed binary verification failed: %w", err)
	}
	if backup != "" {
		_ = os.Remove(backup)
	}
	return dest, version, nil
}

func (m *Manager) releaseURL() string {
	if strings.TrimSpace(m.ReleaseAPIURL) != "" {
		return m.ReleaseAPIURL
	}
	return defaultReleaseAPIURL
}

// LatestRelease fetches and validates the latest stable Trivy release from the
// configured GitHub Releases endpoint.
func (m *Manager) LatestRelease(ctx context.Context) (Release, error) {
	raw, err := m.download(ctx, m.releaseURL())
	if err != nil {
		return Release{}, fmt.Errorf("failed to fetch official Trivy release metadata: %w", err)
	}
	rel, err := ParseRelease(raw)
	if err != nil {
		return Release{}, fmt.Errorf("failed to parse official Trivy release metadata: %w", err)
	}
	if !IsStableRelease(rel) {
		return Release{}, errors.New("official Trivy release metadata is not a stable release")
	}
	return rel, nil
}

// latestRelease is an unexported alias used internally.
func (m *Manager) latestRelease(ctx context.Context) (Release, error) { return m.LatestRelease(ctx) }

// ParseRelease parses a GitHub Releases API response.
func ParseRelease(data []byte) (Release, error) {
	var r Release
	if err := json.Unmarshal(data, &r); err != nil {
		return r, fmt.Errorf("failed to parse Trivy release metadata: %w", err)
	}
	if strings.TrimSpace(r.TagName) == "" {
		return r, errors.New("Trivy release metadata did not include a version")
	}
	return r, nil
}

// ParseTrivyRelease is an alias for ParseRelease.
func ParseTrivyRelease(data []byte) (Release, error) { return ParseRelease(data) }

// IsStableRelease reports whether r is a stable (non-draft, non-prerelease)
// GitHub release with a parseable semantic version.
func IsStableRelease(r Release) bool {
	if r.Draft || r.Prerelease {
		return false
	}
	v, err := semver.NewVersion(strings.TrimPrefix(strings.TrimSpace(r.TagName), "v"))
	if err != nil {
		return false
	}
	return v.Prerelease() == ""
}

// IsStableVersion reports whether version has no prerelease component.
func IsStableVersion(version string) bool {
	v, err := semver.NewVersion(strings.TrimPrefix(strings.TrimSpace(version), "v"))
	if err != nil {
		return false
	}
	return v.Prerelease() == ""
}

// CompareVersions compares two (possibly v-prefixed) semantic versions.
// It returns -1 if a < b, 0 if equal, and 1 if a > b.
func CompareVersions(a, b string) int {
	va, erra := semver.NewVersion(strings.TrimPrefix(strings.TrimSpace(a), "v"))
	vb, errb := semver.NewVersion(strings.TrimPrefix(strings.TrimSpace(b), "v"))
	if erra != nil || errb != nil {
		// Fall back to lexicographic comparison for non-semver inputs.
		a = strings.TrimPrefix(strings.TrimSpace(a), "v")
		b = strings.TrimPrefix(strings.TrimSpace(b), "v")
		if a < b {
			return -1
		}
		if a > b {
			return 1
		}
		return 0
	}
	if va.LessThan(vb) {
		return -1
	}
	if vb.LessThan(va) {
		return 1
	}
	return 0
}

// LatestStableRelease selects the highest stable release from a list.
func LatestStableRelease(releases []Release) (Release, bool) {
	var best Release
	found := false
	for _, r := range releases {
		if !IsStableRelease(r) {
			continue
		}
		if !found || CompareVersions(strings.TrimPrefix(r.TagName, "v"), strings.TrimPrefix(best.TagName, "v")) > 0 {
			best = r
			found = true
		}
	}
	return best, found
}

func pickArchive(release Release, goos, goarch string) (name, url string, err error) {
	osToken, ok := osArtifactToken(goos)
	if !ok {
		return "", "", fmt.Errorf("unsupported operating system %q for automatic Trivy installation", goos)
	}
	archToken, ok := archArtifactToken(goarch)
	if !ok {
		return "", "", fmt.Errorf("unsupported architecture %q for automatic Trivy installation", goarch)
	}
	ext := ".tar.gz"
	if goos == "windows" {
		ext = ".zip"
	}
	version := strings.TrimPrefix(release.TagName, "v")
	want := fmt.Sprintf("trivy_%s_%s-%s%s", version, osToken, archToken, ext)
	for _, a := range release.Assets {
		if a.Name == want {
			return a.Name, a.BrowserDownloadURL, nil
		}
	}
	return "", "", fmt.Errorf("no official Trivy release artifact found for %s/%s (expected %s)", goos, goarch, want)
}

func pickChecksums(release Release) (name, url string, err error) {
	want := fmt.Sprintf("trivy_%s_checksums.txt", strings.TrimPrefix(release.TagName, "v"))
	for _, a := range release.Assets {
		if a.Name == want {
			return a.Name, a.BrowserDownloadURL, nil
		}
	}
	return "", "", fmt.Errorf("official Trivy checksums file %s was not found", want)
}

func osArtifactToken(goos string) (string, bool) {
	switch goos {
	case "linux":
		return "Linux", true
	case "darwin":
		return "macOS", true
	case "windows":
		return "windows", true
	default:
		return "", false
	}
}

func archArtifactToken(goarch string) (string, bool) {
	switch goarch {
	case "amd64":
		return "64bit", true
	case "arm64":
		return "ARM64", true
	case "arm":
		return "ARM", true
	case "386":
		return "32bit", true
	case "ppc64le":
		return "PPC64LE", true
	case "s390x":
		return "s390x", true
	default:
		return "", false
	}
}

func checksumFor(data []byte, filename string) (string, error) {
	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 2 {
			continue
		}
		name := strings.TrimPrefix(fields[len(fields)-1], "*")
		if name == filename || filepath.Base(name) == filename {
			return fields[0], nil
		}
	}
	if err := scanner.Err(); err != nil {
		return "", fmt.Errorf("failed to parse official checksums file: %w", err)
	}
	return "", fmt.Errorf("checksum for %s not found in official checksums file", filename)
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func extractBinary(archive []byte, goos string) ([]byte, error) {
	want := binaryName(goos)
	if goos == "windows" {
		zr, err := zip.NewReader(bytes.NewReader(archive), int64(len(archive)))
		if err != nil {
			return nil, fmt.Errorf("invalid zip archive: %w", err)
		}
		for _, f := range zr.File {
			if filepath.Base(f.Name) != want {
				continue
			}
			rc, err := f.Open()
			if err != nil {
				return nil, err
			}
			data, readErr := io.ReadAll(rc)
			_ = rc.Close()
			return data, readErr
		}
		return nil, fmt.Errorf("archive does not contain %s", want)
	}

	gz, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		return nil, fmt.Errorf("invalid gzip archive: %w", err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		if hdr.Typeflag != tar.TypeReg || filepath.Base(hdr.Name) != want {
			continue
		}
		return io.ReadAll(tr)
	}
	return nil, fmt.Errorf("archive does not contain %s", want)
}

type trivyVersionInfo struct {
	Version         string       `json:"Version"`
	VulnerabilityDB *trivyDBMeta `json:"VulnerabilityDB"`
}

type trivyDBMeta struct {
	Version      int       `json:"Version"`
	NextUpdate   time.Time `json:"NextUpdate"`
	UpdatedAt    time.Time `json:"UpdatedAt"`
	DownloadedAt time.Time `json:"DownloadedAt"`
}

// prepareDatabase inspects Trivy's own DB metadata and applies the interactive
// update/initialization workflow. A usable outdated database is kept when the
// user declines an update; a missing database is never downloaded silently.
func (m *Manager) prepareDatabase(ctx context.Context, binary string, p *Preparation, installConfirmed bool) error {
	info, err := m.inspect(ctx, binary)
	if err != nil {
		reason := err.Error()
		p.Checks = append(p.Checks, failedCheck("trivy-database", reason))
		return errors.New(reason)
	}
	p.Version = info.Version
	p.Database = databaseStatusFromInfo(info, m.now())

	switch p.Database.State {
	case DatabaseCurrent:
		p.Checks = append(p.Checks, completedCheck("trivy-database",
			fmt.Sprintf("vulnerability database is current (last updated %s)", formatTimestamp(p.Database.UpdatedAt))))
		return nil

	case DatabaseOutdated:
		lastUpdated := formatTimestamp(p.Database.UpdatedAt)
		if !m.Interactive {
			p.UsedOutdatedDatabase = true
			p.Warnings = append(p.Warnings,
				fmt.Sprintf("using outdated vulnerability database last updated %s; non-interactive execution does not update it", lastUpdated))
			p.Checks = append(p.Checks, completedCheck("trivy-database",
				fmt.Sprintf("using outdated vulnerability database (last updated %s); non-interactive execution does not update it", lastUpdated)))
			return nil
		}
		ok, promptErr := m.confirm(fmt.Sprintf("Vulnerability database is outdated.\nLast updated: %s\n\nUpdate vulnerability database now?", lastUpdated))
		if promptErr != nil {
			reason := "vulnerability database update prompt failed: " + promptErr.Error()
			p.Checks = append(p.Checks, failedCheck("trivy-database", reason))
			return errors.New(reason)
		}
		if !ok {
			p.UsedOutdatedDatabase = true
			p.Warnings = append(p.Warnings,
				fmt.Sprintf("using outdated vulnerability database last updated %s; update declined by user", lastUpdated))
			p.Checks = append(p.Checks, completedCheck("trivy-database",
				fmt.Sprintf("using outdated vulnerability database (last updated %s); update declined by user", lastUpdated)))
			return nil
		}
		repo, attempts, err := m.downloadDatabase(ctx, binary)
		p.DBRepositoryAttempts = attempts
		if err != nil {
			// The user explicitly asked to update the outdated database. A
			// failed update must not silently continue with stale data and
			// present the scan as complete.
			reason := fmt.Sprintf("vulnerability database update failed: %s; the existing database last updated %s was not used", summarizeDBAttempts(attempts, err), lastUpdated)
			p.Checks = append(p.Checks, failedCheck("trivy-database", reason))
			return errors.New(reason)
		}
		p.DBRepository = repo
		if err := m.verifyDatabaseAfterUpdate(ctx, binary, p); err != nil {
			reason := err.Error()
			p.Checks = append(p.Checks, failedCheck("trivy-database", reason))
			return errors.New(reason)
		}
		p.DBUpdated = true
		p.UsedOutdatedDatabase = false
		p.Checks = append(p.Checks, completedCheck("trivy-database",
			fmt.Sprintf("vulnerability database updated (last updated %s)", formatTimestamp(p.Database.UpdatedAt))))
		return nil

	case DatabaseMissing:
		if !m.Interactive && !installConfirmed {
			reason := "Vulnerability database not found; explicit database initialization is required in non-interactive execution."
			p.Checks = append(p.Checks, failedCheck("trivy-database", reason))
			return errors.New(reason)
		}
		// A confirmed Trivy installation already authorizes the initial
		// database download, so do not ask a second question for that case.
		if !installConfirmed {
			ok, promptErr := m.confirm("Vulnerability database not found.\n\nDownload vulnerability database now?")
			if promptErr != nil {
				reason := "vulnerability database download prompt failed: " + promptErr.Error()
				p.Checks = append(p.Checks, failedCheck("trivy-database", reason))
				return errors.New(reason)
			}
			if !ok {
				reason := "Vulnerability database download declined by user."
				p.Checks = append(p.Checks, failedCheck("trivy-database", reason))
				return errors.New(reason)
			}
		}
		repo, attempts, err := m.downloadDatabase(ctx, binary)
		p.DBRepositoryAttempts = attempts
		if err != nil {
			reason := "vulnerability database initialization failed: " + summarizeDBAttempts(attempts, err)
			p.Checks = append(p.Checks, failedCheck("trivy-database", reason))
			return errors.New(reason)
		}
		p.DBRepository = repo
		if err := m.verifyDatabaseAfterUpdate(ctx, binary, p); err != nil {
			reason := err.Error()
			p.Checks = append(p.Checks, failedCheck("trivy-database", reason))
			return errors.New(reason)
		}
		p.DBUpdated = true
		p.Checks = append(p.Checks, completedCheck("trivy-database",
			fmt.Sprintf("vulnerability database downloaded (last updated %s)", formatTimestamp(p.Database.UpdatedAt))))
		return nil
	}
	return nil
}

func (m *Manager) inspect(ctx context.Context, binary string) (trivyVersionInfo, error) {
	var info trivyVersionInfo
	stdout, stderr, err := m.run(ctx, binary, "version", "--format", "json", "--cache-dir", m.cacheDir())
	if err != nil {
		return info, fmt.Errorf("failed to inspect Trivy database metadata: %s", failureDetail(err, stderr))
	}
	if err := json.Unmarshal(stdout, &info); err != nil {
		return info, fmt.Errorf("failed to parse Trivy database metadata: %w", err)
	}
	return info, nil
}

func databaseStatusFromInfo(info trivyVersionInfo, now time.Time) DatabaseStatus {
	db := info.VulnerabilityDB
	if db == nil || db.Version == 0 || db.UpdatedAt.IsZero() {
		return DatabaseStatus{State: DatabaseMissing}
	}
	status := DatabaseStatus{
		State:        DatabaseCurrent,
		Version:      db.Version,
		UpdatedAt:    db.UpdatedAt,
		NextUpdate:   db.NextUpdate,
		DownloadedAt: db.DownloadedAt,
	}
	// Trivy's own freshness rule: a DB is outdated once NextUpdate has passed.
	if db.NextUpdate.IsZero() || !now.Before(db.NextUpdate) {
		status.State = DatabaseOutdated
	}
	return status
}

func (m *Manager) databaseRepositories() []string {
	var repos []string
	switch {
	case len(m.DBRepositories) > 0:
		repos = append(repos, m.DBRepositories...)
	case len(m.DatabaseRepositories) > 0:
		repos = append(repos, m.DatabaseRepositories...)
	case strings.TrimSpace(m.DBRepository) != "":
		repos = append(repos, strings.TrimSpace(m.DBRepository))
		for _, d := range defaultDBRepositories {
			if d != strings.TrimSpace(m.DBRepository) {
				repos = append(repos, d)
			}
		}
	default:
		repos = append(repos, defaultDBRepositories...)
	}
	return dedupStrings(repos)
}

func splitRepositoryList(v string) []string {
	var out []string
	for _, part := range strings.Split(v, ",") {
		part = strings.TrimSpace(part)
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}

func dedupStrings(in []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, v := range in {
		v = strings.TrimSpace(v)
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	return out
}

func (m *Manager) downloadDatabase(ctx context.Context, binary string) (string, []DatabaseRepositoryAttempt, error) {
	repos := m.databaseRepositories()
	var attempts []DatabaseRepositoryAttempt
	var lastErr error
	for _, repo := range repos {
		_, stderr, err := m.run(ctx, binary, "image", "--download-db-only", "--db-repository", repo, "--cache-dir", m.cacheDir())
		if err == nil {
			return repo, attempts, nil
		}
		detail := failureDetail(err, stderr)
		attempts = append(attempts, DatabaseRepositoryAttempt{Repository: repo, Error: detail})
		lastErr = fmt.Errorf("vulnerability database download failed from %s: %s", repo, detail)
	}
	if lastErr == nil {
		lastErr = errors.New("vulnerability database download failed: no repositories configured")
	}
	return "", attempts, lastErr
}

func (m *Manager) verifyDatabaseAfterUpdate(ctx context.Context, binary string, p *Preparation) error {
	info, err := m.inspect(ctx, binary)
	if err != nil {
		return fmt.Errorf("failed to verify vulnerability database after download: %w", err)
	}
	p.Database = databaseStatusFromInfo(info, m.now())
	if p.Database.State != DatabaseCurrent {
		return fmt.Errorf("vulnerability database verification failed: database reports %s after download", p.Database.State)
	}
	return nil
}

func summarizeDBAttempts(attempts []DatabaseRepositoryAttempt, fallback error) string {
	if len(attempts) == 0 {
		if fallback != nil {
			return sanitize(fallback.Error())
		}
		return "unknown error"
	}
	var parts []string
	for _, a := range attempts {
		err := strings.TrimSpace(a.Error)
		if err == "" {
			err = "unknown error"
		}
		parts = append(parts, fmt.Sprintf("%s: %s", a.Repository, err))
	}
	return strings.Join(parts, "; ")
}

func completedCheck(name, reason string) findings.CheckResult {
	return findings.CheckResult{
		Name:               name,
		Status:             findings.CheckCompleted,
		VerificationMethod: findings.VerificationStatic,
		Reason:             reason,
	}
}

func failedCheck(name, reason string) findings.CheckResult {
	return findings.CheckResult{
		Name:               name,
		Status:             findings.CheckFailed,
		VerificationMethod: findings.VerificationStatic,
		Required:           true,
		Reason:             reason,
	}
}

func failureDetail(err error, stderr []byte) string {
	if detail := sanitize(string(stderr)); detail != "" {
		return detail
	}
	if err != nil {
		return sanitize(err.Error())
	}
	return "unknown error"
}

func formatTimestamp(t time.Time) string {
	if t.IsZero() {
		return "unknown"
	}
	return t.UTC().Format(time.RFC3339)
}

func valueOrUnknown(v string) string {
	if strings.TrimSpace(v) == "" {
		return "unknown version"
	}
	return v
}
