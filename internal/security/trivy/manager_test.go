package trivy

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/helmtrace/helmtrace/internal/findings"
)

type scriptedPrompter struct {
	answers []bool
	err     error
	prompts []string
	calls   int
}

func (p *scriptedPrompter) Confirm(message string) (bool, error) {
	p.prompts = append(p.prompts, message)
	if p.err != nil {
		return false, p.err
	}
	if p.calls >= len(p.answers) {
		return false, errors.New("unexpected confirmation prompt")
	}
	answer := p.answers[p.calls]
	p.calls++
	return answer, nil
}

type fakeTrivy struct {
	version     string
	db          *trivyDBMeta
	updateTo    *trivyDBMeta
	updateErr   error
	updateCalls int
}

func (f *fakeTrivy) run(_ context.Context, name string, args ...string) ([]byte, []byte, error) {
	joined := strings.Join(args, " ")
	switch {
	case len(args) > 0 && args[0] == "version":
		info := trivyVersionInfo{Version: f.version, VulnerabilityDB: f.db}
		data, err := json.Marshal(info)
		return data, nil, err
	case len(args) > 0 && args[0] == "image" && strings.Contains(joined, "--download-db-only"):
		f.updateCalls++
		if f.updateErr != nil {
			return nil, []byte("simulated database download failure"), f.updateErr
		}
		f.db = f.updateTo
		return nil, nil, nil
	default:
		return nil, nil, fmt.Errorf("unexpected trivy invocation: %s %v", name, args)
	}
}

var (
	testNow     = time.Date(2026, 1, 2, 12, 0, 0, 0, time.UTC)
	currentMeta = &trivyDBMeta{
		Version:      2,
		UpdatedAt:    time.Date(2026, 1, 2, 6, 0, 0, 0, time.UTC),
		NextUpdate:   time.Date(2026, 1, 3, 6, 0, 0, 0, time.UTC),
		DownloadedAt: time.Date(2026, 1, 2, 6, 5, 0, 0, time.UTC),
	}
	outdatedMeta = &trivyDBMeta{
		Version:      2,
		UpdatedAt:    time.Date(2025, 12, 20, 6, 0, 0, 0, time.UTC),
		NextUpdate:   time.Date(2025, 12, 21, 6, 0, 0, 0, time.UTC),
		DownloadedAt: time.Date(2025, 12, 20, 6, 5, 0, 0, time.UTC),
	}
	refreshedMeta = &trivyDBMeta{
		Version:      2,
		UpdatedAt:    time.Date(2026, 1, 2, 11, 55, 0, 0, time.UTC),
		NextUpdate:   time.Date(2026, 1, 3, 11, 55, 0, 0, time.UTC),
		DownloadedAt: time.Date(2026, 1, 2, 11, 55, 0, 0, time.UTC),
	}
)

func newTestManager(t *testing.T, fake *fakeTrivy, prompter *scriptedPrompter) *Manager {
	t.Helper()
	dir := t.TempDir()
	m := &Manager{
		InstallDir:  filepath.Join(dir, "install"),
		CacheDir:    filepath.Join(dir, "cache"),
		Interactive: true,
		GOOS:        "linux",
		GOARCH:      "amd64",
		Now:         func() time.Time { return testNow },
		Run:         fake.run,
		LookPath:    func(string) (string, error) { return "", os.ErrNotExist },
		Prompter:    prompter,
		Download: func(_ context.Context, url string) ([]byte, error) {
			return releaseJSON(fake.version), nil
		},
	}
	return m
}

func TestPrepareExistingBinaryWithCurrentDB(t *testing.T) {
	fake := &fakeTrivy{version: "0.76.2", db: currentMeta}
	prompter := &scriptedPrompter{}
	m := newTestManager(t, fake, prompter)
	m.Binary = "/usr/local/bin/trivy"

	prep, err := m.Prepare(context.Background())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if prep.BinarySource != "configured" || prep.Version != "0.76.2" {
		t.Fatalf("unexpected preparation: %+v", prep)
	}
	if prep.Database.State != DatabaseCurrent {
		t.Fatalf("expected current DB, got %s", prep.Database.State)
	}
	if prep.DBUpdated || prep.UsedOutdatedDatabase {
		t.Fatalf("expected no DB update/usage flags, got %+v", prep)
	}
	if prompter.calls != 0 {
		t.Fatalf("expected no prompts for a current DB, got %v", prompter.prompts)
	}
	if fake.updateCalls != 0 {
		t.Fatalf("expected no DB download, got %d calls", fake.updateCalls)
	}
	assertCheckStatus(t, prep.Checks, "trivy-install", "completed")
	assertCheckStatus(t, prep.Checks, "trivy-database", "completed")
}

func TestPrepareMissingTrivyNonInteractiveFailsWithoutPrompt(t *testing.T) {
	fake := &fakeTrivy{version: "0.76.2", db: currentMeta}
	prompter := &scriptedPrompter{}
	m := newTestManager(t, fake, prompter)
	m.Interactive = false

	prep, err := m.Prepare(context.Background())
	if err == nil || !strings.Contains(err.Error(), "interactive installation is unavailable") {
		t.Fatalf("expected non-interactive installation error, got %v", err)
	}
	if prompter.calls != 0 {
		t.Fatalf("non-interactive execution must not prompt, got %v", prompter.prompts)
	}
	if prep.BinaryPath != "" {
		t.Fatalf("expected no resolved binary, got %q", prep.BinaryPath)
	}
	found := false
	for _, c := range prep.Checks {
		if c.Name == "trivy-install" && c.Status == "failed" && c.Required {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected failed required trivy-install check, got %+v", prep.Checks)
	}
}

func TestPrepareInstallDeclined(t *testing.T) {
	fake := &fakeTrivy{version: "0.76.2", db: currentMeta}
	prompter := &scriptedPrompter{answers: []bool{false}}
	m := newTestManager(t, fake, prompter)

	prep, err := m.Prepare(context.Background())
	if err == nil || err.Error() != "Trivy installation declined by user." {
		t.Fatalf("expected declined error, got %v", err)
	}
	if prompter.calls != 1 || !strings.Contains(prompter.prompts[0], "Trivy is not installed (~50 MB download)") {
		t.Fatalf("unexpected prompt: %v", prompter.prompts)
	}
	if _, statErr := os.Stat(filepath.Join(m.installDir(), "trivy")); !os.IsNotExist(statErr) {
		t.Fatalf("declined install must not write a binary")
	}
	if prep.BinaryPath != "" {
		t.Fatalf("expected no binary after decline")
	}
}

func releaseJSON(version string) []byte {
	return []byte(fmt.Sprintf(`{"tag_name":"v%s","assets":[
		{"name":"trivy_%s_Linux-64bit.tar.gz","browser_download_url":"https://example.test/archive"},
		{"name":"trivy_%s_checksums.txt","browser_download_url":"https://example.test/checksums"}
	]}`, version, version, version))
}

func fakeTarGz(t *testing.T, content []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	if err := tw.WriteHeader(&tar.Header{Name: "trivy", Mode: 0o755, Size: int64(len(content))}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(content); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestPrepareInstallAcceptedVerifiesChecksumAndInstalls(t *testing.T) {
	archive := fakeTarGz(t, []byte("fake trivy binary"))
	sum := sha256.Sum256(archive)
	hash := hex.EncodeToString(sum[:])
	fake := &fakeTrivy{version: "0.76.2", updateTo: refreshedMeta}
	prompter := &scriptedPrompter{answers: []bool{true}}
	m := newTestManager(t, fake, prompter)
	m.Download = func(_ context.Context, url string) ([]byte, error) {
		switch {
		case strings.Contains(url, "api.github"):
			return releaseJSON("0.76.2"), nil
		case strings.HasSuffix(url, "checksums"):
			return []byte(hash + "  trivy_0.76.2_Linux-64bit.tar.gz\n"), nil
		case strings.HasSuffix(url, "archive"):
			return archive, nil
		default:
			return nil, fmt.Errorf("unexpected download URL %s", url)
		}
	}

	prep, err := m.Prepare(context.Background())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	installed := filepath.Join(m.installDir(), "trivy")
	data, readErr := os.ReadFile(installed)
	if readErr != nil {
		t.Fatalf("expected installed binary: %v", readErr)
	}
	if string(data) != "fake trivy binary" {
		t.Fatalf("unexpected installed content: %q", string(data))
	}
	if prep.BinarySource != "HelmTrace-managed" || !strings.Contains(prep.Checks[0].Reason, "official checksum verified") {
		t.Fatalf("expected checksum-verified managed install, got %+v", prep)
	}
	if len(prompter.prompts) != 1 || !strings.Contains(prompter.prompts[0], "and initialize its vulnerability database") {
		t.Fatalf("install confirmation must be the only prompt, got %v", prompter.prompts)
	}
	if fake.updateCalls != 1 || !prep.DBUpdated {
		t.Fatalf("install confirmation must authorize the initial DB download, got calls=%d prep=%+v", fake.updateCalls, prep)
	}
	if prep.Database.State != DatabaseCurrent {
		t.Fatalf("expected initialized current DB, got %s", prep.Database.State)
	}
}

func TestInstallFailsOnChecksumMismatch(t *testing.T) {
	archive := fakeTarGz(t, []byte("fake trivy binary"))
	fake := &fakeTrivy{version: "0.76.2", db: currentMeta}
	prompter := &scriptedPrompter{answers: []bool{true}}
	m := newTestManager(t, fake, prompter)
	m.Download = func(_ context.Context, url string) ([]byte, error) {
		switch {
		case strings.Contains(url, "api.github"):
			return releaseJSON("0.76.2"), nil
		case strings.HasSuffix(url, "checksums"):
			return []byte(strings.Repeat("0", 64) + "  trivy_0.76.2_Linux-64bit.tar.gz\n"), nil
		case strings.HasSuffix(url, "archive"):
			return archive, nil
		}
		return nil, fmt.Errorf("unexpected URL %s", url)
	}

	_, err := m.Prepare(context.Background())
	if err == nil || !strings.Contains(err.Error(), "checksum verification failed") {
		t.Fatalf("expected checksum failure, got %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(m.installDir(), "trivy")); !os.IsNotExist(statErr) {
		t.Fatalf("unverified binary must not be installed")
	}
}

func TestInstallFailsWhenVersionMetadataMissing(t *testing.T) {
	fake := &fakeTrivy{version: "0.76.2", db: currentMeta}
	prompter := &scriptedPrompter{answers: []bool{true}}
	m := newTestManager(t, fake, prompter)
	m.Download = func(_ context.Context, url string) ([]byte, error) {
		switch {
		case strings.Contains(url, "api.github"):
			return []byte(`{"tag_name":"v0.76.2","assets":[]}`), nil
		}
		return nil, fmt.Errorf("unexpected URL %s", url)
	}

	_, err := m.Prepare(context.Background())
	if err == nil || !strings.Contains(err.Error(), "no official Trivy release artifact found") {
		t.Fatalf("expected artifact selection failure, got %v", err)
	}
}

func TestPrepareMissingDBDeclined(t *testing.T) {
	fake := &fakeTrivy{version: "0.76.2"}
	prompter := &scriptedPrompter{answers: []bool{false}}
	m := newTestManager(t, fake, prompter)
	m.Binary = "/usr/local/bin/trivy"

	prep, err := m.Prepare(context.Background())
	if err == nil || err.Error() != "Vulnerability database download declined by user." {
		t.Fatalf("expected declined DB error, got %v", err)
	}
	if fake.updateCalls != 0 {
		t.Fatalf("declined DB download must not run")
	}
	if prep.Database.State != DatabaseMissing {
		t.Fatalf("expected missing DB, got %s", prep.Database.State)
	}
	if len(prompter.prompts) != 1 || !strings.Contains(prompter.prompts[0], "Vulnerability database not found.") {
		t.Fatalf("unexpected prompts: %v", prompter.prompts)
	}
}

func TestPrepareMissingDBNonInteractive(t *testing.T) {
	fake := &fakeTrivy{version: "0.76.2"}
	prompter := &scriptedPrompter{}
	m := newTestManager(t, fake, prompter)
	m.Binary = "/usr/local/bin/trivy"
	m.Interactive = false

	_, err := m.Prepare(context.Background())
	if err == nil || !strings.Contains(err.Error(), "explicit database initialization is required") {
		t.Fatalf("expected explicit initialization error, got %v", err)
	}
	if prompter.calls != 0 {
		t.Fatalf("non-interactive execution must not prompt")
	}
	if fake.updateCalls != 0 {
		t.Fatalf("non-interactive execution must not download the DB")
	}
}

func TestPrepareMissingDBAccepted(t *testing.T) {
	fake := &fakeTrivy{version: "0.76.2", updateTo: refreshedMeta}
	prompter := &scriptedPrompter{answers: []bool{true}}
	m := newTestManager(t, fake, prompter)
	m.Binary = "/usr/local/bin/trivy"

	prep, err := m.Prepare(context.Background())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if fake.updateCalls != 1 || !prep.DBUpdated {
		t.Fatalf("expected one DB download, got calls=%d prep=%+v", fake.updateCalls, prep)
	}
	if prep.Database.State != DatabaseCurrent || prep.UsedOutdatedDatabase {
		t.Fatalf("unexpected database state: %+v", prep.Database)
	}
}

func TestPrepareOutdatedDBAcceptedUpdate(t *testing.T) {
	fake := &fakeTrivy{version: "0.76.2", db: outdatedMeta, updateTo: refreshedMeta}
	prompter := &scriptedPrompter{answers: []bool{true}}
	m := newTestManager(t, fake, prompter)
	m.Binary = "/usr/local/bin/trivy"

	prep, err := m.Prepare(context.Background())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if fake.updateCalls != 1 || !prep.DBUpdated {
		t.Fatalf("expected DB update, got calls=%d %+v", fake.updateCalls, prep)
	}
	if prep.UsedOutdatedDatabase {
		t.Fatalf("expected updated DB not to be marked outdated")
	}
	if len(prompter.prompts) != 1 || !strings.Contains(prompter.prompts[0], "Last updated: 2025-12-20T06:00:00Z") {
		t.Fatalf("unexpected prompts: %v", prompter.prompts)
	}
}

func TestPrepareOutdatedDBDeclinedUsesExistingDatabase(t *testing.T) {
	fake := &fakeTrivy{version: "0.76.2", db: outdatedMeta, updateTo: refreshedMeta}
	prompter := &scriptedPrompter{answers: []bool{false}}
	m := newTestManager(t, fake, prompter)
	m.Binary = "/usr/local/bin/trivy"

	prep, err := m.Prepare(context.Background())
	if err != nil {
		t.Fatalf("declining a DB update must not fail a usable scan: %v", err)
	}
	if fake.updateCalls != 0 {
		t.Fatalf("declined update must not download")
	}
	if !prep.UsedOutdatedDatabase || prep.DBUpdated {
		t.Fatalf("expected outdated DB usage, got %+v", prep)
	}
	if prep.Database.State != DatabaseOutdated {
		t.Fatalf("expected outdated state, got %s", prep.Database.State)
	}
	if len(prep.Warnings) != 1 || !strings.Contains(prep.Warnings[0], "2025-12-20T06:00:00Z") {
		t.Fatalf("expected outdated DB warning with timestamp, got %v", prep.Warnings)
	}
}

func TestPrepareOutdatedDBNonInteractiveUsesExistingDatabase(t *testing.T) {
	fake := &fakeTrivy{version: "0.76.2", db: outdatedMeta, updateTo: refreshedMeta}
	prompter := &scriptedPrompter{}
	m := newTestManager(t, fake, prompter)
	m.Binary = "/usr/local/bin/trivy"
	m.Interactive = false

	prep, err := m.Prepare(context.Background())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if prompter.calls != 0 || fake.updateCalls != 0 {
		t.Fatalf("non-interactive execution must not prompt or update")
	}
	if !prep.UsedOutdatedDatabase {
		t.Fatalf("expected outdated DB usage flag")
	}
}

func TestPrepareUpdateFailureDoesNotSilentlyUseOutdatedDatabase(t *testing.T) {
	fake := &fakeTrivy{version: "0.76.2", db: outdatedMeta, updateErr: errors.New("network down")}
	prompter := &scriptedPrompter{answers: []bool{true}}
	m := newTestManager(t, fake, prompter)
	m.Binary = "/usr/local/bin/trivy"

	prep, err := m.Prepare(context.Background())
	if err == nil {
		t.Fatalf("failed consented update must fail instead of using stale data: %+v", prep)
	}
	if !strings.Contains(err.Error(), "simulated database download failure") {
		t.Fatalf("expected exact update failure, got %v", err)
	}
	if prep.DBUpdated || prep.UsedOutdatedDatabase {
		t.Fatalf("no scan may claim an updated or intentionally outdated database: %+v", prep)
	}
	var failed *findings.CheckResult
	for i := range prep.Checks {
		if prep.Checks[i].Name == "trivy-database" && prep.Checks[i].Status == findings.CheckFailed {
			failed = &prep.Checks[i]
		}
	}
	if failed == nil || !failed.Required {
		t.Fatalf("failed database update must be a required failed check: %+v", prep.Checks)
	}
}

func TestPrepareExplicitMissingBinaryDoesNotFallBackToPath(t *testing.T) {
	fake := &fakeTrivy{version: "0.76.2", db: currentMeta}
	prompter := &scriptedPrompter{}
	m := newTestManager(t, fake, prompter)
	m.Binary = "/definitely/missing/trivy"
	lookedUp := false
	m.LookPath = func(string) (string, error) { lookedUp = true; return "/usr/bin/trivy", nil }
	m.Run = func(_ context.Context, name string, args ...string) ([]byte, []byte, error) {
		if name != m.Binary {
			t.Fatalf("explicit binary must be used directly, got %q", name)
		}
		return nil, []byte("no such file"), errors.New("exec: no such file")
	}
	m.Interactive = false

	if _, err := m.Prepare(context.Background()); err == nil {
		t.Fatal("explicit missing binary must fail")
	}
	if lookedUp {
		t.Fatal("explicit binary must not be resolved through PATH")
	}
}

func TestDatabaseStatusFreshnessUsesTrivyNextUpdate(t *testing.T) {
	if got := databaseStatusFromInfo(trivyVersionInfo{VulnerabilityDB: currentMeta}, testNow); got.State != DatabaseCurrent {
		t.Fatalf("expected current, got %s", got.State)
	}
	if got := databaseStatusFromInfo(trivyVersionInfo{VulnerabilityDB: outdatedMeta}, testNow); got.State != DatabaseOutdated {
		t.Fatalf("expected outdated, got %s", got.State)
	}
	if got := databaseStatusFromInfo(trivyVersionInfo{}, testNow); got.State != DatabaseMissing {
		t.Fatalf("expected missing, got %s", got.State)
	}
}

func assertCheckStatus(t *testing.T, checks []findings.CheckResult, name, status string) {
	t.Helper()
	for _, c := range checks {
		if c.Name == name {
			if string(c.Status) != status {
				t.Fatalf("check %s status=%s, want %s", name, c.Status, status)
			}
			return
		}
	}
	t.Fatalf("check %s not found in %+v", name, checks)
}
