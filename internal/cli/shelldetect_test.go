package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// setFakeProcessTree makes shell detection see names/parents instead of the
// real process tree. ppid is the parent of the HelmTrace process under test.
func setFakeProcessTree(t *testing.T, ppid int, names map[int]string, parents map[int]int) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("parent process inspection is not used on Windows")
	}
	origName, origParent, origPPID := shellProcessName, shellProcessPPID, shellParentPID
	shellParentPID = func() int { return ppid }
	shellProcessName = func(pid int) string { return names[pid] }
	shellProcessPPID = func(pid int) int { return parents[pid] }
	t.Cleanup(func() {
		shellProcessName, shellProcessPPID, shellParentPID = origName, origParent, origPPID
	})
}

func TestCompletionInstallDetectsParentShellOverShellEnv(t *testing.T) {
	// The login shell ($SHELL) is zsh, but the user started bash and ran
	// HelmTrace from it. bash completions must be installed.
	t.Run("bash parent with zsh login shell", func(t *testing.T) {
		home := t.TempDir()
		t.Setenv("HOME", home)
		t.Setenv("SHELL", "/bin/zsh")
		setFakeProcessTree(t, 100, map[int]string{100: "bash"}, map[int]int{100: 1})

		var out, errBuf bytes.Buffer
		code := Execute([]string{"completion", "install"}, &out, &errBuf)
		if code != ExitSuccess {
			t.Fatalf("expected exit %d, got %d stderr=%s", ExitSuccess, code, errBuf.String())
		}

		script := filepath.Join(home, ".local", "share", "bash-completion", "completions", "helmtrace")
		content, err := os.ReadFile(script)
		if err != nil {
			t.Fatalf("expected bash completion at %s: %v", script, err)
		}
		if !strings.Contains(string(content), "__start_helmtrace") {
			t.Fatalf("expected bash completion script, got %q", string(content))
		}
		bashrc, err := os.ReadFile(filepath.Join(home, ".bashrc"))
		if err != nil {
			t.Fatalf("expected .bashrc to be configured: %v", err)
		}
		if !strings.Contains(string(bashrc), completionConfigMarker) {
			t.Fatalf("expected .bashrc to load completions, got %q", string(bashrc))
		}
		if _, err := os.Stat(filepath.Join(home, ".zshrc")); !os.IsNotExist(err) {
			t.Fatalf("expected .zshrc to be untouched, got err=%v", err)
		}
		output := out.String()
		if !strings.Contains(output, "Detected active shell: bash (parent process)") {
			t.Fatalf("expected detected bash to be reported, got %q", output)
		}
		if !strings.Contains(output, script) {
			t.Fatalf("expected installation destination %q, got %q", script, output)
		}
	})

	// The login shell ($SHELL) is bash, but the active shell is zsh.
	t.Run("zsh parent with bash login shell", func(t *testing.T) {
		home := t.TempDir()
		t.Setenv("HOME", home)
		t.Setenv("SHELL", "/bin/bash")
		setFakeProcessTree(t, 200, map[int]string{200: "zsh"}, map[int]int{200: 1})

		var out, errBuf bytes.Buffer
		code := Execute([]string{"completion", "install"}, &out, &errBuf)
		if code != ExitSuccess {
			t.Fatalf("expected exit %d, got %d stderr=%s", ExitSuccess, code, errBuf.String())
		}

		script := filepath.Join(home, ".local", "share", "helmtrace", "completions", "_helmtrace")
		content, err := os.ReadFile(script)
		if err != nil {
			t.Fatalf("expected zsh completion at %s: %v", script, err)
		}
		if !strings.Contains(string(content), "#compdef helmtrace") {
			t.Fatalf("expected zsh completion script, got %q", string(content))
		}
		zshrc, err := os.ReadFile(filepath.Join(home, ".zshrc"))
		if err != nil {
			t.Fatalf("expected .zshrc to be configured: %v", err)
		}
		if !strings.Contains(string(zshrc), completionConfigMarker) {
			t.Fatalf("expected .zshrc to load completions, got %q", string(zshrc))
		}
		if _, err := os.Stat(filepath.Join(home, ".bashrc")); !os.IsNotExist(err) {
			t.Fatalf("expected .bashrc to be untouched, got err=%v", err)
		}
		if !strings.Contains(out.String(), "Detected active shell: zsh (parent process)") {
			t.Fatalf("expected detected zsh to be reported, got %q", out.String())
		}
	})
}

func TestCompletionInstallFallsBackToShellEnv(t *testing.T) {
	for _, tc := range []struct {
		name  string
		names map[int]string
		shell string
		want  string
		path  string
		check string
	}{
		{
			name:  "unknown parent process with valid SHELL",
			names: nil,
			shell: "/bin/fish",
			want:  "Detected active shell: fish ($SHELL)",
			path:  filepath.Join(".config", "fish", "completions", "helmtrace.fish"),
			check: "complete -c helmtrace",
		},
		{
			name:  "non-shell parent process with valid SHELL",
			names: map[int]string{400: "systemd"},
			shell: "/usr/local/bin/bash",
			want:  "Detected active shell: bash ($SHELL)",
			path:  filepath.Join(".local", "share", "bash-completion", "completions", "helmtrace"),
			check: "__start_helmtrace",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			t.Setenv("HOME", home)
			t.Setenv("SHELL", tc.shell)
			setFakeProcessTree(t, 400, tc.names, map[int]int{400: 1})

			var out, errBuf bytes.Buffer
			code := Execute([]string{"completion", "install"}, &out, &errBuf)
			if code != ExitSuccess {
				t.Fatalf("expected exit %d, got %d stderr=%s", ExitSuccess, code, errBuf.String())
			}
			content, err := os.ReadFile(filepath.Join(home, tc.path))
			if err != nil {
				t.Fatalf("expected completion at %s: %v", tc.path, err)
			}
			if !strings.Contains(string(content), tc.check) {
				t.Fatalf("unexpected completion content %q", string(content))
			}
			if !strings.Contains(out.String(), tc.want) {
				t.Fatalf("expected %q in output, got %q", tc.want, out.String())
			}
		})
	}
}

func TestCompletionInstallAmbiguousDetectionAsksForShell(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("SHELL", "")
	setFakeProcessTree(t, 500, nil, map[int]int{500: 1})

	var out, errBuf bytes.Buffer
	code := Execute([]string{"completion", "install"}, &out, &errBuf)
	if code == ExitSuccess {
		t.Fatalf("expected failure when the shell is ambiguous, got output %q", out.String())
	}
	stderr := errBuf.String()
	for _, want := range []string{"could not reliably detect the active shell", "specify one of: bash, fish, powershell, zsh"} {
		if !strings.Contains(stderr, want) {
			t.Fatalf("expected %q in error, got %q", want, stderr)
		}
	}
	if _, err := os.Stat(filepath.Join(home, ".local")); !os.IsNotExist(err) {
		t.Fatalf("expected no completion files to be written, got err=%v", err)
	}
	if _, err := os.Stat(filepath.Join(home, ".config")); !os.IsNotExist(err) {
		t.Fatalf("expected no completion files to be written, got err=%v", err)
	}
}

func TestCompletionInstallDetectsShellThroughWrappers(t *testing.T) {
	// bash -> sudo -> helmtrace: the wrapper is skipped, bash is detected.
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("SHELL", "/bin/zsh")
	setFakeProcessTree(t, 300, map[int]string{300: "sudo", 200: "bash"}, map[int]int{300: 200, 200: 1})

	var out, errBuf bytes.Buffer
	code := Execute([]string{"completion", "install"}, &out, &errBuf)
	if code != ExitSuccess {
		t.Fatalf("expected exit %d, got %d stderr=%s", ExitSuccess, code, errBuf.String())
	}
	script := filepath.Join(home, ".local", "share", "bash-completion", "completions", "helmtrace")
	if _, err := os.Stat(script); err != nil {
		t.Fatalf("expected bash completion at %s: %v", script, err)
	}
	if !strings.Contains(out.String(), "Detected active shell: bash (parent process)") {
		t.Fatalf("expected bash to be detected past the wrapper, got %q", out.String())
	}
}

func TestCompletionInstallExplicitShellOverridesDetection(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("SHELL", "/bin/zsh")
	setFakeProcessTree(t, 600, map[int]string{600: "zsh"}, map[int]int{600: 1})

	var out, errBuf bytes.Buffer
	code := Execute([]string{"completion", "install", "fish"}, &out, &errBuf)
	if code != ExitSuccess {
		t.Fatalf("expected exit %d, got %d stderr=%s", ExitSuccess, code, errBuf.String())
	}
	script := filepath.Join(home, ".config", "fish", "completions", "helmtrace.fish")
	if _, err := os.Stat(script); err != nil {
		t.Fatalf("expected fish completion at %s: %v", script, err)
	}
	if strings.Contains(out.String(), "Detected active shell") {
		t.Fatalf("expected no detection report for explicit shell, got %q", out.String())
	}
}

func TestParseProcStatPPID(t *testing.T) {
	cases := map[string]int{
		"1234 (bash) S 99 1234 1234 0 -1":        99,
		"1234 (tmux: server) S 1 1234 1234 0 -1": 1,
		"1234 (a b) c) R 42 1234 1234 0 -1":      42,
		"garbage":                                0,
		"1234 (bash)":                            0,
	}
	for stat, want := range cases {
		if got := parseProcStatPPID(stat); got != want {
			t.Fatalf("parseProcStatPPID(%q) = %d, want %d", stat, got, want)
		}
	}
}
