package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

func newCompletionTestRoot() *cobra.Command {
	return NewRootCommand(Options{Version: "test"})
}

func TestCompletionInstallRegistered(t *testing.T) {
	root := newCompletionTestRoot()
	completion, _, err := root.Find([]string{"completion"})
	if err != nil {
		t.Fatalf("find completion command: %v", err)
	}
	if completion.Name() != "completion" {
		t.Fatalf("expected completion command, got %q", completion.Name())
	}
	if _, _, err := root.Find([]string{"completion", "install"}); err != nil {
		t.Fatalf("install command not registered: %v", err)
	}
}

func TestCompletionHelpShowsInstallFirst(t *testing.T) {
	root := newCompletionTestRoot()
	completion, _, err := root.Find([]string{"completion"})
	if err != nil {
		t.Fatalf("find completion command: %v", err)
	}
	var out bytes.Buffer
	completion.SetOut(&out)
	completion.Help()
	help := out.String()

	idx := strings.Index(help, "Available Commands:")
	if idx < 0 {
		t.Fatalf("expected Available Commands section, got %q", help)
	}
	block := help[idx:]
	lines := strings.Split(block, "\n")
	if len(lines) < 2 {
		t.Fatalf("expected command list, got %q", help)
	}
	first := strings.TrimSpace(lines[1])
	if !strings.HasPrefix(first, "install") {
		t.Fatalf("expected install first in completion help, got %q", first)
	}
	for _, shell := range []string{"bash", "fish", "powershell", "zsh"} {
		if !strings.Contains(help, shell) {
			t.Fatalf("expected %q command in help, got %q", shell, help)
		}
	}
}

func TestCompletionDefaultsRecommendInstall(t *testing.T) {
	for _, args := range [][]string{{"completion"}, {"completion", "--help"}} {
		var out, errBuf bytes.Buffer
		code := Execute(args, &out, &errBuf)
		if code != ExitSuccess {
			t.Fatalf("%v: expected exit %d, got %d stderr=%s", args, ExitSuccess, code, errBuf.String())
		}
		output := out.String()
		for _, want := range []string{
			"Manage shell completions for HelmTrace.",
			"Recommended:",
			"helmtrace completion install",
			"This automatically detects your shell, installs HelmTrace",
			"completions, and configures them for future terminal sessions.",
		} {
			if !strings.Contains(output, want) {
				t.Fatalf("%v: expected output to contain %q, got %q", args, want, output)
			}
		}
		installIdx := strings.Index(output, "  install")
		bashIdx := strings.Index(output, "  bash")
		if installIdx < 0 || bashIdx < 0 || installIdx > bashIdx {
			t.Fatalf("%v: expected install before bash, got %q", args, output)
		}
	}
}

func TestCompletionInstallHelpDocumentsDetection(t *testing.T) {
	var out, errBuf bytes.Buffer
	code := Execute([]string{"completion", "install", "--help"}, &out, &errBuf)
	if code != ExitSuccess {
		t.Fatalf("expected exit %d, got %d stderr=%s", ExitSuccess, code, errBuf.String())
	}
	output := strings.ToLower(out.String())
	if !strings.Contains(output, "automatic") || !strings.Contains(output, "parent process") || !strings.Contains(output, "$shell") {
		t.Fatalf("expected automatic detection documentation, got %q", out.String())
	}
	if !strings.Contains(output, "asks") {
		t.Fatalf("expected ambiguous detection guidance, got %q", out.String())
	}
	for _, shell := range []string{"bash", "fish", "powershell", "zsh"} {
		if !strings.Contains(output, shell) {
			t.Fatalf("expected supported shell %q in install help, got %q", shell, out.String())
		}
	}
}

func TestCompletionGenerationCommands(t *testing.T) {
	cases := map[string]string{
		"bash":       "__start_helmtrace",
		"fish":       "complete -c helmtrace",
		"powershell": "Register-ArgumentCompleter",
		"zsh":        "#compdef helmtrace",
	}
	for shell, want := range cases {
		var out, errBuf bytes.Buffer
		code := Execute([]string{"completion", shell}, &out, &errBuf)
		if code != ExitSuccess {
			t.Fatalf("%s: expected exit %d, got %d stderr=%s", shell, ExitSuccess, code, errBuf.String())
		}
		if !strings.Contains(out.String(), want) {
			t.Fatalf("%s: expected completion script to contain %q", shell, want)
		}
	}
}

func TestCompletionInstallDetectsShell(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("SHELL", "/bin/zsh")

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
		t.Fatalf("expected zsh completion script content, got %q", string(content))
	}
	zshrc, err := os.ReadFile(filepath.Join(home, ".zshrc"))
	if err != nil {
		t.Fatalf("expected .zshrc to be configured: %v", err)
	}
	if !strings.Contains(string(zshrc), completionConfigMarker) {
		t.Fatalf("expected .zshrc to load completions, got %q", string(zshrc))
	}
}

func TestCompletionInstallExplicitShells(t *testing.T) {
	for _, tc := range []struct {
		shell string
		path  string
		check string
	}{
		{"bash", filepath.Join(".local", "share", "bash-completion", "completions", "helmtrace"), "__start_helmtrace"},
		{"fish", filepath.Join(".config", "fish", "completions", "helmtrace.fish"), "complete -c helmtrace"},
		{"powershell", filepath.Join(".local", "share", "helmtrace", "completions", "helmtrace.ps1"), "Register-ArgumentCompleter"},
	} {
		home := t.TempDir()
		t.Setenv("HOME", home)

		var out, errBuf bytes.Buffer
		code := Execute([]string{"completion", "install", tc.shell}, &out, &errBuf)
		if code != ExitSuccess {
			t.Fatalf("%s: expected exit %d, got %d stderr=%s", tc.shell, ExitSuccess, code, errBuf.String())
		}
		path := filepath.Join(home, tc.path)
		content, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("%s: expected completion at %s: %v", tc.shell, path, err)
		}
		if !strings.Contains(string(content), tc.check) {
			t.Fatalf("%s: unexpected completion content %q", tc.shell, string(content))
		}
	}
}
