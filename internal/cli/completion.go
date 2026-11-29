package cli

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/spf13/cobra"
)

const completionConfigMarker = "# HelmTrace shell completion"

var completionShells = []struct {
	Name  string
	Short string
}{
	{"install", "Automatically install shell completion"},
	{"bash", "Generate the autocompletion script for bash"},
	{"fish", "Generate the autocompletion script for fish"},
	{"powershell", "Generate the autocompletion script for powershell"},
	{"zsh", "Generate the autocompletion script for zsh"},
}

func newCompletionCommand(root *cobra.Command) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "completion",
		Short: "Manage shell completions for HelmTrace",
		Long: "Manage shell completions for HelmTrace.\n\n" +
			"Recommended:\n" +
			"  helmtrace completion install\n\n" +
			"This automatically detects your shell, installs HelmTrace\n" +
			"completions, and configures them for future terminal sessions.",
		Args: cobra.NoArgs,
	}
	cmd.AddCommand(newCompletionInstallCommand(root))
	for _, shell := range []string{"bash", "fish", "powershell", "zsh"} {
		cmd.AddCommand(newCompletionGenCommand(root, shell))
	}
	// Cobra sorts subcommands alphabetically, so a dedicated help function is
	// used to guarantee install is shown first without changing sorting for
	// the rest of the CLI.
	cmd.SetHelpFunc(renderCompletionHelp)
	return cmd
}

func renderCompletionHelp(cmd *cobra.Command, _ []string) {
	out := cmd.OutOrStdout()
	// Child commands inherit this help function; render their standard help
	// (description plus usage/flags) instead of the completion overview.
	if cmd.Name() != "completion" {
		if cmd.Long != "" {
			fmt.Fprintln(out, cmd.Long)
			fmt.Fprintln(out)
		}
		fmt.Fprint(out, cmd.UsageString())
		return
	}
	name := cmd.Root().Name()
	fmt.Fprintln(out, "Manage shell completions for HelmTrace.")
	fmt.Fprintln(out)
	fmt.Fprintln(out, "Recommended:")
	fmt.Fprintf(out, "  %s completion install\n\n", name)
	fmt.Fprintln(out, "This automatically detects your shell, installs HelmTrace")
	fmt.Fprintln(out, "completions, and configures them for future terminal sessions.")
	fmt.Fprintln(out)
	fmt.Fprintln(out, "Available Commands:")
	for _, shell := range completionShells {
		fmt.Fprintf(out, "  %-12s%s\n", shell.Name, shell.Short)
	}
}

func newCompletionGenCommand(root *cobra.Command, shell string) *cobra.Command {
	return &cobra.Command{
		Use:   shell,
		Short: fmt.Sprintf("Generate the autocompletion script for %s", shell),
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return writeCompletion(cmd.OutOrStdout(), root, shell)
		},
	}
}

func writeCompletion(w io.Writer, root *cobra.Command, shell string) error {
	switch shell {
	case "bash":
		return root.GenBashCompletionV2(w, true)
	case "fish":
		return root.GenFishCompletion(w, true)
	case "powershell":
		return root.GenPowerShellCompletionWithDesc(w)
	case "zsh":
		return root.GenZshCompletion(w)
	default:
		return fmt.Errorf("unsupported shell %q", shell)
	}
}

func newCompletionInstallCommand(root *cobra.Command) *cobra.Command {
	return &cobra.Command{
		Use:   "install [bash|fish|powershell|zsh]",
		Short: "Automatically install shell completion",
		Long: "Automatically install HelmTrace shell completions.\n\n" +
			"When no shell is given, HelmTrace inspects its parent process to identify\n" +
			"the shell you are actually using, because $SHELL only names your login\n" +
			"shell. $SHELL is used only as a fallback when the active shell cannot be\n" +
			"identified; if detection is still inconclusive, install stops and asks\n" +
			"you to name a shell instead of installing the wrong completion. The\n" +
			"completion script is written to a user-local directory and, when\n" +
			"necessary, the shell's startup file is updated so completions load in\n" +
			"future terminal sessions.\n\n" +
			"Supported shells: bash, fish, powershell, zsh.",
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			var detection shellDetection
			if len(args) == 1 {
				shell := normalizeShell(args[0])
				if shell == "" {
					return fmt.Errorf("unsupported shell %q; specify one of: bash, fish, powershell, zsh", args[0])
				}
				detection = shellDetection{Shell: shell, Source: "explicit"}
			} else {
				detection = detectShell()
			}
			if detection.Shell == "" {
				return fmt.Errorf("could not reliably detect the active shell; specify one of: bash, fish, powershell, zsh (for example: %s completion install bash)", cmd.Root().Name())
			}

			res, err := installCompletion(root, detection.Shell)
			if err != nil {
				return err
			}

			out := cmd.OutOrStdout()
			if detection.Source != "explicit" {
				fmt.Fprintf(out, "Detected active shell: %s (%s)\n", detection.Shell, detection.Source)
			}
			fmt.Fprintf(out, "Installed %s completion for HelmTrace at %s\n", res.Shell, res.ScriptPath)
			if res.ConfigPath != "" {
				fmt.Fprintf(out, "Configured %s to load completions in future sessions.\n", res.ConfigPath)
			}
			fmt.Fprintf(out, "Restart your shell or run: source %s\n", res.ScriptPath)
			return nil
		},
	}
}

type completionInstallResult struct {
	Shell      string
	ScriptPath string
	ConfigPath string
}

func installCompletion(root *cobra.Command, shell string) (completionInstallResult, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return completionInstallResult{}, fmt.Errorf("determine home directory: %w", err)
	}

	shell = normalizeShell(shell)
	if shell == "" {
		return completionInstallResult{}, fmt.Errorf("unsupported shell; specify one of: bash, fish, powershell, zsh")
	}

	res := completionInstallResult{Shell: shell}
	var configFile, configBlock string

	switch shell {
	case "bash":
		res.ScriptPath = filepath.Join(home, ".local", "share", "bash-completion", "completions", root.Name())
		configFile = filepath.Join(home, ".bashrc")
		configBlock = completionConfigMarker + "\n" +
			fmt.Sprintf("if [ -f %q ]; then\n  . %q\nfi\n", res.ScriptPath, res.ScriptPath)
	case "zsh":
		res.ScriptPath = filepath.Join(home, ".local", "share", root.Name(), "completions", "_"+root.Name())
		configFile = filepath.Join(home, ".zshrc")
		configBlock = completionConfigMarker + "\n" +
			fmt.Sprintf("if [ -d %q ]; then\n  fpath=(%q $fpath)\n  autoload -Uz compinit && compinit\nfi\n",
				filepath.Dir(res.ScriptPath), filepath.Dir(res.ScriptPath))
	case "fish":
		res.ScriptPath = filepath.Join(home, ".config", "fish", "completions", root.Name()+".fish")
		// Fish autoloads completions from this directory; no startup change needed.
	case "powershell":
		res.ScriptPath = filepath.Join(home, ".local", "share", root.Name(), "completions", root.Name()+".ps1")
		if runtime.GOOS == "windows" {
			configFile = filepath.Join(home, "Documents", "PowerShell", "Microsoft.PowerShell_profile.ps1")
		} else {
			configFile = filepath.Join(home, ".config", "powershell", "Microsoft.PowerShell_profile.ps1")
		}
		configBlock = completionConfigMarker + "\n" +
			fmt.Sprintf(". \"%s\"\n", res.ScriptPath)
	}

	if err := os.MkdirAll(filepath.Dir(res.ScriptPath), 0o755); err != nil {
		return completionInstallResult{}, fmt.Errorf("create completion directory: %w", err)
	}
	f, err := os.Create(res.ScriptPath)
	if err != nil {
		return completionInstallResult{}, fmt.Errorf("write completion script: %w", err)
	}
	if err := writeCompletion(f, root, shell); err != nil {
		f.Close()
		return completionInstallResult{}, fmt.Errorf("generate %s completion: %w", shell, err)
	}
	if err := f.Close(); err != nil {
		return completionInstallResult{}, fmt.Errorf("write completion script: %w", err)
	}

	if configFile == "" {
		return res, nil
	}

	updated, err := ensureConfigBlock(configFile, configBlock)
	if err != nil {
		return completionInstallResult{}, err
	}
	if updated {
		res.ConfigPath = configFile
	}
	return res, nil
}

// ensureConfigBlock appends block to path unless the HelmTrace marker is
// already present, reporting whether the file was modified.
func ensureConfigBlock(path, block string) (bool, error) {
	existing, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		return false, fmt.Errorf("read %s: %w", path, err)
	}
	if strings.Contains(string(existing), completionConfigMarker) {
		return false, nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return false, fmt.Errorf("create directory for %s: %w", path, err)
	}
	content := string(existing)
	if content != "" && !strings.HasSuffix(content, "\n") {
		content += "\n"
	}
	if content != "" {
		content += "\n"
	}
	content += block
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		return false, fmt.Errorf("update %s: %w", path, err)
	}
	return true, nil
}

func normalizeShell(shell string) string {
	name := strings.ToLower(strings.TrimSpace(filepath.Base(shell)))
	name = strings.TrimSuffix(name, ".exe")
	// Login shells are commonly invoked as "-bash" or "-zsh".
	name = strings.TrimPrefix(name, "-")
	switch name {
	case "bash", "fish", "zsh":
		return name
	case "powershell", "pwsh":
		return "powershell"
	default:
		return ""
	}
}
