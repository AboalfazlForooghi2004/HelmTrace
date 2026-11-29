package cli

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
)

// shellDetection records the shell HelmTrace decided to target and how it was
// identified, so installation can report it to the user.
type shellDetection struct {
	Shell  string
	Source string
}

// These indirections keep process inspection testable without depending on the
// real process tree of the test binary.
var (
	shellParentPID   = os.Getppid
	shellProcessName = processName
	shellProcessPPID = processParentPID
)

// shellMaxAncestorDepth bounds the walk up the process tree used to skip
// wrapper processes between the terminal's shell and HelmTrace.
const shellMaxAncestorDepth = 6

// shellWrappers are processes that commonly sit between an interactive shell
// and the command it launched; they are not the shell itself.
var shellWrappers = map[string]bool{
	"sudo": true, "su": true, "doas": true, "pkexec": true,
	"env": true, "nohup": true, "nice": true, "ionice": true,
	"time": true, "timeout": true, "xargs": true, "script": true,
	"sshd": true, "ssh": true, "tmux": true, "tmux: server": true,
	"screen": true, "login": true,
}

// detectShell identifies the shell HelmTrace is actually running under.
//
// $SHELL only names the login shell, which may differ from the terminal's
// current interactive shell (for example after running bash from zsh, or when
// a login shell is nested inside another shell). The parent process is
// therefore authoritative, and $SHELL is only consulted as a fallback when no
// interactive shell can be identified from the process tree.
func detectShell() shellDetection {
	if shell := detectParentShell(); shell != "" {
		return shellDetection{Shell: shell, Source: "parent process"}
	}
	if shell := detectShellFromEnv(); shell != "" {
		return shellDetection{Shell: shell, Source: "$SHELL"}
	}
	return shellDetection{}
}

// detectParentShell walks the process tree from HelmTrace's parent, skipping
// known wrapper processes such as sudo or tmux, and returns the first
// recognized interactive shell. It returns "" when the active shell cannot be
// identified reliably.
func detectParentShell() string {
	if runtime.GOOS == "windows" {
		// Windows shell detection relies on $SHELL / PowerShell defaults.
		return ""
	}
	pid := shellParentPID()
	for depth := 0; depth < shellMaxAncestorDepth && pid > 1; depth++ {
		name := shellProcessName(pid)
		if name == "" {
			return ""
		}
		if shell := normalizeShell(name); shell != "" {
			return shell
		}
		if !shellWrappers[name] {
			return ""
		}
		pid = shellProcessPPID(pid)
	}
	return ""
}

func detectShellFromEnv() string {
	if shell := os.Getenv("SHELL"); shell != "" {
		if s := normalizeShell(shell); s != "" {
			return s
		}
	}
	if runtime.GOOS == "windows" {
		return "powershell"
	}
	return ""
}

// processName returns the base name of the executable for pid, or "" when it
// cannot be determined.
func processName(pid int) string {
	if runtime.GOOS == "linux" {
		if data, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/comm"); err == nil {
			if name := baseProcessName(string(data)); name != "" {
				return name
			}
		}
		if target, err := os.Readlink("/proc/" + strconv.Itoa(pid) + "/exe"); err == nil {
			if name := baseProcessName(target); name != "" {
				return name
			}
		}
	}
	// Portable fallback for other Unix systems and for Linux without /proc.
	out, err := exec.Command("ps", "-o", "comm=", "-p", strconv.Itoa(pid)).Output()
	if err != nil {
		return ""
	}
	return baseProcessName(strings.SplitN(string(out), "\n", 2)[0])
}

// processParentPID returns the parent pid of pid, or 0 when it cannot be
// determined.
func processParentPID(pid int) int {
	if runtime.GOOS == "linux" {
		if data, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat"); err == nil {
			if ppid := parseProcStatPPID(string(data)); ppid > 0 {
				return ppid
			}
		}
	}
	out, err := exec.Command("ps", "-o", "ppid=", "-p", strconv.Itoa(pid)).Output()
	if err != nil {
		return 0
	}
	ppid, err := strconv.Atoi(strings.TrimSpace(string(out)))
	if err != nil || ppid < 0 {
		return 0
	}
	return ppid
}

// parseProcStatPPID extracts the parent pid from /proc/<pid>/stat. The comm
// field may contain spaces and parentheses, so parsing starts after the last
// closing parenthesis: pid (comm) state ppid ...
func parseProcStatPPID(stat string) int {
	end := strings.LastIndex(stat, ")")
	if end < 0 || end+1 >= len(stat) {
		return 0
	}
	fields := strings.Fields(stat[end+1:])
	if len(fields) < 2 {
		return 0
	}
	ppid, err := strconv.Atoi(fields[1])
	if err != nil {
		return 0
	}
	return ppid
}

// baseProcessName normalizes process names that may be full paths on some
// platforms (notably `ps -o comm=` on macOS).
func baseProcessName(name string) string {
	name = strings.TrimSpace(name)
	if name == "" {
		return ""
	}
	base := filepath.Base(name)
	if base == "." || base == string(filepath.Separator) {
		return ""
	}
	return base
}
