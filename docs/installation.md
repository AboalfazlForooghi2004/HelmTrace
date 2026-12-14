# Install and update HelmTrace

HelmTrace is built from Go source. The upstream main branch currently requires Go 1.26.12 or newer. The CLI reports v0.1.0; this is not a claim that a GitHub Release or downloadable binary exists.

## Build from source

```bash
git clone https://github.com/hes4mak/HelmTrace.git
cd HelmTrace
go build -trimpath -o helmtrace .
./helmtrace version
```

Use a reviewed commit or tag when reproducibility is important. A Go module download may require network access during the build.

## Install on Linux/macOS

```bash
mkdir -p "$HOME/.local/bin"
install -m 755 ./helmtrace "$HOME/.local/bin/helmtrace"
export PATH="$HOME/.local/bin:$PATH"
helmtrace version
```

Add the PATH entry to the appropriate shell startup configuration if necessary.

## Installer script

The repository includes a Bash installer that downloads an archive and builds the binary. Review the script before running it. Run from a clone of the repository:

```bash
HELMTRACE_REF=main INSTALL_DIR="$HOME/.local/bin" bash install.sh
```

Set `HELMTRACE_REF` to a reviewed branch or tag when needed. The script requires Bash, Go, curl and tar. Its default install directory is `/usr/bin`, so prefer an explicit user-local directory to avoid system changes.

## Shell completion

```bash
helmtrace completion install
# Or choose your shell explicitly:
helmtrace completion install bash
```

This opt-in command installs user-local completions and may update the shell startup configuration. Supported shells are bash, fish, PowerShell and zsh.

## Update or uninstall

To update a source build, review new commits, update the clone and rebuild. To uninstall a user-local installation, remove the binary at `$HOME/.local/bin/helmtrace` and any shell completion configuration you installed.

[Back to README](../README.md)
