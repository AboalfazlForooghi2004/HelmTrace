# Download and build HelmTrace

The [installer](../../install.sh) downloads a source archive, builds the CLI with [Go 1.26.12 or later](https://go.dev/dl/) and installs it in `/usr/bin` by default. It requires `curl`, `tar` and a shell that supports `pipefail`. Use Bash if your default `sh` lacks that option.

## Install with curl

```bash
curl -fsSL https://raw.githubusercontent.com/hes4mak/HelmTrace/main/install.sh | sh
helmtrace version
```

The installer may request `sudo` to write to `/usr/bin`. To install without administrator privileges, choose a directory you can write to.

## Choose a custom install location

Download the script and review it before running it.

```bash
curl -fsSL https://raw.githubusercontent.com/hes4mak/HelmTrace/main/install.sh -o install.sh
cat install.sh
```

Set `INSTALL_DIR` to your preferred directory and add it to your `PATH`.

```bash
INSTALL_DIR="$HOME/.local/bin" bash install.sh
export PATH="$HOME/.local/bin:$PATH"
helmtrace version
```

To keep this directory on your `PATH` across sessions, add the `export` line to your shell startup file.

### Choose a source revision

The URL above downloads the installer from `main`. By default, the script builds the `v0.1.0` revision. Set `HELMTRACE_REF` to choose another branch, tag or commit. This example builds from `main` and installs in your home directory.

```bash
HELMTRACE_REF=main INSTALL_DIR="$HOME/.local/bin" bash install.sh
```

## Build from source

With Git and Go installed, clone the repository and build the CLI locally.

```bash
git clone https://github.com/hes4mak/HelmTrace.git
cd HelmTrace
go build -trimpath -o helmtrace .
./helmtrace version
```

Use a reviewed commit or tag when reproducibility is important. A Go module download may require network access during the build.

To install the resulting binary on Linux or macOS, run the following commands from the repository root.

```bash
mkdir -p "$HOME/.local/bin"
install -m 755 ./helmtrace "$HOME/.local/bin/helmtrace"
export PATH="$HOME/.local/bin:$PATH"
helmtrace version
```

[Shell completion and updates](../installation.md#shell-completion) · [Back to README](../../README.md)
