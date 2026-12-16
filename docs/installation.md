# Install and update HelmTrace

The [download guide](installation/download-guide.md) covers the installer, custom directories and source builds. Both methods build HelmTrace locally with [Go 1.26.12 or later](https://go.dev/dl/).

- [Install with curl](installation/download-guide.md#install-with-curl)
- [Choose a custom install location](installation/download-guide.md#choose-a-custom-install-location)
- [Choose a source revision](installation/download-guide.md#choose-a-source-revision)
- [Build from source](installation/download-guide.md#build-from-source)

Verify that the installed CLI is on your `PATH`.

```bash
helmtrace version
```

## Shell completion

```bash
helmtrace completion install
# Or choose your shell explicitly:
helmtrace completion install bash
```

This opt-in command installs user-local completions and may update the shell startup configuration. Supported shells are bash, fish, PowerShell and zsh.

## Update or uninstall

To update a script installation, rerun the installer with your chosen revision and destination. To update a source build, review new commits, update the clone and rebuild. To uninstall a user-local installation, delete the `helmtrace` binary from your install directory and remove any shell completion configuration you added.

[Back to README](../README.md)
