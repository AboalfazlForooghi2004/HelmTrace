package cli

import (
	"context"
	"fmt"
	"path/filepath"
	goruntime "runtime"
	"runtime/debug"
	"strings"

	"github.com/helmtrace/helmtrace/internal/analyzer"
	"github.com/helmtrace/helmtrace/internal/collector/kubernetes"
	"github.com/helmtrace/helmtrace/internal/security/trivy"
	"github.com/spf13/cobra"
)

func newDoctorCommand(version string) *cobra.Command {
	var kubeContext string
	var kubeconfig string
	var trivyBinary string
	cmd := &cobra.Command{
		Use:   "doctor",
		Short: "Check HelmTrace environment and integrations",
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) > 0 {
				return fmt.Errorf("doctor does not accept arguments")
			}
			fmt.Fprintf(cmd.OutOrStdout(), "HelmTrace doctor\n")
			fmt.Fprintf(cmd.OutOrStdout(), "Version: %s\n", version)
			fmt.Fprintf(cmd.OutOrStdout(), "Go: %s\n", goruntime.Version())
			fmt.Fprintf(cmd.OutOrStdout(), "Helm: %s (embedded library)\n", moduleVersion("helm.sh/helm/v3"))

			cfg := kubernetes.ClientConfig{KubeContext: kubeContext, Kubeconfig: kubeconfig}
			if ctxName, cErr := kubernetes.CurrentContext(cfg); cErr != nil {
				fmt.Fprintf(cmd.OutOrStdout(), "Kube context: unavailable (%s)\n", cErr.Error())
			} else {
				fmt.Fprintf(cmd.OutOrStdout(), "Kube context: %s\n", ctxName)
			}

			client, _, err := kubernetes.NewClient(cfg)
			if err != nil {
				fmt.Fprintf(cmd.OutOrStdout(), "Kubernetes: unavailable (%s)\n", err.Error())
			} else {
				sv, sErr := client.Discovery().ServerVersion()
				if sErr != nil {
					fmt.Fprintf(cmd.OutOrStdout(), "Kubernetes: configured but unreachable (%s)\n", sErr.Error())
				} else {
					fmt.Fprintf(cmd.OutOrStdout(), "Kubernetes: reachable (read-only), server=%s\n", sv.GitVersion)
				}
			}

			adapter := trivy.NewAdapter(trivyBinary)
			ok, ver, tErr := adapter.Available(context.Background())
			if !ok || tErr != nil {
				fmt.Fprintf(cmd.OutOrStdout(), "Trivy: unavailable (%s)\n", trivyBinary)
			} else {
				fmt.Fprintf(cmd.OutOrStdout(), "Trivy: available (%s, binary=%s)\n", ver, trivyBinary)
			}

			// PATH and managed-installation diagnostics. These are read-only:
			// they never install, update, or download a vulnerability database.
			mgr := trivy.NewManager()
			managedPath := mgr.ManagedBinaryPath()
			managedInstalled := mgr.ManagedBinaryInstalled()
			managedSymlink := mgr.ManagedBinaryIsSymlink()
			systemPath, systemInstalled := mgr.TrivyOnPATH()
			managedOnPATH := systemInstalled && mgr.ManagedTrivyOnPATH()

			fmt.Fprintf(cmd.OutOrStdout(), "Trivy managed binary: %s\n", managedPath)
			switch {
			case managedSymlink:
				fmt.Fprintln(cmd.OutOrStdout(), "Trivy managed binary status: symlink or conflicting path detected; not treated as a normal HelmTrace installation")
			case managedInstalled:
				if v, err := mgr.ManagedBinaryVersion(context.Background()); err == nil && strings.TrimSpace(v) != "" {
					fmt.Fprintf(cmd.OutOrStdout(), "Trivy managed binary status: installed by HelmTrace (version=%s)\n", v)
				} else {
					fmt.Fprintln(cmd.OutOrStdout(), "Trivy managed binary status: installed by HelmTrace")
				}
			default:
				fmt.Fprintln(cmd.OutOrStdout(), "Trivy managed binary status: not installed")
			}
			if systemInstalled {
				fmt.Fprintf(cmd.OutOrStdout(), "Trivy on PATH: %s\n", systemPath)
			} else {
				fmt.Fprintln(cmd.OutOrStdout(), "Trivy on PATH: not found")
			}
			if managedInstalled && !managedSymlink {
				if managedOnPATH {
					fmt.Fprintln(cmd.OutOrStdout(), "Trivy PATH integration: managed binary is available through PATH")
				} else {
					fmt.Fprintln(cmd.OutOrStdout(), "Trivy PATH integration: managed binary is installed by HelmTrace but is not available through PATH")
					fmt.Fprintf(cmd.OutOrStdout(), "  HelmTrace continues to use its managed binary automatically; run %s --version to verify it directly.\n", managedPath)
					fmt.Fprintf(cmd.OutOrStdout(), "  To enable terminal access without sudo or system-wide installation, add %s to PATH in your shell startup file; HelmTrace does not modify shell configuration automatically.\n", filepath.Dir(managedPath))
				}
			} else if systemInstalled && !managedInstalled {
				fmt.Fprintln(cmd.OutOrStdout(), "Trivy PATH integration: system Trivy is available through PATH; HelmTrace does not overwrite or replace it")
			} else if managedSymlink {
				fmt.Fprintln(cmd.OutOrStdout(), "Trivy PATH integration: managed Trivy path is a symlink or conflicts with an existing binary; resolve it manually before enabling PATH access")
			}
			cacheDir, cachePresent := adapter.CacheStatus()
			switch {
			case cacheDir == "":
				fmt.Fprintln(cmd.OutOrStdout(), "Trivy DB/cache: location unknown; scans use --skip-db-update --skip-java-db-update and report DB/cache failures explicitly")
			case cachePresent:
				fmt.Fprintf(cmd.OutOrStdout(), "Trivy DB/cache: present (dir=%s); scans use --skip-db-update --skip-java-db-update\n", cacheDir)
			default:
				fmt.Fprintf(cmd.OutOrStdout(), "Trivy DB/cache: not found (dir=%s); with --image-scan, HelmTrace prompts before initializing the database and reports an incomplete scan in non-interactive execution\n", cacheDir)
			}
			fmt.Fprintln(cmd.OutOrStdout(), "Trivy scope: optional image vulnerability/misconfiguration scanning with --image-scan. HelmTrace uses an existing Trivy binary or offers a verified user-local install after confirmation; the vulnerability DB is initialized or updated only after confirmation")
			kubescapeIDs := analyzer.KubescapeControlIDs()
			fmt.Fprintf(cmd.OutOrStdout(), "Native Kubernetes Security Controls: always on (%d Kubescape-compatible controls: %s)\n", len(kubescapeIDs), strings.Join(kubescapeIDs, ","))
			fmt.Fprintln(cmd.OutOrStdout(), "Native Kubernetes Security Controls scope: a curated native subset on rendered/release manifests, or live-only resources in analyze when no chart/release manifest is available; no Kubescape binary, library, or framework download")
			fmt.Fprintln(cmd.OutOrStdout(), "Runtime collectors: native collection is available with --runtime-native (read-only pods/exec into existing Pods; requires pods/exec permission; creates no Kubernetes resources); exported socket evidence with --runtime-evidence <file> remains supported")
			return nil
		},
	}
	cmd.Flags().StringVar(&kubeContext, "context", "", "Kubeconfig context")
	cmd.Flags().StringVar(&kubeconfig, "kubeconfig", "", "Path to kubeconfig file")
	cmd.Flags().StringVar(&trivyBinary, "trivy-binary", "trivy", "Trivy binary name/path for availability check")
	return cmd
}

func moduleVersion(path string) string {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return "unknown"
	}
	if info.Main.Path == path && info.Main.Version != "" {
		return info.Main.Version
	}
	for _, dep := range info.Deps {
		if dep.Path == path {
			if dep.Replace != nil && dep.Replace.Version != "" {
				return dep.Replace.Version
			}
			if dep.Version != "" {
				return dep.Version
			}
		}
	}
	return "unknown"
}
