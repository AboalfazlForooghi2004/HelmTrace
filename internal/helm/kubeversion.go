package helm

import (
	"fmt"
	"runtime/debug"
	"strings"

	"helm.sh/helm/v3/pkg/chartutil"
)

// fallbackKubeVersion is used only when the linked client-go version cannot be
// read from build information. Keep it aligned with k8s.io/client-go in go.mod.
const fallbackKubeVersion = "v1.36.0"

const clientGoModule = "k8s.io/client-go"

// DefaultKubeVersion returns the Kubernetes version used for local rendering
// when none is given. The Helm SDK falls back to v1.20.0 unless the binary is
// built with Helm's own ldflags, which rejects charts with a modern kubeVersion
// constraint and renders .Capabilities.KubeVersion branches for an old cluster.
// Like Helm's Makefile, derive the version from the linked client-go module:
// client-go v0.X.Y corresponds to Kubernetes v1.X.
func DefaultKubeVersion() string {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return fallbackKubeVersion
	}
	for _, dep := range info.Deps {
		if dep.Path != clientGoModule {
			continue
		}
		if v := kubeVersionFromClientGo(dep.Version); v != "" {
			return v
		}
	}
	return fallbackKubeVersion
}

// kubeVersionFromClientGo maps a client-go module version such as v0.36.2 to
// the matching Kubernetes minor version, v1.36.0. It returns "" when the
// version does not have the expected v0.<minor>.<patch> form.
func kubeVersionFromClientGo(v string) string {
	parts := strings.SplitN(strings.TrimPrefix(v, "v"), ".", 3)
	// Minor 0 is a pseudo-version (v0.0.0-<date>-<commit>, for example from a
	// replace directive), not a Kubernetes release: use the fallback instead.
	if len(parts) < 2 || parts[0] != "0" || parts[1] == "" || parts[1] == "0" {
		return ""
	}
	for _, r := range parts[1] {
		if r < '0' || r > '9' {
			return ""
		}
	}
	return "v1." + parts[1] + ".0"
}

// resolveKubeVersion parses an explicit version, or the default when empty.
func resolveKubeVersion(v string) (*chartutil.KubeVersion, error) {
	if strings.TrimSpace(v) == "" {
		v = DefaultKubeVersion()
	}
	kv, err := chartutil.ParseKubeVersion(strings.TrimSpace(v))
	if err != nil {
		return nil, fmt.Errorf("invalid kube version %q: %w", v, err)
	}
	return kv, nil
}
