package kubernetes

import (
	"context"
	"fmt"
	"strings"

	"github.com/helmtrace/helmtrace/internal/collector/manifest"
	"helm.sh/helm/v3/pkg/action"
	"helm.sh/helm/v3/pkg/cli"
)

// ReleaseResolver resolves an installed Helm release manifest read-only.
type ReleaseResolver struct{}

func NewReleaseResolver() *ReleaseResolver { return &ReleaseResolver{} }

type ReleaseResult struct {
	Name      string
	Namespace string
	Chart     string
	Version   string
	Manifest  string
}

func (r *ReleaseResolver) Resolve(ctx context.Context, releaseName, namespace, kubeContext, kubeconfig string) (*ReleaseResult, error) {
	if strings.TrimSpace(releaseName) == "" {
		return nil, fmt.Errorf("release name is required")
	}
	if strings.TrimSpace(namespace) == "" {
		namespace = "default"
	}
	settings := cli.New()
	settings.SetNamespace(namespace)
	if kubeconfig != "" {
		settings.KubeConfig = kubeconfig
	}
	if kubeContext != "" {
		settings.KubeContext = kubeContext
	}
	cfg := new(action.Configuration)
	if err := cfg.Init(settings.RESTClientGetter(), namespace, "", func(string, ...interface{}) {}); err != nil {
		return nil, fmt.Errorf("init helm config: %w", sanitizeError(err))
	}
	get := action.NewGet(cfg)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	rel, err := get.Run(releaseName)
	if err != nil {
		return nil, fmt.Errorf("get release %q: %w", releaseName, sanitizeError(err))
	}
	chartName, chartVer := "", ""
	if rel.Chart != nil && rel.Chart.Metadata != nil {
		chartName = rel.Chart.Metadata.Name
		chartVer = rel.Chart.Metadata.Version
	}
	return &ReleaseResult{Name: rel.Name, Namespace: rel.Namespace, Chart: chartName, Version: chartVer, Manifest: rel.Manifest}, nil
}

// ManifestToInventory converts release manifest to inventory.
func ManifestToInventory(chartPath, namespace, manifestYAML string) (*manifest.Inventory, []string, error) {
	return manifest.BuildInventory(chartPath, namespace, []manifest.RenderedFile{{TemplatePath: "release-manifest", Content: manifestYAML}})
}

func sanitizeError(err error) error {
	if err == nil {
		return nil
	}
	msg := err.Error()
	lower := strings.ToLower(msg)
	for _, k := range []string{"token", "password", "secret", "bearer", "credential"} {
		if strings.Contains(lower, k) {
			return fmt.Errorf("[redacted]")
		}
	}
	return fmt.Errorf("%s", msg)
}
