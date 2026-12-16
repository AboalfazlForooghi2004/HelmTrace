package helm

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"helm.sh/helm/v3/pkg/action"
	"helm.sh/helm/v3/pkg/chart/loader"
	"helm.sh/helm/v3/pkg/cli"
	"helm.sh/helm/v3/pkg/cli/values"
	"helm.sh/helm/v3/pkg/getter"
)

// RenderOptions configures local chart rendering.
type RenderOptions struct {
	ChartPath   string
	Namespace   string
	ReleaseName string
	ValuesFiles []string
	SetValues   []string
	// KubeVersion is the Kubernetes version used for .Capabilities.KubeVersion
	// and the chart's kubeVersion constraint, like `helm template --kube-version`.
	// Empty means DefaultKubeVersion().
	KubeVersion string
}

// RenderedFile represents a rendered template output.
type RenderedFile struct {
	TemplatePath string
	Content      string
	// Hook is true when the file was rendered from a Helm hook template. Hook
	// resources are analyzed statically; they are never executed.
	Hook bool
}

// RenderResult contains rendered chart output.
type RenderResult struct {
	ChartPath    string
	ChartName    string
	ChartVersion string
	Namespace    string
	ReleaseName  string
	Files        []RenderedFile
}

// Renderer renders local Helm charts. It performs local rendering only and does not contact a cluster.
type Renderer struct{}

// NewRenderer creates a new local chart renderer.
func NewRenderer() *Renderer {
	return &Renderer{}
}

// Render loads, validates, and renders a local Helm chart.
func (r *Renderer) Render(opts RenderOptions) (*RenderResult, error) {
	if strings.TrimSpace(opts.ChartPath) == "" {
		return nil, fmt.Errorf("chart path is required")
	}
	chartPath, err := filepath.Abs(opts.ChartPath)
	if err != nil {
		return nil, fmt.Errorf("resolve chart path: %w", err)
	}
	info, err := os.Stat(chartPath)
	if err != nil {
		return nil, fmt.Errorf("chart path: %w", err)
	}
	switch {
	case info.IsDir():
		if _, err := os.Stat(filepath.Join(chartPath, "Chart.yaml")); err != nil {
			return nil, fmt.Errorf("chart is missing Chart.yaml: %w", err)
		}
	case info.Mode().IsRegular() && IsChartArchive(chartPath):
		// A packaged chart from `helm package` or `helm pull`. The Helm loader
		// reads it in memory; nothing is extracted to disk.
	default:
		return nil, fmt.Errorf("chart path must be a chart directory or a packaged chart (.tgz): %s", chartPath)
	}

	namespace := opts.Namespace
	if strings.TrimSpace(namespace) == "" {
		namespace = "default"
	}
	releaseName := opts.ReleaseName
	if strings.TrimSpace(releaseName) == "" {
		releaseName = "helmtrace-release"
	}

	cleanValueFiles, err := validateValuesFiles(opts.ValuesFiles)
	if err != nil {
		return nil, err
	}
	kubeVersion, err := resolveKubeVersion(opts.KubeVersion)
	if err != nil {
		return nil, err
	}

	chart, err := loader.Load(chartPath)
	if err != nil {
		return nil, fmt.Errorf("load chart: %s", redactSensitive(err.Error()))
	}
	if err := chart.Validate(); err != nil {
		return nil, fmt.Errorf("validate chart: %s", redactSensitive(err.Error()))
	}

	settings := cli.New()
	settings.SetNamespace(namespace)
	valOpts := &values.Options{ValueFiles: cleanValueFiles, Values: opts.SetValues}
	mergedVals, err := valOpts.MergeValues(getter.All(settings))
	if err != nil {
		return nil, fmt.Errorf("merge values: %s", redactSensitive(err.Error()))
	}

	cfg := new(action.Configuration)
	client := action.NewInstall(cfg)
	client.DryRun = true
	client.ReleaseName = releaseName
	client.Namespace = namespace
	client.Replace = true
	client.ClientOnly = true
	client.KubeVersion = kubeVersion
	// Include CRDs from the chart and its subcharts' crds/ directories, matching
	// `helm template --include-crds`. ClientOnly keeps this to rendering only:
	// CRDs are never installed or applied.
	client.IncludeCRDs = true
	// Hooks are still rendered into the release's hook list by the Helm engine;
	// disabling execution plus ClientOnly+DryRun guarantees they are never run.
	client.DisableHooks = true
	client.DisableOpenAPIValidation = true

	rel, err := client.Run(chart, mergedVals)
	if err != nil {
		return nil, fmt.Errorf("render chart: %s", redactSensitive(err.Error()))
	}

	files := make([]RenderedFile, 0, len(rel.Manifest)+len(rel.Hooks))
	if strings.TrimSpace(rel.Manifest) != "" {
		files = append(files, RenderedFile{TemplatePath: "manifest", Content: rel.Manifest})
	}
	// Include rendered hook resources in the static inventory. Helm's engine
	// separates hooks from the release manifest; this restores them with their
	// template path so hook annotations and evidence are preserved.
	for _, hook := range rel.Hooks {
		if hook == nil || strings.TrimSpace(hook.Manifest) == "" {
			continue
		}
		path := hook.Path
		if strings.TrimSpace(path) == "" {
			path = "hooks/" + strings.ToLower(hook.Kind) + "-" + hook.Name
		}
		content := hook.Manifest
		if !strings.HasPrefix(strings.TrimSpace(content), "# Source:") {
			content = "# Source: " + path + "\n" + content
		}
		files = append(files, RenderedFile{TemplatePath: path, Content: content, Hook: true})
	}

	// Normal manifests sort first so duplicate-resource precedence is stable.
	sort.SliceStable(files, func(i, j int) bool {
		if files[i].Hook != files[j].Hook {
			return !files[i].Hook
		}
		return files[i].TemplatePath < files[j].TemplatePath
	})
	return &RenderResult{
		ChartPath:    chartPath,
		ChartName:    chart.Metadata.Name,
		ChartVersion: chart.Metadata.Version,
		Namespace:    namespace,
		ReleaseName:  releaseName,
		Files:        files,
	}, nil
}

// IsChartArchive reports whether path names a packaged chart archive.
func IsChartArchive(path string) bool {
	lower := strings.ToLower(path)
	return strings.HasSuffix(lower, ".tgz") || strings.HasSuffix(lower, ".tar.gz")
}

func validateValuesFiles(paths []string) ([]string, error) {
	clean := make([]string, 0, len(paths))
	for _, p := range paths {
		if strings.TrimSpace(p) == "" {
			return nil, fmt.Errorf("values file path is empty")
		}
		abs, err := filepath.Abs(p)
		if err != nil {
			return nil, fmt.Errorf("resolve values file %q: %w", p, err)
		}
		info, err := os.Stat(abs)
		if err != nil {
			return nil, fmt.Errorf("values file %q: %w", p, err)
		}
		if info.IsDir() {
			return nil, fmt.Errorf("values file %q is a directory", p)
		}
		clean = append(clean, abs)
	}
	return clean, nil
}

func redactSensitive(msg string) string {
	// Helm/values errors may include sensitive values or rendered template content.
	// Redact conservatively while keeping a stable, actionable message.
	lower := strings.ToLower(msg)
	sensitiveMarkers := []string{
		"secret", "stringdata", "data:", "password", "passwd", "token", "apikey", "api_key", "credential",
		"privatekey", "private_key", "access_key", "secret_key", "certificate", "-----begin",
	}
	for _, m := range sensitiveMarkers {
		if strings.Contains(lower, m) {
			return "[redacted: potential sensitive content in render error]"
		}
	}
	// Render/values errors can also echo template or value content without obvious sensitive keywords.
	if strings.Contains(msg, "\n") || strings.Contains(msg, "map[") || strings.Contains(msg, "interface{}") {
		return "[redacted: render error details omitted to avoid exposing values]"
	}
	return msg
}
