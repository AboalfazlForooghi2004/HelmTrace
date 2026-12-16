package helm

import (
	"strings"
	"testing"
)

func TestKubeVersionFromClientGo(t *testing.T) {
	cases := map[string]string{
		"v0.36.2":                            "v1.36.0",
		"v0.30.0":                            "v1.30.0",
		"v0.37.0-alpha.1":                    "v1.37.0",
		"v1.2.3":                             "",
		"v0.":                                "",
		"v0.x.1":                             "",
		"(devel)":                            "",
		"":                                   "",
		"v0.0.0-20260101000000-abcdefabcdef": "v1.0.0",
	}
	for in, want := range cases {
		if got := kubeVersionFromClientGo(in); got != want {
			t.Errorf("kubeVersionFromClientGo(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestDefaultKubeVersionIsNotHelmLibraryFallback(t *testing.T) {
	// The Helm SDK's own fallback is v1.20.0; the default must be newer.
	kv, err := resolveKubeVersion("")
	if err != nil {
		t.Fatal(err)
	}
	if kv.Major != "1" || kv.Minor == "20" {
		t.Fatalf("default kube version = %s, want a current 1.x release", kv.Version)
	}
}

const kubeVersionChartYAML = `apiVersion: v2
name: kv
version: 0.1.0
kubeVersion: ">=1.23.0-0"
`

const kubeVersionTemplate = `apiVersion: v1
kind: ConfigMap
metadata:
  name: kv
data:
  minor: "{{ .Capabilities.KubeVersion.Minor }}"
`

func TestRenderChartWithModernKubeVersionConstraint(t *testing.T) {
	chart := writeChart(t, "kv", map[string]string{
		"Chart.yaml":               kubeVersionChartYAML,
		"templates/configmap.yaml": kubeVersionTemplate,
	})
	res, err := NewRenderer().Render(RenderOptions{ChartPath: chart})
	if err != nil {
		t.Fatalf("render with default kube version: %v", err)
	}
	if len(res.Files) == 0 || strings.Contains(res.Files[0].Content, `minor: "20"`) {
		t.Fatalf("rendered with Helm's v1.20 fallback:\n%v", res.Files)
	}
}

func TestRenderExplicitKubeVersion(t *testing.T) {
	chart := writeChart(t, "kv", map[string]string{
		"Chart.yaml":               kubeVersionChartYAML,
		"templates/configmap.yaml": kubeVersionTemplate,
	})
	res, err := NewRenderer().Render(RenderOptions{ChartPath: chart, KubeVersion: "1.29.4"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(res.Files[0].Content, `minor: "29"`) {
		t.Fatalf("explicit kube version not applied:\n%s", res.Files[0].Content)
	}

	if _, err := NewRenderer().Render(RenderOptions{ChartPath: chart, KubeVersion: "v1.22.0"}); err == nil ||
		!strings.Contains(err.Error(), "kubeVersion") {
		t.Fatalf("expected kubeVersion constraint error for v1.22.0, got %v", err)
	}
	if _, err := NewRenderer().Render(RenderOptions{ChartPath: chart, KubeVersion: "not-a-version"}); err == nil ||
		!strings.Contains(err.Error(), "invalid kube version") {
		t.Fatalf("expected invalid kube version error, got %v", err)
	}
}
