package helm

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"helm.sh/helm/v3/pkg/chart/loader"
	"helm.sh/helm/v3/pkg/chartutil"
)

func TestRenderPackagedChartArchive(t *testing.T) {
	dir := writeChart(t, "packaged", map[string]string{
		"Chart.yaml": "apiVersion: v2\nname: packaged\nversion: 1.2.3\n",
		"templates/cm.yaml": `apiVersion: v1
kind: ConfigMap
metadata:
  name: {{ .Release.Name }}-cm
data:
  answer: "{{ .Values.answer }}"
`,
		"values.yaml": "answer: 41\n",
	})
	ch, err := loader.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	archive, err := chartutil.Save(ch, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(archive, "packaged-1.2.3.tgz") {
		t.Fatalf("unexpected archive name %s", archive)
	}

	res, err := NewRenderer().Render(RenderOptions{ChartPath: archive, SetValues: []string{"answer=42"}})
	if err != nil {
		t.Fatalf("render packaged chart: %v", err)
	}
	if res.ChartName != "packaged" || res.ChartVersion != "1.2.3" {
		t.Fatalf("unexpected chart metadata: %s %s", res.ChartName, res.ChartVersion)
	}
	if len(res.Files) == 0 || !strings.Contains(res.Files[0].Content, `answer: "42"`) {
		t.Fatalf("values not applied to packaged chart: %+v", res.Files)
	}
}

func TestRenderRejectsNonArchiveFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "values.yaml")
	if err := os.WriteFile(path, []byte("a: 1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := NewRenderer().Render(RenderOptions{ChartPath: path})
	if err == nil || !strings.Contains(err.Error(), "packaged chart (.tgz)") {
		t.Fatalf("expected a clear error for a non-chart file, got %v", err)
	}
}

func TestRenderRejectsCorruptArchive(t *testing.T) {
	path := filepath.Join(t.TempDir(), "broken-0.1.0.tgz")
	if err := os.WriteFile(path, []byte("not a gzip stream"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := NewRenderer().Render(RenderOptions{ChartPath: path}); err == nil {
		t.Fatal("expected an error for a corrupt archive")
	}
}

func TestIsChartArchive(t *testing.T) {
	for path, want := range map[string]bool{
		"a/podinfo-7.0.0.tgz": true, "x.TGZ": true, "x.tar.gz": true, "x.yaml": false, "dir": false,
	} {
		if got := IsChartArchive(path); got != want {
			t.Errorf("IsChartArchive(%q) = %v, want %v", path, got, want)
		}
	}
}
