package manifest

import (
	"bufio"
	"fmt"
	"io"
	"strings"

	"sigs.k8s.io/yaml"
)

// ParseOptions configures manifest normalization.
type ParseOptions struct {
	ChartPath        string
	DefaultNamespace string
	TemplatePath     string
	// Hook records whether the document came from a Helm hook template.
	Hook bool
}

// ParseYAMLDocuments parses multi-document YAML into normalized resources.
// Empty documents and non-resource documents are safely skipped.
func ParseYAMLDocuments(reader io.Reader, opts ParseOptions) ([]Resource, []string, error) {
	var resources []Resource
	var warnings []string

	scanner := bufio.NewScanner(reader)
	// allow larger manifests
	buf := make([]byte, 0, 64*1024)
	scanner.Buffer(buf, 2*1024*1024)

	var doc strings.Builder
	docIndex := 0
	flush := func(content string) error {
		content = strings.TrimSpace(content)
		docIndex++
		if content == "" {
			return nil
		}
		res, skipReason, err := parseDocument(content, opts, docIndex-1)
		if err != nil {
			return fmt.Errorf("document %d: %w", docIndex-1, err)
		}
		if skipReason != "" {
			warnings = append(warnings, fmt.Sprintf("document %d: %s", docIndex-1, skipReason))
			return nil
		}
		if res != nil {
			resources = append(resources, *res)
		}
		return nil
	}

	for scanner.Scan() {
		line := scanner.Text()
		if isDocumentSeparator(line) {
			if err := flush(doc.String()); err != nil {
				return nil, warnings, err
			}
			doc.Reset()
			continue
		}
		doc.WriteString(line)
		doc.WriteByte('\n')
	}
	if err := scanner.Err(); err != nil {
		return nil, warnings, fmt.Errorf("scan manifests: %w", err)
	}
	if err := flush(doc.String()); err != nil {
		return nil, warnings, err
	}
	return resources, warnings, nil
}

func parseDocument(content string, opts ParseOptions, index int) (*Resource, string, error) {
	var obj map[string]any
	if err := yaml.Unmarshal([]byte(content), &obj); err != nil {
		return nil, "", fmt.Errorf("malformed YAML: %w", err)
	}
	if len(obj) == 0 {
		return nil, "", nil
	}
	apiVersion, _ := obj["apiVersion"].(string)
	kind, _ := obj["kind"].(string)
	if strings.TrimSpace(apiVersion) == "" || strings.TrimSpace(kind) == "" {
		return nil, "skipped non-resource document (missing apiVersion/kind)", nil
	}

	metadata, _ := obj["metadata"].(map[string]any)
	name := stringField(metadata, "name")
	namespace := stringField(metadata, "namespace")
	templatePath := templatePathFromSource(content, obj)
	if templatePath == "" && opts.TemplatePath != "" && opts.TemplatePath != "manifest" {
		templatePath = opts.TemplatePath
	}
	if strings.TrimSpace(name) == "" {
		return nil, fmt.Sprintf("skipped invalid resource %s/%s (missing metadata.name)%s", apiVersion, kind, formatSource(templatePath)), nil
	}
	if isClusterScopedKind(kind) {
		namespace = ""
	} else if namespace == "" {
		namespace = opts.DefaultNamespace
	}
	labels := stringMapField(metadata, "labels")
	annotations := stringMapField(metadata, "annotations")

	return &Resource{
		APIVersion:  apiVersion,
		Kind:        kind,
		Namespace:   namespace,
		Name:        name,
		Labels:      labels,
		Annotations: annotations,
		Source: SourceRef{
			ChartPath:     opts.ChartPath,
			TemplatePath:  templatePath,
			DocumentIndex: index,
			Hook:          opts.Hook,
		},
		Raw: obj,
	}, "", nil
}

func stringField(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	v, _ := m[key].(string)
	return v
}

func stringMapField(m map[string]any, key string) map[string]string {
	if m == nil {
		return nil
	}
	raw, ok := m[key].(map[string]any)
	if !ok {
		return nil
	}
	out := make(map[string]string, len(raw))
	for k, v := range raw {
		if s, ok := v.(string); ok {
			out[k] = s
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func templatePathFromSource(content string, obj map[string]any) string {
	// Helm commonly includes "# Source: chart/templates/file.yaml" comments.
	scanner := bufio.NewScanner(strings.NewReader(content))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if strings.HasPrefix(line, "# Source:") {
			return strings.TrimSpace(strings.TrimPrefix(line, "# Source:"))
		}
	}
	// Fallback to annotation sometimes present in templates.
	if meta, ok := obj["metadata"].(map[string]any); ok {
		if ann, ok := meta["annotations"].(map[string]any); ok {
			if s, ok := ann["helm.sh/template-file"].(string); ok {
				return s
			}
		}
	}
	return ""
}

func isClusterScopedKind(kind string) bool {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "namespace",
		"node",
		"persistentvolume",
		"clusterrole",
		"clusterrolebinding",
		"customresourcedefinition",
		"apiservice",
		"certificatesigningrequest",
		"mutatingwebhookconfiguration",
		"validatingwebhookconfiguration",
		"validatingadmissionpolicy",
		"validatingadmissionpolicybinding",
		"storageclass",
		"csidriver",
		"csinode",
		"volumeattachment",
		"priorityclass",
		"ingressclass",
		"runtimeclass",
		"flowcontrolschema",
		"prioritylevelconfiguration":
		return true
	default:
		return false
	}
}

func formatSource(templatePath string) string {
	if strings.TrimSpace(templatePath) == "" {
		return ""
	}
	return " from " + templatePath
}

func isDocumentSeparator(line string) bool {
	trimmed := strings.TrimSpace(line)
	if !strings.HasPrefix(trimmed, "---") {
		return false
	}
	rest := strings.TrimSpace(strings.TrimPrefix(trimmed, "---"))
	return rest == "" || strings.HasPrefix(rest, "#")
}
