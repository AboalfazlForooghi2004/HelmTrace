package analyzer

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/helmtrace/helmtrace/internal/findings"

	"helm.sh/helm/v3/pkg/chart/loader"
)

// PVCCoverageAnalyzer emits an informational warning when a rendered chart
// contains workload pods but no PersistentVolumeClaim is defined either
// directly or indirectly. It is deliberately not a security severity: many
// charts are stateless, and storage may be provisioned outside the chart.
type PVCCoverageAnalyzer struct{}

func NewPVCCoverageAnalyzer() *PVCCoverageAnalyzer { return &PVCCoverageAnalyzer{} }

func (a *PVCCoverageAnalyzer) Name() string { return "pvc-coverage" }

func (a *PVCCoverageAnalyzer) Analyze(_ context.Context, input Input) ([]findings.Finding, []findings.CheckResult, error) {
	// A local chart is required. Release-manifest analysis cannot tell whether
	// an absent PVC was omitted by the chart or managed outside it.
	if strings.TrimSpace(input.ChartPath) == "" {
		return nil, []findings.CheckResult{{
			Name: a.Name(), Status: findings.CheckNotApplicable, VerificationMethod: findings.VerificationStatic,
			Reason: "no local chart path; chart-defined PVC coverage is not applicable to release-manifest-only analysis",
		}}, nil
	}
	if input.Inventory == nil {
		return nil, []findings.CheckResult{{
			Name: a.Name(), Status: findings.CheckFailed, VerificationMethod: findings.VerificationStatic,
			Reason: "missing manifest inventory", Error: "inventory is nil",
		}}, nil
	}

	hasPVC := false
	hasIndirectPVC := false
	workloadPods := 0
	externalClaims := 0

	for _, r := range input.Inventory.Resources {
		switch strings.ToLower(r.Kind) {
		case "persistentvolumeclaim":
			hasPVC = true
		case "statefulset":
			if spec, ok := r.Raw["spec"].(map[string]any); ok {
				if templates, ok := spec["volumeClaimTemplates"].([]any); ok && len(templates) > 0 {
					hasIndirectPVC = true
				}
			}
		}

		pt, ok := extractPodTemplate(r)
		if !ok || !pt.IsWorkloadPod {
			continue
		}
		podSpec := podSpecFromResource(r)
		if podSpec == nil {
			continue
		}
		workloadPods++
		externalClaims += persistentVolumeClaimReferences(podSpec)
		if indirect, _ := indirectVolumeClaims(podSpec); indirect {
			hasIndirectPVC = true
		}
	}

	if hasPVC || hasIndirectPVC {
		return nil, []findings.CheckResult{{
			Name: a.Name(), Status: findings.CheckCompleted, VerificationMethod: findings.VerificationStatic,
			Reason: "chart defines a PersistentVolumeClaim or creates one indirectly through volumeClaimTemplates",
		}}, nil
	}
	if workloadPods == 0 {
		return nil, []findings.CheckResult{{
			Name: a.Name(), Status: findings.CheckNotApplicable, VerificationMethod: findings.VerificationStatic,
			Reason: "no workload pods in rendered manifests; PVC coverage warning is not applicable",
		}}, nil
	}

	chartName := chartNameFromPath(input.ChartPath)
	evidence := fmt.Sprintf("chart=%s workloadPods=%d pvcResources=0 volumeClaimTemplates=0", chartName, workloadPods)
	if externalClaims > 0 {
		evidence += fmt.Sprintf(" externalPersistentVolumeClaimReferences=%d", externalClaims)
	}

	f := findings.Finding{
		RuleID:             "HT-PVC-001",
		Title:              "No chart-defined PersistentVolumeClaim found in rendered manifests",
		Severity:           findings.SeverityInfo,
		Category:           findings.CategoryStorage,
		Source:             "HelmTrace",
		VerificationMethod: findings.VerificationStatic,
		VerificationStatus: findings.StatusInferred,
		EvidenceSource: findings.EvidenceSource{
			Type:      "manifest",
			Reference: input.ChartPath,
			Detail:    "rendered manifest inventory",
		},
		Resource: findings.ResourceRef{Kind: "HelmChart", Name: chartName},
		Description: "The rendered manifests for this chart define no PersistentVolumeClaim. " +
			"This is an informational storage-coverage warning, not automatically a security vulnerability: " +
			"many charts are stateless or use storage provisioned outside the chart. " +
			"Storage created by operators or resources outside this chart may not be visible in the rendered inventory.",
		Evidence: evidence,
		Recommendation: "Confirm whether the chart requires persistent storage. " +
			"If it does, define a PVC template or a StatefulSet volumeClaimTemplate. " +
			"If the chart is stateless or storage is intentionally managed outside the chart, this warning can be ignored.",
		Confidence: findings.ConfidenceMedium,
	}
	return []findings.Finding{f}, []findings.CheckResult{{
		Name: a.Name(), Status: findings.CheckCompleted, VerificationMethod: findings.VerificationStatic,
		Reason: fmt.Sprintf("no chart-defined PersistentVolumeClaim found across %d workload pods (informational warning only)", workloadPods),
	}}, nil
}

func persistentVolumeClaimReferences(podSpec map[string]any) int {
	volumes, _ := podSpec["volumes"].([]any)
	count := 0
	for _, v := range volumes {
		vm, ok := v.(map[string]any)
		if !ok {
			continue
		}
		if claim, ok := vm["persistentVolumeClaim"].(map[string]any); ok {
			if strings.TrimSpace(stringValue(claim["claimName"])) != "" {
				count++
			}
		}
	}
	return count
}

// indirectVolumeClaims reports volume types that cause the cluster to create a
// PVC from the workload definition. StatefulSet volumeClaimTemplates are
// handled separately because they live outside the pod spec.
func indirectVolumeClaims(podSpec map[string]any) (bool, int) {
	volumes, _ := podSpec["volumes"].([]any)
	count := 0
	for _, v := range volumes {
		vm, ok := v.(map[string]any)
		if !ok {
			continue
		}
		if ephemeral, ok := vm["ephemeral"].(map[string]any); ok {
			if template, ok := ephemeral["volumeClaimTemplate"].(map[string]any); ok && len(template) > 0 {
				count++
			}
		}
	}
	return count > 0, count
}

// chartNameFromPath returns the canonical chart name for a chart path. It prefers
// the name declared in the chart metadata (Chart.yaml) so packaged archives and
// unpacked directories that describe the same chart produce the same identifier.
// When the metadata cannot be loaded (for example in unit tests using synthetic
// paths), it falls back to the previous path-based derivation.
func chartNameFromPath(chartPath string) string {
	cleaned := filepath.Base(filepath.Clean(chartPath))
	name := cleaned
	for _, ext := range []string{".tgz", ".tar.gz"} {
		if strings.HasSuffix(strings.ToLower(name), ext) {
			name = name[:len(name)-len(ext)]
			break
		}
	}
	if name == "." || name == string(filepath.Separator) || name == "" {
		name = "chart"
	}
	if strings.TrimSpace(chartPath) == "" {
		return name
	}
	if loaded, err := loader.Load(chartPath); err == nil && loaded != nil && loaded.Metadata != nil && strings.TrimSpace(loaded.Metadata.Name) != "" {
		return loaded.Metadata.Name
	}
	return name
}
