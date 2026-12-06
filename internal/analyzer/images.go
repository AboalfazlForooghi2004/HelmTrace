package analyzer

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/helmtrace/helmtrace/internal/collector/manifest"
	"github.com/helmtrace/helmtrace/internal/findings"
)

// ImageAnalyzer performs static checks on container image references.
// It does not pull images or verify registry signatures.
type ImageAnalyzer struct{}

func NewImageAnalyzer() *ImageAnalyzer { return &ImageAnalyzer{} }

func (a *ImageAnalyzer) Name() string { return "image-analysis" }

func (a *ImageAnalyzer) Analyze(_ context.Context, input Input) ([]findings.Finding, []findings.CheckResult, error) {
	if input.Inventory == nil {
		return nil, []findings.CheckResult{{Name: a.Name(), Status: findings.CheckFailed, VerificationMethod: findings.VerificationStatic, Reason: "missing manifest inventory", Error: "inventory is nil"}}, nil
	}
	var out []findings.Finding
	checked := 0
	for _, r := range input.Inventory.Resources {
		pt, ok := extractPodTemplate(r)
		if !ok || !pt.IsWorkloadPod {
			continue
		}
		for _, c := range pt.Containers {
			image := strings.TrimSpace(c.Image)
			if image == "" {
				continue
			}
			checked++
			tag, hasTag, hasDigest := parseImageTag(image)
			if hasDigest {
				continue
			}
			if !hasTag {
				out = append(out, imageFinding("HT-IMG-002", "Container image has no tag or digest", findings.SeverityMedium, r, c.Name, image,
					fmt.Sprintf("container=%s image=%s resolvedTag=<none>", c.Name, image),
					"Pin the image to an explicit version tag or, preferably, an immutable digest."))
				continue
			}
			if strings.EqualFold(tag, "latest") {
				out = append(out, imageFinding("HT-IMG-001", "Container image uses the mutable 'latest' tag", findings.SeverityMedium, r, c.Name, image,
					fmt.Sprintf("container=%s image=%s tag=latest", c.Name, image),
					"Use a pinned version tag or immutable image digest instead of 'latest'."))
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].RuleID != out[j].RuleID {
			return out[i].RuleID < out[j].RuleID
		}
		return manifestRefFromFinding(out[i].Resource) < manifestRefFromFinding(out[j].Resource)
	})
	unique := map[string]bool{}
	for _, r := range input.Inventory.Resources {
		pt, ok := extractPodTemplate(r)
		if !ok || !pt.IsWorkloadPod {
			continue
		}
		for _, c := range pt.Containers {
			if img := strings.TrimSpace(c.Image); img != "" {
				unique[img] = true
			}
		}
	}
	return out, []findings.CheckResult{{
		Name: a.Name(), Status: findings.CheckCompleted, VerificationMethod: findings.VerificationStatic,
		Reason: fmt.Sprintf("evaluated %d container image references (static reference analysis only; images were not pulled; %d unique images eligible for scanning)", checked, len(unique)),
	}}, nil
}

func imageFinding(ruleID, title string, severity findings.Severity, r manifest.Resource, container, image, evidence, recommendation string) findings.Finding {
	return findings.Finding{
		RuleID:             ruleID,
		Title:              title,
		Severity:           severity,
		Category:           findings.CategoryMisconfig,
		Source:             "HelmTrace",
		VerificationMethod: findings.VerificationStatic,
		VerificationStatus: findings.StatusConfirmed,
		EvidenceSource:     evidenceSource(r),
		Resource:           resourceRef(r, container),
		Description:        "Static analysis of the rendered image reference. HelmTrace does not pull the image or verify its contents or signature.",
		Evidence:           evidence,
		Recommendation:     recommendation,
		Confidence:         findings.ConfidenceHigh,
	}
}

// parseImageTag returns the tag (if any) and whether a digest is present.
// Registry ports (host:5000/path) are handled by comparing the last ':' with
// the last '/'.
func parseImageTag(image string) (tag string, hasTag bool, hasDigest bool) {
	image = strings.TrimSpace(image)
	if image == "" {
		return "", false, false
	}
	if at := strings.LastIndex(image, "@"); at >= 0 {
		algo, hex, ok := strings.Cut(image[at+1:], ":")
		if ok && algo != "" && hex != "" {
			return "", false, true
		}
		// An "@" without a well-formed algorithm:digest is not a valid digest
		// reference, so treat it the same as an untagged image.
		return "", false, false
	}
	lastSlash := strings.LastIndex(image, "/")
	lastColon := strings.LastIndex(image, ":")
	if lastColon > lastSlash && lastColon < len(image)-1 {
		return image[lastColon+1:], true, false
	}
	return "", false, false
}

// CollectImages extracts unique container/init/ephemeral image references from inventory.
func CollectImages(inv *manifest.Inventory) []string {
	if inv == nil {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, r := range inv.Resources {
		pt, ok := extractPodTemplate(r)
		if !ok {
			continue
		}
		for _, c := range pt.Containers {
			img := strings.TrimSpace(c.Image)
			if img == "" || seen[img] {
				continue
			}
			seen[img] = true
			out = append(out, img)
		}
	}
	sort.Strings(out)
	return out
}
