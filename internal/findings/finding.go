package findings

import "time"

// Severity represents finding severity.
type Severity string

const (
	SeverityCritical Severity = "Critical"
	SeverityHigh     Severity = "High"
	SeverityMedium   Severity = "Medium"
	SeverityLow      Severity = "Low"
	SeverityInfo     Severity = "Info"
)

// Category represents finding category.
type Category string

const (
	CategorySecurity      Category = "Security"
	CategoryNetwork       Category = "Network"
	CategoryRuntime       Category = "Runtime"
	CategoryConfiguration Category = "Configuration"
	CategoryReliability   Category = "Reliability"
)

// VerificationMethod identifies how a finding was verified.
type VerificationMethod string

const (
	VerificationStatic        VerificationMethod = "static"
	VerificationKubernetesAPI VerificationMethod = "kubernetes-api"
	VerificationRuntime       VerificationMethod = "runtime"
)

// VerificationStatus represents confidence state of verification.
type VerificationStatus string

const (
	StatusConfirmed   VerificationStatus = "Confirmed"
	StatusInferred    VerificationStatus = "Inferred"
	StatusNotVerified VerificationStatus = "Not Verified"
)

// Confidence represents finding confidence.
type Confidence string

const (
	ConfidenceHigh   Confidence = "High"
	ConfidenceMedium Confidence = "Medium"
	ConfidenceLow    Confidence = "Low"
)

// CheckStatus represents execution status of an analysis check.
type CheckStatus string

const (
	CheckCompleted     CheckStatus = "completed"
	CheckSkipped       CheckStatus = "skipped"
	CheckFailed        CheckStatus = "failed"
	CheckNotApplicable CheckStatus = "not_applicable"
)

// ResourceRef identifies an affected resource.
type ResourceRef struct {
	APIVersion string `json:"apiVersion,omitempty" yaml:"apiVersion,omitempty"`
	Kind       string `json:"kind,omitempty" yaml:"kind,omitempty"`
	Namespace  string `json:"namespace,omitempty" yaml:"namespace,omitempty"`
	Name       string `json:"name,omitempty" yaml:"name,omitempty"`
	Container  string `json:"container,omitempty" yaml:"container,omitempty"`
}

// EvidenceSource identifies where evidence came from.
type EvidenceSource struct {
	Type      string `json:"type,omitempty" yaml:"type,omitempty"`           // manifest, kubernetes-api, runtime, scanner, file
	Reference string `json:"reference,omitempty" yaml:"reference,omitempty"` // path, object ref, collector id
	Detail    string `json:"detail,omitempty" yaml:"detail,omitempty"`
}

// Finding is the canonical finding model.
type Finding struct {
	ID                 string             `json:"id,omitempty" yaml:"id,omitempty"`
	RuleID             string             `json:"ruleId" yaml:"ruleId"`
	Title              string             `json:"title" yaml:"title"`
	Severity           Severity           `json:"severity" yaml:"severity"`
	Category           Category           `json:"category" yaml:"category"`
	Source             string             `json:"source" yaml:"source"`
	VerificationMethod VerificationMethod `json:"verificationMethod" yaml:"verificationMethod"`
	VerificationStatus VerificationStatus `json:"verificationStatus" yaml:"verificationStatus"`
	EvidenceSource     EvidenceSource     `json:"evidenceSource" yaml:"evidenceSource"`
	Resource           ResourceRef        `json:"resource" yaml:"resource"`
	Description        string             `json:"description" yaml:"description"`
	Evidence           string             `json:"evidence" yaml:"evidence"`
	Recommendation     string             `json:"recommendation" yaml:"recommendation"`
	Confidence         Confidence         `json:"confidence" yaml:"confidence"`
	RelatedFindings    []string           `json:"relatedFindings,omitempty" yaml:"relatedFindings,omitempty"`
}

// CheckResult captures status of an individual check.
type CheckResult struct {
	Name               string             `json:"name" yaml:"name"`
	Status             CheckStatus        `json:"status" yaml:"status"`
	VerificationMethod VerificationMethod `json:"verificationMethod,omitempty" yaml:"verificationMethod,omitempty"`
	Required           bool               `json:"required,omitempty" yaml:"required,omitempty"`
	Reason             string             `json:"reason,omitempty" yaml:"reason,omitempty"`
	Error              string             `json:"error,omitempty" yaml:"error,omitempty"`
}

// AnalysisTarget describes what was analyzed and the effective configuration
// used for it. Values file paths are reported; --set override contents are not,
// because they can contain secrets. SetOverrides is only a count.
type AnalysisTarget struct {
	ChartPath    string   `json:"chartPath,omitempty" yaml:"chartPath,omitempty"`
	ChartVersion string   `json:"chartVersion,omitempty" yaml:"chartVersion,omitempty"`
	Release      string   `json:"release,omitempty" yaml:"release,omitempty"`
	Namespace    string   `json:"namespace,omitempty" yaml:"namespace,omitempty"`
	Mode         string   `json:"mode,omitempty" yaml:"mode,omitempty"`
	ValuesFiles  []string `json:"valuesFiles,omitempty" yaml:"valuesFiles,omitempty"`
	SetOverrides int      `json:"setOverrides,omitempty" yaml:"setOverrides,omitempty"`
}

// AnalysisResult is the canonical analysis envelope.
type AnalysisResult struct {
	ToolVersion string         `json:"toolVersion" yaml:"toolVersion"`
	Target      AnalysisTarget `json:"target" yaml:"target"`
	GeneratedAt time.Time      `json:"generatedAt" yaml:"generatedAt"`
	Findings    []Finding      `json:"findings,omitempty" yaml:"findings,omitempty"`
	Checks      []CheckResult  `json:"checks,omitempty" yaml:"checks,omitempty"`
}

// HasIncompleteChecks reports whether any required check was skipped or failed.
func (r AnalysisResult) HasIncompleteChecks() bool {
	for _, c := range r.Checks {
		if !c.Required {
			continue
		}
		if c.Status == CheckSkipped || c.Status == CheckFailed {
			return true
		}
	}
	return false
}

// HasIncompleteOrFailedChecks reports whether any required check is incomplete
// or any selected check failed. This matches exit-code semantics where failed
// selected checks cannot be reported as clean/completed.
func (r AnalysisResult) HasIncompleteOrFailedChecks() bool {
	return r.HasIncompleteChecks() || r.HasFailedChecks()
}

// HasFailedChecks reports whether any check failed.
func (r AnalysisResult) HasFailedChecks() bool {
	for _, c := range r.Checks {
		if c.Status == CheckFailed {
			return true
		}
	}
	return false
}

// HasFindingsAtOrAbove reports whether any finding is at or above the threshold.
func (r AnalysisResult) HasFindingsAtOrAbove(threshold Severity) bool {
	if threshold == "" {
		return false
	}
	for _, f := range r.Findings {
		if severityRank(f.Severity) >= severityRank(threshold) {
			return true
		}
	}
	return false
}

func severityRank(s Severity) int {
	switch s {
	case SeverityCritical:
		return 5
	case SeverityHigh:
		return 4
	case SeverityMedium:
		return 3
	case SeverityLow:
		return 2
	case SeverityInfo:
		return 1
	default:
		return 0
	}
}
