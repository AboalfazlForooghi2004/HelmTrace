package manifest

import "github.com/helmtrace/helmtrace/internal/findings"

// SourceRef captures where a resource came from.
type SourceRef struct {
	ChartPath     string `json:"chartPath,omitempty" yaml:"chartPath,omitempty"`
	TemplatePath  string `json:"templatePath,omitempty" yaml:"templatePath,omitempty"`
	DocumentIndex int    `json:"documentIndex" yaml:"documentIndex"`
	// Hook marks resources rendered from Helm hook templates. Hook resources are
	// analyzed statically only; HelmTrace never executes hooks.
	Hook bool `json:"hook,omitempty" yaml:"hook,omitempty"`
}

// Resource is a normalized Kubernetes manifest resource for static analysis.
type Resource struct {
	APIVersion  string            `json:"apiVersion" yaml:"apiVersion"`
	Kind        string            `json:"kind" yaml:"kind"`
	Namespace   string            `json:"namespace,omitempty" yaml:"namespace,omitempty"`
	Name        string            `json:"name,omitempty" yaml:"name,omitempty"`
	Labels      map[string]string `json:"labels,omitempty" yaml:"labels,omitempty"`
	Annotations map[string]string `json:"annotations,omitempty" yaml:"annotations,omitempty"`
	Source      SourceRef         `json:"source" yaml:"source"`
	Raw         map[string]any    `json:"-" yaml:"-"` // retained for future analyzers; never serialized directly
	Ownership   *Ownership        `json:"ownership,omitempty" yaml:"ownership,omitempty"`
}

// OwnershipConfidence represents how confidently a resource can be attributed to a Helm release.
type OwnershipConfidence string

const (
	OwnershipNone    OwnershipConfidence = "none"
	OwnershipWeak    OwnershipConfidence = "weak"
	OwnershipStrong  OwnershipConfidence = "strong"
	OwnershipUnknown OwnershipConfidence = "unknown"
)

// Ownership captures release ownership evidence for a resource.
type Ownership struct {
	Release    string              `json:"release,omitempty" yaml:"release,omitempty"`
	Confidence OwnershipConfidence `json:"confidence,omitempty" yaml:"confidence,omitempty"`
	Evidence   []string            `json:"evidence,omitempty" yaml:"evidence,omitempty"`
	Conflicts  []string            `json:"conflicts,omitempty" yaml:"conflicts,omitempty"`
}

// Identity returns a stable identity string.
func (r Resource) Identity() string {
	ns := r.Namespace
	if ns == "" {
		ns = "_cluster"
	}
	return r.APIVersion + "/" + r.Kind + "/" + ns + "/" + r.Name
}

// ToResourceRef converts to the finding resource reference.
func (r Resource) ToResourceRef() findings.ResourceRef {
	return findings.ResourceRef{
		APIVersion: r.APIVersion,
		Kind:       r.Kind,
		Namespace:  r.Namespace,
		Name:       r.Name,
	}
}

// Inventory is the normalized resource inventory.
type Inventory struct {
	ChartPath string     `json:"chartPath,omitempty" yaml:"chartPath,omitempty"`
	Namespace string     `json:"namespace,omitempty" yaml:"namespace,omitempty"`
	Resources []Resource `json:"resources,omitempty" yaml:"resources,omitempty"`
}
