package runtime

import (
	"context"
	"time"
)

// VerificationStatus mirrors the finding verification model for runtime observations.
type VerificationStatus string

const (
	StatusConfirmed   VerificationStatus = "Confirmed"
	StatusInferred    VerificationStatus = "Inferred"
	StatusNotVerified VerificationStatus = "Not Verified"
)

// EvidenceSource identifies where a runtime observation came from.
type EvidenceSource struct {
	Type      string `json:"type,omitempty" yaml:"type,omitempty"`
	Reference string `json:"reference,omitempty" yaml:"reference,omitempty"`
	Detail    string `json:"detail,omitempty" yaml:"detail,omitempty"`
}

// Observation represents a runtime observation collected from a workload.
// It is intentionally conservative: observations are only runtime-verified when
// produced by a real runtime collector integration.
type Observation struct {
	ObservedAt         time.Time          `json:"observedAt,omitempty" yaml:"observedAt,omitempty"`
	PodUID             string             `json:"podUID,omitempty" yaml:"podUID,omitempty"`
	PodName            string             `json:"podName,omitempty" yaml:"podName,omitempty"`
	Namespace          string             `json:"namespace,omitempty" yaml:"namespace,omitempty"`
	Container          string             `json:"container,omitempty" yaml:"container,omitempty"`
	ContainerID        string             `json:"containerID,omitempty" yaml:"containerID,omitempty"`
	Protocol           string             `json:"protocol,omitempty" yaml:"protocol,omitempty"`
	Port               int                `json:"port,omitempty" yaml:"port,omitempty"`
	Process            string             `json:"process,omitempty" yaml:"process,omitempty"`
	CollectionMethod   string             `json:"collectionMethod,omitempty" yaml:"collectionMethod,omitempty"`
	Collector          string             `json:"collector,omitempty" yaml:"collector,omitempty"`
	EvidenceSource     EvidenceSource     `json:"evidenceSource,omitempty" yaml:"evidenceSource,omitempty"`
	VerificationStatus VerificationStatus `json:"verificationStatus,omitempty" yaml:"verificationStatus,omitempty"`
	Detail             string             `json:"detail,omitempty" yaml:"detail,omitempty"`
}

// Target identifies the runtime collection target.
type Target struct {
	Namespace string   `json:"namespace,omitempty" yaml:"namespace,omitempty"`
	Release   string   `json:"release,omitempty" yaml:"release,omitempty"`
	PodUIDs   []string `json:"podUIDs,omitempty" yaml:"podUIDs,omitempty"`
}

// Collector defines the interface for runtime evidence collectors.
// Implementations must be read-only and must not claim verification when unavailable.
type Collector interface {
	Name() string
	Available(ctx context.Context) (bool, string, error)
	Collect(ctx context.Context, target Target) ([]Observation, error)
}
