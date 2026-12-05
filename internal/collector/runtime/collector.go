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

// SocketKind distinguishes server listening sockets from client-side sockets.
// Only listener sockets are exposed ports; client sockets are usually
// ephemeral source ports and must not be reported as listeners.
type SocketKind string

const (
	SocketListener SocketKind = "listener"
	SocketClient   SocketKind = "client"
)

// NetworkScope records which network namespace a socket was observed in. Pod
// network namespaces are Pod-scoped; the host network namespace is Node-scoped
// and hosts hostNetwork Pods together with system daemons.
type NetworkScope string

const (
	NetworkScopePod  NetworkScope = "pod"
	NetworkScopeHost NetworkScope = "host"
	NetworkScopeNode NetworkScope = "node"
)

// CoverageScope identifies the level a coverage record applies to.
type CoverageScope string

const (
	CoverageScopeContainer CoverageScope = "container"
	CoverageScopeNode      CoverageScope = "node"
)

func (s CoverageScope) String() string { return string(s) }

// CoverageStatus is the result of inspecting one coverage target. "inspected"
// means the inspection was complete; "partial" means some socket ownership or
// process data could not be read, so listener absence must not be inferred.
type CoverageStatus string

const (
	CoverageInspected CoverageStatus = "inspected"
	CoveragePartial   CoverageStatus = "partial"
	CoverageFailed    CoverageStatus = "failed"
	CoverageSkipped   CoverageStatus = "skipped"
)

func (s CoverageStatus) String() string { return string(s) }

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
	SampleID           string             `json:"sampleId,omitempty" yaml:"sampleId,omitempty"`
	PodUID             string             `json:"podUID,omitempty" yaml:"podUID,omitempty"`
	PodName            string             `json:"podName,omitempty" yaml:"podName,omitempty"`
	Namespace          string             `json:"namespace,omitempty" yaml:"namespace,omitempty"`
	NodeName           string             `json:"nodeName,omitempty" yaml:"nodeName,omitempty"`
	Container          string             `json:"container,omitempty" yaml:"container,omitempty"`
	ContainerID        string             `json:"containerID,omitempty" yaml:"containerID,omitempty"`
	Protocol           string             `json:"protocol,omitempty" yaml:"protocol,omitempty"`
	Port               int                `json:"port,omitempty" yaml:"port,omitempty"`
	LocalAddress       string             `json:"localAddress,omitempty" yaml:"localAddress,omitempty"`
	SocketKind         SocketKind         `json:"kind,omitempty" yaml:"kind,omitempty"`
	State              string             `json:"state,omitempty" yaml:"state,omitempty"`
	Process            string             `json:"process,omitempty" yaml:"process,omitempty"`
	PID                int                `json:"pid,omitempty" yaml:"pid,omitempty"`
	SocketInode        string             `json:"socketInode,omitempty" yaml:"socketInode,omitempty"`
	NetworkNamespace   string             `json:"networkNamespace,omitempty" yaml:"networkNamespace,omitempty"`
	NetworkScope       NetworkScope       `json:"networkScope,omitempty" yaml:"networkScope,omitempty"`
	HostNetwork        bool               `json:"hostNetwork,omitempty" yaml:"hostNetwork,omitempty"`
	CollectionMethod   string             `json:"collectionMethod,omitempty" yaml:"collectionMethod,omitempty"`
	Collector          string             `json:"collector,omitempty" yaml:"collector,omitempty"`
	EvidenceSource     EvidenceSource     `json:"evidenceSource,omitempty" yaml:"evidenceSource,omitempty"`
	VerificationStatus VerificationStatus `json:"verificationStatus,omitempty" yaml:"verificationStatus,omitempty"`
	Detail             string             `json:"detail,omitempty" yaml:"detail,omitempty"`
}

// Coverage records whether a specific Pod container was actually inspected in a
// sample. A successfully inspected container with zero listeners is different
// from a container that could not be inspected, and analyzers must not treat
// the latter as proof that no listener exists.
type Coverage struct {
	SampleID    string    `json:"sampleId,omitempty" yaml:"sampleId,omitempty"`
	ObservedAt  time.Time `json:"observedAt,omitempty" yaml:"observedAt,omitempty"`
	Namespace   string    `json:"namespace,omitempty" yaml:"namespace,omitempty"`
	PodName     string    `json:"podName,omitempty" yaml:"podName,omitempty"`
	PodUID      string    `json:"podUID,omitempty" yaml:"podUID,omitempty"`
	NodeName    string    `json:"nodeName,omitempty" yaml:"nodeName,omitempty"`
	Container   string    `json:"container,omitempty" yaml:"container,omitempty"`
	ContainerID string    `json:"containerID,omitempty" yaml:"containerID,omitempty"`
	Inspected   bool      `json:"inspected" yaml:"inspected"`
	Method      string    `json:"method,omitempty" yaml:"method,omitempty"`
	Reason      string    `json:"reason,omitempty" yaml:"reason,omitempty"`
	Error       string    `json:"error,omitempty" yaml:"error,omitempty"`

	// Scope is "container" for Pod-level targets and "node" for Node-level
	// collection targets. Empty means container (file export compatibility).
	Scope CoverageScope `json:"scope,omitempty" yaml:"scope,omitempty"`
	// Status is inspected, partial, failed, or skipped. Empty is derived from
	// Inspected for compatibility with exported evidence.
	Status           CoverageStatus `json:"status,omitempty" yaml:"status,omitempty"`
	NetworkNamespace string         `json:"networkNamespace,omitempty" yaml:"networkNamespace,omitempty"`
	HostNetwork      bool           `json:"hostNetwork,omitempty" yaml:"hostNetwork,omitempty"`
	// UnattributedSockets counts Node-level sockets that could not be
	// attributed to a target Pod. They are never reported as Pod listeners.
	UnattributedSockets int `json:"unattributedSockets,omitempty" yaml:"unattributedSockets,omitempty"`
	// NetworkNamespaces is the number of network namespaces inspected at this
	// coverage level (Node scans only).
	NetworkNamespaces int `json:"networkNamespaces,omitempty" yaml:"networkNamespaces,omitempty"`
}

// EffectiveStatus returns the coverage status, deriving it from Inspected when
// the evidence document does not set one.
func (c Coverage) EffectiveStatus() CoverageStatus {
	if c.Status != "" {
		return c.Status
	}
	if c.Inspected {
		return CoverageInspected
	}
	return CoverageFailed
}

// CoverageSummary aggregates collection coverage for reporting. Inspected,
// partial, failed, and skipped targets are counted separately so incomplete
// collection can never be presented as a clean result.
//
// Counts are per coverage record, i.e. one record per target per sample.
type CoverageSummary struct {
	Samples              int `json:"samples,omitempty" yaml:"samples,omitempty"`
	NodesDiscovered      int `json:"nodesDiscovered,omitempty" yaml:"nodesDiscovered,omitempty"`
	NodesInspected       int `json:"nodesInspected,omitempty" yaml:"nodesInspected,omitempty"`
	NodesPartial         int `json:"nodesPartial,omitempty" yaml:"nodesPartial,omitempty"`
	NodesFailed          int `json:"nodesFailed,omitempty" yaml:"nodesFailed,omitempty"`
	NodesSkipped         int `json:"nodesSkipped,omitempty" yaml:"nodesSkipped,omitempty"`
	ContainersDiscovered int `json:"containersDiscovered,omitempty" yaml:"containersDiscovered,omitempty"`
	ContainersInspected  int `json:"containersInspected,omitempty" yaml:"containersInspected,omitempty"`
	ContainersPartial    int `json:"containersPartial,omitempty" yaml:"containersPartial,omitempty"`
	ContainersFailed     int `json:"containersFailed,omitempty" yaml:"containersFailed,omitempty"`
	ContainersSkipped    int `json:"containersSkipped,omitempty" yaml:"containersSkipped,omitempty"`
	UnattributedSockets  int `json:"unattributedSockets,omitempty" yaml:"unattributedSockets,omitempty"`
	NetworkNamespaces    int `json:"networkNamespaces,omitempty" yaml:"networkNamespaces,omitempty"`
}

// IsListener reports whether the observation is a server listening socket.
func (o Observation) IsListener() bool {
	return o.SocketKind == SocketListener
}

// Sample is one runtime snapshot. Multiple samples allow listener changes to be
// detected instead of relying on a single point-in-time observation.
type Sample struct {
	ID           string        `json:"id,omitempty" yaml:"id,omitempty"`
	ObservedAt   time.Time     `json:"observedAt,omitempty" yaml:"observedAt,omitempty"`
	Method       string        `json:"method,omitempty" yaml:"method,omitempty"`
	Observations []Observation `json:"observations,omitempty" yaml:"observations,omitempty"`
	Coverage     []Coverage    `json:"coverage,omitempty" yaml:"coverage,omitempty"`
}

// Evidence is a set of runtime samples from one source.
type Evidence struct {
	Source           string   `json:"source,omitempty" yaml:"source,omitempty"`
	CollectionMethod string   `json:"collectionMethod,omitempty" yaml:"collectionMethod,omitempty"`
	Reference        string   `json:"reference,omitempty" yaml:"reference,omitempty"`
	Samples          []Sample `json:"samples,omitempty" yaml:"samples,omitempty"`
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

// EvidenceCollector collects complete runtime evidence, including per-container
// coverage and multiple samples. Native collection uses this interface so the
// existing analyzer pipeline can distinguish inspected containers with no
// listeners from containers that could not be inspected.
type EvidenceCollector interface {
	Name() string
	CollectEvidence(ctx context.Context, target Target) (*Evidence, error)
}

// NodeCoverage returns Node-level coverage records.
func (e *Evidence) NodeCoverage() []Coverage {
	var out []Coverage
	for _, coverage := range e.Coverage() {
		if coverage.Scope == CoverageScopeNode {
			out = append(out, coverage)
		}
	}
	return out
}

// ContainerCoverage returns container coverage records. Records without an
// explicit scope are container coverage, which keeps exported file evidence
// compatible.
func (e *Evidence) ContainerCoverage() []Coverage {
	var out []Coverage
	for _, coverage := range e.Coverage() {
		if coverage.Scope != CoverageScopeNode {
			out = append(out, coverage)
		}
	}
	return out
}

// CoverageSummary aggregates coverage across all samples.
func (e *Evidence) CoverageSummary() CoverageSummary {
	summary := CoverageSummary{}
	if e == nil {
		return summary
	}
	summary.Samples = len(e.Samples)
	nodes := map[string]bool{}
	namespaces := map[string]bool{}
	for _, coverage := range e.Coverage() {
		if coverage.NetworkNamespace != "" {
			namespaces[coverage.NetworkNamespace] = true
		}
		if coverage.Scope == CoverageScopeNode {
			key := coverage.NodeName
			if key == "" {
				key = coverage.Namespace + "/" + coverage.PodName
			}
			if !nodes[key] {
				nodes[key] = true
				summary.NodesDiscovered++
			}
			summary.UnattributedSockets += coverage.UnattributedSockets
			summary.NetworkNamespaces += coverage.NetworkNamespaces
			switch coverage.EffectiveStatus() {
			case CoverageInspected:
				summary.NodesInspected++
			case CoveragePartial:
				summary.NodesPartial++
			case CoverageSkipped:
				summary.NodesSkipped++
			default:
				summary.NodesFailed++
			}
			continue
		}
		summary.ContainersDiscovered++
		switch coverage.EffectiveStatus() {
		case CoverageInspected:
			summary.ContainersInspected++
		case CoveragePartial:
			summary.ContainersPartial++
		case CoverageSkipped:
			summary.ContainersSkipped++
		default:
			summary.ContainersFailed++
		}
	}
	summary.NetworkNamespaces += len(namespaces)
	return summary
}
