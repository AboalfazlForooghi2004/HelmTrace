package runtime

import (
	"context"
)

// Observation represents a runtime observation collected from a workload.
type Observation struct {
	PodUID       string
	PodName      string
	Namespace    string
	Container    string
	Protocol     string
	Port         int
	Process      string
	ObservedAt   string
	Collector    string
	Detail       string
}

// Target identifies the runtime collection target.
type Target struct {
	Namespace string
	Release   string
	PodUIDs   []string
}

// Collector defines the interface for runtime evidence collectors.
type Collector interface {
	Name() string
	Collect(ctx context.Context, target Target) ([]Observation, error)
}
