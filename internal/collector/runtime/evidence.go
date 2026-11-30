package runtime

import (
	"context"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"sigs.k8s.io/yaml"
)

// FileCollector reads runtime observations from an exported evidence document.
//
// HelmTrace itself does not install agents, deploy privileged DaemonSets, or
// use pods/exec. Listening sockets can only be observed by a runtime source
// that already has node-level or kernel-level visibility (Tetragon, Falco, or
// an equivalent node collector). Such a source exports its observations into
// the documented JSON/YAML schema, and this collector ingests them read-only.
//
// The collector never invents observations: a missing or malformed file is
// reported as unavailable with the exact requirement.
type FileCollector struct {
	Path string
}

func NewFileCollector(path string) *FileCollector { return &FileCollector{Path: path} }

func (c *FileCollector) Name() string { return "exported-evidence" }

func (c *FileCollector) Available(_ context.Context) (bool, string, error) {
	if strings.TrimSpace(c.Path) == "" {
		return false, "no runtime evidence source configured", nil
	}
	info, err := os.Stat(c.Path)
	if err != nil {
		return false, fmt.Sprintf("runtime evidence file %s is not readable", c.Path), err
	}
	if info.IsDir() {
		return false, fmt.Sprintf("runtime evidence path %s is a directory", c.Path), nil
	}
	return true, "", nil
}

func (c *FileCollector) Collect(ctx context.Context, target Target) ([]Observation, error) {
	ev, _, err := LoadEvidenceFile(c.Path)
	if err != nil {
		return nil, err
	}
	var out []Observation
	for _, o := range ev.Observations() {
		if target.Namespace != "" && o.Namespace != target.Namespace {
			continue
		}
		out = append(out, o)
	}
	return out, nil
}

// LoadEvidenceFile reads and validates an exported runtime evidence document.
// It returns the normalized evidence plus non-fatal validation warnings.
func LoadEvidenceFile(path string) (*Evidence, []string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, fmt.Errorf("read runtime evidence %s: %w", path, err)
	}
	ev, warnings, err := ParseEvidence(data, path)
	if err != nil {
		return nil, warnings, err
	}
	return ev, warnings, nil
}

// ParseEvidence parses a runtime evidence document. The format is JSON or YAML:
//
//	source: tetragon-export
//	collectionMethod: tetragon-json-export
//	samples:
//	  - id: sample-1
//	    observedAt: 2026-11-30T10:00:00Z
//	    observations:
//	      - namespace: default
//	        podName: web-1
//	        container: web
//	        protocol: TCP
//	        port: 8080
//	        localAddress: 0.0.0.0
//	        state: LISTEN
//	        process: nginx
//
// Each observation must identify a server listener (kind: listener or
// state: LISTEN) or a client socket (kind: client / non-LISTEN state). Client
// sockets are retained for context but are never treated as exposed listeners.
func ParseEvidence(data []byte, reference string) (*Evidence, []string, error) {
	var ev Evidence
	if err := yaml.Unmarshal(data, &ev); err != nil {
		return nil, nil, fmt.Errorf("parse runtime evidence: %w", err)
	}
	var warnings []string
	if len(ev.Samples) == 0 {
		return nil, warnings, fmt.Errorf("runtime evidence %s contains no samples", reference)
	}
	if strings.TrimSpace(ev.CollectionMethod) == "" {
		ev.CollectionMethod = "exported-snapshot"
	}
	if strings.TrimSpace(ev.Source) == "" {
		ev.Source = "exported-evidence"
	}
	ev.Reference = reference

	for i := range ev.Samples {
		s := &ev.Samples[i]
		if strings.TrimSpace(s.ID) == "" {
			s.ID = fmt.Sprintf("sample-%d", i+1)
		}
		if s.Method == "" {
			s.Method = ev.CollectionMethod
		}
		if s.ObservedAt.IsZero() {
			warnings = append(warnings, fmt.Sprintf("runtime sample %s has no observedAt timestamp; observation times will be reported as unknown", s.ID))
		}
		var normalized []Observation
		seen := map[string]bool{}
		for j, o := range s.Observations {
			o.Protocol = strings.ToUpper(strings.TrimSpace(o.Protocol))
			if o.Protocol == "" {
				o.Protocol = "TCP"
			}
			if strings.TrimSpace(o.PodName) == "" {
				warnings = append(warnings, fmt.Sprintf("runtime sample %s observation %d has no podName; skipped", s.ID, j+1))
				continue
			}
			if o.Port <= 0 || o.Port > 65535 {
				warnings = append(warnings, fmt.Sprintf("runtime sample %s observation %d has invalid port %d; skipped", s.ID, j+1, o.Port))
				continue
			}
			kind, ok := classifySocket(o.SocketKind, o.State)
			if !ok {
				warnings = append(warnings, fmt.Sprintf("runtime sample %s observation %d (pod %s) has no socket kind or recognizable state; skipped because listener status is ambiguous", s.ID, j+1, o.PodName))
				continue
			}
			o.SocketKind = kind
			o.State = normalizeState(o.State, kind)
			o.SampleID = s.ID
			if o.ObservedAt.IsZero() {
				o.ObservedAt = s.ObservedAt
			}
			if o.Collector == "" {
				o.Collector = ev.Source
			}
			if o.CollectionMethod == "" {
				o.CollectionMethod = s.Method
			}
			if o.EvidenceSource.Type == "" {
				o.EvidenceSource.Type = "runtime"
			}
			if o.EvidenceSource.Reference == "" {
				o.EvidenceSource.Reference = reference
			}
			if o.EvidenceSource.Detail == "" {
				o.EvidenceSource.Detail = "collector=" + ev.Source + " method=" + o.CollectionMethod + " sample=" + s.ID
			}
			if o.VerificationStatus == "" {
				o.VerificationStatus = StatusConfirmed
			}
			key := strings.Join([]string{
				o.Namespace, o.PodName, o.Container, o.Protocol,
				strconv.Itoa(o.Port), o.LocalAddress, string(o.SocketKind), o.SocketInode,
			}, "|")
			if seen[key] {
				continue
			}
			seen[key] = true
			normalized = append(normalized, o)
		}
		sort.SliceStable(normalized, func(a, b int) bool {
			if normalized[a].Namespace != normalized[b].Namespace {
				return normalized[a].Namespace < normalized[b].Namespace
			}
			if normalized[a].PodName != normalized[b].PodName {
				return normalized[a].PodName < normalized[b].PodName
			}
			if normalized[a].Container != normalized[b].Container {
				return normalized[a].Container < normalized[b].Container
			}
			if normalized[a].Port != normalized[b].Port {
				return normalized[a].Port < normalized[b].Port
			}
			return normalized[a].Protocol < normalized[b].Protocol
		})
		s.Observations = normalized
	}
	return &ev, warnings, nil
}

// Observations flattens all samples in sample order.
func (e *Evidence) Observations() []Observation {
	if e == nil {
		return nil
	}
	var out []Observation
	for _, s := range e.Samples {
		out = append(out, s.Observations...)
	}
	return out
}

// ListenerCount returns the number of listener observations across all samples.
func (e *Evidence) ListenerCount() int {
	n := 0
	for _, o := range e.Observations() {
		if o.IsListener() {
			n++
		}
	}
	return n
}

// ClientCount returns the number of client-side socket observations across all samples.
func (e *Evidence) ClientCount() int {
	n := 0
	for _, o := range e.Observations() {
		if !o.IsListener() {
			n++
		}
	}
	return n
}

// LatestObservedAt returns the newest observation/sample timestamp, or zero.
func (e *Evidence) LatestObservedAt() time.Time {
	var latest time.Time
	for _, s := range e.Samples {
		if s.ObservedAt.After(latest) {
			latest = s.ObservedAt
		}
		for _, o := range s.Observations {
			if o.ObservedAt.After(latest) {
				latest = o.ObservedAt
			}
		}
	}
	return latest
}

func classifySocket(kind SocketKind, state string) (SocketKind, bool) {
	switch strings.ToLower(strings.TrimSpace(string(kind))) {
	case string(SocketListener), "listen", "listening":
		return SocketListener, true
	case string(SocketClient), "connection", "established":
		return SocketClient, true
	case "":
	default:
		return "", false
	}
	switch strings.ToUpper(strings.TrimSpace(state)) {
	case "LISTEN", "LISTENING", "LISTENING_SOCKET":
		return SocketListener, true
	case "ESTABLISHED", "SYN_SENT", "SYN_RECV", "CLOSE_WAIT", "TIME_WAIT", "FIN_WAIT1", "FIN_WAIT2", "LAST_ACK", "CLOSING", "CLOSED", "CLIENT", "CONNECTION":
		return SocketClient, true
	default:
		return "", false
	}
}

func normalizeState(state string, kind SocketKind) string {
	state = strings.ToUpper(strings.TrimSpace(state))
	if state != "" {
		return state
	}
	if kind == SocketListener {
		return "LISTEN"
	}
	return "CLIENT"
}
