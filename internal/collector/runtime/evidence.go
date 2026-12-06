package runtime

import (
	"context"
	"fmt"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"sigs.k8s.io/yaml"
)

// FileCollector reads runtime observations from an exported evidence document.
//
// This is the file-based runtime source: an existing node-level or kernel-level
// source (Tetragon, Falco, or an equivalent node collector) exports its
// observations into the documented JSON/YAML schema, and this collector ingests
// them read-only. HelmTrace never creates helper Pods or namespaces, so this is
// the only runtime source in every mode.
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

// CollectEvidence returns the full exported evidence document, filtered to the
// target namespace when one is configured. The file collector implements
// EvidenceCollector so exported evidence uses the same analysis pipeline.
func (c *FileCollector) CollectEvidence(ctx context.Context, target Target) (*Evidence, error) {
	ev, _, err := LoadEvidenceFile(c.Path)
	if err != nil {
		return nil, err
	}
	if target.Namespace == "" {
		return ev, nil
	}
	filtered := &Evidence{Source: ev.Source, CollectionMethod: ev.CollectionMethod, Reference: ev.Reference}
	for _, s := range ev.Samples {
		cp := s
		cp.Observations = nil
		cp.Coverage = nil
		for _, o := range s.Observations {
			if o.Namespace == target.Namespace {
				cp.Observations = append(cp.Observations, o)
			}
		}
		for _, cov := range s.Coverage {
			if cov.Namespace == target.Namespace {
				cp.Coverage = append(cp.Coverage, cov)
			}
		}
		filtered.Samples = append(filtered.Samples, cp)
	}
	return filtered, nil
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

	seenSampleIDs := map[string]bool{}
	for i := range ev.Samples {
		s := &ev.Samples[i]
		if strings.TrimSpace(s.ID) == "" {
			s.ID = fmt.Sprintf("sample-%d", i+1)
		}
		// Listener change detection must treat each sample occurrence as
		// distinct. A reused sample ID would silently collapse two samples into
		// one map entry and could hide a change.
		if seenSampleIDs[s.ID] {
			unique := s.ID
			for n := 2; seenSampleIDs[unique]; n++ {
				unique = fmt.Sprintf("%s#%d", s.ID, n)
			}
			warnings = append(warnings, fmt.Sprintf("runtime sample id %q is duplicated; using %q to keep sample occurrences distinct", s.ID, unique))
			s.ID = unique
		}
		seenSampleIDs[s.ID] = true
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
			o.LocalAddress = normalizeLocalAddress(o.LocalAddress)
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
		for k := range s.Coverage {
			cov := &s.Coverage[k]
			if cov.SampleID == "" {
				cov.SampleID = s.ID
			}
			if cov.ObservedAt.IsZero() {
				cov.ObservedAt = s.ObservedAt
			}
			if cov.Method == "" {
				cov.Method = s.Method
			}
			if cov.Scope == "" {
				cov.Scope = CoverageScopeContainer
			}
		}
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

// Coverage flattens all per-container coverage records in sample order.
func (e *Evidence) Coverage() []Coverage {
	if e == nil {
		return nil
	}
	var out []Coverage
	for _, s := range e.Samples {
		out = append(out, s.Coverage...)
	}
	return out
}

// InspectedContainers returns the number of coverage records that were
// successfully inspected.
func (e *Evidence) InspectedContainers() int {
	n := 0
	for _, c := range e.Coverage() {
		if c.Inspected {
			n++
		}
	}
	return n
}

// UninspectedContainers returns the number of coverage records that could not
// be inspected.
func (e *Evidence) UninspectedContainers() int {
	n := 0
	for _, c := range e.Coverage() {
		if !c.Inspected {
			n++
		}
	}
	return n
}

// UniquePods returns the number of distinct Pods observed across all samples.
// Pod UID is preferred; namespace/name is used only when UID is unavailable.
func (e *Evidence) UniquePods() int {
	seen := map[string]bool{}
	for _, c := range e.Coverage() {
		seen[podIdentity(c)] = true
	}
	return len(seen)
}

// UniqueContainers returns the number of distinct Pod containers observed across
// all samples. Counts are not multiplied by the number of samples.
func (e *Evidence) UniqueContainers() int {
	seen := map[string]bool{}
	for _, c := range e.Coverage() {
		seen[podIdentity(c)+"\x00"+strings.TrimSpace(c.Container)] = true
	}
	return len(seen)
}

// PodObservations returns the number of Pod observations across samples. A Pod
// observed in two samples counts twice, while repeated container records for
// the same Pod in one sample count once.
func (e *Evidence) PodObservations() int {
	seen := map[string]bool{}
	for _, c := range e.Coverage() {
		sampleID := strings.TrimSpace(c.SampleID)
		if sampleID == "" {
			sampleID = "unknown-sample"
		}
		seen[sampleID+"\x00"+podIdentity(c)] = true
	}
	return len(seen)
}

// ContainerObservations returns the number of container coverage records across
// all samples. Repeated samples are counted separately.
func (e *Evidence) ContainerObservations() int {
	return len(e.Coverage())
}

func podIdentity(c Coverage) string {
	if uid := strings.TrimSpace(c.PodUID); uid != "" {
		return uid
	}
	return strings.TrimSpace(c.Namespace) + "/" + strings.TrimSpace(c.PodName)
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

// normalizeLocalAddress canonicalizes valid IP addresses so duplicate listener
// observations are not created for the same endpoint. In particular, an
// IPv4-mapped IPv6 address (::ffff:127.0.0.1) is reported as IPv4 (127.0.0.1).
// Non-IP values such as "*" or hostnames are preserved.
func normalizeLocalAddress(address string) string {
	address = strings.TrimSpace(address)
	if address == "" {
		return ""
	}
	candidate := strings.Trim(address, "[]")
	if zone := strings.Index(candidate, "%"); zone >= 0 {
		candidate = candidate[:zone]
	}
	ip := net.ParseIP(candidate)
	if ip == nil {
		return address
	}
	if v4 := ip.To4(); v4 != nil {
		return v4.String()
	}
	return ip.String()
}

// classifySocket returns the effective socket kind. An explicit listener or
// client kind wins; otherwise a recognized connection state is required. An
// observation without either is ambiguous and skipped.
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
