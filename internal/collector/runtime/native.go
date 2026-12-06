package runtime

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/remotecommand"
)

// NativeCollector collects runtime listening-socket evidence by executing
// read-only commands inside existing Pods through the Kubernetes exec
// subresource. It creates no Kubernetes resources, does not install software,
// and never mutates cluster state.
type NativeCollector struct {
	Client     kubernetes.Interface
	RestConfig *rest.Config
	Namespace  string
	Timeout    time.Duration
	Samples    int
	Interval   time.Duration
	// Clock and Sleep are injectable for deterministic tests. They default to
	// wall-clock time and context-aware waiting.
	Clock func() time.Time
	Sleep func(context.Context, time.Duration) error
}

func NewNativeCollector(client kubernetes.Interface, restConfig *rest.Config, namespace string) *NativeCollector {
	if strings.TrimSpace(namespace) == "" {
		namespace = "default"
	}
	return &NativeCollector{
		Client:     client,
		RestConfig: restConfig,
		Namespace:  namespace,
		Timeout:    60 * time.Second,
		Samples:    2,
		Interval:   5 * time.Second,
		Clock:      time.Now,
		Sleep:      sleepWithContext,
	}
}

func (c *NativeCollector) Name() string { return "native-runtime" }

func (c *NativeCollector) Available(ctx context.Context) (bool, string, error) {
	if c.Client == nil || c.RestConfig == nil {
		return false, "native runtime collector requires a Kubernetes client", nil
	}
	return true, "", nil
}

func (c *NativeCollector) Collect(ctx context.Context, target Target) ([]Observation, error) {
	ev, err := c.CollectEvidence(ctx, target)
	if err != nil {
		return nil, err
	}
	if ev == nil {
		return nil, nil
	}
	return ev.Observations(), nil
}

func (c *NativeCollector) CollectEvidence(ctx context.Context, target Target) (*Evidence, error) {
	if c.Client == nil || c.RestConfig == nil {
		return nil, fmt.Errorf("native runtime collector requires a Kubernetes client")
	}
	ns := strings.TrimSpace(target.Namespace)
	if ns == "" {
		ns = strings.TrimSpace(c.Namespace)
	}
	if ns == "" {
		ns = "default"
	}
	samples := c.Samples
	if samples < 1 {
		samples = 1
	}
	timeout := c.Timeout
	if timeout <= 0 {
		timeout = 60 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	podUIDSet := map[string]bool{}
	for _, uid := range target.PodUIDs {
		if strings.TrimSpace(uid) != "" {
			podUIDSet[strings.TrimSpace(uid)] = true
		}
	}

	clock := c.Clock
	if clock == nil {
		clock = time.Now
	}
	sleep := c.Sleep
	if sleep == nil {
		sleep = sleepWithContext
	}
	interval := c.Interval
	if interval <= 0 && samples > 1 {
		interval = 5 * time.Second
	}

	collectionMethod := "native-pod-exec-procfs"
	var allSamples []Sample

	listPods := func() ([]*corev1.Pod, error) {
		list, err := c.Client.CoreV1().Pods(ns).List(ctx, metav1.ListOptions{})
		if err != nil {
			return nil, fmt.Errorf("list pods for native runtime collection: %w", err)
		}
		var pods []*corev1.Pod
		for i := range list.Items {
			p := &list.Items[i]
			if len(podUIDSet) > 0 && !podUIDSet[string(p.UID)] {
				continue
			}
			pods = append(pods, p)
		}
		sort.Slice(pods, func(i, j int) bool {
			if pods[i].Name != pods[j].Name {
				return pods[i].Name < pods[j].Name
			}
			return string(pods[i].UID) < string(pods[j].UID)
		})
		return pods, nil
	}

	for sampleIndex := 0; sampleIndex < samples; sampleIndex++ {
		if sampleIndex > 0 {
			if err := sleep(ctx, interval); err != nil {
				return nil, err
			}
		}
		pods, err := listPods()
		if err != nil {
			return nil, err
		}
		now := clock().UTC()
		sampleID := fmt.Sprintf("native-%d", sampleIndex+1)
		sample := Sample{ID: sampleID, ObservedAt: now, Method: collectionMethod}
		for _, pod := range pods {
			obs, coverage := c.collectPod(ctx, ns, pod, sampleID, now, collectionMethod)
			sample.Observations = append(sample.Observations, obs...)
			sample.Coverage = append(sample.Coverage, coverage...)
		}
		allSamples = append(allSamples, sample)
	}

	ev := &Evidence{
		Source:           "native-runtime",
		CollectionMethod: collectionMethod,
		Reference:        fmt.Sprintf("native://%s", ns),
		Samples:          allSamples,
	}
	return ev, nil
}

func (c *NativeCollector) collectPod(ctx context.Context, ns string, pod *corev1.Pod, sampleID string, observedAt time.Time, method string) ([]Observation, []Coverage) {
	podName := pod.Name
	podUID := string(pod.UID)
	nodeName := pod.Spec.NodeName
	hostNetwork := pod.Spec.HostNetwork

	containerNames := make([]string, 0, len(pod.Spec.Containers))
	containerIDByName := map[string]string{}
	for _, container := range pod.Spec.Containers {
		containerNames = append(containerNames, container.Name)
		for _, status := range pod.Status.ContainerStatuses {
			if status.Name == container.Name {
				containerIDByName[container.Name] = status.ContainerID
			}
		}
	}

	coverageByContainer := map[string]*Coverage{}
	for _, cname := range containerNames {
		coverageByContainer[cname] = &Coverage{
			SampleID:    sampleID,
			ObservedAt:  observedAt,
			Namespace:   ns,
			PodName:     podName,
			PodUID:      podUID,
			NodeName:    nodeName,
			Container:   cname,
			ContainerID: containerIDByName[cname],
			Inspected:   false,
			Method:      method,
			Scope:       CoverageScopeContainer,
			HostNetwork: hostNetwork,
		}
	}

	// Collect the pod-level socket table from the first container that can
	// read /proc/net. The table is shared by every container in the Pod's
	// network namespace.
	var entries []socketEntry
	var socketErr error
	var socketContainer string
	for _, cname := range containerNames {
		collected, err := c.readSocketTable(ctx, ns, podName, cname)
		if err != nil {
			socketErr = err
			continue
		}
		entries = collected
		socketContainer = cname
		socketErr = nil
		break
	}

	// Collect per-container process-to-socket ownership. This is best-effort:
	// containers without a shell or without permission remain partial.
	// container -> inode -> process identity (name and PID). The proc script
	// emits "<pid> <comm> <inode>"; the PID must be retained so listeners are
	// attributed to a concrete process rather than an ambiguous zero.
	containerInodes := map[string]map[string]processRef{}
	containerExecErr := map[string]error{}
	for _, cname := range containerNames {
		out, err := c.execInContainer(ctx, ns, podName, cname, []string{"sh", "-c", procInodeScript})
		if err != nil {
			containerExecErr[cname] = err
			continue
		}
		containerInodes[cname] = parseInodeProcessMap(out)
	}

	socketTableOK := socketErr == nil

	for _, cname := range containerNames {
		cov := coverageByContainer[cname]
		if !socketTableOK {
			cov.Status = CoverageFailed
			cov.Inspected = false
			cov.Reason = "could not read /proc/net socket table"
			cov.Error = sanitizeErr(socketErr)
			continue
		}
		if err := containerExecErr[cname]; err != nil {
			cov.Status = CoveragePartial
			cov.Inspected = false
			cov.Reason = "socket table read, but process attribution failed"
			cov.Error = sanitizeErr(err)
			continue
		}
		cov.Status = CoverageInspected
		cov.Inspected = true
	}

	// Attribute each socket to the container whose process owns it.
	seen := map[string]bool{}
	var observations []Observation
	for _, entry := range entries {
		owners := []string{}
		for _, cname := range containerNames {
			if m, ok := containerInodes[cname]; ok {
				if ref, ok := m[entry.Inode]; ok && ref.name != "" {
					owners = append(owners, cname)
				}
			}
		}
		sort.Strings(owners)
		owner := ""
		process := ""
		pid := 0
		containerID := ""
		if len(owners) == 1 {
			owner = owners[0]
			ref := containerInodes[owner][entry.Inode]
			process = ref.name
			pid = ref.pid
			containerID = containerIDByName[owner]
		}
		key := strings.Join([]string{ns, podName, owner, entry.Protocol, strconv.Itoa(entry.Port), entry.LocalAddress, entry.Inode}, "|")
		if seen[key] {
			continue
		}
		seen[key] = true
		networkScope := NetworkScopePod
		if hostNetwork {
			networkScope = NetworkScopeHost
		}
		obs := Observation{
			ObservedAt:       observedAt,
			SampleID:         sampleID,
			PodUID:           podUID,
			PodName:          podName,
			Namespace:        ns,
			NodeName:         nodeName,
			Container:        owner,
			ContainerID:      containerID,
			Protocol:         entry.Protocol,
			Port:             entry.Port,
			LocalAddress:     entry.LocalAddress,
			SocketKind:       SocketListener,
			State:            entry.State,
			Process:          process,
			PID:              pid,
			SocketInode:      entry.Inode,
			NetworkScope:     networkScope,
			HostNetwork:      hostNetwork,
			CollectionMethod: method,
			Collector:        "helmtrace-native",
			EvidenceSource: EvidenceSource{
				Type:      "runtime",
				Reference: fmt.Sprintf("native://%s/%s", ns, podName),
				Detail:    fmt.Sprintf("collector=helmtrace-native method=%s sample=%s container=%s", method, sampleID, valueOr(owner, "pod")),
			},
			VerificationStatus: StatusConfirmed,
		}
		observations = append(observations, obs)
	}

	coverage := make([]Coverage, 0, len(containerNames))
	for _, cname := range containerNames {
		coverage = append(coverage, *coverageByContainer[cname])
	}
	if len(containerNames) == 0 {
		// Pods without declared containers cannot be attributed; record a
		// failed coverage entry so absence is never inferred.
		coverage = append(coverage, Coverage{
			SampleID:    sampleID,
			ObservedAt:  observedAt,
			Namespace:   ns,
			PodName:     podName,
			PodUID:      podUID,
			NodeName:    nodeName,
			Inspected:   false,
			Method:      method,
			Reason:      "pod has no containers to inspect",
			Error:       "no containers",
			Scope:       CoverageScopeContainer,
			Status:      CoverageFailed,
			HostNetwork: hostNetwork,
		})
	}
	_ = socketContainer
	return observations, coverage
}

func (c *NativeCollector) readSocketTable(ctx context.Context, ns, pod, container string) ([]socketEntry, error) {
	var entries []socketEntry
	for _, file := range []string{"tcp", "tcp6", "udp", "udp6"} {
		out, err := c.execInContainer(ctx, ns, pod, container, []string{"cat", "/proc/net/" + file})
		if err != nil {
			return nil, err
		}
		entries = append(entries, parseProcNet(file, out)...)
	}
	return entries, nil
}

func (c *NativeCollector) execInContainer(ctx context.Context, ns, pod, container string, command []string) (string, error) {
	req := c.Client.CoreV1().RESTClient().Post().
		Resource("pods").
		Name(pod).
		Namespace(ns).
		SubResource("exec").
		VersionedParams(&corev1.PodExecOptions{
			Container: container,
			Command:   command,
			Stdin:     false,
			Stdout:    true,
			Stderr:    true,
			TTY:       false,
		}, scheme.ParameterCodec)
	executor, err := remotecommand.NewSPDYExecutor(c.RestConfig, "POST", req.URL())
	if err != nil {
		return "", err
	}
	var stdout, stderr bytes.Buffer
	if err := executor.StreamWithContext(ctx, remotecommand.StreamOptions{
		Stdout: &stdout,
		Stderr: &stderr,
	}); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg != "" {
			return "", fmt.Errorf("%w: %s", err, msg)
		}
		return "", err
	}
	return stdout.String(), nil
}

func sanitizeErr(err error) string {
	if err == nil {
		return ""
	}
	msg := err.Error()
	if len(msg) > 300 {
		msg = msg[:300] + "..."
	}
	return strings.ReplaceAll(msg, "\n", " ")
}

const procInodeScript = `for d in /proc/[0-9]*; do
  pid=${d##*/}
  comm=$(cat "$d/comm" 2>/dev/null || echo unknown)
  for fd in "$d"/fd/*; do
    tgt=$(readlink "$fd" 2>/dev/null || true)
    case "$tgt" in
      socket:\[*\])
        inode=${tgt#socket:[}
        inode=${inode%]}
        printf '%s %s %s\n' "$pid" "$comm" "$inode"
        ;;
    esac
  done
done`

type socketEntry struct {
	Protocol     string
	Port         int
	LocalAddress string
	State        string
	Inode        string
}

func parseProcNet(file, content string) []socketEntry {
	protocol := "TCP"
	if strings.HasPrefix(file, "udp") {
		protocol = "UDP"
	}
	v6 := strings.HasSuffix(file, "6")
	var out []socketEntry
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 10 {
			continue
		}
		if fields[0] == "sl" {
			continue
		}
		local := fields[1]
		state := strings.ToUpper(fields[3])
		inode := fields[9]
		if inode == "0" {
			continue
		}
		if protocol == "TCP" && state != "0A" {
			continue
		}
		if protocol == "UDP" && state != "07" {
			continue
		}
		parts := strings.Split(local, ":")
		if len(parts) != 2 {
			continue
		}
		portNum, err := strconv.ParseUint(parts[1], 16, 16)
		if err != nil {
			continue
		}
		ip := parseProcIP(parts[0], v6)
		out = append(out, socketEntry{
			Protocol:     protocol,
			Port:         int(portNum),
			LocalAddress: ip,
			State:        "LISTEN",
			Inode:        inode,
		})
	}
	return out
}

func parseProcIP(hex string, v6 bool) string {
	hex = strings.ToLower(strings.TrimSpace(hex))
	if !v6 {
		if len(hex) != 8 {
			return hex
		}
		v, err := strconv.ParseUint(hex, 16, 32)
		if err != nil {
			return hex
		}
		return net.IPv4(byte(v), byte(v>>8), byte(v>>16), byte(v>>24)).String()
	}
	if len(hex) != 32 {
		return hex
	}
	ip := make(net.IP, 16)
	for i := 0; i < 4; i++ {
		word := hex[i*8 : (i+1)*8]
		v, err := strconv.ParseUint(word, 16, 32)
		if err != nil {
			return hex
		}
		ip[i*4] = byte(v)
		ip[i*4+1] = byte(v >> 8)
		ip[i*4+2] = byte(v >> 16)
		ip[i*4+3] = byte(v >> 24)
	}
	return ip.String()
}

type processRef struct {
	name   string
	pid    int
	hasPID bool
}

func parseInodeProcessMap(content string) map[string]processRef {
	out := map[string]processRef{}
	for _, line := range strings.Split(content, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		inode := fields[2]
		if inode == "" || inode == "0" {
			continue
		}
		if _, ok := out[inode]; ok {
			continue
		}
		pid := 0
		hasPID := false
		if p, err := strconv.Atoi(strings.TrimSpace(fields[0])); err == nil {
			pid = p
			hasPID = true
		}
		out[inode] = processRef{name: fields[1], pid: pid, hasPID: hasPID}
	}
	return out
}

func valueOr(v, fallback string) string {
	if strings.TrimSpace(v) == "" {
		return fallback
	}
	return v
}

// sleepWithContext waits for d or until ctx is cancelled. It is the default
// Sleep implementation for NativeCollector.
func sleepWithContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(d):
		return nil
	}
}
