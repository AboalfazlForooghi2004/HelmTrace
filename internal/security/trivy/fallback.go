package trivy

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

// ImageReference is a parsed container image reference. ImageRef is an alias for
// callers that use the shorter name.
type ImageReference struct {
	Raw        string `json:"raw"`
	Registry   string `json:"registry"`
	Repository string `json:"repository"`
	Tag        string `json:"tag,omitempty"`
	Digest     string `json:"digest,omitempty"`
}

type ImageRef = ImageReference

func (r ImageReference) HasDigest() bool { return strings.TrimSpace(r.Digest) != "" }

func (r ImageReference) String() string {
	out := r.Repository
	if r.Registry != "" && r.Registry != "docker.io" {
		out = r.Registry + "/" + r.Repository
	}
	if r.Tag != "" {
		out += ":" + r.Tag
	}
	if r.Digest != "" {
		out += "@" + r.Digest
	}
	return out
}

// ParseImageReference parses a container image reference into its components.
func ParseImageReference(raw string) (ImageReference, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ImageReference{}, errors.New("image reference is empty")
	}
	ref := ImageReference{Raw: raw}

	// Digest.
	if i := strings.Index(raw, "@"); i >= 0 {
		ref.Digest = strings.TrimSpace(raw[i+1:])
		raw = strings.TrimSpace(raw[:i])
		if ref.Digest == "" {
			return ImageReference{}, errors.New("image digest is empty")
		}
	}

	// Tag (last colon after last slash, to handle registry ports).
	lastSlash := strings.LastIndex(raw, "/")
	lastColon := strings.LastIndex(raw, ":")
	if lastColon > lastSlash && lastColon < len(raw)-1 {
		ref.Tag = raw[lastColon+1:]
		raw = raw[:lastColon]
	}

	// Registry vs repository.
	parts := strings.SplitN(raw, "/", 2)
	if len(parts) == 1 {
		ref.Registry = "docker.io"
		ref.Repository = "library/" + parts[0]
	} else {
		if isRegistryHost(parts[0]) {
			ref.Registry = normalizeRegistryHost(parts[0])
			ref.Repository = parts[1]
		} else {
			ref.Registry = "docker.io"
			ref.Repository = raw
		}
	}
	if strings.TrimSpace(ref.Repository) == "" {
		return ImageReference{}, errors.New("image repository is empty")
	}
	if ref.Registry == "" {
		ref.Registry = "docker.io"
	}
	return ref, nil
}

func isRegistryHost(v string) bool {
	v = strings.TrimSpace(v)
	if v == "" {
		return false
	}
	if v == "localhost" {
		return true
	}
	if strings.Contains(v, ":") {
		return true
	}
	if strings.Contains(v, ".") {
		return true
	}
	return false
}

func normalizeRegistryHost(v string) string {
	v = strings.ToLower(strings.TrimSpace(v))
	v = strings.TrimSuffix(v, "/")
	if v == "" {
		return "docker.io"
	}
	return v
}

// ImageRegistry returns the registry host for an image reference.
func ImageRegistry(image string) string {
	ref, err := ParseImageReference(image)
	if err != nil {
		return ""
	}
	return ref.Registry
}

// ImageRepository returns the repository for an image reference.
func ImageRepository(image string) string {
	ref, err := ParseImageReference(image)
	if err != nil {
		return strings.TrimSpace(image)
	}
	return ref.Repository
}

// ImageTag returns the tag for an image reference.
func ImageTag(image string) string {
	ref, err := ParseImageReference(image)
	if err != nil {
		return ""
	}
	return ref.Tag
}

// ImageDigest returns the digest for an image reference.
func ImageDigest(image string) string {
	ref, err := ParseImageReference(image)
	if err != nil {
		return ""
	}
	return ref.Digest
}

// RegistryErrorKind classifies registry/image pull failures.
type RegistryErrorKind string

const (
	ErrRegistryTimeout        RegistryErrorKind = "timeout"
	ErrRegistryDNS            RegistryErrorKind = "dns"
	ErrRegistryTLS            RegistryErrorKind = "tls"
	ErrRegistryForbidden      RegistryErrorKind = "forbidden"
	ErrRegistryNotFound       RegistryErrorKind = "not_found"
	ErrRegistryAuth           RegistryErrorKind = "auth"
	ErrRegistryRateLimit      RegistryErrorKind = "rate_limit"
	ErrRegistryPlatform       RegistryErrorKind = "platform"
	ErrRegistryDigestMismatch RegistryErrorKind = "digest_mismatch"
	ErrRegistryUnavailable    RegistryErrorKind = "unavailable"
	ErrRegistryUnknown        RegistryErrorKind = "unknown"
)

// ClassifyRegistryError classifies an error from a registry operation.
func ClassifyRegistryError(err error, stderr []byte) RegistryErrorKind {
	msg := strings.ToLower(string(stderr))
	if err != nil {
		msg += " " + strings.ToLower(err.Error())
	}
	switch {
	case strings.Contains(msg, "timeout") || strings.Contains(msg, "deadline exceeded") || strings.Contains(msg, "i/o timeout"):
		return ErrRegistryTimeout
	case strings.Contains(msg, "no such host") || strings.Contains(msg, "dns") || strings.Contains(msg, "name resolution"):
		return ErrRegistryDNS
	case strings.Contains(msg, "certificate") || strings.Contains(msg, "x509") || strings.Contains(msg, "tls"):
		return ErrRegistryTLS
	case strings.Contains(msg, "403") || strings.Contains(msg, "forbidden") || strings.Contains(msg, "access denied"):
		return ErrRegistryForbidden
	case strings.Contains(msg, "404") || strings.Contains(msg, "not found") || strings.Contains(msg, "manifest unknown"):
		return ErrRegistryNotFound
	case strings.Contains(msg, "401") || strings.Contains(msg, "unauthorized") || strings.Contains(msg, "authentication"):
		return ErrRegistryAuth
	case strings.Contains(msg, "429") || strings.Contains(msg, "rate limit") || strings.Contains(msg, "too many requests"):
		return ErrRegistryRateLimit
	case strings.Contains(msg, "platform") || strings.Contains(msg, "architecture") || strings.Contains(msg, "os/arch"):
		return ErrRegistryPlatform
	case strings.Contains(msg, "digest") && (strings.Contains(msg, "mismatch") || strings.Contains(msg, "different")):
		return ErrRegistryDigestMismatch
	case strings.Contains(msg, "executable file not found") || (strings.Contains(msg, "not found") && strings.Contains(msg, "trivy")):
		return ErrRegistryUnavailable
	default:
		return ErrRegistryUnknown
	}
}

// RegistryMapping maps a source image/repository to a destination.
type RegistryMapping struct {
	Source      string `yaml:"source" json:"source"`
	Destination string `yaml:"destination" json:"destination"`
}

// RegistryDefinition describes a user-configured registry.
type RegistryDefinition struct {
	Name     string `yaml:"name" json:"name"`
	Host     string `yaml:"host" json:"host"`
	Registry string `yaml:"registry" json:"registry"`
	Enabled  *bool  `yaml:"enabled" json:"enabled"`
	Priority int    `yaml:"priority" json:"priority"`
}

func (d RegistryDefinition) hostValue() string {
	if strings.TrimSpace(d.Host) != "" {
		return normalizeRegistryHost(d.Host)
	}
	if strings.TrimSpace(d.Registry) != "" {
		return normalizeRegistryHost(d.Registry)
	}
	return normalizeRegistryHost(d.Name)
}

func (d RegistryDefinition) isEnabled() bool {
	if d.Enabled == nil {
		return true
	}
	return *d.Enabled
}

// RegistryConfig holds user-configured registry fallback settings.
type RegistryConfig struct {
	Registries    []RegistryDefinition `yaml:"registries" json:"registries"`
	Mappings      []RegistryMapping    `yaml:"mappings" json:"mappings"`
	ImageMappings map[string][]string  `yaml:"image_mappings" json:"image_mappings"`
	Timeout       string               `yaml:"timeout" json:"timeout"`
}

// DefaultRegistryConfigPath returns the default registries.yaml path.
func DefaultRegistryConfigPath() string {
	if v := strings.TrimSpace(os.Getenv("HELMTRACE_REGISTRIES_CONFIG")); v != "" {
		return v
	}
	base, err := os.UserConfigDir()
	if err != nil {
		base = filepath.Join(os.TempDir(), "helmtrace")
	}
	return filepath.Join(base, "helmtrace", "registries.yaml")
}

// LoadRegistryConfig loads registries.yaml if present.
func LoadRegistryConfig() (RegistryConfig, error) {
	path := DefaultRegistryConfigPath()
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return RegistryConfig{}, nil
		}
		return RegistryConfig{}, err
	}
	var cfg RegistryConfig
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return RegistryConfig{}, err
	}
	return cfg, nil
}

// DigestEquivalent reports whether two image references can be treated as the
// same image. If the original reference has a digest, the candidate must carry
// the same digest.
func DigestEquivalent(original, candidate ImageReference) bool {
	if strings.TrimSpace(original.Digest) == "" {
		return true
	}
	if strings.TrimSpace(candidate.Digest) == "" {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(original.Digest), strings.TrimSpace(candidate.Digest))
}

// NormalizeCandidateDestination fills missing tag/digest in a destination from
// the original image reference.
func NormalizeCandidateDestination(original ImageReference, destination string) (ImageReference, error) {
	dst, err := ParseImageReference(destination)
	if err != nil {
		return ImageReference{}, err
	}
	if dst.Tag == "" && original.Tag != "" {
		dst.Tag = original.Tag
	}
	if dst.Digest == "" && original.Digest != "" {
		dst.Digest = original.Digest
	}
	return dst, nil
}

var standardRegistries = []string{
	"docker.io",
	"ghcr.io",
	"quay.io",
	"public.ecr.aws",
	"registry.k8s.io",
}

var standardRegistryNames = map[string]string{
	"docker.io":       "Docker Hub",
	"ghcr.io":         "GHCR",
	"quay.io":         "Quay.io",
	"public.ecr.aws":  "Amazon ECR Public",
	"registry.k8s.io": "Kubernetes Registry",
}

func registryDisplayName(host string) string {
	host = normalizeRegistryHost(host)
	if name, ok := standardRegistryNames[host]; ok {
		return name
	}
	if host == "docker.io" {
		return "Docker Hub"
	}
	return host
}

// FallbackCandidate is a candidate image reference to scan.
type FallbackCandidate struct {
	Source string `json:"source"`
	Image  string `json:"image"`
}

// ResolveFallbackCandidates resolves explicit fallback image references for an
// image using mappings. It never invents mirror paths.
func ResolveFallbackCandidates(image string, mappings map[string]string) []string {
	out := []string{}
	seen := map[string]bool{}
	add := func(v string) {
		v = strings.TrimSpace(v)
		if v == "" || seen[v] {
			return
		}
		seen[v] = true
		out = append(out, v)
	}
	original, err := ParseImageReference(image)
	if err != nil {
		add(image)
		return out
	}
	allMappings := []RegistryMapping{}
	for src, dst := range mappings {
		allMappings = append(allMappings, RegistryMapping{Source: src, Destination: dst})
	}
	// Built-in verified mappings are intentionally empty; users must configure.
	candidates := resolveMappingCandidates(original, allMappings, nil, nil)
	for _, c := range candidates {
		add(c.Image)
	}
	if len(out) == 0 {
		add(image)
	}
	return out
}

func (a *Adapter) allRegistryMappings() []RegistryMapping {
	var out []RegistryMapping
	if a.RegistryConfig.Mappings != nil {
		out = append(out, a.RegistryConfig.Mappings...)
	}
	if a.RegistryMappings != nil {
		for src, dst := range a.RegistryMappings {
			out = append(out, RegistryMapping{Source: src, Destination: dst})
		}
	}
	// Environment mappings: source=dest, comma separated.
	if v := strings.TrimSpace(os.Getenv("HELMTRACE_REGISTRY_MAPPINGS")); v != "" {
		for _, part := range strings.Split(v, ",") {
			if kv := strings.SplitN(strings.TrimSpace(part), "=", 2); len(kv) == 2 {
				out = append(out, RegistryMapping{Source: strings.TrimSpace(kv[0]), Destination: strings.TrimSpace(kv[1])})
			}
		}
	}
	// Config file.
	if a.RegistryConfig.Registries == nil && len(a.RegistryConfig.Mappings) == 0 && len(a.RegistryConfig.ImageMappings) == 0 {
		if cfg, err := LoadRegistryConfig(); err == nil {
			a.RegistryConfig = cfg
			out = append(out, cfg.Mappings...)
		}
	}
	// ImageMappings.
	if a.RegistryConfig.ImageMappings != nil {
		original, _ := ParseImageReference("") // placeholder
		_ = original
	}
	return dedupMappings(out)
}

func dedupMappings(in []RegistryMapping) []RegistryMapping {
	var out []RegistryMapping
	seen := map[string]bool{}
	for _, m := range in {
		key := strings.ToLower(strings.TrimSpace(m.Source)) + "=>" + strings.ToLower(strings.TrimSpace(m.Destination))
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, m)
	}
	return out
}

func (a *Adapter) userConfiguredRegistries() []string {
	var out []string
	seen := map[string]bool{}
	add := func(v string) {
		v = normalizeRegistryHost(v)
		if v == "" || seen[v] {
			return
		}
		seen[v] = true
		out = append(out, v)
	}
	for _, r := range a.Registries {
		add(r)
	}
	for _, d := range a.RegistryConfig.Registries {
		if !d.isEnabled() {
			continue
		}
		add(d.hostValue())
	}
	// From config file if not loaded.
	if len(a.RegistryConfig.Registries) == 0 {
		if cfg, err := LoadRegistryConfig(); err == nil {
			a.RegistryConfig = cfg
			for _, d := range cfg.Registries {
				if !d.isEnabled() {
					continue
				}
				add(d.hostValue())
			}
		}
	}
	// Remove standard registries from "user-configured" list.
	filtered := []string{}
	for _, v := range out {
		isStd := false
		for _, s := range standardRegistries {
			if v == s {
				isStd = true
				break
			}
		}
		if !isStd {
			filtered = append(filtered, v)
		}
	}
	return filtered
}

func isStandardRegistry(host string) bool {
	host = normalizeRegistryHost(host)
	for _, s := range standardRegistries {
		if host == s {
			return true
		}
	}
	return false
}

// resolveMappingCandidates returns fallback candidate image refs for an image.
func resolveMappingCandidates(original ImageReference, mappings []RegistryMapping, imageMappings map[string][]string, extraRegistries []string) []FallbackCandidate {
	var out []FallbackCandidate
	seen := map[string]bool{}
	add := func(source string, img string) {
		img = strings.TrimSpace(img)
		if img == "" || seen[img] {
			return
		}
		seen[img] = true
		out = append(out, FallbackCandidate{Source: source, Image: img})
	}

	// Per-image explicit fallbacks.
	if imageMappings != nil {
		keys := []string{original.Raw, original.String(), original.Repository, original.Registry + "/" + original.Repository}
		for _, k := range keys {
			if dsts, ok := imageMappings[k]; ok {
				for _, dst := range dsts {
					if cand, err := NormalizeCandidateDestination(original, dst); err == nil {
						if DigestEquivalent(original, cand) {
							add(registryDisplayName(cand.Registry), cand.String())
						}
					}
				}
			}
		}
	}

	// Registry mappings.
	keys := []string{original.Raw, original.String(), original.Repository, original.Registry + "/" + original.Repository}
	for _, m := range mappings {
		src := strings.TrimSpace(m.Source)
		match := false
		for _, k := range keys {
			if strings.EqualFold(src, k) {
				match = true
				break
			}
		}
		if !match {
			continue
		}
		cand, err := NormalizeCandidateDestination(original, m.Destination)
		if err != nil {
			continue
		}
		if !DigestEquivalent(original, cand) {
			continue
		}
		add(registryDisplayName(cand.Registry), cand.String())
	}

	_ = extraRegistries
	return out
}

// FallbackCandidates returns candidate image strings (including original) for
// an image using the adapter's configured mappings.
func (a *Adapter) FallbackCandidates(image string) []string {
	original, err := ParseImageReference(image)
	if err != nil {
		return []string{strings.TrimSpace(image)}
	}
	candidates := []FallbackCandidate{{Source: registryDisplayName(original.Registry), Image: image}}
	// If original has no registry host in raw, keep original raw as first.
	candidates = append(candidates, resolveMappingCandidates(original, a.allRegistryMappings(), a.RegistryConfig.ImageMappings, a.userConfiguredRegistries())...)
	out := []string{}
	seen := map[string]bool{}
	for _, c := range candidates {
		if seen[c.Image] {
			continue
		}
		seen[c.Image] = true
		out = append(out, c.Image)
	}
	if len(out) == 0 {
		out = append(out, image)
	}
	return out
}

func (a *Adapter) progressWriter() io.Writer {
	if a.Progress != nil {
		return a.Progress
	}
	return os.Stderr
}
