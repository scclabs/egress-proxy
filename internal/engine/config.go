/*
Copyright 2026 scclabs.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

// Package engine implements the immutable compiled runtime configuration,
// strict anti-SSRF validation, two-step orthogonal injection decision engine,
// and lock-free read snapshot store for egress-proxy.
package engine

import (
	"fmt"
	"maps"
	"net/netip"
	"os"
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	"k8s.io/apimachinery/pkg/util/validation"

	v1alpha1 "github.com/scclabs/egress-proxy/api/v1alpha1"
)

const (
	// EnvHTTPProxyUpper and its peers are the 6 standard proxy environment variables managed by egress-proxy.
	EnvHTTPProxyUpper  = "HTTP_PROXY"
	EnvHTTPProxyLower  = "http_proxy"
	EnvHTTPSProxyUpper = "HTTPS_PROXY"
	EnvHTTPSProxyLower = "https_proxy"
	EnvNoProxyUpper    = "NO_PROXY"
	EnvNoProxyLower    = "no_proxy"

	// DefaultOperatorNamespace is used only when POD_NAMESPACE is unset in the environment.
	DefaultOperatorNamespace = "egress-proxy-system"

	// DefaultEmptyDirSizeLimit caps unbounded emptyDir volumes in managed proxy Pods.
	DefaultEmptyDirSizeLimit = "128Mi"
	// MaxEmptyDirSizeLimit is the upper bound for tenant-configured emptyDir sizeLimit.
	MaxEmptyDirSizeLimit = "512Mi"
	// DefaultEphemeralStorageLimit bounds local disk usage of managed proxy containers.
	DefaultEphemeralStorageLimit = "512Mi"
	// DefaultTenantProxyMaxCPU is the default per-container CPU limit guardrail for tenant proxies.
	DefaultTenantProxyMaxCPU = "4"
	// DefaultTenantProxyMaxMemory is the default per-container memory limit guardrail for tenant proxies.
	DefaultTenantProxyMaxMemory = "4Gi"
	// DefaultTenantProxyMaxEphemeralStorage is the default ephemeral-storage limit guardrail for tenant proxies.
	DefaultTenantProxyMaxEphemeralStorage = "2Gi"
)

// RawConfig holds raw startup settings parsed from CLI flags or environment.
type RawConfig struct {
	DefaultInjectEnabled           bool
	DefaultProxyURL                string
	MandatoryNoProxy               []string
	ExemptNamespaces               []string
	SkipInitContainers             []string
	SkipContainers                 []string
	TenantProxyNodeSelector        map[string]string
	TenantProxyTolerations         []corev1.Toleration
	EnableTenantProxyNetworkPolicy bool
	EnableIPv6NetworkPolicy        bool
	EnableTenantProxyPDB           bool
	TenantProxyBlockedCIDRs        []string
	APIServerEndpointCIDRs         []string
	AllowedImageRegistries         []string
	TenantProxyMaxCPU              string
	TenantProxyMaxMemory           string
	TenantProxyMaxEphemeralStorage string
	// KubernetesServiceHost overrides KUBERNETES_SERVICE_HOST for deterministic testing.
	KubernetesServiceHost string
}

// CompiledConfig is the immutable, pre-validated, pre-indexed runtime configuration
// shared across Controller, Webhook, and PolicyStore without locks or per-request parsing.
type CompiledConfig struct {
	DefaultInjectEnabled           bool
	PlatformProxyURL               string
	PlatformTarget                 *CompiledTarget
	MandatoryNoProxy               []string
	MandatoryNoProxyStr            string
	ExemptNamespaces               map[string]struct{}
	SkipInitContainers             map[string]struct{}
	SkipContainers                 map[string]struct{}
	TenantProxyNodeSelector        map[string]string
	TenantProxyTolerations         []corev1.Toleration
	EnableTenantProxyNetworkPolicy bool
	EnableIPv6NetworkPolicy        bool
	EnableTenantProxyPDB           bool
	BlockedCIDRsV4                 []string
	BlockedCIDRsV6                 []string
	AllowedImageRegistries         []string
	TenantProxyMaxCPU              resource.Quantity
	TenantProxyMaxMemory           resource.Quantity
	TenantProxyMaxEphemeralStorage resource.Quantity
}

// DefaultMandatoryNoProxy returns the baseline cluster-internal destinations
// that must never be routed through an HTTP/HTTPS egress proxy.
func DefaultMandatoryNoProxy() []string {
	return []string{
		localhostHost,
		"127.0.0.1",
		"::1",
		".svc",
		".svc.cluster.local",
		".cluster.local",
		"10.0.0.0/8",
		"172.16.0.0/12",
		"192.168.0.0/16",
		"100.64.0.0/10",
		"169.254.0.0/16",
	}
}

// DefaultExemptNamespaces returns standard Kubernetes system namespaces plus the
// operator's own namespace. External application namespaces are never hardcoded here.
func DefaultExemptNamespaces(operatorNS string) []string {
	ns := strings.TrimSpace(operatorNS)
	if ns == "" {
		ns = DefaultOperatorNamespace
	}
	out := []string{
		"kube-system",
		"kube-public",
		"kube-node-lease",
	}
	if !slices.Contains(out, ns) {
		out = append(out, ns)
	}
	return out
}

// CompileConfig validates all startup inputs fail-fast and pre-computes lookup tables,
// CIDR exclusion lists, and pre-built environment templates for zero-allocation hot paths.
func CompileConfig(raw RawConfig) (*CompiledConfig, error) {
	proxyURL := strings.TrimSpace(raw.DefaultProxyURL)
	if proxyURL != "" {
		if err := ValidateProxyURL(proxyURL, true); err != nil {
			return nil, fmt.Errorf("invalid default proxy URL: %w", err)
		}
	}

	mandatorySlice, mandatoryStr := normalizeNoProxy(raw.MandatoryNoProxy)

	v4Prefixes, v6Prefixes, err := compileBlockedCIDRs(raw)
	if err != nil {
		return nil, err
	}

	maxCPU, err := parseLimitQuantity(raw.TenantProxyMaxCPU, DefaultTenantProxyMaxCPU, "tenant-proxy-max-cpu")
	if err != nil {
		return nil, err
	}
	maxMem, err := parseLimitQuantity(raw.TenantProxyMaxMemory, DefaultTenantProxyMaxMemory, "tenant-proxy-max-memory")
	if err != nil {
		return nil, err
	}
	maxEph, err := parseLimitQuantity(raw.TenantProxyMaxEphemeralStorage, DefaultTenantProxyMaxEphemeralStorage, "tenant-proxy-max-ephemeral-storage")
	if err != nil {
		return nil, err
	}

	registries := make([]string, 0, len(raw.AllowedImageRegistries))
	for _, r := range raw.AllowedImageRegistries {
		r = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(r), "/"))
		if r != "" && !slices.Contains(registries, r) {
			registries = append(registries, r)
		}
	}

	cfg := &CompiledConfig{
		DefaultInjectEnabled:           raw.DefaultInjectEnabled,
		PlatformProxyURL:               proxyURL,
		MandatoryNoProxy:               mandatorySlice,
		MandatoryNoProxyStr:            mandatoryStr,
		ExemptNamespaces:               toSet(raw.ExemptNamespaces),
		SkipInitContainers:             toSet(raw.SkipInitContainers),
		SkipContainers:                 toSet(raw.SkipContainers),
		TenantProxyNodeSelector:        maps.Clone(raw.TenantProxyNodeSelector),
		TenantProxyTolerations:         slices.Clone(raw.TenantProxyTolerations),
		EnableTenantProxyNetworkPolicy: raw.EnableTenantProxyNetworkPolicy,
		EnableIPv6NetworkPolicy:        raw.EnableIPv6NetworkPolicy,
		EnableTenantProxyPDB:           raw.EnableTenantProxyPDB,
		BlockedCIDRsV4:                 FoldCIDRs(v4Prefixes),
		BlockedCIDRsV6:                 FoldCIDRs(v6Prefixes),
		AllowedImageRegistries:         registries,
		TenantProxyMaxCPU:              maxCPU,
		TenantProxyMaxMemory:           maxMem,
		TenantProxyMaxEphemeralStorage: maxEph,
	}

	if proxyURL != "" {
		cfg.PlatformTarget = buildURLTarget(proxyURL, proxyURL, mandatoryStr, true, false)
	}

	return cfg, nil
}

// IsExemptNamespace reports whether ns is in the pre-compiled hard-exempt namespace set.
func (c *CompiledConfig) IsExemptNamespace(ns string) bool {
	if c == nil {
		return false
	}
	_, ok := c.ExemptNamespaces[ns]
	return ok
}

// ShouldSkipInitContainer reports whether initContainer name should be skipped during injection.
func (c *CompiledConfig) ShouldSkipInitContainer(name string) bool {
	if c == nil {
		return false
	}
	_, ok := c.SkipInitContainers[name]
	return ok
}

// ShouldSkipContainer reports whether a regular container name should be skipped during injection.
func (c *CompiledConfig) ShouldSkipContainer(name string) bool {
	if c == nil {
		return false
	}
	_, ok := c.SkipContainers[name]
	return ok
}

// MergeNoProxy combines mandatory cluster NO_PROXY entries with optional
// tenant-supplied entries, preserving order and deduplicating.
// Mandatory entries can never be removed by tenant configuration.
func MergeNoProxy(mandatory []string, extras ...[]string) string {
	total := len(mandatory)
	for _, ex := range extras {
		total += len(ex)
	}
	seen := make(map[string]struct{}, total)
	out := make([]string, 0, total)
	add := func(raw string) {
		v := strings.TrimSpace(raw)
		if v == "" {
			return
		}
		if _, dup := seen[v]; dup {
			return
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	for _, entry := range mandatory {
		for part := range strings.SplitSeq(entry, ",") {
			add(part)
		}
	}
	for _, ex := range extras {
		for _, entry := range ex {
			for part := range strings.SplitSeq(entry, ",") {
				add(part)
			}
		}
	}
	return strings.Join(out, ",")
}

// MergeExistingNoProxy merges mandatory + target NO_PROXY (pre-joined as baseNoProxy)
// with an existing container NO_PROXY string, guaranteeing mandatory entries are never dropped.
// Returns (mergedValue, changed).
func MergeExistingNoProxy(baseNoProxy, existingVal string) (string, bool) {
	trimmedExisting := strings.TrimSpace(existingVal)
	if trimmedExisting == "" {
		return baseNoProxy, existingVal != baseNoProxy
	}
	if trimmedExisting == baseNoProxy {
		return baseNoProxy, existingVal != baseNoProxy
	}
	merged := MergeNoProxy([]string{baseNoProxy}, []string{trimmedExisting})
	return merged, merged != existingVal
}

// ParseCSV splits a comma-separated string into trimmed non-empty elements.
func ParseCSV(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	var out []string
	for part := range strings.SplitSeq(raw, ",") {
		if v := strings.TrimSpace(part); v != "" {
			out = append(out, v)
		}
	}
	return out
}

// ParseKVMap parses comma-separated key=value pairs into a map.
func ParseKVMap(raw string) (map[string]string, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	out := make(map[string]string)
	for part := range strings.SplitSeq(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		k, v, ok := strings.Cut(part, "=")
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		if !ok || k == "" {
			return nil, fmt.Errorf("invalid key=value entry %q", part)
		}
		if errs := validation.IsQualifiedName(k); len(errs) > 0 {
			return nil, fmt.Errorf("invalid label key %q in %q: %s", k, part, strings.Join(errs, "; "))
		}
		if errs := validation.IsValidLabelValue(v); len(errs) > 0 {
			return nil, fmt.Errorf("invalid label value %q in %q: %s", v, part, strings.Join(errs, "; "))
		}
		out[k] = v
	}
	return out, nil
}

// ParseTolerations parses comma-separated toleration specs of the form:
//   - "key=value:Effect" (Equal operator)
//   - "key:Effect"       (Exists operator)
//   - "key=value"        (Equal operator, any effect)
//   - "key"              (Exists operator, any effect)
func ParseTolerations(raw string) ([]corev1.Toleration, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	var out []corev1.Toleration
	for entry := range strings.SplitSeq(raw, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		kvPart, effectPart, hasEffect := strings.Cut(entry, ":")
		var effect corev1.TaintEffect
		if hasEffect {
			e := strings.TrimSpace(effectPart)
			switch corev1.TaintEffect(e) {
			case corev1.TaintEffectNoSchedule, corev1.TaintEffectPreferNoSchedule, corev1.TaintEffectNoExecute:
				effect = corev1.TaintEffect(e)
			default:
				return nil, fmt.Errorf("invalid toleration effect %q in %q", e, entry)
			}
		}

		key, val, hasVal := strings.Cut(kvPart, "=")
		key = strings.TrimSpace(key)
		val = strings.TrimSpace(val)
		if key == "" {
			return nil, fmt.Errorf("toleration key must not be empty in %q", entry)
		}

		tol := corev1.Toleration{
			Key:    key,
			Effect: effect,
		}
		if hasVal {
			tol.Operator = corev1.TolerationOpEqual
			tol.Value = val
		} else {
			tol.Operator = corev1.TolerationOpExists
		}
		out = append(out, tol)
	}
	return out, nil
}

func compileBlockedCIDRs(raw RawConfig) ([]netip.Prefix, []netip.Prefix, error) {
	v4 := slices.Clone(defaultNetPolBlockedV4)
	v6 := slices.Clone(defaultNetPolBlockedV6)

	k8sHost := strings.TrimSpace(raw.KubernetesServiceHost)
	if k8sHost == "" {
		k8sHost = strings.TrimSpace(os.Getenv("KUBERNETES_SERVICE_HOST"))
	}
	if k8sHost != "" {
		if addr, err := netip.ParseAddr(k8sHost); err == nil {
			addr = addr.Unmap()
			if addr.Is4() {
				v4 = append(v4, netip.PrefixFrom(addr, 32))
			} else {
				v6 = append(v6, netip.PrefixFrom(addr, 128))
			}
		}
	}

	appendCIDRs := func(list []string, flagName string) error {
		for _, item := range list {
			trimmed := strings.TrimSpace(item)
			if trimmed == "" {
				continue
			}
			pfx, err := netip.ParsePrefix(trimmed)
			if err != nil {
				return fmt.Errorf("invalid CIDR %q in %s: %w", trimmed, flagName, err)
			}
			pfx = pfx.Masked()
			if pfx.Addr().Is4() {
				v4 = append(v4, pfx)
			} else {
				v6 = append(v6, pfx)
			}
		}
		return nil
	}

	if err := appendCIDRs(raw.TenantProxyBlockedCIDRs, "--tenant-proxy-blocked-cidrs"); err != nil {
		return nil, nil, err
	}
	if err := appendCIDRs(raw.APIServerEndpointCIDRs, "--apiserver-endpoint-cidrs"); err != nil {
		return nil, nil, err
	}
	return v4, v6, nil
}

func parseLimitQuantity(raw, fallback, flagName string) (resource.Quantity, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		s = fallback
	}
	q, err := resource.ParseQuantity(s)
	if err != nil {
		return resource.Quantity{}, fmt.Errorf("invalid %s %q: %w", flagName, s, err)
	}
	if q.Sign() <= 0 {
		return resource.Quantity{}, fmt.Errorf("%s must be positive, got %q", flagName, s)
	}
	return q, nil
}

func normalizeNoProxy(entries []string) ([]string, string) {
	seen := make(map[string]struct{}, len(entries))
	out := make([]string, 0, len(entries))
	for _, entry := range entries {
		for part := range strings.SplitSeq(entry, ",") {
			v := strings.TrimSpace(part)
			if v == "" {
				continue
			}
			if _, dup := seen[v]; dup {
				continue
			}
			seen[v] = struct{}{}
			out = append(out, v)
		}
	}
	return out, strings.Join(out, ",")
}

func toSet(items []string) map[string]struct{} {
	set := make(map[string]struct{}, len(items))
	for _, item := range items {
		if v := strings.TrimSpace(item); v != "" {
			set[v] = struct{}{}
		}
	}
	return set
}

// buildURLTarget pre-allocates immutable EnvVar slices for an unauthenticated URL target.
func buildURLTarget(httpURL, httpsURL, mergedNoProxy string, ready, replicasZero bool) *CompiledTarget {
	full := make([]corev1.EnvVar, 0, 6)
	if httpURL != "" {
		full = append(full,
			corev1.EnvVar{Name: EnvHTTPProxyUpper, Value: httpURL},
			corev1.EnvVar{Name: EnvHTTPProxyLower, Value: httpURL},
		)
	}
	if httpsURL != "" {
		full = append(full,
			corev1.EnvVar{Name: EnvHTTPSProxyUpper, Value: httpsURL},
			corev1.EnvVar{Name: EnvHTTPSProxyLower, Value: httpsURL},
		)
	}
	noProxyOnly := buildNoProxyEnv(mergedNoProxy)
	full = append(full, noProxyOnly...)
	return &CompiledTarget{
		HTTPURL:       httpURL,
		HTTPSURL:      httpsURL,
		MergedNoProxy: mergedNoProxy,
		Ready:         ready,
		ReplicasZero:  replicasZero,
		FullEnv:       full,
		NoProxyOnly:   noProxyOnly,
	}
}

// buildSecretTarget pre-allocates immutable SecretKeyRef-backed EnvVar slices so credentials
// are never read by the operator or written in plaintext into Pod specs.
func buildSecretTarget(ref *v1alpha1.ProxyAuthSecretRef, mergedNoProxy string, ready bool) *CompiledTarget {
	httpKey := strings.TrimSpace(ref.HTTPProxyKey)
	if httpKey == "" {
		httpKey = v1alpha1.DefaultAuthHTTPProxyKey
	}
	httpsKey := strings.TrimSpace(ref.HTTPSProxyKey)

	secName := strings.TrimSpace(ref.Name)
	httpEnv := corev1.EnvVar{
		Name: EnvHTTPProxyUpper,
		ValueFrom: &corev1.EnvVarSource{
			SecretKeyRef: &corev1.SecretKeySelector{
				LocalObjectReference: corev1.LocalObjectReference{Name: secName},
				Key:                  httpKey,
			},
		},
	}
	httpLowerEnv := corev1.EnvVar{
		Name:  EnvHTTPProxyLower,
		Value: "$(" + EnvHTTPProxyUpper + ")",
	}

	var httpsEnv corev1.EnvVar
	if httpsKey != "" {
		httpsEnv = corev1.EnvVar{
			Name: EnvHTTPSProxyUpper,
			ValueFrom: &corev1.EnvVarSource{
				SecretKeyRef: &corev1.SecretKeySelector{
					LocalObjectReference: corev1.LocalObjectReference{Name: secName},
					Key:                  httpsKey,
				},
			},
		}
	} else {
		httpsEnv = corev1.EnvVar{
			Name:  EnvHTTPSProxyUpper,
			Value: "$(" + EnvHTTPProxyUpper + ")",
		}
	}
	httpsLowerEnv := corev1.EnvVar{
		Name:  EnvHTTPSProxyLower,
		Value: "$(" + EnvHTTPSProxyUpper + ")",
	}

	noProxyOnly := buildNoProxyEnv(mergedNoProxy)
	full := make([]corev1.EnvVar, 0, 4+len(noProxyOnly))
	full = append(full, httpEnv, httpLowerEnv, httpsEnv, httpsLowerEnv)
	full = append(full, noProxyOnly...)

	httpDisplay := fmt.Sprintf("secret://%s/%s", secName, httpKey)
	httpsDisplay := httpDisplay
	if httpsKey != "" {
		httpsDisplay = fmt.Sprintf("secret://%s/%s", secName, httpsKey)
	}

	return &CompiledTarget{
		HTTPURL:       httpDisplay,
		HTTPSURL:      httpsDisplay,
		MergedNoProxy: mergedNoProxy,
		AuthSecretRef: ref.DeepCopy(),
		Ready:         ready,
		FullEnv:       full,
		NoProxyOnly:   noProxyOnly,
	}
}

func buildNoProxyEnv(mergedNoProxy string) []corev1.EnvVar {
	if mergedNoProxy == "" {
		return nil
	}
	return []corev1.EnvVar{
		{Name: EnvNoProxyUpper, Value: mergedNoProxy},
		{Name: EnvNoProxyLower, Value: mergedNoProxy},
	}
}
