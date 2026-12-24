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

package config

import (
	"fmt"
	"net/netip"
	"net/url"
	"strings"
)

const (
	// ManagedResourcePrefix is prepended to EgressProxy names for owned Deployment/Service/NetworkPolicy objects.
	ManagedResourcePrefix = "eproxy-"
	// ManagedNetPolSuffix is appended to managed resource names for anti-SSRF NetworkPolicies.
	ManagedNetPolSuffix = "-netpol"
	// MaxEgressProxyNameLength keeps "eproxy-<name>-netpol" within the 63-char DNS label limit.
	MaxEgressProxyNameLength = 63 - len(ManagedResourcePrefix) - len(ManagedNetPolSuffix)

	// DefaultRunAsUID and DefaultRunAsGID are the default non-root credentials for managed proxy pods.
	DefaultRunAsUID int64 = 65532
	DefaultRunAsGID int64 = 65532

	// PrimaryPortName is the Service/Container port name for the primary HTTP/HTTPS proxy port.
	PrimaryPortName = "http-proxy"

	// LabelManagedBy and LabelProxyName label all controller-managed resources.
	LabelManagedBy = "app.kubernetes.io/managed-by"
	ValueManagedBy = "egress-proxy"
	LabelProxyName = LabelDomain + "/name"
)

var (
	alibabaMetadataAddr = netip.MustParseAddr("100.100.100.200")
	awsIPv6MetadataAddr = netip.MustParseAddr("fd00:ec2::254")

	forbiddenEnvNames = map[string]struct{}{
		"LD_PRELOAD":        {},
		"LD_AUDIT":          {},
		"LD_LIBRARY_PATH":   {},
		"LD_ORIGIN_PATH":    {},
		"LD_DEBUG_OUTPUT":   {},
		"LD_PROFILE":        {},
		"LD_PROFILE_OUTPUT": {},
		"GLIBC_TUNABLES":    {},
		"GCONV_PATH":        {},
		"HOSTALIASES":       {},
		"NLSPATH":           {},
	}
)

// RuntimeConfig holds cluster-wide operator and webhook runtime settings.
type RuntimeConfig struct {
	DefaultInjectEnabled           bool
	DefaultProxyURL                string
	MandatoryNoProxy               []string
	ExemptNamespaces               []string
	TenantProxyNodeSelector        map[string]string
	EnableTenantProxyNetworkPolicy bool
	TenantProxyBlockedCIDRs        []string
	SkipInitContainers             []string
}

// DefaultExemptNamespaces returns system namespaces skipped by proxy injection.
func DefaultExemptNamespaces() []string {
	return []string{
		"kube-system",
		"kube-public",
		"kube-node-lease",
		"egress-proxy-system",
		"devbox-system",
		"sshgw-system",
		"harbor",
	}
}

// ManagedResourceName returns the Deployment and Service name for an EgressProxy CR.
func ManagedResourceName(crName string) string {
	return ManagedResourcePrefix + crName
}

// ManagedNetPolName returns the anti-SSRF NetworkPolicy name for an EgressProxy CR.
func ManagedNetPolName(crName string) string {
	return ManagedResourcePrefix + crName + ManagedNetPolSuffix
}

// ManagedProxyServiceURL returns the deterministic in-cluster HTTP proxy URL for a Workload-mode EgressProxy.
func ManagedProxyServiceURL(namespace, crName string, port int32) string {
	return fmt.Sprintf("http://%s.%s.svc.cluster.local:%d", ManagedResourceName(crName), namespace, port)
}

// IsForbiddenEnvName reports whether name is a forbidden dynamic loader/glibc override variable.
func IsForbiddenEnvName(name string) bool {
	_, blocked := forbiddenEnvNames[strings.TrimSpace(name)]
	return blocked
}

// ValidateProxyURL ensures raw is a safe http:// or https:// proxy endpoint
// that does not target loopback, unspecified, link-local, or cloud IMDS addresses.
func ValidateProxyURL(raw string) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return fmt.Errorf("proxy URL must not be empty")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return fmt.Errorf("parse proxy URL: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return fmt.Errorf("proxy URL scheme %q is unsupported; only http and https are allowed", u.Scheme)
	}
	if u.Path != "" && u.Path != "/" {
		return fmt.Errorf("proxy URL must not include a non-root path %q", u.Path)
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("proxy URL must not include query parameters or fragments")
	}
	host := strings.TrimSpace(u.Hostname())
	if host == "" {
		return fmt.Errorf("proxy URL must specify a host")
	}
	lowerHost := strings.ToLower(strings.TrimSuffix(host, "."))
	if lowerHost == "localhost" || strings.HasSuffix(lowerHost, ".localhost") {
		return fmt.Errorf("proxy URL host %q must not target loopback", host)
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		addr = addr.Unmap()
		if addr.IsLoopback() || addr.IsUnspecified() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() ||
			addr == alibabaMetadataAddr || addr == awsIPv6MetadataAddr {
			return fmt.Errorf("proxy URL IP %q targets a forbidden loopback, link-local, or metadata address", host)
		}
	}
	return nil
}

// SanitizeProxyURL redacts any embedded basic-auth credentials before storing a URL in Status or logs.
func SanitizeProxyURL(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return ""
	}
	if u.User != nil {
		u.User = url.User("REDACTED")
	}
	return u.String()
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
		out[k] = v
	}
	return out, nil
}
