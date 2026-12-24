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

package engine

import (
	"fmt"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"

	v1alpha1 "github.com/scclabs/egress-proxy/api/v1alpha1"
)

const localhostHost = "localhost"

var (
	// ReservedProxyNames are EgressProxy CR names rejected so they never collide with LabelProxy keywords.
	ReservedProxyNames = []string{v1alpha1.ProxyTargetPlatform, "none"}

	// defaultNetPolBlockedV4 blocks RFC1918, CGNAT (contains Alibaba IMDS 100.100.100.200/32),
	// loopback, link-local (contains AWS/GCP/Azure IMDS), benchmark, multicast, and reserved IPv4 space.
	defaultNetPolBlockedV4 = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"),
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("100.64.0.0/10"),
		netip.MustParsePrefix("127.0.0.0/8"),
		netip.MustParsePrefix("169.254.0.0/16"),
		netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.168.0.0/16"),
		netip.MustParsePrefix("198.18.0.0/15"),
		netip.MustParsePrefix("224.0.0.0/4"),
		netip.MustParsePrefix("240.0.0.0/4"),
	}

	// defaultNetPolBlockedV6 blocks unspecified, loopback, deprecated IPv4-compatible (::/96),
	// NAT64, discard, 6to4, ULA (contains AWS IPv6 IMDS fd00:ec2::254/128), link-local,
	// and multicast IPv6 space.
	// Note: IPv4-mapped IPv6 (::ffff:0:0/96) is rejected by Kubernetes NetworkPolicy validation
	// because IPv4-mapped traffic is evaluated against the IPv4 ipBlock rules.
	defaultNetPolBlockedV6 = []netip.Prefix{
		netip.MustParsePrefix("::/96"),
		netip.MustParsePrefix("64:ff9b::/96"),
		netip.MustParsePrefix("64:ff9b:1::/48"),
		netip.MustParsePrefix("100::/64"),
		netip.MustParsePrefix("2002::/16"),
		netip.MustParsePrefix("fc00::/7"),
		netip.MustParsePrefix("fe80::/10"),
		netip.MustParsePrefix("ff00::/8"),
	}

	// forbiddenProxyURLPrefixes rejects loopback, unspecified, deprecated IPv4-compatible (::/96),
	// link-local, multicast, NAT64/6to4, and cloud IMDS endpoints in ValidateProxyURL while still
	// permitting legitimate in-cluster RFC1918 Service ClusterIPs.
	forbiddenProxyURLPrefixes = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"),
		netip.MustParsePrefix("100.100.100.200/32"),
		netip.MustParsePrefix("127.0.0.0/8"),
		netip.MustParsePrefix("169.254.0.0/16"),
		netip.MustParsePrefix("224.0.0.0/4"),
		netip.MustParsePrefix("240.0.0.0/4"),
		netip.MustParsePrefix("::/96"),
		netip.MustParsePrefix("64:ff9b::/96"),
		netip.MustParsePrefix("64:ff9b:1::/48"),
		netip.MustParsePrefix("100::/64"),
		netip.MustParsePrefix("2002::/16"),
		netip.MustParsePrefix("fd00:ec2::254/128"),
		netip.MustParsePrefix("fe80::/10"),
		netip.MustParsePrefix("ff00::/8"),
	}

	// blockedMetadataHostSuffixes blocks cloud IMDS / loopback / reverse-DNS hostnames.
	blockedMetadataHostSuffixes = []string{
		localhostHost,
		"metadata.google.internal",
		"metadata.goog",
		"metadata.azure.internal",
		"instance-data",
		"arpa",
	}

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

// IsReservedProxyName reports whether name is reserved and cannot be used for an EgressProxy CR.
func IsReservedProxyName(name string) bool {
	return slices.Contains(ReservedProxyNames, strings.TrimSpace(name))
}

// IsForbiddenEnvName reports whether name is a forbidden dynamic loader/glibc override variable.
func IsForbiddenEnvName(name string) bool {
	_, blocked := forbiddenEnvNames[strings.TrimSpace(name)]
	return blocked
}

// ValidateProxyURL ensures raw is a safe http:// or https:// proxy endpoint that does not
// target loopback, unspecified, link-local, multicast, NAT64/6to4, non-standard numeric IPv4
// encodings, or cloud IMDS addresses/hostnames.
// When allowCredentials is false, embedded userinfo (user:pass@) is rejected.
func ValidateProxyURL(raw string, allowCredentials bool) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return fmt.Errorf("proxy URL must not be empty")
	}
	if strings.ContainsAny(trimmed, "\r\n\t ") {
		return fmt.Errorf("proxy URL must not contain whitespace or control characters")
	}

	u, err := url.Parse(trimmed)
	if err != nil {
		// Strip *url.Error.URL so malformed URLs containing embedded credentials
		// can never leak secrets into logs, status conditions, or admission warnings.
		if uErr, ok := err.(*url.Error); ok && uErr.Err != nil {
			return fmt.Errorf("parse proxy URL: %w", uErr.Err)
		}
		return fmt.Errorf("parse proxy URL: invalid syntax")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return fmt.Errorf("proxy URL scheme %q is unsupported; only http and https are allowed", u.Scheme)
	}
	if !allowCredentials && u.User != nil {
		return fmt.Errorf("proxy URL must not embed credentials; use authSecretRef instead")
	}
	if u.Path != "" && u.Path != "/" {
		return fmt.Errorf("proxy URL must not include a non-root path %q", u.Path)
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("proxy URL must not include query parameters or fragments")
	}

	if portStr := u.Port(); portStr != "" {
		portNum, parseErr := strconv.Atoi(portStr)
		if parseErr != nil || portNum < 1 || portNum > 65535 {
			return fmt.Errorf("proxy URL port %q must be in [1, 65535]", portStr)
		}
	} else if strings.HasSuffix(u.Host, ":") {
		return fmt.Errorf("proxy URL has empty port")
	}

	host := strings.TrimSpace(u.Hostname())
	if host == "" {
		return fmt.Errorf("proxy URL must specify a host")
	}

	if addr, parseErr := netip.ParseAddr(host); parseErr == nil {
		if addr.Zone() != "" {
			return fmt.Errorf("proxy URL IP %q must not contain an IPv6 zone identifier", host)
		}
		addr = addr.Unmap()
		for _, pfx := range forbiddenProxyURLPrefixes {
			if pfx.Contains(addr) {
				return fmt.Errorf("proxy URL IP %q targets a forbidden loopback, link-local, multicast, or metadata range", host)
			}
		}
		return nil
	}

	lowerHost := strings.ToLower(strings.TrimSuffix(host, "."))
	if lowerHost == "" || len(lowerHost) > 253 {
		return fmt.Errorf("proxy URL hostname %q is invalid", host)
	}
	for _, blocked := range blockedMetadataHostSuffixes {
		if lowerHost == blocked || strings.HasSuffix(lowerHost, "."+blocked) {
			return fmt.Errorf("proxy URL host %q targets a forbidden loopback or metadata domain", host)
		}
	}
	if err := validateStrictDNSName(lowerHost); err != nil {
		return fmt.Errorf("proxy URL host %q is invalid: %w", host, err)
	}
	return nil
}

// validateStrictDNSName enforces RFC 1123 hostname syntax and blocks non-standard numeric/octal/hex/shorthand
// IPv4 notations (e.g. "2130706433", "0x7f000001", "0177.0.0.1", "127.1") that bypass netip.ParseAddr.
func validateStrictDNSName(lowerHost string) error {
	labels := strings.Split(lowerHost, ".")
	for _, lbl := range labels {
		if len(lbl) == 0 || len(lbl) > 63 {
			return fmt.Errorf("invalid DNS label %q", lbl)
		}
		if lbl[0] == '-' || lbl[len(lbl)-1] == '-' {
			return fmt.Errorf("DNS label %q must not start or end with '-'", lbl)
		}
		for i := range len(lbl) {
			ch := lbl[i]
			if (ch < 'a' || ch > 'z') && (ch < '0' || ch > '9') && ch != '-' {
				return fmt.Errorf("invalid character %q in DNS label %q", ch, lbl)
			}
		}
	}

	last := labels[len(labels)-1]
	if isNumericOrHexLabel(last) {
		return fmt.Errorf("numeric or hexadecimal IP notation %q is forbidden", lowerHost)
	}
	return nil
}

func isNumericOrHexLabel(label string) bool {
	if label == "" {
		return false
	}
	if strings.HasPrefix(label, "0x") && len(label) > 2 {
		for i := 2; i < len(label); i++ {
			ch := label[i]
			if (ch < '0' || ch > '9') && (ch < 'a' || ch > 'f') {
				return false
			}
		}
		return true
	}
	for i := range len(label) {
		if label[i] < '0' || label[i] > '9' {
			return false
		}
	}
	return true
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

// ValidateImageAllowed enforces an optional cluster-wide container image registry allowlist.
// When allowedRegistries is empty, all image references are permitted (BYOP default).
func ValidateImageAllowed(image string, allowedRegistries []string) error {
	img := strings.TrimSpace(image)
	if img == "" {
		return fmt.Errorf("image must not be empty")
	}
	if strings.ContainsAny(img, " \t\r\n") {
		return fmt.Errorf("image must not contain whitespace or control characters")
	}
	if len(allowedRegistries) == 0 {
		return nil
	}
	reg := extractImageRegistry(img)
	lowerImg := strings.ToLower(img)
	for _, allowed := range allowedRegistries {
		if reg == allowed || strings.HasPrefix(lowerImg, allowed+"/") {
			return nil
		}
	}
	return fmt.Errorf("image %q is not from an allowed registry (%s)", image, strings.Join(allowedRegistries, ", "))
}

func extractImageRegistry(image string) string {
	first, _, hasSlash := strings.Cut(image, "/")
	if !hasSlash {
		return "docker.io"
	}
	firstLower := strings.ToLower(first)
	if !strings.ContainsAny(firstLower, ".:") && firstLower != localhostHost {
		return "docker.io"
	}
	return firstLower
}

// FoldCIDRs deduplicates prefixes, eliminates any prefix strictly contained inside a broader prefix
// (e.g. 100.100.100.200/32 inside 100.64.0.0/10), and returns canonically sorted CIDR strings.
func FoldCIDRs(prefixes []netip.Prefix) []string {
	if len(prefixes) == 0 {
		return nil
	}
	normalized := make([]netip.Prefix, 0, len(prefixes))
	for _, p := range prefixes {
		if p.IsValid() {
			normalized = append(normalized, p.Masked())
		}
	}
	// Sort broadest prefix first (smallest Bits), then by address so containment check is O(N*K) with tiny K.
	slices.SortFunc(normalized, func(a, b netip.Prefix) int {
		if a.Bits() != b.Bits() {
			if a.Bits() < b.Bits() {
				return -1
			}
			return 1
		}
		return a.Addr().Compare(b.Addr())
	})

	kept := make([]netip.Prefix, 0, len(normalized))
	for _, cand := range normalized {
		covered := false
		for _, existing := range kept {
			if existing.Bits() <= cand.Bits() && existing.Contains(cand.Addr()) {
				covered = true
				break
			}
		}
		if !covered {
			kept = append(kept, cand)
		}
	}

	out := make([]string, len(kept))
	for i, p := range kept {
		out[i] = p.String()
	}
	slices.Sort(out)
	return out
}
