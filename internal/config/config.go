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

// Package config defines the v2 protocol-neutral label contract, orthogonal
// injection decision logic, and NO_PROXY merge helpers for egress-proxy.
package config

import (
	"slices"
	"strings"
)

const (
	// LabelDomain is the Kubernetes API group and label prefix owned by egress-proxy.
	LabelDomain = "egress-proxy.scclabs.dev"

	// LabelInject toggles proxy environment injection on a Namespace or Pod ("true" | "false").
	// A Pod-level label always overrides Namespace and cluster defaults.
	LabelInject = LabelDomain + "/inject"

	// LabelProxy selects an explicit proxy target on a Pod:
	//   - "platform": forces the cluster-wide public proxy (when enabled)
	//   - "<name>":   selects the named EgressProxy CR in the Pod's namespace
	// Setting a non-empty LabelProxy implicitly enables injection unless LabelInject="false".
	LabelProxy = LabelDomain + "/proxy"

	// InjectTrue and InjectFalse are the canonical LabelInject values on Namespaces and Pods.
	InjectTrue  = "true"
	InjectFalse = "false"

	// ProxyTargetPlatform is the reserved LabelProxy value selecting the cluster public proxy.
	ProxyTargetPlatform = "platform"

	// ReasonInjectionDisabled indicates injection was turned off by namespace/cluster defaults.
	ReasonInjectionDisabled = "injection-disabled"

	// DefaultEgressNodeLabelKey identifies internet-capable CPU/Egress nodes.
	DefaultEgressNodeLabelKey = "network.scclabs.dev/egress"
	// DefaultEgressNodeLabelValue is the node label value for internet-capable CPU nodes.
	DefaultEgressNodeLabelValue = "internet"
)

// ReservedProxyNames are EgressProxy CR names rejected by admission validation
// so they never collide with LabelProxy keywords.
var ReservedProxyNames = []string{ProxyTargetPlatform, "none"}

// IsReservedProxyName reports whether name is reserved and cannot be used for an EgressProxy CR.
func IsReservedProxyName(name string) bool {
	return slices.Contains(ReservedProxyNames, strings.TrimSpace(name))
}

// DefaultMandatoryNoProxy returns the baseline cluster-internal destinations
// that must never be routed through an HTTP/HTTPS egress proxy.
func DefaultMandatoryNoProxy() []string {
	return []string{
		"localhost",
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

// MergeNoProxy combines mandatory cluster NO_PROXY entries with optional
// tenant-supplied entries, preserving order and deduplicating.
// Mandatory entries can never be removed by tenant configuration.
func MergeNoProxy(mandatory []string, extras []string) string {
	seen := make(map[string]struct{}, len(mandatory)+len(extras))
	out := make([]string, 0, len(mandatory)+len(extras))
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
		add(entry)
	}
	for _, extra := range extras {
		for part := range strings.SplitSeq(extra, ",") {
			add(part)
		}
	}
	return strings.Join(out, ",")
}

// IsExemptNamespace reports whether ns is in the hard-exempt system namespace list.
func IsExemptNamespace(ns string, exempt []string) bool {
	return slices.Contains(exempt, ns)
}

// TargetKind identifies the resolved proxy target for a Pod.
type TargetKind string

const (
	// TargetNone means no proxy environment variables will be injected.
	TargetNone TargetKind = "none"
	// TargetPlatform selects the cluster-wide public proxy.
	TargetPlatform TargetKind = "platform"
	// TargetTenant selects a named EgressProxy CR in the Pod's namespace.
	TargetTenant TargetKind = "tenant"
)

// DecisionInput holds all inputs for the two-step orthogonal injection decision
// (Step A: Enabled vs Disabled; Step B: Target selection).
type DecisionInput struct {
	// Cluster-level settings.
	ClusterDefaultEnabled bool
	PlatformProxyEnabled  bool
	ExemptNamespace       bool

	// Namespace-level settings.
	NamespaceInjectLabel string // "", "true", or "false"
	DefaultTenantProxy   string // Name of the namespace's default EgressProxy CR, if any
	DefaultTenantAuto    *bool  // EgressProxy.spec.autoInject of the default CR, if set

	// Pod-level settings.
	HostNetwork    bool
	PodInjectLabel string // "", "true", or "false"
	PodProxyLabel  string // "", "platform", or "<egressProxyName>"
}

// Decision is the resolved outcome for a Pod admission request.
type Decision struct {
	Inject          bool
	Kind            TargetKind
	TenantProxyName string
	Reason          string
}

// ResolveDecision computes whether a Pod should be injected and which proxy target
// applies, following the two-step orthogonal model defined in docs/architecture.md.
func ResolveDecision(in DecisionInput) Decision {
	// Step A: Enabled vs Disabled.
	if in.ExemptNamespace {
		return Decision{Kind: TargetNone, Reason: "exempt-namespace"}
	}
	if in.HostNetwork {
		return Decision{Kind: TargetNone, Reason: "host-network"}
	}

	podInject := strings.TrimSpace(in.PodInjectLabel)
	podProxy := strings.TrimSpace(in.PodProxyLabel)

	var enabled bool
	switch {
	case podInject == InjectFalse:
		return Decision{Kind: TargetNone, Reason: "pod-opt-out"}
	case podInject == InjectTrue || podProxy != "":
		enabled = true
	default:
		switch strings.TrimSpace(in.NamespaceInjectLabel) {
		case InjectTrue:
			enabled = true
		case InjectFalse:
			enabled = false
		default:
			if in.DefaultTenantProxy != "" && in.DefaultTenantAuto != nil {
				enabled = *in.DefaultTenantAuto
			} else {
				enabled = in.ClusterDefaultEnabled
			}
		}
	}

	if !enabled {
		return Decision{Kind: TargetNone, Reason: ReasonInjectionDisabled}
	}

	// Step B: Target selection when injection is enabled.
	if podProxy == ProxyTargetPlatform {
		if !in.PlatformProxyEnabled {
			return Decision{Kind: TargetNone, Reason: "platform-proxy-unavailable"}
		}
		return Decision{Inject: true, Kind: TargetPlatform, Reason: "pod-explicit-platform"}
	}
	if podProxy != "" {
		return Decision{Inject: true, Kind: TargetTenant, TenantProxyName: podProxy, Reason: "pod-explicit-tenant"}
	}
	if in.DefaultTenantProxy != "" {
		return Decision{Inject: true, Kind: TargetTenant, TenantProxyName: in.DefaultTenantProxy, Reason: "namespace-default-tenant"}
	}
	if in.PlatformProxyEnabled {
		return Decision{Inject: true, Kind: TargetPlatform, Reason: "cluster-default-platform"}
	}
	return Decision{Kind: TargetNone, Reason: "no-proxy-available"}
}
