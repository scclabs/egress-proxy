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
	"strings"

	v1alpha1 "github.com/scclabs/egress-proxy/api/v1alpha1"
)

const (
	// ReasonInjectionDisabled indicates injection was turned off by namespace/cluster defaults.
	ReasonInjectionDisabled = "injection-disabled"
)

// InjectState represents the tri-state (plus invalid) parsed value of egress-proxy.scclabs.dev/inject.
type InjectState uint8

const (
	InjectUnset InjectState = iota
	InjectOn
	InjectOff
	InjectInvalid
)

// ParseInjectLabel parses a raw label value into InjectState.
func ParseInjectLabel(raw string) InjectState {
	switch strings.TrimSpace(raw) {
	case "":
		return InjectUnset
	case v1alpha1.InjectTrue:
		return InjectOn
	case v1alpha1.InjectFalse:
		return InjectOff
	default:
		return InjectInvalid
	}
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
	NamespaceInjectState InjectState
	DefaultTenantProxy   string // Name of the namespace's default EgressProxy CR, if any
	DefaultTenantAuto    *bool  // EgressProxy.spec.autoInject of the default CR, if set

	// Pod-level settings.
	HostNetwork    bool
	PodInjectLabel string // "", "true", "false", or invalid typo
	PodProxyLabel  string // "", "platform", or "<egressProxyName>"
}

// Decision is the resolved outcome for a Pod admission request.
type Decision struct {
	Inject          bool
	Kind            TargetKind
	TenantProxyName string
	Reason          string
	Warning         string
}

// ResolveDecision computes whether a Pod should be injected and which proxy target
// applies, following the two-step orthogonal model defined in docs/architecture.md.
func ResolveDecision(in DecisionInput) Decision {
	// Step A: Enabled vs Disabled (fastest short-circuits first).
	if in.ExemptNamespace {
		return Decision{Kind: TargetNone, Reason: "exempt-namespace"}
	}
	if in.HostNetwork {
		return Decision{Kind: TargetNone, Reason: "host-network"}
	}

	var warning string
	podInjectState := ParseInjectLabel(in.PodInjectLabel)
	if podInjectState == InjectInvalid {
		warning = fmt.Sprintf("egress-proxy: invalid %s label value %q (expected %q or %q); ignored",
			v1alpha1.LabelInject, in.PodInjectLabel, v1alpha1.InjectTrue, v1alpha1.InjectFalse)
	}
	podProxy := strings.TrimSpace(in.PodProxyLabel)

	var enabled bool
	switch {
	case podInjectState == InjectOff:
		return Decision{Kind: TargetNone, Reason: "pod-opt-out"}
	case podInjectState == InjectOn || podProxy != "":
		enabled = true
	default:
		switch in.NamespaceInjectState {
		case InjectOn:
			enabled = true
		case InjectOff:
			enabled = false
		default:
			if in.NamespaceInjectState == InjectInvalid && warning == "" {
				warning = fmt.Sprintf("egress-proxy: namespace has invalid %s label value (expected %q or %q); ignored",
					v1alpha1.LabelInject, v1alpha1.InjectTrue, v1alpha1.InjectFalse)
			}
			if in.DefaultTenantProxy != "" && in.DefaultTenantAuto != nil {
				enabled = *in.DefaultTenantAuto
			} else {
				enabled = in.ClusterDefaultEnabled
			}
		}
	}

	if !enabled {
		return Decision{Kind: TargetNone, Reason: ReasonInjectionDisabled, Warning: warning}
	}

	// Step B: Target selection when injection is enabled.
	if podProxy == v1alpha1.ProxyTargetPlatform {
		if !in.PlatformProxyEnabled {
			return Decision{Kind: TargetNone, Reason: "platform-proxy-unavailable", Warning: warning}
		}
		return Decision{Inject: true, Kind: TargetPlatform, Reason: "pod-explicit-platform", Warning: warning}
	}
	if podProxy != "" {
		return Decision{Inject: true, Kind: TargetTenant, TenantProxyName: podProxy, Reason: "pod-explicit-tenant", Warning: warning}
	}
	if in.DefaultTenantProxy != "" {
		return Decision{Inject: true, Kind: TargetTenant, TenantProxyName: in.DefaultTenantProxy, Reason: "namespace-default-tenant", Warning: warning}
	}
	if in.PlatformProxyEnabled {
		return Decision{Inject: true, Kind: TargetPlatform, Reason: "cluster-default-platform", Warning: warning}
	}
	return Decision{Kind: TargetNone, Reason: "no-proxy-available", Warning: warning}
}
