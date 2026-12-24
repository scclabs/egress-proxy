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

package webhook

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"gomodules.xyz/jsonpatch/v2"
	corev1 "k8s.io/api/core/v1"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"

	v1alpha1 "github.com/scclabs/egress-proxy/api/v1alpha1"
	"github.com/scclabs/egress-proxy/internal/engine"
	"github.com/scclabs/egress-proxy/internal/metrics"
)

// MutatePodPath is the HTTP path registered for Pod proxy environment injection.
const (
	MutatePodPath = "/mutate--v1-pod"
	patchOpAdd    = "add"
)

const (
	bitHTTPUpper uint8 = 1 << iota
	bitHTTPLower
	bitHTTPSUpper
	bitHTTPSLower
	bitNoProxyUpper
	bitNoProxyLower
)

// minimalPod decodes only the subset of corev1.Pod fields needed for proxy injection,
// skipping volumes, annotations, securityContext, affinity, and status completely.
type minimalPod struct {
	Metadata minimalObjectMeta `json:"metadata,omitempty"`
	Spec     minimalPodSpec    `json:"spec,omitempty"`
}

type minimalObjectMeta struct {
	Namespace string            `json:"namespace,omitempty"`
	Labels    map[string]string `json:"labels,omitempty"`
}

type minimalPodSpec struct {
	HostNetwork    bool               `json:"hostNetwork,omitempty"`
	InitContainers []minimalContainer `json:"initContainers,omitempty"`
	Containers     []minimalContainer `json:"containers,omitempty"`
}

type minimalContainer struct {
	Name string          `json:"name,omitempty"`
	Env  []minimalEnvVar `json:"env,omitempty"`
}

type minimalEnvVar struct {
	Name      string          `json:"name"`
	Value     string          `json:"value,omitempty"`
	ValueFrom json.RawMessage `json:"valueFrom,omitempty"`
}

// PodMutator injects HTTP_PROXY, HTTPS_PROXY, and mandatory-merged NO_PROXY
// environment variables into Pods via lock-free O(1) snapshot reads and direct
// RFC 6902 JSON Patch generation (zero full-Pod re-marshaling or tree diff).
type PodMutator struct {
	Config *engine.CompiledConfig
	Store  *engine.PolicyStore
}

var _ admission.Handler = &PodMutator{}

// Handle processes a Pod CREATE AdmissionRequest.
func (m *PodMutator) Handle(_ context.Context, req admission.Request) admission.Response {
	start := time.Now()
	defer func() {
		metrics.WebhookDurationSeconds.WithLabelValues("mutate-pod").Observe(time.Since(start).Seconds())
	}()

	if m.Config == nil {
		metrics.InjectionsTotal.WithLabelValues("error", "unconfigured").Inc()
		return admission.Allowed("injector unconfigured")
	}

	// Ultra-fast short-circuit before decoding raw JSON when req.Namespace is already exempt.
	if req.Namespace != "" && m.Config.IsExemptNamespace(req.Namespace) {
		metrics.InjectionsTotal.WithLabelValues("skip", "exempt-namespace").Inc()
		return admission.Allowed("exempt namespace")
	}

	var pod minimalPod
	if err := json.Unmarshal(req.Object.Raw, &pod); err != nil {
		metrics.InjectionsTotal.WithLabelValues("error", "decode-failed").Inc()
		return admission.Errored(http.StatusBadRequest, err)
	}

	ns := pod.Metadata.Namespace
	if ns == "" {
		ns = req.Namespace
	}
	if m.Config.IsExemptNamespace(ns) {
		metrics.InjectionsTotal.WithLabelValues("skip", "exempt-namespace").Inc()
		return admission.Allowed("exempt namespace")
	}

	// Short-circuit HostNetwork and explicit Pod opt-out before touching snapshot maps.
	if pod.Spec.HostNetwork {
		metrics.InjectionsTotal.WithLabelValues("skip", "host-network").Inc()
		return admission.Allowed("host-network")
	}
	podInjectLabel := pod.Metadata.Labels[v1alpha1.LabelInject]
	if strings.TrimSpace(podInjectLabel) == v1alpha1.InjectFalse {
		metrics.InjectionsTotal.WithLabelValues("skip", "pod-opt-out").Inc()
		return admission.Allowed("pod-opt-out")
	}

	var (
		nsPolicy     engine.NamespacePolicy
		defaultEntry *engine.DefaultProxyEntry
		snap         *engine.PolicySnapshot
	)
	if m.Store != nil {
		snap = m.Store.Load()
		nsPolicy = snap.Namespaces[ns]
		if nsPolicy.Exempt {
			metrics.InjectionsTotal.WithLabelValues("skip", "exempt-namespace").Inc()
			return admission.Allowed("exempt namespace")
		}
		defaultEntry = snap.DefaultByNS[ns]
	}

	in := engine.DecisionInput{
		ClusterDefaultEnabled: m.Config.DefaultInjectEnabled,
		PlatformProxyEnabled:  m.Config.PlatformTarget != nil,
		ExemptNamespace:       false,
		NamespaceInjectState:  nsPolicy.Inject,
		HostNetwork:           false,
		PodInjectLabel:        podInjectLabel,
		PodProxyLabel:         pod.Metadata.Labels[v1alpha1.LabelProxy],
	}
	if defaultEntry != nil {
		in.DefaultTenantProxy = defaultEntry.Name
		in.DefaultTenantAuto = defaultEntry.AutoInject
	}

	decision := engine.ResolveDecision(in)
	var warnings []string
	if decision.Warning != "" {
		warnings = append(warnings, decision.Warning)
	}

	if !decision.Inject {
		metrics.InjectionsTotal.WithLabelValues("skip", decision.Reason).Inc()
		return allowWithWarnings(decision.Reason, warnings)
	}

	var target *engine.CompiledTarget
	switch decision.Kind {
	case engine.TargetPlatform:
		target = m.Config.PlatformTarget
	case engine.TargetTenant:
		if snap != nil {
			target = snap.ByKey[engine.ProxyKey{Namespace: ns, Name: decision.TenantProxyName}]
		}
		if target == nil {
			metrics.InjectionsTotal.WithLabelValues("skip", "tenant-proxy-not-found").Inc()
			warnings = append(warnings, fmt.Sprintf(
				"egress-proxy: EgressProxy %q not found in namespace %q; skipped proxy injection",
				decision.TenantProxyName, ns,
			))
			return allowWithWarnings(fmt.Sprintf("EgressProxy %q not found", decision.TenantProxyName), warnings)
		}
		if target.InvalidReason != "" {
			metrics.InjectionsTotal.WithLabelValues("error", "invalid-tenant-endpoint").Inc()
			warnings = append(warnings, fmt.Sprintf(
				"egress-proxy: EgressProxy %q endpoint invalid (%s); skipped proxy injection",
				decision.TenantProxyName, target.InvalidReason,
			))
			return allowWithWarnings("invalid tenant proxy endpoint skipped", warnings)
		}
		if target.ReplicasZero {
			warnings = append(warnings, fmt.Sprintf(
				"egress-proxy: EgressProxy %q is scaled to 0 replicas; proxy traffic will fail until scaled up",
				decision.TenantProxyName,
			))
		} else if !target.Ready {
			warnings = append(warnings, fmt.Sprintf(
				"egress-proxy: EgressProxy %q is not Ready yet; injected endpoint may be temporarily unavailable",
				decision.TenantProxyName,
			))
		}
	default:
		metrics.InjectionsTotal.WithLabelValues("skip", decision.Reason).Inc()
		return allowWithWarnings(decision.Reason, warnings)
	}

	ops, envWarnings := buildPodEnvPatches(&pod.Spec, target, m.Config)
	warnings = append(warnings, envWarnings...)
	if len(ops) == 0 {
		metrics.InjectionsTotal.WithLabelValues("skip", "already-configured").Inc()
		return allowWithWarnings("proxy env already configured", warnings)
	}

	metrics.InjectionsTotal.WithLabelValues(string(decision.Kind), decision.Reason).Inc()
	resp := admission.Patched("", ops...)
	if len(warnings) > 0 {
		resp.Warnings = warnings
	}
	return resp
}

func allowWithWarnings(reason string, warnings []string) admission.Response {
	resp := admission.Allowed(reason)
	if len(warnings) > 0 {
		resp.Warnings = warnings
	}
	return resp
}

// buildPodEnvPatches constructs direct RFC 6902 JSON Patch operations for all eligible
// containers and initContainers without re-marshaling or diffing the full Pod.
func buildPodEnvPatches(
	spec *minimalPodSpec, target *engine.CompiledTarget, cfg *engine.CompiledConfig,
) ([]jsonpatch.Operation, []string) {
	capEst := len(spec.Containers)*2 + len(spec.InitContainers)*2
	ops := make([]jsonpatch.Operation, 0, capEst)
	var warnings []string

	for i := range spec.Containers {
		c := &spec.Containers[i]
		if cfg.ShouldSkipContainer(c.Name) {
			continue
		}
		ops, warnings = appendContainerEnvPatches(ops, warnings, "/spec/containers/", i, c, target)
	}
	for i := range spec.InitContainers {
		c := &spec.InitContainers[i]
		if cfg.ShouldSkipInitContainer(c.Name) {
			continue
		}
		ops, warnings = appendContainerEnvPatches(ops, warnings, "/spec/initContainers/", i, c, target)
	}
	return ops, warnings
}

// appendContainerEnvPatches inspects c.Env in a single zero-allocation pass using a 6-bit mask:
//   - If the container has no env vars at all, emits a single "add" op with the pre-built FullEnv slice.
//   - If the container already sets any HTTP_PROXY/HTTPS_PROXY (upper or lower), preserves explicit proxy
//     vars untouched and still enforces mandatory NO_PROXY merging.
//   - If NO_PROXY/no_proxy already exists as a literal Value, merges mandatory entries so mandatory
//     destinations can never be stripped by container specs.
//   - ALL_PROXY is intentionally never injected.
func appendContainerEnvPatches(
	ops []jsonpatch.Operation,
	warnings []string,
	basePrefix string,
	idx int,
	c *minimalContainer,
	target *engine.CompiledTarget,
) ([]jsonpatch.Operation, []string) {
	envBase := basePrefix + strconv.Itoa(idx) + "/env"

	if len(c.Env) == 0 {
		if len(target.FullEnv) == 0 {
			return ops, warnings
		}
		return append(ops, jsonpatch.Operation{
			Operation: patchOpAdd,
			Path:      envBase,
			Value:     target.FullEnv,
		}), warnings
	}

	var mask uint8
	noProxyUpperIdx, noProxyLowerIdx := -1, -1
	for j := range c.Env {
		switch c.Env[j].Name {
		case engine.EnvHTTPProxyUpper:
			mask |= bitHTTPUpper
		case engine.EnvHTTPProxyLower:
			mask |= bitHTTPLower
		case engine.EnvHTTPSProxyUpper:
			mask |= bitHTTPSUpper
		case engine.EnvHTTPSProxyLower:
			mask |= bitHTTPSLower
		case engine.EnvNoProxyUpper:
			mask |= bitNoProxyUpper
			noProxyUpperIdx = j
		case engine.EnvNoProxyLower:
			mask |= bitNoProxyLower
			noProxyLowerIdx = j
		}
	}

	hasExplicitProxy := mask&(bitHTTPUpper|bitHTTPLower|bitHTTPSUpper|bitHTTPSLower) != 0
	appendPath := envBase + "/-"

	if !hasExplicitProxy {
		// FullEnv proxy variables are always positioned before NO_PROXY entries,
		// preserving Kubernetes $(HTTP_PROXY)/$(HTTPS_PROXY) expansion order for SecretKeyRef.
		for i := range target.FullEnv {
			ev := target.FullEnv[i]
			if ev.Name == engine.EnvNoProxyUpper || ev.Name == engine.EnvNoProxyLower {
				continue
			}
			ops = append(ops, jsonpatch.Operation{
				Operation: patchOpAdd,
				Path:      appendPath,
				Value:     ev,
			})
		}
	}

	if target.MergedNoProxy != "" {
		ops, warnings = enforceNoProxyVar(ops, warnings, envBase, appendPath, c, noProxyUpperIdx, engine.EnvNoProxyUpper, target.MergedNoProxy)
		ops, warnings = enforceNoProxyVar(ops, warnings, envBase, appendPath, c, noProxyLowerIdx, engine.EnvNoProxyLower, target.MergedNoProxy)
	}

	return ops, warnings
}

func enforceNoProxyVar(
	ops []jsonpatch.Operation,
	warnings []string,
	envBase, appendPath string,
	c *minimalContainer,
	existingIdx int,
	varName, mandatoryMerged string,
) ([]jsonpatch.Operation, []string) {
	if existingIdx < 0 {
		return append(ops, jsonpatch.Operation{
			Operation: patchOpAdd,
			Path:      appendPath,
			Value:     corev1.EnvVar{Name: varName, Value: mandatoryMerged},
		}), warnings
	}

	existing := c.Env[existingIdx]
	if len(existing.ValueFrom) > 0 && string(existing.ValueFrom) != "null" {
		warnings = append(warnings, fmt.Sprintf(
			"egress-proxy: container %q sets %s via valueFrom; cannot statically merge mandatory cluster NO_PROXY entries",
			c.Name, varName,
		))
		return ops, warnings
	}

	merged, changed := engine.MergeExistingNoProxy(mandatoryMerged, existing.Value)
	if !changed {
		return ops, warnings
	}
	// Per RFC 6902 §4.1, "add" on an object member sets the field whether "value" was present
	// or omitted via JSON omitempty (e.g. when a Pod specified NO_PROXY: "").
	return append(ops, jsonpatch.Operation{
		Operation: patchOpAdd,
		Path:      envBase + "/" + strconv.Itoa(existingIdx) + "/value",
		Value:     merged,
	}), warnings
}
