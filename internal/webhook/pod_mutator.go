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
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"

	v1alpha1 "github.com/scclabs/egress-proxy/api/v1alpha1"
	"github.com/scclabs/egress-proxy/internal/config"
	"github.com/scclabs/egress-proxy/internal/controller"
	"github.com/scclabs/egress-proxy/internal/metrics"
)

// MutatePodPath is the HTTP path registered for Pod proxy environment injection.
const MutatePodPath = "/mutate--v1-pod"

const (
	envHTTPProxyUpper  = "HTTP_PROXY"
	envHTTPProxyLower  = "http_proxy"
	envHTTPSProxyUpper = "HTTPS_PROXY"
	envHTTPSProxyLower = "https_proxy"
	envNoProxyUpper    = "NO_PROXY"
	envNoProxyLower    = "no_proxy"
)

// PodMutator injects HTTP_PROXY, HTTPS_PROXY, and merged NO_PROXY environment
// variables into Pods according to the two-step orthogonal model.
type PodMutator struct {
	Client    client.Client
	APIReader client.Reader
	Decoder   admission.Decoder
	Config    config.RuntimeConfig
}

var _ admission.Handler = &PodMutator{}

// Handle processes a Pod CREATE AdmissionRequest.
func (m *PodMutator) Handle(ctx context.Context, req admission.Request) admission.Response {
	start := time.Now()
	defer func() {
		metrics.WebhookDurationSeconds.WithLabelValues("mutate-pod").Observe(time.Since(start).Seconds())
	}()
	log := logf.FromContext(ctx).WithName("pod-mutator")

	pod := &corev1.Pod{}
	if err := m.Decoder.Decode(req, pod); err != nil {
		metrics.InjectionsTotal.WithLabelValues("error", "decode-failed").Inc()
		return admission.Errored(http.StatusBadRequest, err)
	}

	ns := pod.Namespace
	if ns == "" {
		ns = req.Namespace
	}

	if config.IsExemptNamespace(ns, m.Config.ExemptNamespaces) {
		metrics.InjectionsTotal.WithLabelValues("skip", "exempt-namespace").Inc()
		return admission.Allowed("exempt namespace")
	}

	nsInjectLabel := ""
	nsObj := &corev1.Namespace{}
	if err := m.Client.Get(ctx, client.ObjectKey{Name: ns}, nsObj); err != nil && !apierrors.IsNotFound(err) {
		log.Error(err, "Failed to read Namespace for proxy injection decision", "namespace", ns)
		metrics.InjectionsTotal.WithLabelValues("error", "namespace-read-failed").Inc()
		return admission.Allowed("namespace lookup error ignored")
	} else if err == nil {
		nsInjectLabel = nsObj.Labels[config.LabelInject]
	}

	epList := &v1alpha1.EgressProxyList{}
	if err := m.Client.List(ctx, epList, client.InNamespace(ns)); err != nil {
		log.Error(err, "Failed to list EgressProxy resources", "namespace", ns)
		metrics.InjectionsTotal.WithLabelValues("error", "egressproxy-list-failed").Inc()
		return admission.Allowed("egressproxy list error ignored")
	}

	byName := make(map[string]*v1alpha1.EgressProxy, len(epList.Items))
	var defaultEP *v1alpha1.EgressProxy
	for i := range epList.Items {
		item := &epList.Items[i]
		if !item.DeletionTimestamp.IsZero() {
			continue
		}
		byName[item.Name] = item
		if item.Spec.Default && defaultEP == nil {
			defaultEP = item
		}
	}

	in := config.DecisionInput{
		ClusterDefaultEnabled: m.Config.DefaultInjectEnabled,
		PlatformProxyEnabled:  strings.TrimSpace(m.Config.DefaultProxyURL) != "",
		ExemptNamespace:       false,
		NamespaceInjectLabel:  nsInjectLabel,
		HostNetwork:           pod.Spec.HostNetwork,
		PodInjectLabel:        pod.Labels[config.LabelInject],
		PodProxyLabel:         pod.Labels[config.LabelProxy],
	}
	if defaultEP != nil {
		in.DefaultTenantProxy = defaultEP.Name
		in.DefaultTenantAuto = defaultEP.Spec.AutoInject
	}

	decision := config.ResolveDecision(in)
	if !decision.Inject {
		metrics.InjectionsTotal.WithLabelValues("skip", decision.Reason).Inc()
		return admission.Allowed(decision.Reason)
	}

	var httpURL, httpsURL string
	var extraNoProxy []string

	switch decision.Kind {
	case config.TargetPlatform:
		httpURL = strings.TrimSpace(m.Config.DefaultProxyURL)
		httpsURL = httpURL
		if err := config.ValidateProxyURL(httpURL); err != nil {
			log.Error(err, "Configured platform proxy URL is invalid")
			metrics.InjectionsTotal.WithLabelValues("error", "invalid-platform-proxy-url").Inc()
			return admission.Allowed("invalid platform proxy URL skipped")
		}
	case config.TargetTenant:
		targetEP, ok := byName[decision.TenantProxyName]
		if !ok {
			log.Info("Skipped proxy injection because target EgressProxy was not found",
				"namespace", ns, "egressProxy", decision.TenantProxyName)
			metrics.InjectionsTotal.WithLabelValues("skip", "tenant-proxy-not-found").Inc()
			return admission.Allowed(fmt.Sprintf("EgressProxy %q not found", decision.TenantProxyName)).
				WithWarnings(fmt.Sprintf("egress-proxy: EgressProxy %q not found in namespace %q; skipped proxy injection", decision.TenantProxyName, ns))
		}
		var err error
		httpURL, httpsURL, err = m.resolveTenantEndpoints(ctx, targetEP)
		if err != nil {
			log.Error(err, "Skipped proxy injection due to invalid tenant EgressProxy endpoint",
				"namespace", ns, "egressProxy", targetEP.Name)
			metrics.InjectionsTotal.WithLabelValues("error", "invalid-tenant-endpoint").Inc()
			return admission.Allowed("invalid tenant proxy endpoint skipped").
				WithWarnings(fmt.Sprintf("egress-proxy: EgressProxy %q endpoint unavailable (%v); skipped proxy injection", targetEP.Name, err))
		}
		extraNoProxy = targetEP.Spec.ExtraNoProxy
	default:
		metrics.InjectionsTotal.WithLabelValues("skip", decision.Reason).Inc()
		return admission.Allowed(decision.Reason)
	}

	noProxy := config.MergeNoProxy(m.Config.MandatoryNoProxy, extraNoProxy)
	mutated := applyProxyEnvToPod(pod, httpURL, httpsURL, noProxy, m.Config.SkipInitContainers)
	if !mutated {
		metrics.InjectionsTotal.WithLabelValues("skip", "already-configured").Inc()
		return admission.Allowed("proxy env already configured")
	}

	marshaled, err := json.Marshal(pod)
	if err != nil {
		metrics.InjectionsTotal.WithLabelValues("error", "marshal-failed").Inc()
		return admission.Errored(http.StatusInternalServerError, err)
	}

	metrics.InjectionsTotal.WithLabelValues(string(decision.Kind), decision.Reason).Inc()
	return admission.PatchResponseFromRaw(req.Object.Raw, marshaled)
}

func (m *PodMutator) resolveTenantEndpoints(ctx context.Context, ep *v1alpha1.EgressProxy) (string, string, error) {
	if ep.Spec.Workload != nil {
		url := config.ManagedProxyServiceURL(ep.Namespace, ep.Name, ep.Spec.Workload.ProxyPort)
		return url, url, nil
	}
	reader := m.APIReader
	if reader == nil {
		reader = m.Client
	}
	return controller.ResolveExternalEndpoints(ctx, reader, ep)
}

func applyProxyEnvToPod(pod *corev1.Pod, httpURL, httpsURL, noProxy string, skipInit []string) bool {
	mutated := false
	for i := range pod.Spec.Containers {
		if injectContainerProxyEnv(&pod.Spec.Containers[i], httpURL, httpsURL, noProxy) {
			mutated = true
		}
	}
	for i := range pod.Spec.InitContainers {
		if slices.Contains(skipInit, pod.Spec.InitContainers[i].Name) {
			continue
		}
		if injectContainerProxyEnv(&pod.Spec.InitContainers[i], httpURL, httpsURL, noProxy) {
			mutated = true
		}
	}
	return mutated
}

// injectContainerProxyEnv injects uppercase and lowercase HTTP_PROXY, HTTPS_PROXY,
// and NO_PROXY variables into c.Env. If the container already explicitly sets any
// HTTP_PROXY or HTTPS_PROXY variable, its explicit proxy values are preserved
// untouched and only missing NO_PROXY/no_proxy entries are added.
// ALL_PROXY is intentionally never injected.
func injectContainerProxyEnv(c *corev1.Container, httpURL, httpsURL, noProxy string) bool {
	existing := make(map[string]struct{}, len(c.Env))
	hasExplicitProxy := false
	for _, e := range c.Env {
		existing[e.Name] = struct{}{}
		switch e.Name {
		case envHTTPProxyUpper, envHTTPProxyLower, envHTTPSProxyUpper, envHTTPSProxyLower:
			hasExplicitProxy = true
		}
	}

	var toAdd []corev1.EnvVar
	addIfMissing := func(name, val string) {
		if val == "" {
			return
		}
		if _, ok := existing[name]; ok {
			return
		}
		toAdd = append(toAdd, corev1.EnvVar{Name: name, Value: val})
	}

	if !hasExplicitProxy {
		addIfMissing(envHTTPProxyUpper, httpURL)
		addIfMissing(envHTTPProxyLower, httpURL)
		addIfMissing(envHTTPSProxyUpper, httpsURL)
		addIfMissing(envHTTPSProxyLower, httpsURL)
	}
	addIfMissing(envNoProxyUpper, noProxy)
	addIfMissing(envNoProxyLower, noProxy)

	if len(toAdd) == 0 {
		return false
	}
	c.Env = append(c.Env, toAdd...)
	return true
}
