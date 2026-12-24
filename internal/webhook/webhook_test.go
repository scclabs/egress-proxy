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
	"strings"
	"testing"

	admissionv1 "k8s.io/api/admission/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"

	v1alpha1 "github.com/scclabs/egress-proxy/api/v1alpha1"
	"github.com/scclabs/egress-proxy/internal/config"
)

const (
	testNS               = "tenant-a"
	testPlatformProxyURL = "http://egress-proxy-public.egress-proxy-system.svc.cluster.local:3128"
	testProxyName        = "overseas"
	testProxyImage       = "registry.example.com/proxy:v1"
	testManualProxyURL   = "http://my-manual:8888"
)

func testScheme(t *testing.T) *runtime.Scheme {
	t.Helper()
	s := runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(s); err != nil {
		t.Fatal(err)
	}
	if err := v1alpha1.AddToScheme(s); err != nil {
		t.Fatal(err)
	}
	return s
}

func TestEgressProxyValidator(t *testing.T) {
	s := testScheme(t)
	existingDefault := &v1alpha1.EgressProxy{
		ObjectMeta: metav1.ObjectMeta{Name: testProxyName, Namespace: testNS},
		Spec: v1alpha1.EgressProxySpec{
			Default: true,
			Workload: &v1alpha1.ProxyWorkloadSpec{
				Image:     testProxyImage,
				ProxyPort: 7890,
			},
		},
	}
	cl := fake.NewClientBuilder().WithScheme(s).WithObjects(existingDefault).Build()
	v := &EgressProxyValidator{Client: cl}
	ctx := context.Background()

	// Valid update to the existing default proxy succeeds.
	if _, err := v.ValidateUpdate(ctx, existingDefault, existingDefault.DeepCopy()); err != nil {
		t.Fatalf("expected valid update to pass, got %v", err)
	}

	cases := []struct {
		name string
		ep   *v1alpha1.EgressProxy
	}{
		{
			name: "reserved name platform",
			ep: &v1alpha1.EgressProxy{
				ObjectMeta: metav1.ObjectMeta{Name: config.ProxyTargetPlatform, Namespace: testNS},
				Spec: v1alpha1.EgressProxySpec{
					Workload: &v1alpha1.ProxyWorkloadSpec{Image: testProxyImage, ProxyPort: 7890},
				},
			},
		},
		{
			name: "name too long for managed netpol",
			ep: &v1alpha1.EgressProxy{
				ObjectMeta: metav1.ObjectMeta{Name: strings.Repeat("a", config.MaxEgressProxyNameLength+1), Namespace: testNS},
				Spec: v1alpha1.EgressProxySpec{
					Workload: &v1alpha1.ProxyWorkloadSpec{Image: testProxyImage, ProxyPort: 7890},
				},
			},
		},
		{
			name: "duplicate default in namespace",
			ep: &v1alpha1.EgressProxy{
				ObjectMeta: metav1.ObjectMeta{Name: "second", Namespace: testNS},
				Spec: v1alpha1.EgressProxySpec{
					Default:  true,
					Workload: &v1alpha1.ProxyWorkloadSpec{Image: testProxyImage, ProxyPort: 7890},
				},
			},
		},
		{
			name: "autoInject without default",
			ep: &v1alpha1.EgressProxy{
				ObjectMeta: metav1.ObjectMeta{Name: "nondef", Namespace: testNS},
				Spec: v1alpha1.EgressProxySpec{
					AutoInject: new(true),
					Workload:   &v1alpha1.ProxyWorkloadSpec{Image: testProxyImage, ProxyPort: 7890},
				},
			},
		},
		{
			name: "privileged proxyPort rejected",
			ep: &v1alpha1.EgressProxy{
				ObjectMeta: metav1.ObjectMeta{Name: "privport", Namespace: testNS},
				Spec: v1alpha1.EgressProxySpec{
					Workload: &v1alpha1.ProxyWorkloadSpec{Image: testProxyImage, ProxyPort: 80},
				},
			},
		},
		{
			name: "runAsUser 0 rejected",
			ep: &v1alpha1.EgressProxy{
				ObjectMeta: metav1.ObjectMeta{Name: "rootuid", Namespace: testNS},
				Spec: v1alpha1.EgressProxySpec{
					Workload: &v1alpha1.ProxyWorkloadSpec{
						Image:     testProxyImage,
						ProxyPort: 7890,
						RunAsUser: new(int64(0)),
					},
				},
			},
		},
		{
			name: "forbidden LD_PRELOAD env rejected",
			ep: &v1alpha1.EgressProxy{
				ObjectMeta: metav1.ObjectMeta{Name: "badenv", Namespace: testNS},
				Spec: v1alpha1.EgressProxySpec{
					Workload: &v1alpha1.ProxyWorkloadSpec{
						Image:     testProxyImage,
						ProxyPort: 7890,
						Env:       []corev1.EnvVar{{Name: "LD_PRELOAD", Value: "/tmp/evil.so"}},
					},
				},
			},
		},
		{
			name: "external socks5 URL rejected",
			ep: &v1alpha1.EgressProxy{
				ObjectMeta: metav1.ObjectMeta{Name: "badsocks", Namespace: testNS},
				Spec: v1alpha1.EgressProxySpec{
					External: &v1alpha1.ExternalProxySpec{HTTPProxy: "socks5://proxy.local:1080"},
				},
			},
		},
		{
			name: "external IMDS IP rejected",
			ep: &v1alpha1.EgressProxy{
				ObjectMeta: metav1.ObjectMeta{Name: "imds", Namespace: testNS},
				Spec: v1alpha1.EgressProxySpec{
					External: &v1alpha1.ExternalProxySpec{HTTPProxy: "http://169.254.169.254:80"},
				},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := v.ValidateCreate(ctx, tc.ep); err == nil {
				t.Fatalf("expected validation error for %s, got nil", tc.name)
			}
		})
	}
}

func makeAdmissionRequest(t *testing.T, pod *corev1.Pod, ns string) admission.Request {
	t.Helper()
	raw, err := json.Marshal(pod)
	if err != nil {
		t.Fatal(err)
	}
	return admission.Request{
		AdmissionRequest: admissionv1.AdmissionRequest{
			Namespace: ns,
			Object:    runtime.RawExtension{Raw: raw},
		},
	}
}

func TestPodMutatorRTXAndHBScenarios(t *testing.T) {
	s := testScheme(t)
	nsDisabled := &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{
			Name:   testNS,
			Labels: map[string]string{config.LabelInject: config.InjectFalse},
		},
	}
	nsDefault := &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{Name: "tenant-b"},
	}
	tenantEP := &v1alpha1.EgressProxy{
		ObjectMeta: metav1.ObjectMeta{Name: testProxyName, Namespace: testNS},
		Spec: v1alpha1.EgressProxySpec{
			Default:      true,
			AutoInject:   new(false),
			ExtraNoProxy: []string{".corp.internal"},
			Workload: &v1alpha1.ProxyWorkloadSpec{
				Image:     testProxyImage,
				ProxyPort: 7890,
			},
		},
	}
	extSecret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "corp-auth", Namespace: testNS},
		Data: map[string][]byte{
			envHTTPProxyUpper: []byte("http://user:pass@corp.example.com:3128"),
		},
	}
	extEP := &v1alpha1.EgressProxy{
		ObjectMeta: metav1.ObjectMeta{Name: "corp", Namespace: testNS},
		Spec: v1alpha1.EgressProxySpec{
			External: &v1alpha1.ExternalProxySpec{
				AuthSecretRef: &corev1.LocalObjectReference{Name: "corp-auth"},
			},
		},
	}

	cl := fake.NewClientBuilder().WithScheme(s).
		WithObjects(nsDisabled, nsDefault, tenantEP, extSecret, extEP).
		Build()

	ctx := context.Background()

	// 1. RTX cluster (no public proxy, defaultEnabled=false):
	//    NS is disabled, plain pod is untouched, pod with proxy=overseas gets tenant proxy.
	rtxMutator := &PodMutator{
		Client:    cl,
		APIReader: cl,
		Decoder:   admission.NewDecoder(s),
		Config: config.RuntimeConfig{
			DefaultInjectEnabled: false,
			DefaultProxyURL:      "",
			MandatoryNoProxy:     []string{"localhost", ".svc.cluster.local"},
			ExemptNamespaces:     config.DefaultExemptNamespaces(),
			SkipInitContainers:   []string{"devbox-init"},
		},
	}

	plainPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "plain"},
		Spec: corev1.PodSpec{
			Containers: []corev1.Container{{Name: "app", Image: "busybox"}},
		},
	}
	resp := rtxMutator.Handle(ctx, makeAdmissionRequest(t, plainPod, testNS))
	if !resp.Allowed || len(resp.Patches) != 0 {
		t.Fatalf("expected plain pod in disabled NS to remain unpatched, got allowed=%t patches=%d", resp.Allowed, len(resp.Patches))
	}

	optInPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:   "opt-in",
			Labels: map[string]string{config.LabelProxy: testProxyName},
		},
		Spec: corev1.PodSpec{
			InitContainers: []corev1.Container{
				{Name: "devbox-init", Image: "ghcr.io/scclabs/devbox-init"},
				{Name: "fetch", Image: "curlimages/curl"},
			},
			Containers: []corev1.Container{{Name: "devbox", Image: "ubuntu"}},
		},
	}
	resp = rtxMutator.Handle(ctx, makeAdmissionRequest(t, optInPod, testNS))
	if !resp.Allowed || len(resp.Patches) == 0 {
		t.Fatalf("expected opt-in pod to be patched, got allowed=%t patches=%d", resp.Allowed, len(resp.Patches))
	}
	patchJSON, _ := json.Marshal(resp.Patches)
	patchStr := string(patchJSON)
	wantTenantURL := "http://eproxy-overseas.tenant-a.svc.cluster.local:7890"
	if !strings.Contains(patchStr, wantTenantURL) {
		t.Fatalf("expected patch to contain %q, got %s", wantTenantURL, patchStr)
	}
	if !strings.Contains(patchStr, "localhost,.svc.cluster.local,.corp.internal") {
		t.Fatalf("expected merged NO_PROXY in patch, got %s", patchStr)
	}
	if strings.Contains(patchStr, "ALL_PROXY") {
		t.Fatalf("ALL_PROXY must never be injected, got %s", patchStr)
	}
	if strings.Contains(patchStr, "/spec/initContainers/0/") {
		t.Fatalf("devbox-init initContainer should be skipped, got %s", patchStr)
	}
	if !strings.Contains(patchStr, "/spec/initContainers/1/") {
		t.Fatalf("user initContainer 'fetch' should be injected, got %s", patchStr)
	}

	// External proxy using authSecretRef resolves credentials on Pod injection.
	extPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:   "ext-opt-in",
			Labels: map[string]string{config.LabelProxy: "corp"},
		},
		Spec: corev1.PodSpec{
			Containers: []corev1.Container{{Name: "app", Image: "ubuntu"}},
		},
	}
	resp = rtxMutator.Handle(ctx, makeAdmissionRequest(t, extPod, testNS))
	if !resp.Allowed || len(resp.Patches) == 0 {
		t.Fatalf("expected external auth proxy pod to be patched")
	}
	extPatchJSON, _ := json.Marshal(resp.Patches)
	if !strings.Contains(string(extPatchJSON), "http://user:pass@corp.example.com:3128") {
		t.Fatalf("expected auth secret proxy URL in patch, got %s", string(extPatchJSON))
	}

	// 2. H/B cluster (public proxy enabled, defaultEnabled=true):
	//    Unmarked pod in tenant-b gets platform proxy; container with explicit HTTP_PROXY preserves it.
	hbMutator := &PodMutator{
		Client:    cl,
		APIReader: cl,
		Decoder:   admission.NewDecoder(s),
		Config: config.RuntimeConfig{
			DefaultInjectEnabled: true,
			DefaultProxyURL:      testPlatformProxyURL,
			MandatoryNoProxy:     []string{"localhost", ".svc.cluster.local"},
			ExemptNamespaces:     config.DefaultExemptNamespaces(),
		},
	}

	hbPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "gpu-job"},
		Spec: corev1.PodSpec{
			Containers: []corev1.Container{
				{Name: "worker", Image: "pytorch"},
				{
					Name:  "custom",
					Image: "curl",
					Env:   []corev1.EnvVar{{Name: envHTTPProxyUpper, Value: testManualProxyURL}},
				},
			},
		},
	}
	resp = hbMutator.Handle(ctx, makeAdmissionRequest(t, hbPod, "tenant-b"))
	if !resp.Allowed || len(resp.Patches) == 0 {
		t.Fatalf("expected H/B pod to be patched")
	}
	hbPatchJSON, _ := json.Marshal(resp.Patches)
	hbPatchStr := string(hbPatchJSON)
	if !strings.Contains(hbPatchStr, testPlatformProxyURL) {
		t.Fatalf("expected platform proxy URL in patch, got %s", hbPatchStr)
	}
	// The second container already set HTTP_PROXY explicitly: ensure we only added NO_PROXY/no_proxy there.
	if strings.Contains(hbPatchStr, "/spec/containers/1/env/1") && strings.Contains(hbPatchStr, `"HTTPS_PROXY"`) {
		// Verify directly by running injectContainerProxyEnv on explicit container.
		c := corev1.Container{
			Name: "custom",
			Env:  []corev1.EnvVar{{Name: envHTTPProxyUpper, Value: testManualProxyURL}},
		}
		injectContainerProxyEnv(&c, testPlatformProxyURL, testPlatformProxyURL, "localhost")
		for _, e := range c.Env {
			if e.Name == envHTTPSProxyUpper || e.Name == envHTTPProxyLower {
				t.Fatalf("explicit container should not receive injected proxy var %q", e.Name)
			}
			if e.Name == envHTTPProxyUpper && e.Value != testManualProxyURL {
				t.Fatalf("explicit HTTP_PROXY was overwritten to %q", e.Value)
			}
		}
	}
}
