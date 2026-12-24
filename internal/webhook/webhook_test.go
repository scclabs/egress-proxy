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
	"strings"
	"testing"

	jsonpatchv5 "github.com/evanphx/json-patch/v5"
	admissionv1 "k8s.io/api/admission/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"

	v1alpha1 "github.com/scclabs/egress-proxy/api/v1alpha1"
	"github.com/scclabs/egress-proxy/internal/engine"
)

const (
	testNS               = "tenant-a"
	testNSOff            = "tenant-off"
	testContainerApp     = "app"
	testImageUbuntu      = "ubuntu"
	testPlatformProxyURL = "http://egress-proxy-public.egress-proxy-system.svc.cluster.local:3128"
	testProxyName        = "overseas"
	testProxyImage       = "registry.example.com/proxy:v1"
	testManualProxyURL   = "http://my-manual:8888"
	testCorpAuthSecret   = "corp-auth"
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
	cfg, err := engine.CompileConfig(engine.RawConfig{
		AllowedImageRegistries: []string{"registry.example.com"},
		TenantProxyMaxCPU:      "2",
		TenantProxyMaxMemory:   "2Gi",
	})
	if err != nil {
		t.Fatal(err)
	}
	v := &EgressProxyValidator{Reader: cl, Config: cfg}
	ctx := context.Background()

	// Valid update to the existing default proxy succeeds.
	if _, err := v.ValidateUpdate(ctx, existingDefault, existingDefault.DeepCopy()); err != nil {
		t.Fatalf("expected valid update to pass, got %v", err)
	}

	overEmptyDir := resource.MustParse("1Gi")
	hugeCPU := resource.MustParse("8")
	reqCPU := resource.MustParse("1")
	limCPU := resource.MustParse("500m")

	cases := []struct {
		name string
		ep   *v1alpha1.EgressProxy
	}{
		{
			name: "reserved name platform",
			ep: &v1alpha1.EgressProxy{
				ObjectMeta: metav1.ObjectMeta{Name: v1alpha1.ProxyTargetPlatform, Namespace: testNS},
				Spec: v1alpha1.EgressProxySpec{
					Workload: &v1alpha1.ProxyWorkloadSpec{Image: testProxyImage, ProxyPort: 7890},
				},
			},
		},
		{
			name: "name too long for managed netpol",
			ep: &v1alpha1.EgressProxy{
				ObjectMeta: metav1.ObjectMeta{Name: strings.Repeat("a", v1alpha1.MaxEgressProxyNameLength+1), Namespace: testNS},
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
			name: "disallowed image registry rejected",
			ep: &v1alpha1.EgressProxy{
				ObjectMeta: metav1.ObjectMeta{Name: "badreg", Namespace: testNS},
				Spec: v1alpha1.EgressProxySpec{
					Workload: &v1alpha1.ProxyWorkloadSpec{Image: "docker.io/evil/proxy:latest", ProxyPort: 7890},
				},
			},
		},
		{
			name: "whitespace image rejected",
			ep: &v1alpha1.EgressProxy{
				ObjectMeta: metav1.ObjectMeta{Name: "blankimg", Namespace: testNS},
				Spec: v1alpha1.EgressProxySpec{
					Workload: &v1alpha1.ProxyWorkloadSpec{Image: "   ", ProxyPort: 7890},
				},
			},
		},
		{
			name: "invalid volume secretName rejected",
			ep: &v1alpha1.EgressProxy{
				ObjectMeta: metav1.ObjectMeta{Name: "badvol", Namespace: testNS},
				Spec: v1alpha1.EgressProxySpec{
					Workload: &v1alpha1.ProxyWorkloadSpec{
						Image:     testProxyImage,
						ProxyPort: 7890,
						Volumes: []v1alpha1.ProxyVolume{
							{Name: "cfg", MountPath: "/etc/proxy", SecretName: "BAD_SECRET!"},
						},
					},
				},
			},
		},
		{
			name: "invalid env secretKeyRef key rejected",
			ep: &v1alpha1.EgressProxy{
				ObjectMeta: metav1.ObjectMeta{Name: "badenvref", Namespace: testNS},
				Spec: v1alpha1.EgressProxySpec{
					Workload: &v1alpha1.ProxyWorkloadSpec{
						Image:     testProxyImage,
						ProxyPort: 7890,
						Env: []v1alpha1.ProxyEnvVar{
							{
								Name: "TOKEN",
								ValueFrom: &v1alpha1.ProxyEnvVarSource{
									SecretKeyRef: &v1alpha1.ProxyKeyRef{Name: "my-secret", Key: "bad key"},
								},
							},
						},
					},
				},
			},
		},
		{
			name: "invalid external authSecretRef name rejected",
			ep: &v1alpha1.EgressProxy{
				ObjectMeta: metav1.ObjectMeta{Name: "badauthsec", Namespace: testNS},
				Spec: v1alpha1.EgressProxySpec{
					External: &v1alpha1.ExternalProxySpec{
						AuthSecretRef: &v1alpha1.ProxyAuthSecretRef{Name: "INVALID_SECRET"},
					},
				},
			},
		},
		{
			name: "invalid external authSecretRef key rejected",
			ep: &v1alpha1.EgressProxy{
				ObjectMeta: metav1.ObjectMeta{Name: "badauthkey", Namespace: testNS},
				Spec: v1alpha1.EgressProxySpec{
					External: &v1alpha1.ExternalProxySpec{
						AuthSecretRef: &v1alpha1.ProxyAuthSecretRef{Name: testCorpAuthSecret, HTTPProxyKey: "bad key"},
					},
				},
			},
		},
		{
			name: "emptyDir exceeding 512Mi rejected",
			ep: &v1alpha1.EgressProxy{
				ObjectMeta: metav1.ObjectMeta{Name: "bigtmp", Namespace: testNS},
				Spec: v1alpha1.EgressProxySpec{
					Workload: &v1alpha1.ProxyWorkloadSpec{
						Image:     testProxyImage,
						ProxyPort: 7890,
						Volumes: []v1alpha1.ProxyVolume{
							{Name: "tmp", MountPath: "/tmp", EmptyDir: &v1alpha1.ProxyEmptyDir{SizeLimit: &overEmptyDir}},
						},
					},
				},
			},
		},
		{
			name: "CPU exceeding cluster ceiling rejected",
			ep: &v1alpha1.EgressProxy{
				ObjectMeta: metav1.ObjectMeta{Name: "bigcpu", Namespace: testNS},
				Spec: v1alpha1.EgressProxySpec{
					Workload: &v1alpha1.ProxyWorkloadSpec{
						Image:     testProxyImage,
						ProxyPort: 7890,
						Resources: &v1alpha1.ProxyResources{
							Limits: &v1alpha1.ProxyResourceList{CPU: &hugeCPU},
						},
					},
				},
			},
		},
		{
			name: "CPU request exceeding limit rejected",
			ep: &v1alpha1.EgressProxy{
				ObjectMeta: metav1.ObjectMeta{Name: "reqgtlim", Namespace: testNS},
				Spec: v1alpha1.EgressProxySpec{
					Workload: &v1alpha1.ProxyWorkloadSpec{
						Image:     testProxyImage,
						ProxyPort: 7890,
						Resources: &v1alpha1.ProxyResources{
							Requests: &v1alpha1.ProxyResourceList{CPU: &reqCPU},
							Limits:   &v1alpha1.ProxyResourceList{CPU: &limCPU},
						},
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
			name: "external decimal IMDS IP bypass rejected",
			ep: &v1alpha1.EgressProxy{
				ObjectMeta: metav1.ObjectMeta{Name: "decimds", Namespace: testNS},
				Spec: v1alpha1.EgressProxySpec{
					External: &v1alpha1.ExternalProxySpec{HTTPProxy: "http://2852039166:80"},
				},
			},
		},
		{
			name: "external GCP IMDS domain rejected",
			ep: &v1alpha1.EgressProxy{
				ObjectMeta: metav1.ObjectMeta{Name: "gcpimds", Namespace: testNS},
				Spec: v1alpha1.EgressProxySpec{
					External: &v1alpha1.ExternalProxySpec{HTTPProxy: "http://metadata.google.internal:80"},
				},
			},
		},
		{
			name: "external plaintext credentials rejected",
			ep: &v1alpha1.EgressProxy{
				ObjectMeta: metav1.ObjectMeta{Name: "plaincred", Namespace: testNS},
				Spec: v1alpha1.EgressProxySpec{
					External: &v1alpha1.ExternalProxySpec{
						HTTPProxy: fmt.Sprintf("http://%s:%s@corp.example.com:3128", "alice", "dummy"),
					},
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

	// Verify releasing default=true on Update immediately frees in-flight reservation for a replacement default.
	switchNS := "tenant-switch"
	firstDef := &v1alpha1.EgressProxy{
		ObjectMeta: metav1.ObjectMeta{Name: "first", Namespace: switchNS},
		Spec: v1alpha1.EgressProxySpec{
			Default:  true,
			Workload: &v1alpha1.ProxyWorkloadSpec{Image: testProxyImage, ProxyPort: 7890},
		},
	}
	if _, err := v.ValidateCreate(ctx, firstDef); err != nil {
		t.Fatalf("create first default in %s: %v", switchNS, err)
	}
	secondDef := &v1alpha1.EgressProxy{
		ObjectMeta: metav1.ObjectMeta{Name: "second", Namespace: switchNS},
		Spec: v1alpha1.EgressProxySpec{
			Default:  true,
			Workload: &v1alpha1.ProxyWorkloadSpec{Image: testProxyImage, ProxyPort: 7890},
		},
	}
	if _, err := v.ValidateCreate(ctx, secondDef); err == nil {
		t.Fatal("expected in-flight reservation to reject concurrent second default")
	}
	demoted := firstDef.DeepCopy()
	demoted.Spec.Default = false
	if _, err := v.ValidateUpdate(ctx, firstDef, demoted); err != nil {
		t.Fatalf("demote first default: %v", err)
	}
	if _, err := v.ValidateCreate(ctx, secondDef); err != nil {
		t.Fatalf("expected second default to succeed immediately after demoting first, got %v", err)
	}
	v.ReleaseDefaultReservation(switchNS, secondDef.Name)
	if _, err := v.ValidateCreate(ctx, firstDef); err != nil {
		t.Fatalf("expected first default to succeed immediately after releasing reservation, got %v", err)
	}
}

func makeAdmissionRequest(t *testing.T, pod *corev1.Pod, ns string) (admission.Request, []byte) {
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
	}, raw
}

func applyResponsePatches(t *testing.T, raw []byte, resp admission.Response) *corev1.Pod {
	t.Helper()
	patchBytes, err := json.Marshal(resp.Patches)
	if err != nil {
		t.Fatalf("marshal patches: %v", err)
	}
	patch, err := jsonpatchv5.DecodePatch(patchBytes)
	if err != nil {
		t.Fatalf("decode RFC6902 patch: %v", err)
	}
	patchedBytes, err := patch.Apply(raw)
	if err != nil {
		t.Fatalf("apply RFC6902 patch %s: %v", string(patchBytes), err)
	}
	out := &corev1.Pod{}
	if err := json.Unmarshal(patchedBytes, out); err != nil {
		t.Fatalf("unmarshal patched pod: %v", err)
	}
	return out
}

func envMap(envs []corev1.EnvVar) map[string]corev1.EnvVar {
	m := make(map[string]corev1.EnvVar, len(envs))
	for _, e := range envs {
		m[e.Name] = e
	}
	return m
}

func TestPodMutatorDirectEgressAndSecurity(t *testing.T) {
	directCfg, err := engine.CompileConfig(engine.RawConfig{
		DefaultInjectEnabled: false,
		MandatoryNoProxy:     []string{"localhost", ".svc.cluster.local"},
		ExemptNamespaces:     engine.DefaultExemptNamespaces("egress-proxy-system"),
		SkipInitContainers:   []string{"custom-init"},
		SkipContainers:       []string{"istio-proxy"},
	})
	if err != nil {
		t.Fatal(err)
	}

	directStore := engine.NewPolicyStore(directCfg)
	directStore.UpsertNamespace(&corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{
			Name:   testNS,
			Labels: map[string]string{v1alpha1.LabelInject: v1alpha1.InjectFalse},
		},
	})
	directStore.UpsertNamespace(&corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{
			Name:   "labeled-exempt",
			Labels: map[string]string{v1alpha1.LabelExempt: "true"},
		},
	})
	directStore.UpsertEgressProxy(&v1alpha1.EgressProxy{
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
		Status: v1alpha1.EgressProxyStatus{Ready: true},
	})
	directStore.UpsertEgressProxy(&v1alpha1.EgressProxy{
		ObjectMeta: metav1.ObjectMeta{Name: "corp", Namespace: testNS},
		Spec: v1alpha1.EgressProxySpec{
			External: &v1alpha1.ExternalProxySpec{
				AuthSecretRef: &v1alpha1.ProxyAuthSecretRef{Name: testCorpAuthSecret},
			},
		},
		Status: v1alpha1.EgressProxyStatus{Ready: true},
	})
	directStore.UpsertEgressProxy(&v1alpha1.EgressProxy{
		ObjectMeta: metav1.ObjectMeta{Name: "scaled-zero", Namespace: testNS},
		Spec: v1alpha1.EgressProxySpec{
			Workload: &v1alpha1.ProxyWorkloadSpec{
				Image:     testProxyImage,
				ProxyPort: 7890,
				Replicas:  new(int32(0)),
			},
		},
	})

	directMutator := &PodMutator{Config: directCfg, Store: directStore}
	ctx := context.Background()

	// 1. Plain pod in disabled NS stays untouched.
	plainPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "plain"},
		Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: testContainerApp, Image: "busybox"}}},
	}
	// Nil config must never panic.
	nilMutator := &PodMutator{}
	reqNil, _ := makeAdmissionRequest(t, plainPod, testNS)
	if respNil := nilMutator.Handle(ctx, reqNil); !respNil.Allowed || len(respNil.Patches) != 0 {
		t.Fatalf("expected nil-config mutator to fail open cleanly, got %+v", respNil)
	}
	req, _ := makeAdmissionRequest(t, plainPod, testNS)
	resp := directMutator.Handle(ctx, req)
	if !resp.Allowed || len(resp.Patches) != 0 {
		t.Fatalf("expected plain pod in disabled NS unpatched, got patches=%d", len(resp.Patches))
	}

	// 2. Opt-in pod in disabled NS receives tenant proxy; skipped init & sidecar containers remain untouched;
	//    pre-existing NO_PROXY="" is forcefully merged with mandatory cluster NO_PROXY (SEC-05).
	optInPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:   "opt-in",
			Labels: map[string]string{v1alpha1.LabelProxy: testProxyName},
		},
		Spec: corev1.PodSpec{
			InitContainers: []corev1.Container{
				{Name: "custom-init", Image: "busybox"},
				{Name: "fetch", Image: "curlimages/curl"},
			},
			Containers: []corev1.Container{
				{
					Name:  testContainerApp,
					Image: testImageUbuntu,
					Env: []corev1.EnvVar{
						{Name: "NO_PROXY", Value: "user.local"},
						{Name: "no_proxy", Value: ""},
					},
				},
				{Name: "istio-proxy", Image: "istio/proxyv2"},
			},
		},
	}
	req, raw := makeAdmissionRequest(t, optInPod, testNS)
	resp = directMutator.Handle(ctx, req)
	if !resp.Allowed || len(resp.Patches) == 0 {
		t.Fatalf("expected opt-in pod patched")
	}
	patched := applyResponsePatches(t, raw, resp)
	if len(patched.Spec.InitContainers[0].Env) != 0 {
		t.Fatalf("custom-init should be skipped, got %+v", patched.Spec.InitContainers[0].Env)
	}
	if len(patched.Spec.InitContainers[1].Env) != 6 {
		t.Fatalf("fetch initContainer should receive 6 env vars, got %+v", patched.Spec.InitContainers[1].Env)
	}
	if len(patched.Spec.Containers[1].Env) != 0 {
		t.Fatalf("istio-proxy sidecar should be skipped, got %+v", patched.Spec.Containers[1].Env)
	}
	appEnvs := envMap(patched.Spec.Containers[0].Env)
	wantURL := "http://eproxy-overseas.tenant-a.svc.cluster.local:7890"
	if appEnvs["HTTP_PROXY"].Value != wantURL || appEnvs["HTTPS_PROXY"].Value != wantURL {
		t.Fatalf("unexpected proxy URLs: %+v", appEnvs)
	}
	if appEnvs["NO_PROXY"].Value != "localhost,.svc.cluster.local,.corp.internal,user.local" {
		t.Fatalf("expected mandatory NO_PROXY merged ahead of user.local, got %q", appEnvs["NO_PROXY"].Value)
	}
	if appEnvs["no_proxy"].Value != "localhost,.svc.cluster.local,.corp.internal" {
		t.Fatalf("expected empty no_proxy replaced with mandatory entries, got %q", appEnvs["no_proxy"].Value)
	}
	if _, hasAll := appEnvs["ALL_PROXY"]; hasAll {
		t.Fatal("ALL_PROXY must never be injected")
	}

	// Reinvocation idempotency check: re-sending patched Pod yields 0 patches.
	req2, _ := makeAdmissionRequest(t, patched, testNS)
	resp2 := directMutator.Handle(ctx, req2)
	if !resp2.Allowed || len(resp2.Patches) != 0 {
		t.Fatalf("expected reinvocation on already-patched Pod to be idempotent (0 patches), got %d", len(resp2.Patches))
	}

	verifySecretKeyRefAndWarnings(t, ctx, directMutator)
}

func verifySecretKeyRefAndWarnings(t *testing.T, ctx context.Context, directMutator *PodMutator) {
	t.Helper()
	// External authSecretRef injects SecretKeyRef + $(HTTP_PROXY) expansion with ZERO plaintext secrets (SEC-01).
	extPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:   "ext-opt-in",
			Labels: map[string]string{v1alpha1.LabelProxy: "corp"},
		},
		Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: testContainerApp, Image: testImageUbuntu}}},
	}
	req, raw := makeAdmissionRequest(t, extPod, testNS)
	resp := directMutator.Handle(ctx, req)
	if !resp.Allowed || len(resp.Patches) == 0 {
		t.Fatal("expected external SecretKeyRef pod patched")
	}
	patchedExt := applyResponsePatches(t, raw, resp)
	extEnvs := envMap(patchedExt.Spec.Containers[0].Env)
	if extEnvs["HTTP_PROXY"].ValueFrom == nil || extEnvs["HTTP_PROXY"].ValueFrom.SecretKeyRef == nil ||
		extEnvs["HTTP_PROXY"].ValueFrom.SecretKeyRef.Name != testCorpAuthSecret ||
		extEnvs["HTTP_PROXY"].ValueFrom.SecretKeyRef.Key != "HTTP_PROXY" {
		t.Fatalf("expected SecretKeyRef for HTTP_PROXY, got %+v", extEnvs["HTTP_PROXY"])
	}
	if extEnvs["http_proxy"].Value != "$(HTTP_PROXY)" || extEnvs["HTTPS_PROXY"].Value != "$(HTTP_PROXY)" ||
		extEnvs["https_proxy"].Value != "$(HTTPS_PROXY)" {
		t.Fatalf("expected dependent env expansion for lower/HTTPS vars, got %+v", extEnvs)
	}

	// Scaled-to-zero EgressProxy emits clear non-blocking admission warning.
	zeroPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "zero", Labels: map[string]string{v1alpha1.LabelProxy: "scaled-zero"}},
		Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: testContainerApp, Image: testImageUbuntu}}},
	}
	req, _ = makeAdmissionRequest(t, zeroPod, testNS)
	resp = directMutator.Handle(ctx, req)
	if !resp.Allowed || len(resp.Warnings) == 0 {
		t.Fatalf("expected warning when targeting 0-replica EgressProxy, got warnings=%v", resp.Warnings)
	}

	// Namespace labeled exempt=true is always skipped even when pod requests inject=true.
	exemptPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "exempt-test", Labels: map[string]string{v1alpha1.LabelInject: v1alpha1.InjectTrue}},
		Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: testContainerApp, Image: testImageUbuntu}}},
	}
	req, _ = makeAdmissionRequest(t, exemptPod, "labeled-exempt")
	resp = directMutator.Handle(ctx, req)
	if !resp.Allowed || len(resp.Patches) != 0 {
		t.Fatalf("expected exempt-labeled namespace to skip injection, got patches=%d", len(resp.Patches))
	}
}

func TestPodMutatorAirGappedAndExplicitEnv(t *testing.T) {
	airgapCfg, err := engine.CompileConfig(engine.RawConfig{
		DefaultInjectEnabled: true,
		DefaultProxyURL:      testPlatformProxyURL,
		MandatoryNoProxy:     []string{"localhost", ".svc.cluster.local"},
		ExemptNamespaces:     engine.DefaultExemptNamespaces("egress-proxy-system"),
	})
	if err != nil {
		t.Fatal(err)
	}
	airgapMutator := &PodMutator{Config: airgapCfg, Store: engine.NewPolicyStore(airgapCfg)}
	airgapPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "gpu-job"},
		Spec: corev1.PodSpec{
			Containers: []corev1.Container{
				{Name: "worker", Image: "pytorch"},
				{
					Name:  "custom",
					Image: "curl",
					Env: []corev1.EnvVar{
						{Name: "HTTP_PROXY", Value: testManualProxyURL},
						{Name: "NO_PROXY", Value: "extra.local"},
					},
				},
			},
		},
	}
	req, raw := makeAdmissionRequest(t, airgapPod, "tenant-b")
	resp := airgapMutator.Handle(context.Background(), req)
	patchedAG := applyResponsePatches(t, raw, resp)
	workerEnvs := envMap(patchedAG.Spec.Containers[0].Env)
	if workerEnvs["HTTP_PROXY"].Value != testPlatformProxyURL {
		t.Fatalf("expected platform proxy on worker, got %+v", workerEnvs)
	}
	customEnvs := envMap(patchedAG.Spec.Containers[1].Env)
	if customEnvs["HTTP_PROXY"].Value != testManualProxyURL {
		t.Fatalf("explicit HTTP_PROXY should be preserved, got %q", customEnvs["HTTP_PROXY"].Value)
	}
	if _, hasHTTPS := customEnvs["HTTPS_PROXY"]; hasHTTPS {
		t.Fatal("should not inject HTTPS_PROXY when container explicitly sets HTTP_PROXY")
	}
	if customEnvs["NO_PROXY"].Value != "localhost,.svc.cluster.local,extra.local" {
		t.Fatalf("expected mandatory NO_PROXY merged onto explicit container, got %q", customEnvs["NO_PROXY"].Value)
	}
}

func buildRealisticBenchmarkPod(hostNetwork bool, labels map[string]string) *corev1.Pod {
	annotations := make(map[string]string, 16)
	for i := range 16 {
		annotations[fmt.Sprintf("example.com/annotation-%02d", i)] = strings.Repeat("metadata-value-", 8)
	}
	volumes := make([]corev1.Volume, 0, 8)
	mounts := make([]corev1.VolumeMount, 0, 8)
	for i := range 8 {
		name := fmt.Sprintf("vol-%02d", i)
		volumes = append(volumes, corev1.Volume{
			Name: name,
			VolumeSource: corev1.VolumeSource{
				EmptyDir: &corev1.EmptyDirVolumeSource{},
			},
		})
		mounts = append(mounts, corev1.VolumeMount{
			Name:      name,
			MountPath: fmt.Sprintf("/mnt/data/%02d", i),
		})
	}
	envs := make([]corev1.EnvVar, 0, 12)
	for i := range 12 {
		envs = append(envs, corev1.EnvVar{
			Name:  fmt.Sprintf("APP_CONFIG_%02d", i),
			Value: fmt.Sprintf("value-%02d-payload", i),
		})
	}
	return &corev1.Pod{
		TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Pod"},
		ObjectMeta: metav1.ObjectMeta{
			Name:        "gpu-train-worker-0",
			Namespace:   testNS,
			Labels:      labels,
			Annotations: annotations,
		},
		Spec: corev1.PodSpec{
			HostNetwork: hostNetwork,
			Volumes:     volumes,
			InitContainers: []corev1.Container{
				{
					Name:         "bootstrap",
					Image:        "registry.example.com/tools/bootstrap:v1.2.3",
					Command:      []string{"/bin/sh", "-c", "echo init"},
					VolumeMounts: mounts[:2],
				},
			},
			Containers: []corev1.Container{
				{
					Name:         "trainer",
					Image:        "registry.example.com/ml/pytorch:2.6.0-cuda12.4",
					Command:      []string{"python3", "-m", "torch.distributed.run"},
					Args:         []string{"--nproc_per_node=8", "train.py"},
					Env:          envs,
					VolumeMounts: mounts,
					Resources: corev1.ResourceRequirements{
						Requests: corev1.ResourceList{
							corev1.ResourceCPU:    resource.MustParse("16"),
							corev1.ResourceMemory: resource.MustParse("64Gi"),
						},
						Limits: corev1.ResourceList{
							corev1.ResourceCPU:    resource.MustParse("32"),
							corev1.ResourceMemory: resource.MustParse("128Gi"),
						},
					},
				},
				{
					Name:         "metrics-sidecar",
					Image:        "registry.example.com/ops/exporter:v1.0.0",
					VolumeMounts: mounts[:1],
				},
			},
			Tolerations: []corev1.Toleration{
				{Key: "nvidia.com/gpu", Operator: corev1.TolerationOpExists, Effect: corev1.TaintEffectNoSchedule},
			},
		},
	}
}

func BenchmarkPodMutator(b *testing.B) {
	cfg, err := engine.CompileConfig(engine.RawConfig{
		DefaultInjectEnabled: true,
		DefaultProxyURL:      testPlatformProxyURL,
		MandatoryNoProxy:     engine.DefaultMandatoryNoProxy(),
		ExemptNamespaces:     engine.DefaultExemptNamespaces("egress-proxy-system"),
	})
	if err != nil {
		b.Fatal(err)
	}
	store := engine.NewPolicyStore(cfg)
	store.UpsertNamespace(&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: testNS}})
	store.UpsertNamespace(&corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{Name: testNSOff, Labels: map[string]string{v1alpha1.LabelInject: v1alpha1.InjectFalse}},
	})
	for i := range 10 {
		var auto *bool
		if i == 0 {
			auto = new(true)
		}
		store.UpsertEgressProxy(&v1alpha1.EgressProxy{
			ObjectMeta: metav1.ObjectMeta{Name: fmt.Sprintf("proxy-%02d", i), Namespace: testNS},
			Spec: v1alpha1.EgressProxySpec{
				Default:      i == 0,
				AutoInject:   auto,
				ExtraNoProxy: []string{".corp.internal", ".mirror.local"},
				Workload: &v1alpha1.ProxyWorkloadSpec{
					Image:     testProxyImage,
					ProxyPort: 7890,
				},
			},
			Status: v1alpha1.EgressProxyStatus{Ready: true},
		})
	}
	m := &PodMutator{Config: cfg, Store: store}

	injectPod := buildRealisticBenchmarkPod(false, nil)
	injectRaw, _ := json.Marshal(injectPod)
	injectReq := admission.Request{AdmissionRequest: admissionv1.AdmissionRequest{Namespace: testNS, Object: runtime.RawExtension{Raw: injectRaw}}}

	skipPod := buildRealisticBenchmarkPod(false, nil)
	skipPod.Namespace = testNSOff
	skipRaw, _ := json.Marshal(skipPod)
	skipReq := admission.Request{AdmissionRequest: admissionv1.AdmissionRequest{Namespace: testNSOff, Object: runtime.RawExtension{Raw: skipRaw}}}

	hostNetPod := buildRealisticBenchmarkPod(true, nil)
	hostNetRaw, _ := json.Marshal(hostNetPod)
	hostNetReq := admission.Request{AdmissionRequest: admissionv1.AdmissionRequest{Namespace: testNS, Object: runtime.RawExtension{Raw: hostNetRaw}}}

	ctx := context.Background()

	b.Run("InjectTenant_10EPs", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			resp := m.Handle(ctx, injectReq)
			if !resp.Allowed || len(resp.Patches) == 0 {
				b.Fatalf("unexpected resp: allowed=%v patches=%d", resp.Allowed, len(resp.Patches))
			}
		}
	})

	b.Run("InjectTenant_Parallel", func(b *testing.B) {
		b.ReportAllocs()
		b.RunParallel(func(pb *testing.PB) {
			for pb.Next() {
				resp := m.Handle(ctx, injectReq)
				if !resp.Allowed || len(resp.Patches) == 0 {
					b.Fatal("unexpected resp")
				}
			}
		})
	})

	b.Run("SkipDisabledNS", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			resp := m.Handle(ctx, skipReq)
			if !resp.Allowed || len(resp.Patches) != 0 {
				b.Fatal("unexpected resp")
			}
		}
	})

	b.Run("SkipHostNetwork", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			resp := m.Handle(ctx, hostNetReq)
			if !resp.Allowed || len(resp.Patches) != 0 {
				b.Fatal("unexpected resp")
			}
		}
	})
}
