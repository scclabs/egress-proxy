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

package e2e

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	policyv1 "k8s.io/api/policy/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	v1alpha1 "github.com/scclabs/egress-proxy/api/v1alpha1"
	"github.com/scclabs/egress-proxy/internal/engine"
)

const (
	testNSWorkload   = "e2e-workload"
	testNSAirGap     = "e2e-airgap"
	testNSDisabled   = "e2e-disabled"
	testNSExemptLbl  = "e2e-exempt-lbl"
	testNSDirect     = "e2e-direct"
	testContainerApp = "app"
	testBusyboxImg   = "busybox:1.36"
	testRestartStamp = "2026-12-24T19:00:00Z"
)

// TestE2E_PositiveFullLifecycleAndMatrix verifies end-to-end positive flows against the real
// compiled egress-proxy binary, live TLS Mutating/Validating webhooks, and real kube-apiserver/etcd:
//   - /healthz, /readyz, /metrics availability
//   - Workload CRD full lifecycle: hardening, PDB create/scale-down cleanup, zero-write steady state,
//     annotation-triggered rolling restart, in-place image/port update, Workload <-> External mode switch
//   - Orthogonal Pod injection matrix across air-gapped & direct-egress profiles, SecretKeyRef zero-plaintext,
//     mandatory NO_PROXY forced merge, skipInitContainers/skipContainers, exempt labels, and cache isolation.
func TestE2E_PositiveFullLifecycleAndMatrix(t *testing.T) {
	c := startE2ECluster(t)
	mutURL, valURL := c.webhookURLs()
	c.installWebhooks(mutURL, valURL, 3)

	mp := c.startManager(
		"--default-inject-enabled=true",
		"--default-proxy-url="+testPlatformURL,
		"--mandatory-no-proxy=localhost,127.0.0.1,.svc.cluster.local",
		"--extra-mandatory-no-proxy=.internal.mirror",
		"--skip-init-containers=custom-init",
		"--skip-containers=istio-proxy",
		fmt.Sprintf("--tenant-proxy-node-selector=%s=%s", testNodeLabelKey, testNodeLabelVal),
		fmt.Sprintf("--tenant-proxy-tolerations=%s=%s:NoSchedule", testNodeLabelKey, testNodeLabelVal),
		"--tenant-proxy-blocked-cidrs=203.0.113.0/24,100.100.100.200/32",
		"--apiserver-endpoint-cidrs=198.51.100.10/32",
		"--allowed-proxy-image-registries=registry.example.com",
		"--enable-tenant-proxy-network-policy=true",
		"--enable-ipv6-network-policy=true",
		"--enable-tenant-proxy-pdb=true",
	)

	t.Run("WorkloadLifecycleAndStateTransitions", func(t *testing.T) {
		runWorkloadLifecycleE2E(t, c, mp)
	})

	t.Run("AirGappedOrthogonalInjectionMatrix", func(t *testing.T) {
		runAirGappedInjectionMatrixE2E(t, c, mp)
	})

	t.Run("UnmanagedClusterResourcesUntouched", func(t *testing.T) {
		runUnmanagedCacheIsolationE2E(t, c)
	})

	t.Run("DirectEgressProfileMatrix", func(t *testing.T) {
		// Gracefully stop air-gapped manager and restart in direct-egress profile (no public proxy).
		if err := mp.StopGraceful(10 * time.Second); err != nil {
			t.Fatalf("graceful stop before direct-egress profile: %v", err)
		}
		mp.Restart(
			"--default-inject-enabled=false",
			"--default-proxy-url=",
			"--mandatory-no-proxy=localhost,127.0.0.1,.svc.cluster.local",
			"--enable-tenant-proxy-network-policy=true",
			"--enable-tenant-proxy-pdb=true",
		)
		runDirectEgressMatrixE2E(t, c, mp)
	})
}

func runWorkloadLifecycleE2E(t *testing.T, c *e2eCluster, mp *managerProcess) {
	ctx := context.Background()
	c.ensureNamespace(testNSWorkload, nil)

	ep := &v1alpha1.EgressProxy{
		ObjectMeta: metav1.ObjectMeta{Name: "overseas", Namespace: testNSWorkload},
		Spec: v1alpha1.EgressProxySpec{
			Default:      true,
			AutoInject:   new(false),
			ExtraNoProxy: []string{".corp.internal"},
			Workload: &v1alpha1.ProxyWorkloadSpec{
				Image:     testProxyImage,
				Command:   []string{"/usr/local/bin/proxy"},
				Args:      []string{"--port", "7890"},
				ProxyPort: 7890,
				ExtraPorts: []v1alpha1.ProxyPort{
					{Name: "socks5", Port: 7891},
				},
				Replicas: new(int32(2)),
				Volumes: []v1alpha1.ProxyVolume{
					{Name: "tmp", MountPath: "/tmp", EmptyDir: &v1alpha1.ProxyEmptyDir{}},
				},
			},
		},
	}
	if err := c.client.Create(ctx, ep); err != nil {
		t.Fatalf("create EgressProxy: %v", err)
	}

	baseKey := types.NamespacedName{Namespace: testNSWorkload, Name: v1alpha1.ManagedResourceName(ep.Name)}
	npKey := types.NamespacedName{Namespace: testNSWorkload, Name: v1alpha1.ManagedNetPolName(ep.Name)}

	// 1. Wait for all 4 managed resources to appear and verify hardening + OwnerReferences.
	var dep appsv1.Deployment
	waitUntil(t, "managed Deployment creation", func(ctx context.Context) (bool, error) {
		return c.client.Get(ctx, baseKey, &dep) == nil, nil
	})
	var svc corev1.Service
	waitUntil(t, "managed Service creation", func(ctx context.Context) (bool, error) {
		return c.client.Get(ctx, baseKey, &svc) == nil, nil
	})
	var pdb policyv1.PodDisruptionBudget
	waitUntil(t, "managed PDB creation", func(ctx context.Context) (bool, error) {
		return c.client.Get(ctx, baseKey, &pdb) == nil, nil
	})
	var np networkingv1.NetworkPolicy
	waitUntil(t, "managed NetworkPolicy creation", func(ctx context.Context) (bool, error) {
		return c.client.Get(ctx, npKey, &np) == nil, nil
	})

	verifyE2EWorkloadHardening(t, ep, &dep, &svc, &pdb, &np)

	// 2. Verify initial unready status -> simulate Deployment becoming Ready -> verify Ready=True & live metric.
	waitUntil(t, "initial EgressProxy status populated", func(ctx context.Context) (bool, error) {
		got := &v1alpha1.EgressProxy{}
		if err := c.client.Get(ctx, client.ObjectKeyFromObject(ep), got); err != nil {
			return false, nil
		}
		return got.Status.Mode == v1alpha1.ModeWorkload && !got.Status.Ready &&
			meta.IsStatusConditionFalse(got.Status.Conditions, v1alpha1.ConditionDeploymentReady), nil
	})

	if err := c.client.Get(ctx, baseKey, &dep); err != nil {
		t.Fatal(err)
	}
	dep.Status.ObservedGeneration = dep.Generation
	dep.Status.Replicas = 2
	dep.Status.ReadyReplicas = 2
	if err := c.client.Status().Update(ctx, &dep); err != nil {
		t.Fatalf("update managed Deployment status: %v", err)
	}

	wantEndpoint := "http://eproxy-overseas.e2e-workload.svc.cluster.local:7890"
	waitUntil(t, "EgressProxy Ready=True", func(ctx context.Context) (bool, error) {
		got := &v1alpha1.EgressProxy{}
		if err := c.client.Get(ctx, client.ObjectKeyFromObject(ep), got); err != nil {
			return false, nil
		}
		return got.Status.Ready && got.Status.ReadyReplicas == 2 &&
			got.Status.HTTPProxyURL == wantEndpoint &&
			meta.IsStatusConditionTrue(got.Status.Conditions, v1alpha1.ConditionReady) &&
			meta.IsStatusConditionTrue(got.Status.Conditions, v1alpha1.ConditionNetworkPolicyReady) &&
			meta.IsStatusConditionTrue(got.Status.Conditions, v1alpha1.ConditionDefaultUnique), nil
	})

	waitUntil(t, "egress_proxy_ready Workload metric=1", func(_ context.Context) (bool, error) {
		m := mp.ScrapeMetrics()
		return containsMetricLine(m, `egress_proxy_ready{mode="Workload",name="overseas",namespace="e2e-workload"}`, "1"), nil
	})

	// 3. Steady-state zero-write idempotency check: ResourceVersion stays constant across quiet window.
	if err := c.client.Get(ctx, baseKey, &dep); err != nil {
		t.Fatal(err)
	}
	stableRV := dep.ResourceVersion
	time.Sleep(600 * time.Millisecond)
	if err := c.client.Get(ctx, baseKey, &dep); err != nil {
		t.Fatal(err)
	}
	if dep.ResourceVersion != stableRV {
		t.Fatalf("unexpected steady-state Deployment write: RV %s -> %s", stableRV, dep.ResourceVersion)
	}

	// 4. Tenant zero-downtime rolling restart, scale-down PDB cleanup, and Workload -> External switch.
	runWorkloadMutationAndSwitchE2E(t, c, mp, ep, baseKey, npKey)
}

func runWorkloadMutationAndSwitchE2E(
	t *testing.T, c *e2eCluster, mp *managerProcess, ep *v1alpha1.EgressProxy,
	baseKey, npKey types.NamespacedName,
) {
	t.Helper()
	ctx := context.Background()
	var dep appsv1.Deployment
	var svc corev1.Service

	// Tenant zero-downtime rolling restart via restarted-at annotation.
	if err := c.client.Get(ctx, client.ObjectKeyFromObject(ep), ep); err != nil {
		t.Fatal(err)
	}
	ep.Annotations = map[string]string{v1alpha1.AnnotationRestartedAt: testRestartStamp}
	if err := c.client.Update(ctx, ep); err != nil {
		t.Fatalf("annotate EgressProxy restarted-at: %v", err)
	}
	waitUntil(t, "restarted-at propagated to PodTemplate", func(ctx context.Context) (bool, error) {
		if err := c.client.Get(ctx, baseKey, &dep); err != nil {
			return false, nil
		}
		return dep.Spec.Template.Annotations[v1alpha1.AnnotationRestartedAt] == testRestartStamp, nil
	})

	// Scale replicas 2 -> 1 and update image/port: PDB auto-deleted; Service/NetPol/Status update in-place.
	if err := c.client.Get(ctx, client.ObjectKeyFromObject(ep), ep); err != nil {
		t.Fatal(err)
	}
	ep.Spec.Workload.Replicas = new(int32(1))
	ep.Spec.Workload.Image = "registry.example.com/proxy:v2"
	ep.Spec.Workload.ProxyPort = 8080
	if err := c.client.Update(ctx, ep); err != nil {
		t.Fatalf("update EgressProxy replicas/image/port: %v", err)
	}
	waitUntil(t, "PDB deleted on scale to 1 and Deployment/Service updated", func(ctx context.Context) (bool, error) {
		if err := c.client.Get(ctx, baseKey, &policyv1.PodDisruptionBudget{}); !apierrors.IsNotFound(err) {
			return false, nil
		}
		if err := c.client.Get(ctx, baseKey, &dep); err != nil {
			return false, nil
		}
		if dep.Spec.Template.Spec.Containers[0].Image != "registry.example.com/proxy:v2" {
			return false, nil
		}
		if err := c.client.Get(ctx, baseKey, &svc); err != nil || svc.Spec.Ports[0].Port != 8080 {
			return false, nil
		}
		return true, nil
	})

	// Mode switch Workload -> External (authSecretRef): managed objects deleted & old metric purged.
	if err := c.client.Get(ctx, client.ObjectKeyFromObject(ep), ep); err != nil {
		t.Fatal(err)
	}
	ep.Spec.Workload = nil
	ep.Spec.External = &v1alpha1.ExternalProxySpec{
		AuthSecretRef: &v1alpha1.ProxyAuthSecretRef{Name: "corp-auth"},
	}
	if err := c.client.Update(ctx, ep); err != nil {
		t.Fatalf("switch EgressProxy to External mode: %v", err)
	}
	waitUntil(t, "Workload resources cleaned and External Ready", func(ctx context.Context) (bool, error) {
		if !apierrors.IsNotFound(c.client.Get(ctx, baseKey, &appsv1.Deployment{})) {
			return false, nil
		}
		if !apierrors.IsNotFound(c.client.Get(ctx, baseKey, &corev1.Service{})) {
			return false, nil
		}
		if !apierrors.IsNotFound(c.client.Get(ctx, npKey, &networkingv1.NetworkPolicy{})) {
			return false, nil
		}
		got := &v1alpha1.EgressProxy{}
		if err := c.client.Get(ctx, client.ObjectKeyFromObject(ep), got); err != nil {
			return false, nil
		}
		return got.Status.Ready && got.Status.Mode == v1alpha1.ModeExternal &&
			got.Status.HTTPProxyURL == "secret://corp-auth/HTTP_PROXY", nil
	})

	waitUntil(t, "stale Workload metric dropped and External metric=1", func(_ context.Context) (bool, error) {
		m := mp.ScrapeMetrics()
		hasOld := strings.Contains(m, `egress_proxy_ready{mode="Workload",name="overseas",namespace="e2e-workload"}`)
		hasNew := containsMetricLine(m,
			`egress_proxy_ready{mode="External",name="overseas",namespace="e2e-workload"}`, "1")
		return !hasOld && hasNew, nil
	})
}

func verifyE2EWorkloadHardening(
	t *testing.T, ep *v1alpha1.EgressProxy, dep *appsv1.Deployment, svc *corev1.Service,
	pdb *policyv1.PodDisruptionBudget, np *networkingv1.NetworkPolicy,
) {
	t.Helper()
	for _, owned := range []client.Object{dep, svc, pdb, np} {
		if !metav1.IsControlledBy(owned, ep) {
			t.Fatalf("resource %T/%s missing controller OwnerReference to EgressProxy %s", owned, owned.GetName(), ep.Name)
		}
	}
	ps := dep.Spec.Template.Spec
	if dep.Spec.Template.Labels[v1alpha1.LabelInject] != v1alpha1.InjectFalse {
		t.Fatalf("managed proxy Pod missing anti-loop inject=false label")
	}
	if ps.NodeSelector[testNodeLabelKey] != testNodeLabelVal || len(ps.Tolerations) != 1 {
		t.Fatalf("nodeSelector/tolerations not enforced: sel=%v tol=%v", ps.NodeSelector, ps.Tolerations)
	}
	if ps.EnableServiceLinks == nil || *ps.EnableServiceLinks ||
		ps.AutomountServiceAccountToken == nil || *ps.AutomountServiceAccountToken {
		t.Fatal("expected EnableServiceLinks=false and AutomountServiceAccountToken=false")
	}
	ctr := ps.Containers[0]
	if ctr.SecurityContext == nil || ctr.SecurityContext.ReadOnlyRootFilesystem == nil ||
		!*ctr.SecurityContext.ReadOnlyRootFilesystem {
		t.Fatal("expected ReadOnlyRootFilesystem=true")
	}
	if ctr.StartupProbe == nil {
		t.Fatal("expected StartupProbe configured")
	}
	wantEmptyLimit := resource.MustParse(engine.DefaultEmptyDirSizeLimit)
	if len(ps.Volumes) != 1 || ps.Volumes[0].EmptyDir == nil || ps.Volumes[0].EmptyDir.SizeLimit == nil ||
		ps.Volumes[0].EmptyDir.SizeLimit.Cmp(wantEmptyLimit) != 0 {
		t.Fatalf("expected default emptyDir sizeLimit %s, got %+v", wantEmptyLimit.String(), ps.Volumes)
	}
	if svc.Spec.InternalTrafficPolicy == nil ||
		*svc.Spec.InternalTrafficPolicy != corev1.ServiceInternalTrafficPolicyCluster {
		t.Fatalf("expected Service internalTrafficPolicy=Cluster")
	}
	v4Except := np.Spec.Egress[1].To[0].IPBlock.Except
	if slices.Contains(v4Except, "100.100.100.200/32") {
		t.Fatalf("redundant CIDR 100.100.100.200/32 should be folded: %v", v4Except)
	}
	if !slices.Contains(v4Except, "224.0.0.0/4") ||
		!slices.Contains(v4Except, "203.0.113.0/24") ||
		!slices.Contains(v4Except, "198.51.100.10/32") {
		t.Fatalf("missing required blocked CIDRs in NetPol: %v", v4Except)
	}
}

func runAirGappedInjectionMatrixE2E(t *testing.T, c *e2eCluster, mp *managerProcess) {
	ctx := context.Background()
	c.ensureNamespace(testNSAirGap, nil)
	c.ensureNamespace(testNSDisabled, map[string]string{v1alpha1.LabelInject: v1alpha1.InjectFalse})
	c.ensureNamespace(testNSExemptLbl, map[string]string{v1alpha1.LabelExempt: "true"})

	wantMandatoryNoProxy := "localhost,127.0.0.1,.svc.cluster.local,.internal.mirror"

	// 1. Default air-gapped Pod in unmarked NS gets platform public proxy + mandatory NO_PROXY.
	pPlatform := createTestPod(t, c, testNSAirGap, "pod-platform-default", nil, false, []corev1.Container{
		{Name: testContainerApp, Image: testBusyboxImg},
		{Name: "istio-proxy", Image: testBusyboxImg},
	}, []corev1.Container{
		{Name: "custom-init", Image: testBusyboxImg},
		{Name: "fetch-init", Image: testBusyboxImg},
	})
	appEnv := envMap(pPlatform.Spec.Containers[0].Env)
	if appEnv["HTTP_PROXY"].Value != testPlatformURL || appEnv["HTTPS_PROXY"].Value != testPlatformURL {
		t.Fatalf("expected platform proxy injected, got %+v", appEnv)
	}
	if appEnv["NO_PROXY"].Value != wantMandatoryNoProxy || appEnv["no_proxy"].Value != wantMandatoryNoProxy {
		t.Fatalf("unexpected NO_PROXY: %+v", appEnv)
	}
	if _, hasAll := appEnv["ALL_PROXY"]; hasAll {
		t.Fatal("ALL_PROXY must never be injected")
	}
	if len(pPlatform.Spec.Containers[1].Env) != 0 || len(pPlatform.Spec.InitContainers[0].Env) != 0 {
		t.Fatal("skipContainers / skipInitContainers should remain untouched")
	}
	if envMap(pPlatform.Spec.InitContainers[1].Env)["HTTP_PROXY"].Value != testPlatformURL {
		t.Fatal("non-skipped initContainer should receive proxy injection")
	}

	// 2. Create tenant default EgressProxy (Workload) + external authSecretRef EgressProxy in testNSAirGap.
	tenantEP := &v1alpha1.EgressProxy{
		ObjectMeta: metav1.ObjectMeta{Name: "tenant-def", Namespace: testNSAirGap},
		Spec: v1alpha1.EgressProxySpec{
			Default:      true,
			AutoInject:   new(true),
			ExtraNoProxy: []string{".team.internal"},
			Workload:     &v1alpha1.ProxyWorkloadSpec{Image: testProxyImage, ProxyPort: 7890},
		},
	}
	if err := c.client.Create(ctx, tenantEP); err != nil {
		t.Fatalf("create tenant default EgressProxy: %v", err)
	}
	extSecretEP := &v1alpha1.EgressProxy{
		ObjectMeta: metav1.ObjectMeta{Name: "corp-secret", Namespace: testNSAirGap},
		Spec: v1alpha1.EgressProxySpec{
			External: &v1alpha1.ExternalProxySpec{
				AuthSecretRef: &v1alpha1.ProxyAuthSecretRef{Name: "corp-creds"},
			},
		},
	}
	if err := c.client.Create(ctx, extSecretEP); err != nil {
		t.Fatalf("create external SecretKeyRef EgressProxy: %v", err)
	}

	// Wait until BOTH reconciliation and lock-free PolicyStore snapshot have observed the new CRs.
	waitUntil(t, "tenant-def reconciled and visible in PolicyStore", func(ctx context.Context) (bool, error) {
		got := &v1alpha1.EgressProxy{}
		if err := c.client.Get(ctx, client.ObjectKeyFromObject(tenantEP), got); err != nil {
			return false, nil
		}
		return got.Status.Mode == v1alpha1.ModeWorkload &&
			strings.Contains(mp.ScrapeMetrics(), `name="tenant-def",namespace="e2e-airgap"`), nil
	})
	waitUntil(t, "corp-secret reconciled and visible in PolicyStore", func(ctx context.Context) (bool, error) {
		got := &v1alpha1.EgressProxy{}
		if err := c.client.Get(ctx, client.ObjectKeyFromObject(extSecretEP), got); err != nil {
			return false, nil
		}
		return got.Status.Ready && containsMetricLine(
			mp.ScrapeMetrics(),
			`egress_proxy_ready{mode="External",name="corp-secret",namespace="e2e-airgap"}`, "1",
		), nil
	})

	// 3. Unmarked pod in NS switches to tenant-def + extraNoProxy; pre-existing NO_PROXY="" is merged.
	verifyAirGappedTenantAndOverridePods(t, c, wantMandatoryNoProxy)
	verifyAirGappedExemptAndDisabledNS(t, c)
}

func verifyAirGappedTenantAndOverridePods(t *testing.T, c *e2eCluster, wantMandatoryNoProxy string) {
	t.Helper()
	pTenant := createTestPod(t, c, testNSAirGap, "pod-tenant-default", nil, false, []corev1.Container{
		{
			Name:  testContainerApp,
			Image: testBusyboxImg,
			Env: []corev1.EnvVar{
				{Name: "NO_PROXY", Value: "custom.local"},
				{Name: "no_proxy", Value: ""},
			},
		},
		{
			Name:  "manual-proxy",
			Image: testBusyboxImg,
			Env: []corev1.EnvVar{
				{Name: "HTTP_PROXY", Value: "http://manual.local:8888"},
			},
		},
	}, nil)
	wantTenantURL := "http://eproxy-tenant-def.e2e-airgap.svc.cluster.local:7890"
	tEnv := envMap(pTenant.Spec.Containers[0].Env)
	if tEnv["HTTP_PROXY"].Value != wantTenantURL {
		t.Fatalf("expected tenant-def URL %q, got %q", wantTenantURL, tEnv["HTTP_PROXY"].Value)
	}
	if tEnv["NO_PROXY"].Value != wantMandatoryNoProxy+",.team.internal,custom.local" {
		t.Fatalf("mandatory NO_PROXY not merged ahead of custom.local: %q", tEnv["NO_PROXY"].Value)
	}
	if tEnv["no_proxy"].Value != wantMandatoryNoProxy+",.team.internal" {
		t.Fatalf("empty no_proxy not replaced with mandatory entries: %q", tEnv["no_proxy"].Value)
	}
	manualEnv := envMap(pTenant.Spec.Containers[1].Env)
	if manualEnv["HTTP_PROXY"].Value != "http://manual.local:8888" {
		t.Fatalf("manual HTTP_PROXY overwritten: %q", manualEnv["HTTP_PROXY"].Value)
	}
	if _, hasHTTPS := manualEnv["HTTPS_PROXY"]; hasHTTPS {
		t.Fatal("HTTPS_PROXY should not be injected when HTTP_PROXY is explicitly set")
	}
	if manualEnv["NO_PROXY"].Value != wantMandatoryNoProxy+",.team.internal" {
		t.Fatalf("manual container missing mandatory NO_PROXY: %q", manualEnv["NO_PROXY"].Value)
	}

	// Pod overrides to proxy=platform despite tenant default.
	pOverride := createTestPod(t, c, testNSAirGap, "pod-override-platform",
		map[string]string{v1alpha1.LabelProxy: v1alpha1.ProxyTargetPlatform}, false,
		[]corev1.Container{{Name: testContainerApp, Image: testBusyboxImg}}, nil)
	if envMap(pOverride.Spec.Containers[0].Env)["HTTP_PROXY"].Value != testPlatformURL {
		t.Fatalf("proxy=platform override failed: %+v", pOverride.Spec.Containers[0].Env)
	}

	// External authSecretRef injects SecretKeyRef + $(HTTP_PROXY) expansion with zero plaintext secrets.
	pSecret := createTestPod(t, c, testNSAirGap, "pod-ext-secret",
		map[string]string{v1alpha1.LabelProxy: "corp-secret"}, false,
		[]corev1.Container{{Name: testContainerApp, Image: testBusyboxImg}}, nil)
	sEnv := envMap(pSecret.Spec.Containers[0].Env)
	if sEnv["HTTP_PROXY"].ValueFrom == nil || sEnv["HTTP_PROXY"].ValueFrom.SecretKeyRef == nil ||
		sEnv["HTTP_PROXY"].ValueFrom.SecretKeyRef.Name != "corp-creds" ||
		sEnv["HTTP_PROXY"].ValueFrom.SecretKeyRef.Key != "HTTP_PROXY" {
		t.Fatalf("expected SecretKeyRef injection, got %+v", sEnv["HTTP_PROXY"])
	}
	if sEnv["http_proxy"].Value != "$(HTTP_PROXY)" || sEnv["HTTPS_PROXY"].Value != "$(HTTP_PROXY)" ||
		sEnv["https_proxy"].Value != "$(HTTPS_PROXY)" {
		t.Fatalf("expected dependent env var expansion, got %+v", sEnv)
	}
}

func verifyAirGappedExemptAndDisabledNS(t *testing.T, c *e2eCluster) {
	t.Helper()
	// Pod opt-out (inject=false), HostNetwork, Exempt-labeled NS, and kube-system all skip injection.
	for _, tc := range []struct {
		ns      string
		name    string
		labels  map[string]string
		hostNet bool
	}{
		{testNSAirGap, "pod-opt-out", map[string]string{v1alpha1.LabelInject: v1alpha1.InjectFalse}, false},
		{testNSAirGap, "pod-hostnet", map[string]string{v1alpha1.LabelInject: v1alpha1.InjectTrue}, true},
		{testNSExemptLbl, "pod-exempt-lbl", map[string]string{v1alpha1.LabelInject: v1alpha1.InjectTrue}, false},
		{"kube-system", "pod-kubesys", map[string]string{v1alpha1.LabelInject: v1alpha1.InjectTrue}, false},
	} {
		p := createTestPod(t, c, tc.ns, tc.name, tc.labels, tc.hostNet,
			[]corev1.Container{{Name: testContainerApp, Image: testBusyboxImg}}, nil)
		if len(p.Spec.Containers[0].Env) != 0 {
			t.Fatalf("expected pod %s/%s to skip injection, got env=%+v", tc.ns, tc.name, p.Spec.Containers[0].Env)
		}
	}

	// Orthogonal red-line check: NS has inject=false, plain pod is skipped,
	// but single opt-in pod (inject=true) STILL reaches webhook and gets injected.
	pDisabledPlain := createTestPod(t, c, testNSDisabled, "pod-disabled-plain", nil, false,
		[]corev1.Container{{Name: testContainerApp, Image: testBusyboxImg}}, nil)
	if len(pDisabledPlain.Spec.Containers[0].Env) != 0 {
		t.Fatalf("plain pod in inject=false NS should not be injected, got %+v", pDisabledPlain.Spec.Containers[0].Env)
	}
	pDisabledOptIn := createTestPod(t, c, testNSDisabled, "pod-disabled-optin",
		map[string]string{v1alpha1.LabelInject: v1alpha1.InjectTrue}, false,
		[]corev1.Container{{Name: testContainerApp, Image: testBusyboxImg}}, nil)
	if envMap(pDisabledOptIn.Spec.Containers[0].Env)["HTTP_PROXY"].Value != testPlatformURL {
		t.Fatalf("opt-in pod inside inject=false NS must still be injected, got %+v", pDisabledOptIn.Spec.Containers[0].Env)
	}
}

func runUnmanagedCacheIsolationE2E(t *testing.T, c *e2eCluster) {
	ctx := context.Background()
	ns := "e2e-unmanaged-noise"
	c.ensureNamespace(ns, nil)

	const count = 20
	rvs := make([]string, count)
	for i := range count {
		dep := &appsv1.Deployment{
			ObjectMeta: metav1.ObjectMeta{
				Name:      fmt.Sprintf("biz-app-%02d", i),
				Namespace: ns,
				Labels:    map[string]string{testContainerApp: "biz"},
			},
			Spec: appsv1.DeploymentSpec{
				Selector: &metav1.LabelSelector{
					MatchLabels: map[string]string{testContainerApp: fmt.Sprintf("biz-%02d", i)},
				},
				Template: corev1.PodTemplateSpec{
					ObjectMeta: metav1.ObjectMeta{
						Labels: map[string]string{testContainerApp: fmt.Sprintf("biz-%02d", i)},
					},
					Spec: corev1.PodSpec{
						Containers: []corev1.Container{{Name: testContainerApp, Image: testBusyboxImg}},
					},
				},
			},
		}
		if err := c.client.Create(ctx, dep); err != nil {
			t.Fatalf("create unmanaged Deployment %d: %v", i, err)
		}
		rvs[i] = dep.ResourceVersion
	}

	time.Sleep(300 * time.Millisecond)
	for i := range count {
		got := &appsv1.Deployment{}
		key := types.NamespacedName{Namespace: ns, Name: fmt.Sprintf("biz-app-%02d", i)}
		if err := c.client.Get(ctx, key, got); err != nil {
			t.Fatalf("unmanaged Deployment %d disappeared: %v", i, err)
		}
		if got.ResourceVersion != rvs[i] {
			t.Fatalf("unmanaged Deployment %d was unexpectedly mutated: RV %s -> %s", i, rvs[i], got.ResourceVersion)
		}
	}
}

func runDirectEgressMatrixE2E(t *testing.T, c *e2eCluster, mp *managerProcess) {
	ctx := context.Background()
	c.ensureNamespace(testNSDirect, nil)

	// 1. Plain pod stays direct (no env vars injected).
	pPlain := createTestPod(t, c, testNSDirect, "pod-direct-plain", nil, false,
		[]corev1.Container{{Name: testContainerApp, Image: testBusyboxImg}}, nil)
	if len(pPlain.Spec.Containers[0].Env) != 0 {
		t.Fatalf("direct-egress plain pod must remain uninjected, got %+v", pPlain.Spec.Containers[0].Env)
	}

	// 2. Pod asking for proxy=platform when public proxy is disabled must NOT get empty/invalid URL.
	pPlatformReq := createTestPod(t, c, testNSDirect, "pod-direct-platform-req",
		map[string]string{v1alpha1.LabelProxy: v1alpha1.ProxyTargetPlatform}, false,
		[]corev1.Container{{Name: testContainerApp, Image: testBusyboxImg}}, nil)
	if len(pPlatformReq.Spec.Containers[0].Env) != 0 {
		t.Fatalf("direct-egress pod requesting unavailable platform proxy must not be injected, got %+v",
			pPlatformReq.Spec.Containers[0].Env)
	}

	// 3. Tenant creates EgressProxy(default=true, autoInject=false): unmarked pod stays direct; opt-in gets proxy.
	ep := &v1alpha1.EgressProxy{
		ObjectMeta: metav1.ObjectMeta{Name: "custom-exit", Namespace: testNSDirect},
		Spec: v1alpha1.EgressProxySpec{
			Default:    true,
			AutoInject: new(false),
			Workload:   &v1alpha1.ProxyWorkloadSpec{Image: testProxyImage, ProxyPort: 7890},
		},
	}
	if err := c.client.Create(ctx, ep); err != nil {
		t.Fatalf("create direct-egress tenant EgressProxy: %v", err)
	}
	waitUntil(t, "direct-egress EgressProxy synced to PolicyStore", func(ctx context.Context) (bool, error) {
		got := &v1alpha1.EgressProxy{}
		if err := c.client.Get(ctx, client.ObjectKeyFromObject(ep), got); err != nil {
			return false, nil
		}
		return got.Status.Mode == v1alpha1.ModeWorkload &&
			strings.Contains(mp.ScrapeMetrics(), `name="custom-exit",namespace="e2e-direct"`), nil
	})

	pStillDirect := createTestPod(t, c, testNSDirect, "pod-direct-still-plain", nil, false,
		[]corev1.Container{{Name: testContainerApp, Image: testBusyboxImg}}, nil)
	if len(pStillDirect.Spec.Containers[0].Env) != 0 {
		t.Fatalf("unmarked pod with autoInject=false should remain direct, got %+v", pStillDirect.Spec.Containers[0].Env)
	}

	pOptIn := createTestPod(t, c, testNSDirect, "pod-direct-optin",
		map[string]string{v1alpha1.LabelInject: v1alpha1.InjectTrue}, false,
		[]corev1.Container{{Name: testContainerApp, Image: testBusyboxImg}}, nil)
	wantURL := "http://eproxy-custom-exit.e2e-direct.svc.cluster.local:7890"
	if envMap(pOptIn.Spec.Containers[0].Env)["HTTP_PROXY"].Value != wantURL {
		t.Fatalf("opt-in direct-egress pod expected %q, got %+v", wantURL, pOptIn.Spec.Containers[0].Env)
	}
}

func createTestPod(
	t *testing.T, c *e2eCluster, ns, name string, labels map[string]string, hostNet bool,
	containers, initContainers []corev1.Container,
) *corev1.Pod {
	t.Helper()
	ctx := context.Background()
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      name,
			Namespace: ns,
			Labels:    labels,
		},
		Spec: corev1.PodSpec{
			HostNetwork:    hostNet,
			InitContainers: initContainers,
			Containers:     containers,
		},
	}
	if err := c.client.Create(ctx, pod); err != nil {
		t.Fatalf("create Pod %s/%s: %v", ns, name, err)
	}
	return pod
}
