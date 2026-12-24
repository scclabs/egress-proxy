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

package controller

import (
	"context"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	policyv1 "k8s.io/api/policy/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/tools/events"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"

	v1alpha1 "github.com/scclabs/egress-proxy/api/v1alpha1"
	"github.com/scclabs/egress-proxy/internal/engine"
)

const (
	testNodeLabelKey = "egress-pool"
	testNodeLabelVal = "internet"
	testDummyImage   = "img:1"
	testProxyImage   = "registry.example.com/proxy:v1"
)

func TestEgressProxyControllerEnvtest(t *testing.T) {
	testEnv := &envtest.Environment{
		CRDDirectoryPaths:     []string{filepath.Join("..", "..", "config", "crd", "bases")},
		ErrorIfCRDPathMissing: true,
	}
	cfg, err := testEnv.Start()
	if err != nil {
		t.Fatalf("start envtest: %v", err)
	}
	t.Cleanup(func() {
		if stopErr := testEnv.Stop(); stopErr != nil {
			t.Errorf("stop envtest: %v", stopErr)
		}
	})

	scheme := runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := v1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}

	k8sClient, err := client.New(cfg, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatalf("create k8s client: %v", err)
	}

	ctx := context.Background()
	ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "tenant-e2e"}}
	if err := k8sClient.Create(ctx, ns); err != nil {
		t.Fatalf("create namespace: %v", err)
	}

	verifyCRDCELValidation(t, ctx, k8sClient, ns.Name)

	compiledCfg, err := engine.CompileConfig(engine.RawConfig{
		TenantProxyNodeSelector: map[string]string{testNodeLabelKey: testNodeLabelVal},
		TenantProxyTolerations: []corev1.Toleration{
			{Key: testNodeLabelKey, Operator: corev1.TolerationOpEqual, Value: testNodeLabelVal, Effect: corev1.TaintEffectNoSchedule},
		},
		EnableTenantProxyNetworkPolicy: true,
		EnableIPv6NetworkPolicy:        true,
		EnableTenantProxyPDB:           true,
		TenantProxyBlockedCIDRs:        []string{"203.0.113.0/24", "100.100.100.200/32"},
		APIServerEndpointCIDRs:         []string{"198.51.100.10/32"},
	})
	if err != nil {
		t.Fatalf("CompileConfig: %v", err)
	}

	reconciler := &EgressProxyReconciler{
		Client:    k8sClient,
		APIReader: k8sClient,
		Scheme:    scheme,
		Config:    compiledCfg,
		Recorder:  events.NewFakeRecorder(32),
	}

	ep := &v1alpha1.EgressProxy{
		ObjectMeta: metav1.ObjectMeta{Name: "overseas", Namespace: ns.Name},
		Spec: v1alpha1.EgressProxySpec{
			Default:    true,
			AutoInject: new(false),
			Workload: &v1alpha1.ProxyWorkloadSpec{
				Image:     testProxyImage,
				Command:   []string{"/proxy"},
				Args:      []string{"-p", "7890"},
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
	if err := k8sClient.Create(ctx, ep); err != nil {
		t.Fatalf("create EgressProxy: %v", err)
	}

	req := ctrl.Request{NamespacedName: types.NamespacedName{Namespace: ns.Name, Name: ep.Name}}
	if _, err := reconciler.Reconcile(ctx, req); err != nil {
		t.Fatalf("first reconcile: %v", err)
	}

	dep := verifyManagedWorkloadResources(t, ctx, k8sClient, ns.Name, ep.Name)

	dep.Status.ObservedGeneration = dep.Generation
	dep.Status.Replicas = 2
	dep.Status.ReadyReplicas = 2
	if err := k8sClient.Status().Update(ctx, dep); err != nil {
		t.Fatalf("update Deployment status: %v", err)
	}

	// Steady-state zero-write idempotency check (RACE-01): ResourceVersion must NOT bump on repeated reconciles.
	depKey := types.NamespacedName{Namespace: ns.Name, Name: v1alpha1.ManagedResourceName(ep.Name)}
	if err := k8sClient.Get(ctx, depKey, dep); err != nil {
		t.Fatal(err)
	}
	rvBefore := dep.ResourceVersion

	for i := range 3 {
		if _, err := reconciler.Reconcile(ctx, req); err != nil {
			t.Fatalf("steady-state reconcile %d: %v", i, err)
		}
	}
	if err := k8sClient.Get(ctx, depKey, dep); err != nil {
		t.Fatal(err)
	}
	if dep.ResourceVersion != rvBefore {
		t.Fatalf("steady-state reconcile triggered unnecessary Deployment write: RV %s -> %s", rvBefore, dep.ResourceVersion)
	}

	gotEP := &v1alpha1.EgressProxy{}
	if err := k8sClient.Get(ctx, req.NamespacedName, gotEP); err != nil {
		t.Fatal(err)
	}
	wantURL := "http://eproxy-overseas.tenant-e2e.svc.cluster.local:7890"
	if !gotEP.Status.Ready || gotEP.Status.HTTPProxyURL != wantURL || gotEP.Status.Mode != v1alpha1.ModeWorkload {
		t.Fatalf("unexpected EgressProxy status: %+v", gotEP.Status)
	}

	// Verify restarted-at annotation triggers Deployment PodTemplate update without changing spec.
	gotEP.Annotations = map[string]string{v1alpha1.AnnotationRestartedAt: "2026-12-24T18:00:00Z"}
	if err := k8sClient.Update(ctx, gotEP); err != nil {
		t.Fatal(err)
	}
	if _, err := reconciler.Reconcile(ctx, req); err != nil {
		t.Fatalf("restart reconcile: %v", err)
	}
	if err := k8sClient.Get(ctx, depKey, dep); err != nil {
		t.Fatal(err)
	}
	if dep.Spec.Template.Annotations[v1alpha1.AnnotationRestartedAt] != "2026-12-24T18:00:00Z" {
		t.Fatalf("expected restarted-at annotation propagated to PodTemplate, got %+v", dep.Spec.Template.Annotations)
	}

	verifyOwnershipConflictStatusWriteback(t, ctx, k8sClient, reconciler, ns.Name)
	verifySecurityDriftSelfHealing(t, ctx, k8sClient, reconciler, ns.Name)
	verifyResourceDefaultsAndCeilings(t, ctx, k8sClient, ns.Name)
	verifyExternalModeSwitch(t, ctx, k8sClient, reconciler, gotEP)
	verifyTerminatingStatus(t, ctx, k8sClient, reconciler, gotEP)
}

func verifyCRDCELValidation(t *testing.T, ctx context.Context, k8sClient client.Client, ns string) {
	t.Helper()
	invalidCRs := []struct {
		name string
		ep   *v1alpha1.EgressProxy
	}{
		{
			name: "autoInject without default",
			ep: &v1alpha1.EgressProxy{
				ObjectMeta: metav1.ObjectMeta{Name: "bad-cel", Namespace: ns},
				Spec: v1alpha1.EgressProxySpec{
					AutoInject: new(true),
					Workload:   &v1alpha1.ProxyWorkloadSpec{Image: testDummyImage, ProxyPort: 7890},
				},
			},
		},
		{
			name: "reserved name platform rejected by CRD CEL",
			ep: &v1alpha1.EgressProxy{
				ObjectMeta: metav1.ObjectMeta{Name: "platform", Namespace: ns},
				Spec: v1alpha1.EgressProxySpec{
					Workload: &v1alpha1.ProxyWorkloadSpec{Image: testDummyImage, ProxyPort: 7890},
				},
			},
		},
		{
			name: "name over 49 chars rejected by CRD CEL",
			ep: &v1alpha1.EgressProxy{
				ObjectMeta: metav1.ObjectMeta{Name: strings.Repeat("a", 50), Namespace: ns},
				Spec: v1alpha1.EgressProxySpec{
					Workload: &v1alpha1.ProxyWorkloadSpec{Image: testDummyImage, ProxyPort: 7890},
				},
			},
		},
		{
			name: "duplicate extraPorts port rejected by CRD CEL",
			ep: &v1alpha1.EgressProxy{
				ObjectMeta: metav1.ObjectMeta{Name: "dup-port", Namespace: ns},
				Spec: v1alpha1.EgressProxySpec{
					Workload: &v1alpha1.ProxyWorkloadSpec{
						Image:     testDummyImage,
						ProxyPort: 7890,
						ExtraPorts: []v1alpha1.ProxyPort{
							{Name: "socks5", Port: 7891},
							{Name: "alt", Port: 7891},
						},
					},
				},
			},
		},
		{
			name: "embedded credentials in external.httpProxy rejected by CRD CEL",
			ep: &v1alpha1.EgressProxy{
				ObjectMeta: metav1.ObjectMeta{Name: "embed-cred", Namespace: ns},
				Spec: v1alpha1.EgressProxySpec{
					External: &v1alpha1.ExternalProxySpec{
						HTTPProxy: fmt.Sprintf("http://%s:%s@proxy.example.com:3128", "alice", "dummy"),
					},
				},
			},
		},
		{
			name: "extraNoProxy with newline/space rejected by CRD CEL",
			ep: &v1alpha1.EgressProxy{
				ObjectMeta: metav1.ObjectMeta{Name: "bad-noproxy", Namespace: ns},
				Spec: v1alpha1.EgressProxySpec{
					ExtraNoProxy: []string{"evil.com\nFOO=bar"},
					Workload:     &v1alpha1.ProxyWorkloadSpec{Image: testDummyImage, ProxyPort: 7890},
				},
			},
		},
	}

	for _, tc := range invalidCRs {
		if err := k8sClient.Create(ctx, tc.ep); err == nil {
			t.Fatalf("expected CRD CEL validation to reject %q", tc.name)
		}
	}
}

func verifyManagedWorkloadResources(
	t *testing.T, ctx context.Context, k8sClient client.Client, ns, crName string,
) *appsv1.Deployment {
	t.Helper()
	dep := verifyManagedDeploymentHardening(t, ctx, k8sClient, ns, crName)
	verifyManagedServicePDBAndNetPol(t, ctx, k8sClient, ns, crName)
	return dep
}

func verifyManagedDeploymentHardening(
	t *testing.T, ctx context.Context, k8sClient client.Client, ns, crName string,
) *appsv1.Deployment {
	t.Helper()
	dep := &appsv1.Deployment{}
	depKey := types.NamespacedName{Namespace: ns, Name: v1alpha1.ManagedResourceName(crName)}
	if err := k8sClient.Get(ctx, depKey, dep); err != nil {
		t.Fatalf("get managed Deployment: %v", err)
	}
	ps := dep.Spec.Template.Spec
	if dep.Spec.Template.Labels[v1alpha1.LabelInject] != v1alpha1.InjectFalse {
		t.Fatalf("expected managed Deployment pod label inject=false, got %+v", dep.Spec.Template.Labels)
	}
	if ps.NodeSelector[testNodeLabelKey] != testNodeLabelVal {
		t.Fatalf("expected CPU egress nodeSelector, got %+v", ps.NodeSelector)
	}
	if len(ps.Tolerations) != 1 || ps.Tolerations[0].Key != testNodeLabelKey {
		t.Fatalf("expected tolerations propagated, got %+v", ps.Tolerations)
	}
	if ps.AutomountServiceAccountToken == nil || *ps.AutomountServiceAccountToken {
		t.Fatal("expected AutomountServiceAccountToken=false")
	}
	if ps.EnableServiceLinks == nil || *ps.EnableServiceLinks {
		t.Fatal("expected EnableServiceLinks=false")
	}
	if ps.SecurityContext == nil || !*ps.SecurityContext.RunAsNonRoot {
		t.Fatal("expected RunAsNonRoot=true")
	}
	if ps.Affinity == nil || ps.Affinity.PodAntiAffinity == nil {
		t.Fatal("expected PodAntiAffinity for replicas=2")
	}
	c := ps.Containers[0]
	if c.SecurityContext == nil || c.SecurityContext.ReadOnlyRootFilesystem == nil || !*c.SecurityContext.ReadOnlyRootFilesystem {
		t.Fatal("expected ReadOnlyRootFilesystem=true by default")
	}
	if c.StartupProbe == nil {
		t.Fatal("expected StartupProbe configured")
	}
	if _, hasEph := c.Resources.Limits[corev1.ResourceEphemeralStorage]; !hasEph {
		t.Fatal("expected ephemeral-storage limit enforced")
	}
	wantEmptyLimit := resource.MustParse(engine.DefaultEmptyDirSizeLimit)
	if len(ps.Volumes) != 1 || ps.Volumes[0].EmptyDir == nil || ps.Volumes[0].EmptyDir.SizeLimit == nil ||
		ps.Volumes[0].EmptyDir.SizeLimit.Cmp(wantEmptyLimit) != 0 {
		t.Fatalf("expected default emptyDir sizeLimit %s, got %+v", wantEmptyLimit.String(), ps.Volumes)
	}
	return dep
}

func verifyManagedServicePDBAndNetPol(
	t *testing.T, ctx context.Context, k8sClient client.Client, ns, crName string,
) {
	t.Helper()
	depKey := types.NamespacedName{Namespace: ns, Name: v1alpha1.ManagedResourceName(crName)}
	svc := &corev1.Service{}
	if err := k8sClient.Get(ctx, depKey, svc); err != nil {
		t.Fatalf("get managed Service: %v", err)
	}
	if len(svc.Spec.Ports) != 2 || svc.Spec.Ports[0].Port != 7890 || svc.Spec.Ports[1].Port != 7891 {
		t.Fatalf("unexpected Service ports: %+v", svc.Spec.Ports)
	}

	pdb := &policyv1.PodDisruptionBudget{}
	if err := k8sClient.Get(ctx, depKey, pdb); err != nil {
		t.Fatalf("get managed PodDisruptionBudget: %v", err)
	}

	np := &networkingv1.NetworkPolicy{}
	npKey := types.NamespacedName{Namespace: ns, Name: v1alpha1.ManagedNetPolName(crName)}
	if err := k8sClient.Get(ctx, npKey, np); err != nil {
		t.Fatalf("get managed NetworkPolicy: %v", err)
	}
	if len(np.Spec.Ingress) != 1 || len(np.Spec.Ingress[0].Ports) != 2 || len(np.Spec.Egress) != 3 {
		t.Fatalf("unexpected NetworkPolicy spec: ingress=%+v egress=%d", np.Spec.Ingress, len(np.Spec.Egress))
	}
	v4Except := np.Spec.Egress[1].To[0].IPBlock.Except
	if slices.Contains(v4Except, "100.100.100.200/32") {
		t.Fatalf("expected redundant 100.100.100.200/32 folded into 100.64.0.0/10: %v", v4Except)
	}
	if !slices.Contains(v4Except, "224.0.0.0/4") || !slices.Contains(v4Except, "198.51.100.10/32") {
		t.Fatalf("expected multicast and API server CIDRs in NetPol v4 except: %v", v4Except)
	}
}

func verifyOwnershipConflictStatusWriteback(
	t *testing.T, ctx context.Context, k8sClient client.Client, reconciler *EgressProxyReconciler, ns string,
) {
	t.Helper()
	unmanaged := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Name: v1alpha1.ManagedResourceName("conflict"), Namespace: ns},
		Spec: appsv1.DeploymentSpec{
			Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "manual"}},
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{"app": "manual"}},
				Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "c", Image: "busybox"}}},
			},
		},
	}
	if err := k8sClient.Create(ctx, unmanaged); err != nil {
		t.Fatal(err)
	}
	ep := &v1alpha1.EgressProxy{
		ObjectMeta: metav1.ObjectMeta{Name: "conflict", Namespace: ns},
		Spec: v1alpha1.EgressProxySpec{
			Workload: &v1alpha1.ProxyWorkloadSpec{Image: testDummyImage, ProxyPort: 7890},
		},
	}
	if err := k8sClient.Create(ctx, ep); err != nil {
		t.Fatal(err)
	}

	req := ctrl.Request{NamespacedName: types.NamespacedName{Namespace: ns, Name: ep.Name}}
	if _, err := reconciler.Reconcile(ctx, req); err == nil {
		t.Fatal("expected ownership conflict reconcile error")
	}
	if err := k8sClient.Get(ctx, req.NamespacedName, ep); err != nil {
		t.Fatal(err)
	}
	if ep.Status.Ready || !meta.IsStatusConditionFalse(ep.Status.Conditions, v1alpha1.ConditionDeploymentReady) {
		t.Fatalf("expected Ready=false and DeploymentReady=False written back on failure, got %+v", ep.Status)
	}
}

func verifyExternalModeSwitch(
	t *testing.T, ctx context.Context, k8sClient client.Client, reconciler *EgressProxyReconciler, ep *v1alpha1.EgressProxy,
) {
	t.Helper()
	req := ctrl.Request{NamespacedName: types.NamespacedName{Namespace: ep.Namespace, Name: ep.Name}}
	if err := k8sClient.Get(ctx, req.NamespacedName, ep); err != nil {
		t.Fatal(err)
	}
	// Note: no Secret is even created or read by the controller; authSecretRef resolves via kubelet SecretKeyRef.
	ep.Spec.Workload = nil
	ep.Spec.External = &v1alpha1.ExternalProxySpec{
		AuthSecretRef: &v1alpha1.ProxyAuthSecretRef{Name: "ext-auth"},
	}
	if err := k8sClient.Update(ctx, ep); err != nil {
		t.Fatalf("update EgressProxy to External mode: %v", err)
	}

	if _, err := reconciler.Reconcile(ctx, req); err != nil {
		t.Fatalf("external reconcile: %v", err)
	}

	depKey := types.NamespacedName{Namespace: ep.Namespace, Name: v1alpha1.ManagedResourceName(ep.Name)}
	npKey := types.NamespacedName{Namespace: ep.Namespace, Name: v1alpha1.ManagedNetPolName(ep.Name)}
	if err := k8sClient.Get(ctx, depKey, &appsv1.Deployment{}); !apierrors.IsNotFound(err) {
		t.Fatalf("expected stale Deployment deleted, got err=%v", err)
	}
	if err := k8sClient.Get(ctx, depKey, &corev1.Service{}); !apierrors.IsNotFound(err) {
		t.Fatalf("expected stale Service deleted, got err=%v", err)
	}
	if err := k8sClient.Get(ctx, depKey, &policyv1.PodDisruptionBudget{}); !apierrors.IsNotFound(err) {
		t.Fatalf("expected stale PDB deleted, got err=%v", err)
	}
	if err := k8sClient.Get(ctx, npKey, &networkingv1.NetworkPolicy{}); !apierrors.IsNotFound(err) {
		t.Fatalf("expected stale NetworkPolicy deleted, got err=%v", err)
	}

	if err := k8sClient.Get(ctx, req.NamespacedName, ep); err != nil {
		t.Fatal(err)
	}
	wantDisplay := "secret://ext-auth/HTTP_PROXY"
	if !ep.Status.Ready || ep.Status.Mode != v1alpha1.ModeExternal || ep.Status.HTTPProxyURL != wantDisplay {
		t.Fatalf("unexpected external EgressProxy status: %+v", ep.Status)
	}
}

func verifyTerminatingStatus(
	t *testing.T, ctx context.Context, k8sClient client.Client, reconciler *EgressProxyReconciler, ep *v1alpha1.EgressProxy,
) {
	t.Helper()
	ep.Finalizers = []string{"example.com/hold"}
	if err := k8sClient.Update(ctx, ep); err != nil {
		t.Fatal(err)
	}
	if err := k8sClient.Delete(ctx, ep); err != nil {
		t.Fatal(err)
	}
	req := ctrl.Request{NamespacedName: types.NamespacedName{Namespace: ep.Namespace, Name: ep.Name}}
	if _, err := reconciler.Reconcile(ctx, req); err != nil {
		t.Fatalf("terminating reconcile: %v", err)
	}
	if err := k8sClient.Get(ctx, req.NamespacedName, ep); err != nil {
		t.Fatal(err)
	}
	if ep.Status.Ready {
		t.Fatalf("expected Ready=false while terminating, got %+v", ep.Status)
	}
}

func verifySecurityDriftSelfHealing(
	t *testing.T, ctx context.Context, k8sClient client.Client, reconciler *EgressProxyReconciler, ns string,
) {
	t.Helper()
	ep := &v1alpha1.EgressProxy{
		ObjectMeta: metav1.ObjectMeta{Name: "tamper-test", Namespace: ns},
		Spec: v1alpha1.EgressProxySpec{
			Workload: &v1alpha1.ProxyWorkloadSpec{
				Image:                 testProxyImage,
				ProxyPort:             7890,
				StartupTimeoutSeconds: new(int32(15)),
				Volumes: []v1alpha1.ProxyVolume{
					{Name: "tmp", MountPath: "/tmp", EmptyDir: &v1alpha1.ProxyEmptyDir{}},
				},
			},
		},
	}
	if err := k8sClient.Create(ctx, ep); err != nil {
		t.Fatal(err)
	}
	req := ctrl.Request{NamespacedName: types.NamespacedName{Namespace: ns, Name: ep.Name}}
	if _, err := reconciler.Reconcile(ctx, req); err != nil {
		t.Fatalf("initial reconcile for tamper-test: %v", err)
	}

	depKey := types.NamespacedName{Namespace: ns, Name: v1alpha1.ManagedResourceName(ep.Name)}
	dep := &appsv1.Deployment{}
	if err := k8sClient.Get(ctx, depKey, dep); err != nil {
		t.Fatal(err)
	}
	// Verify ceiling division for odd startupTimeoutSeconds=15s -> 8 failures (16s).
	if dep.Spec.Template.Spec.Containers[0].StartupProbe.FailureThreshold != 8 {
		t.Fatalf("expected startupProbe failureThreshold=8 for 15s, got %d",
			dep.Spec.Template.Spec.Containers[0].StartupProbe.FailureThreshold)
	}

	// Tamper security invariants WITHOUT altering the spec-hash annotation.
	dep.Spec.Template.Labels[v1alpha1.LabelInject] = v1alpha1.InjectTrue
	dep.Spec.Template.Spec.HostNetwork = true
	dep.Spec.Template.Spec.AutomountServiceAccountToken = new(true)
	dep.Spec.Template.Spec.EnableServiceLinks = new(true)
	dep.Spec.Template.Spec.NodeSelector = nil
	dep.Spec.Template.Spec.InitContainers = []corev1.Container{{Name: "rogue", Image: "busybox"}}
	dep.Spec.Template.Spec.SecurityContext.RunAsNonRoot = new(false)
	dep.Spec.Template.Spec.Containers[0].SecurityContext.AllowPrivilegeEscalation = new(true)
	dep.Spec.Template.Spec.Containers[0].Env = []corev1.EnvVar{{Name: "LD_PRELOAD", Value: "/tmp/evil.so"}}
	if err := k8sClient.Update(ctx, dep); err != nil {
		t.Fatalf("tamper Deployment: %v", err)
	}

	// Tamper Service type and internalTrafficPolicy without altering spec-hash.
	svc := &corev1.Service{}
	if err := k8sClient.Get(ctx, depKey, svc); err != nil {
		t.Fatal(err)
	}
	localPolicy := corev1.ServiceInternalTrafficPolicyLocal
	svc.Spec.InternalTrafficPolicy = &localPolicy
	if err := k8sClient.Update(ctx, svc); err != nil {
		t.Fatalf("tamper Service: %v", err)
	}

	if _, err := reconciler.Reconcile(ctx, req); err != nil {
		t.Fatalf("heal reconcile: %v", err)
	}

	if err := k8sClient.Get(ctx, depKey, dep); err != nil {
		t.Fatal(err)
	}
	ps := dep.Spec.Template.Spec
	if dep.Spec.Template.Labels[v1alpha1.LabelInject] != v1alpha1.InjectFalse ||
		ps.HostNetwork ||
		ps.AutomountServiceAccountToken == nil || *ps.AutomountServiceAccountToken ||
		ps.EnableServiceLinks == nil || *ps.EnableServiceLinks ||
		ps.NodeSelector[testNodeLabelKey] != testNodeLabelVal ||
		len(ps.InitContainers) != 0 ||
		ps.SecurityContext == nil || ps.SecurityContext.RunAsNonRoot == nil || !*ps.SecurityContext.RunAsNonRoot ||
		ps.Containers[0].SecurityContext.AllowPrivilegeEscalation == nil ||
		*ps.Containers[0].SecurityContext.AllowPrivilegeEscalation ||
		len(ps.Containers[0].Env) != 0 {
		t.Fatalf("Deployment security tampering was not fully healed: %+v", dep.Spec.Template)
	}

	if err := k8sClient.Get(ctx, depKey, svc); err != nil {
		t.Fatal(err)
	}
	if svc.Spec.InternalTrafficPolicy == nil || *svc.Spec.InternalTrafficPolicy != corev1.ServiceInternalTrafficPolicyCluster {
		t.Fatalf("Service internalTrafficPolicy drift was not healed: %+v", svc.Spec.InternalTrafficPolicy)
	}

	verifyEnvDriftHandling(t, ctx, k8sClient, reconciler, req, depKey)
}

func verifyEnvDriftHandling(
	t *testing.T, ctx context.Context, k8sClient client.Client, reconciler *EgressProxyReconciler,
	req ctrl.Request, depKey types.NamespacedName,
) {
	t.Helper()
	dep := &appsv1.Deployment{}
	if err := k8sClient.Get(ctx, depKey, dep); err != nil {
		t.Fatal(err)
	}
	// Steady-state zero-write idempotency must hold when a cluster mutator injects benign env vars.
	dep.Spec.Template.Spec.Containers[0].Env = []corev1.EnvVar{{Name: "NVIDIA_VISIBLE_DEVICES", Value: "void"}}
	if err := k8sClient.Update(ctx, dep); err != nil {
		t.Fatal(err)
	}
	rvAfterMutator := dep.ResourceVersion
	if _, err := reconciler.Reconcile(ctx, req); err != nil {
		t.Fatalf("post-mutator steady reconcile: %v", err)
	}
	if err := k8sClient.Get(ctx, depKey, dep); err != nil {
		t.Fatal(err)
	}
	if dep.ResourceVersion != rvAfterMutator {
		t.Fatalf("benign cluster-injected env var caused unnecessary Deployment patch: RV %s -> %s",
			rvAfterMutator, dep.ResourceVersion)
	}

	// Forbidden downward-API fieldRef env tampering must still be detected and healed.
	dep.Spec.Template.Spec.Containers[0].Env = append(dep.Spec.Template.Spec.Containers[0].Env, corev1.EnvVar{
		Name: "HOST_IP",
		ValueFrom: &corev1.EnvVarSource{
			FieldRef: &corev1.ObjectFieldSelector{FieldPath: "status.hostIP"},
		},
	})
	if err := k8sClient.Update(ctx, dep); err != nil {
		t.Fatal(err)
	}
	if _, err := reconciler.Reconcile(ctx, req); err != nil {
		t.Fatalf("fieldRef heal reconcile: %v", err)
	}
	if err := k8sClient.Get(ctx, depKey, dep); err != nil {
		t.Fatal(err)
	}
	if len(dep.Spec.Template.Spec.Containers[0].Env) != 0 {
		t.Fatalf("expected forbidden fieldRef env tampering healed, got %+v", dep.Spec.Template.Spec.Containers[0].Env)
	}
}

func verifyResourceDefaultsAndCeilings(t *testing.T, ctx context.Context, k8sClient client.Client, ns string) {
	t.Helper()

	// 1. Tight cluster ceilings must clamp default limits & requests (keeping req <= lim).
	tightCfg, err := engine.CompileConfig(engine.RawConfig{
		TenantProxyMaxCPU:              "500m",
		TenantProxyMaxMemory:           "64Mi",
		TenantProxyMaxEphemeralStorage: "256Mi",
	})
	if err != nil {
		t.Fatal(err)
	}
	tightRes := buildResources(nil, tightCfg)
	if tightRes.Limits.Cpu().Cmp(resource.MustParse("500m")) != 0 ||
		tightRes.Limits.Memory().Cmp(resource.MustParse("64Mi")) != 0 ||
		tightRes.Limits.StorageEphemeral().Cmp(resource.MustParse("256Mi")) != 0 ||
		tightRes.Requests.Memory().Cmp(resource.MustParse("64Mi")) != 0 {
		t.Fatalf("unexpected tight-ceiling default resources: %+v", tightRes)
	}

	// 2. Requests-only spec with ephemeral-storage=1Gi must NOT drop CPU/Mem limits or fail K8s validation.
	defaultCfg, err := engine.CompileConfig(engine.RawConfig{})
	if err != nil {
		t.Fatal(err)
	}
	reqCPU := resource.MustParse("200m")
	reqEph := resource.MustParse("1Gi")
	reconciler := &EgressProxyReconciler{
		Client:    k8sClient,
		APIReader: k8sClient,
		Scheme:    k8sClient.Scheme(),
		Config:    defaultCfg,
	}
	ep := &v1alpha1.EgressProxy{
		ObjectMeta: metav1.ObjectMeta{Name: "req-only", Namespace: ns},
		Spec: v1alpha1.EgressProxySpec{
			Workload: &v1alpha1.ProxyWorkloadSpec{
				Image:     testProxyImage,
				ProxyPort: 7890,
				Replicas:  new(int32(0)),
				Resources: &v1alpha1.ProxyResources{
					Requests: &v1alpha1.ProxyResourceList{
						CPU:              &reqCPU,
						EphemeralStorage: &reqEph,
					},
				},
			},
		},
	}
	if err := k8sClient.Create(ctx, ep); err != nil {
		t.Fatal(err)
	}
	req := ctrl.Request{NamespacedName: types.NamespacedName{Namespace: ns, Name: ep.Name}}
	if _, err := reconciler.Reconcile(ctx, req); err != nil {
		t.Fatalf("reconcile requests-only EgressProxy failed: %v", err)
	}

	dep := &appsv1.Deployment{}
	if err := k8sClient.Get(ctx, types.NamespacedName{Namespace: ns, Name: v1alpha1.ManagedResourceName(ep.Name)}, dep); err != nil {
		t.Fatal(err)
	}
	res := dep.Spec.Template.Spec.Containers[0].Resources
	if res.Limits.Cpu().Cmp(resource.MustParse("1")) != 0 ||
		res.Limits.Memory().Cmp(resource.MustParse("1Gi")) != 0 ||
		res.Limits.StorageEphemeral().Cmp(resource.MustParse("1Gi")) != 0 {
		t.Fatalf("expected CPU/Mem defaults and ephemeral-storage>=request limit, got %+v", res)
	}

	// Verify replicas=0 reports ScaledToZero on ConditionReady.
	gotEP := &v1alpha1.EgressProxy{}
	if err := k8sClient.Get(ctx, req.NamespacedName, gotEP); err != nil {
		t.Fatal(err)
	}
	readyCond := meta.FindStatusCondition(gotEP.Status.Conditions, v1alpha1.ConditionReady)
	if readyCond == nil || readyCond.Reason != "ScaledToZero" {
		t.Fatalf("expected Ready condition reason ScaledToZero for replicas=0, got %+v", readyCond)
	}
}
