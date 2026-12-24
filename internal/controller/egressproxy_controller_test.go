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
	"path/filepath"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"

	v1alpha1 "github.com/scclabs/egress-proxy/api/v1alpha1"
	"github.com/scclabs/egress-proxy/internal/config"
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

	reconciler := &EgressProxyReconciler{
		Client:    k8sClient,
		APIReader: k8sClient,
		Scheme:    scheme,
		Config: config.RuntimeConfig{
			TenantProxyNodeSelector:        map[string]string{config.DefaultEgressNodeLabelKey: config.DefaultEgressNodeLabelValue},
			EnableTenantProxyNetworkPolicy: true,
			TenantProxyBlockedCIDRs:        []string{"10.243.0.0/16"},
		},
	}

	ep := &v1alpha1.EgressProxy{
		ObjectMeta: metav1.ObjectMeta{Name: "overseas", Namespace: ns.Name},
		Spec: v1alpha1.EgressProxySpec{
			Default:    true,
			AutoInject: new(false),
			Workload: &v1alpha1.ProxyWorkloadSpec{
				Image:     "registry.example.com/proxy:v1",
				Command:   []string{"/proxy"},
				Args:      []string{"-p", "7890"},
				ProxyPort: 7890,
				ExtraPorts: []v1alpha1.ProxyPort{
					{Name: "socks5", Port: 7891},
				},
				Replicas: new(int32(2)),
				Volumes: []v1alpha1.ProxyVolume{
					{Name: "tmp", MountPath: "/tmp", EmptyDir: &corev1.EmptyDirVolumeSource{}},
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
	if _, err := reconciler.Reconcile(ctx, req); err != nil {
		t.Fatalf("second reconcile: %v", err)
	}

	gotEP := &v1alpha1.EgressProxy{}
	if err := k8sClient.Get(ctx, req.NamespacedName, gotEP); err != nil {
		t.Fatal(err)
	}
	wantURL := "http://eproxy-overseas.tenant-e2e.svc.cluster.local:7890"
	if !gotEP.Status.Ready || gotEP.Status.HTTPProxyURL != wantURL || gotEP.Status.Mode != v1alpha1.ModeWorkload {
		t.Fatalf("unexpected EgressProxy status: %+v", gotEP.Status)
	}

	verifyExternalModeSwitch(t, ctx, k8sClient, reconciler, gotEP)
}

func verifyCRDCELValidation(t *testing.T, ctx context.Context, k8sClient client.Client, ns string) {
	t.Helper()
	badCEL := &v1alpha1.EgressProxy{
		ObjectMeta: metav1.ObjectMeta{Name: "bad-cel", Namespace: ns},
		Spec: v1alpha1.EgressProxySpec{
			AutoInject: new(true),
			Workload:   &v1alpha1.ProxyWorkloadSpec{Image: "ubuntu/squid:latest", ProxyPort: 7890},
		},
	}
	if err := k8sClient.Create(ctx, badCEL); err == nil {
		t.Fatal("expected CRD CEL validation to reject autoInject without default=true")
	}
}

func verifyManagedWorkloadResources(
	t *testing.T, ctx context.Context, k8sClient client.Client, ns, crName string,
) *appsv1.Deployment {
	t.Helper()
	dep := &appsv1.Deployment{}
	depKey := types.NamespacedName{Namespace: ns, Name: config.ManagedResourceName(crName)}
	if err := k8sClient.Get(ctx, depKey, dep); err != nil {
		t.Fatalf("get managed Deployment: %v", err)
	}
	if dep.Spec.Template.Labels[config.LabelInject] != config.InjectFalse {
		t.Fatalf("expected managed Deployment pod label inject=false, got %+v", dep.Spec.Template.Labels)
	}
	if dep.Spec.Template.Spec.NodeSelector[config.DefaultEgressNodeLabelKey] != config.DefaultEgressNodeLabelValue {
		t.Fatalf("expected CPU egress nodeSelector, got %+v", dep.Spec.Template.Spec.NodeSelector)
	}
	if dep.Spec.Template.Spec.AutomountServiceAccountToken == nil || *dep.Spec.Template.Spec.AutomountServiceAccountToken {
		t.Fatal("expected AutomountServiceAccountToken=false")
	}
	if dep.Spec.Template.Spec.SecurityContext == nil || !*dep.Spec.Template.Spec.SecurityContext.RunAsNonRoot {
		t.Fatal("expected RunAsNonRoot=true")
	}
	if dep.Spec.Template.Spec.Affinity == nil || dep.Spec.Template.Spec.Affinity.PodAntiAffinity == nil {
		t.Fatal("expected PodAntiAffinity for replicas=2")
	}

	svc := &corev1.Service{}
	if err := k8sClient.Get(ctx, depKey, svc); err != nil {
		t.Fatalf("get managed Service: %v", err)
	}
	if len(svc.Spec.Ports) != 2 || svc.Spec.Ports[0].Port != 7890 || svc.Spec.Ports[1].Port != 7891 {
		t.Fatalf("unexpected Service ports: %+v", svc.Spec.Ports)
	}

	np := &networkingv1.NetworkPolicy{}
	npKey := types.NamespacedName{Namespace: ns, Name: config.ManagedNetPolName(crName)}
	if err := k8sClient.Get(ctx, npKey, np); err != nil {
		t.Fatalf("get managed NetworkPolicy: %v", err)
	}
	if len(np.Spec.Ingress) != 1 || len(np.Spec.Ingress[0].Ports) != 2 || len(np.Spec.Egress) != 3 {
		t.Fatalf("unexpected NetworkPolicy spec: ingress=%+v egress=%d", np.Spec.Ingress, len(np.Spec.Egress))
	}
	return dep
}

func verifyExternalModeSwitch(
	t *testing.T, ctx context.Context, k8sClient client.Client, reconciler *EgressProxyReconciler, ep *v1alpha1.EgressProxy,
) {
	t.Helper()
	authSec := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "ext-auth", Namespace: ep.Namespace},
		Data:       map[string][]byte{"HTTP_PROXY": []byte("http://alice:secret@corp.example.com:3128")},
	}
	if err := k8sClient.Create(ctx, authSec); err != nil {
		t.Fatal(err)
	}
	ep.Spec.Workload = nil
	ep.Spec.External = &v1alpha1.ExternalProxySpec{
		AuthSecretRef: &corev1.LocalObjectReference{Name: authSec.Name},
	}
	if err := k8sClient.Update(ctx, ep); err != nil {
		t.Fatalf("update EgressProxy to External mode: %v", err)
	}

	req := ctrl.Request{NamespacedName: types.NamespacedName{Namespace: ep.Namespace, Name: ep.Name}}
	if _, err := reconciler.Reconcile(ctx, req); err != nil {
		t.Fatalf("external reconcile: %v", err)
	}

	depKey := types.NamespacedName{Namespace: ep.Namespace, Name: config.ManagedResourceName(ep.Name)}
	npKey := types.NamespacedName{Namespace: ep.Namespace, Name: config.ManagedNetPolName(ep.Name)}
	if err := k8sClient.Get(ctx, depKey, &appsv1.Deployment{}); !apierrors.IsNotFound(err) {
		t.Fatalf("expected stale Deployment deleted, got err=%v", err)
	}
	if err := k8sClient.Get(ctx, depKey, &corev1.Service{}); !apierrors.IsNotFound(err) {
		t.Fatalf("expected stale Service deleted, got err=%v", err)
	}
	if err := k8sClient.Get(ctx, npKey, &networkingv1.NetworkPolicy{}); !apierrors.IsNotFound(err) {
		t.Fatalf("expected stale NetworkPolicy deleted, got err=%v", err)
	}

	if err := k8sClient.Get(ctx, req.NamespacedName, ep); err != nil {
		t.Fatal(err)
	}
	wantRedacted := "http://REDACTED@corp.example.com:3128"
	if !ep.Status.Ready || ep.Status.Mode != v1alpha1.ModeExternal || ep.Status.HTTPProxyURL != wantRedacted {
		t.Fatalf("unexpected external EgressProxy status: %+v", ep.Status)
	}
}
