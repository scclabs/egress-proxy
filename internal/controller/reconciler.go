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

// Package controller reconciles EgressProxy custom resources into hardened
// Deployment, Service, PodDisruptionBudget, and anti-SSRF NetworkPolicy objects.
package controller

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	policyv1 "k8s.io/api/policy/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/tools/events"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	ctrlcfg "sigs.k8s.io/controller-runtime/pkg/controller"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	v1alpha1 "github.com/scclabs/egress-proxy/api/v1alpha1"
	"github.com/scclabs/egress-proxy/internal/engine"
)

// EgressProxyReconciler reconciles an EgressProxy object.
type EgressProxyReconciler struct {
	client.Client
	APIReader               client.Reader
	Scheme                  *runtime.Scheme
	Config                  *engine.CompiledConfig
	Store                   *engine.PolicyStore
	Recorder                events.EventRecorder
	MaxConcurrentReconciles int
}

// +kubebuilder:rbac:groups=egress-proxy.scclabs.dev,resources=egressproxies,verbs=get;list;watch
// +kubebuilder:rbac:groups=egress-proxy.scclabs.dev,resources=egressproxies/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=apps,resources=deployments,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups="",resources=services,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=networking.k8s.io,resources=networkpolicies,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=policy,resources=poddisruptionbudgets,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups="",resources=namespaces,verbs=get;list;watch
// +kubebuilder:rbac:groups="",resources=events,verbs=create;patch
// +kubebuilder:rbac:groups=events.k8s.io,resources=events,verbs=create;patch

// Reconcile brings the cluster state in line with the desired EgressProxy spec.
func (r *EgressProxyReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	ep := &v1alpha1.EgressProxy{}
	if err := r.Get(ctx, req.NamespacedName, ep); err != nil {
		if apierrors.IsNotFound(err) {
			return ctrl.Result{}, nil
		}
		return ctrl.Result{}, fmt.Errorf("get EgressProxy: %w", err)
	}

	if !ep.DeletionTimestamp.IsZero() {
		next := ep.Status.DeepCopy()
		next.ObservedGeneration = ep.Generation
		next.Ready = false
		setReadyCondition(next, ep.Generation, false, "", "", "Terminating", "EgressProxy is being deleted")
		_ = r.patchStatus(ctx, ep, next)
		return ctrl.Result{}, nil
	}

	switch {
	case ep.Spec.Workload != nil:
		return r.reconcileWorkload(ctx, ep)
	case ep.Spec.External != nil:
		return r.reconcileExternal(ctx, ep)
	default:
		next := ep.Status.DeepCopy()
		next.ObservedGeneration = ep.Generation
		next.Ready = false
		setReadyCondition(next, ep.Generation, false, "", "", "InvalidSpec", "neither spec.workload nor spec.external is configured")
		r.recordEvent(ep, corev1.EventTypeWarning, "InvalidSpec", "neither spec.workload nor spec.external is configured")
		if err := r.patchStatus(ctx, ep, next); err != nil {
			return ctrl.Result{}, err
		}
		return ctrl.Result{}, nil
	}
}

func (r *EgressProxyReconciler) reconcileWorkload(ctx context.Context, ep *v1alpha1.EgressProxy) (ctrl.Result, error) {
	next := ep.Status.DeepCopy()
	next.ObservedGeneration = ep.Generation
	next.Mode = v1alpha1.ModeWorkload
	meta.RemoveStatusCondition(&next.Conditions, v1alpha1.ConditionEndpointValid)

	r.applyDefaultUniqueCondition(ctx, ep, next)

	dep, err := r.ensureDeployment(ctx, ep)
	if err != nil {
		next.Ready = false
		meta.SetStatusCondition(&next.Conditions, metav1.Condition{
			Type:               v1alpha1.ConditionDeploymentReady,
			Status:             metav1.ConditionFalse,
			ObservedGeneration: ep.Generation,
			Reason:             "ReconcileFailed",
			Message:            err.Error(),
		})
		setReadyCondition(next, ep.Generation, false, "", "", "DeploymentReconcileFailed", err.Error())
		r.recordEvent(ep, corev1.EventTypeWarning, "DeploymentReconcileFailed", err.Error())
		_ = r.patchStatus(ctx, ep, next)
		return ctrl.Result{}, err
	}

	if err := r.ensureService(ctx, ep); err != nil {
		next.Ready = false
		setReadyCondition(next, ep.Generation, false, "", "", "ServiceReconcileFailed", err.Error())
		r.recordEvent(ep, corev1.EventTypeWarning, "ServiceReconcileFailed", err.Error())
		_ = r.patchStatus(ctx, ep, next)
		return ctrl.Result{}, err
	}

	if err := r.ensureNetworkPolicy(ctx, ep); err != nil {
		next.Ready = false
		meta.SetStatusCondition(&next.Conditions, metav1.Condition{
			Type:               v1alpha1.ConditionNetworkPolicyReady,
			Status:             metav1.ConditionFalse,
			ObservedGeneration: ep.Generation,
			Reason:             "ReconcileFailed",
			Message:            err.Error(),
		})
		setReadyCondition(next, ep.Generation, false, "", "", "NetworkPolicyReconcileFailed", err.Error())
		r.recordEvent(ep, corev1.EventTypeWarning, "NetworkPolicyReconcileFailed", err.Error())
		_ = r.patchStatus(ctx, ep, next)
		return ctrl.Result{}, err
	}

	desiredReplicas := effectiveReplicas(ep.Spec.Workload.Replicas)
	if err := r.ensurePDB(ctx, ep, desiredReplicas); err != nil {
		next.Ready = false
		setReadyCondition(next, ep.Generation, false, "", "", "PDBReconcileFailed", err.Error())
		r.recordEvent(ep, corev1.EventTypeWarning, "PDBReconcileFailed", err.Error())
		_ = r.patchStatus(ctx, ep, next)
		return ctrl.Result{}, err
	}

	depReady := desiredReplicas > 0 && dep.Status.ReadyReplicas > 0 &&
		dep.Status.ObservedGeneration >= dep.Generation
	endpoint := v1alpha1.ManagedProxyServiceURL(ep.Namespace, ep.Name, ep.Spec.Workload.ProxyPort)

	next.Replicas = desiredReplicas
	next.ReadyReplicas = dep.Status.ReadyReplicas
	next.HTTPProxyURL = endpoint
	next.HTTPSProxyURL = endpoint
	next.Ready = depReady

	if depReady {
		meta.SetStatusCondition(&next.Conditions, metav1.Condition{
			Type:               v1alpha1.ConditionDeploymentReady,
			Status:             metav1.ConditionTrue,
			ObservedGeneration: ep.Generation,
			Reason:             "ReplicasReady",
			Message:            fmt.Sprintf("%d/%d proxy replicas ready", dep.Status.ReadyReplicas, desiredReplicas),
		})
	} else {
		reason := "WaitingForReplicas"
		msg := fmt.Sprintf("%d/%d proxy replicas ready", dep.Status.ReadyReplicas, desiredReplicas)
		if desiredReplicas == 0 {
			reason = "ScaledToZero"
			msg = "Proxy Deployment is scaled to 0 replicas"
		}
		meta.SetStatusCondition(&next.Conditions, metav1.Condition{
			Type:               v1alpha1.ConditionDeploymentReady,
			Status:             metav1.ConditionFalse,
			ObservedGeneration: ep.Generation,
			Reason:             reason,
			Message:            msg,
		})
	}

	if r.Config.EnableTenantProxyNetworkPolicy {
		meta.SetStatusCondition(&next.Conditions, metav1.Condition{
			Type:               v1alpha1.ConditionNetworkPolicyReady,
			Status:             metav1.ConditionTrue,
			ObservedGeneration: ep.Generation,
			Reason:             "Reconciled",
			Message:            "Managed anti-SSRF NetworkPolicy reconciled",
		})
	} else {
		meta.RemoveStatusCondition(&next.Conditions, v1alpha1.ConditionNetworkPolicyReady)
	}

	setReadyCondition(next, ep.Generation, next.Ready, "WorkloadReady", "Proxy workload is ready", "ProxyNotReady", "Waiting for proxy Deployment to become ready")
	if err := r.patchStatus(ctx, ep, next); err != nil {
		return ctrl.Result{}, err
	}
	return ctrl.Result{}, nil
}

func (r *EgressProxyReconciler) reconcileExternal(ctx context.Context, ep *v1alpha1.EgressProxy) (ctrl.Result, error) {
	next := ep.Status.DeepCopy()
	next.ObservedGeneration = ep.Generation
	next.Mode = v1alpha1.ModeExternal
	next.Replicas = 0
	next.ReadyReplicas = 0
	meta.RemoveStatusCondition(&next.Conditions, v1alpha1.ConditionDeploymentReady)
	meta.RemoveStatusCondition(&next.Conditions, v1alpha1.ConditionNetworkPolicyReady)

	r.applyDefaultUniqueCondition(ctx, ep, next)

	if err := r.cleanupOwnedWorkloadResources(ctx, ep); err != nil {
		next.Ready = false
		setReadyCondition(next, ep.Generation, false, "", "", "CleanupFailed", err.Error())
		r.recordEvent(ep, corev1.EventTypeWarning, "CleanupFailed", err.Error())
		_ = r.patchStatus(ctx, ep, next)
		return ctrl.Result{}, err
	}

	httpDisplay, httpsDisplay, err := resolveExternalDisplayEndpoints(ep.Spec.External)
	if err != nil {
		next.Ready = false
		next.HTTPProxyURL = ""
		next.HTTPSProxyURL = ""
		meta.SetStatusCondition(&next.Conditions, metav1.Condition{
			Type:               v1alpha1.ConditionEndpointValid,
			Status:             metav1.ConditionFalse,
			ObservedGeneration: ep.Generation,
			Reason:             "InvalidEndpoint",
			Message:            err.Error(),
		})
		setReadyCondition(next, ep.Generation, false, "", "", "InvalidEndpoint", err.Error())
		r.recordEvent(ep, corev1.EventTypeWarning, "InvalidEndpoint", err.Error())
	} else {
		next.Ready = true
		next.HTTPProxyURL = httpDisplay
		next.HTTPSProxyURL = httpsDisplay
		meta.SetStatusCondition(&next.Conditions, metav1.Condition{
			Type:               v1alpha1.ConditionEndpointValid,
			Status:             metav1.ConditionTrue,
			ObservedGeneration: ep.Generation,
			Reason:             "Valid",
			Message:            "External proxy endpoint validated",
		})
		setReadyCondition(next, ep.Generation, true, "ExternalReady", "External proxy endpoint is valid", "", "")
	}

	if err := r.patchStatus(ctx, ep, next); err != nil {
		return ctrl.Result{}, err
	}
	return ctrl.Result{}, nil
}

// resolveExternalDisplayEndpoints validates ExternalProxySpec without reading any Secret.
// When authSecretRef is configured, kubelet resolves the Secret natively via SecretKeyRef on Pod startup.
func resolveExternalDisplayEndpoints(ext *v1alpha1.ExternalProxySpec) (string, string, error) {
	if ext == nil {
		return "", "", fmt.Errorf("external spec is nil")
	}
	if ext.AuthSecretRef != nil && strings.TrimSpace(ext.AuthSecretRef.Name) != "" {
		secName := strings.TrimSpace(ext.AuthSecretRef.Name)
		httpKey := strings.TrimSpace(ext.AuthSecretRef.HTTPProxyKey)
		if httpKey == "" {
			httpKey = v1alpha1.DefaultAuthHTTPProxyKey
		}
		httpsKey := strings.TrimSpace(ext.AuthSecretRef.HTTPSProxyKey)
		httpDisplay := fmt.Sprintf("secret://%s/%s", secName, httpKey)
		httpsDisplay := httpDisplay
		if httpsKey != "" {
			httpsDisplay = fmt.Sprintf("secret://%s/%s", secName, httpsKey)
		}
		return httpDisplay, httpsDisplay, nil
	}

	httpURL := strings.TrimSpace(ext.HTTPProxy)
	httpsURL := strings.TrimSpace(ext.HTTPSProxy)
	if httpURL == "" {
		return "", "", fmt.Errorf("httpProxy or authSecretRef must be provided")
	}
	if err := engine.ValidateProxyURL(httpURL, false); err != nil {
		return "", "", fmt.Errorf("invalid httpProxy: %w", err)
	}
	if httpsURL == "" {
		httpsURL = httpURL
	} else if err := engine.ValidateProxyURL(httpsURL, false); err != nil {
		return "", "", fmt.Errorf("invalid httpsProxy: %w", err)
	}
	return engine.SanitizeProxyURL(httpURL), engine.SanitizeProxyURL(httpsURL), nil
}

func (r *EgressProxyReconciler) applyDefaultUniqueCondition(ctx context.Context, ep *v1alpha1.EgressProxy, next *v1alpha1.EgressProxyStatus) {
	if !ep.Spec.Default {
		meta.RemoveStatusCondition(&next.Conditions, v1alpha1.ConditionDefaultUnique)
		return
	}

	var conflicts []string
	if r.Store != nil {
		conflicts = r.Store.Load().DefaultConflicts[ep.Namespace]
	} else {
		list := &v1alpha1.EgressProxyList{}
		if err := r.List(ctx, list, client.InNamespace(ep.Namespace)); err == nil {
			for i := range list.Items {
				item := &list.Items[i]
				if item.Spec.Default && item.DeletionTimestamp.IsZero() {
					conflicts = append(conflicts, item.Name)
				}
			}
			slices.Sort(conflicts)
		}
	}

	if len(conflicts) > 1 {
		msg := fmt.Sprintf("multiple default EgressProxy resources in namespace %q: %s (earliest created takes precedence)",
			ep.Namespace, strings.Join(conflicts, ", "))
		meta.SetStatusCondition(&next.Conditions, metav1.Condition{
			Type:               v1alpha1.ConditionDefaultUnique,
			Status:             metav1.ConditionFalse,
			ObservedGeneration: ep.Generation,
			Reason:             "DuplicateDefault",
			Message:            msg,
		})
		r.recordEvent(ep, corev1.EventTypeWarning, "DuplicateDefault", msg)
		return
	}

	meta.SetStatusCondition(&next.Conditions, metav1.Condition{
		Type:               v1alpha1.ConditionDefaultUnique,
		Status:             metav1.ConditionTrue,
		ObservedGeneration: ep.Generation,
		Reason:             "Unique",
		Message:            "Unique default EgressProxy in namespace",
	})
}

func (r *EgressProxyReconciler) ensureDeployment(ctx context.Context, ep *v1alpha1.EgressProxy) (*appsv1.Deployment, error) {
	log := logf.FromContext(ctx)
	wanted := buildManagedDeployment(ep, r.Config)
	if err := controllerutil.SetControllerReference(ep, wanted, r.Scheme); err != nil {
		return nil, fmt.Errorf("set owner reference on Deployment: %w", err)
	}

	existing := &appsv1.Deployment{}
	key := client.ObjectKeyFromObject(wanted)
	if err := r.getManagedOrFallback(ctx, key, existing); err != nil {
		if apierrors.IsNotFound(err) {
			if createErr := r.Create(ctx, wanted); createErr != nil {
				if apierrors.IsAlreadyExists(createErr) {
					return nil, r.reportOwnershipConflict(ctx, key, existing, ep, "deployment")
				}
				return nil, fmt.Errorf("create proxy Deployment %s: %w", wanted.Name, createErr)
			}
			log.Info("Created managed proxy Deployment", "deployment", wanted.Name)
			r.recordEvent(ep, corev1.EventTypeNormal, "DeploymentCreated", fmt.Sprintf("Created managed proxy Deployment %s", wanted.Name))
			return wanted, nil
		}
		return nil, fmt.Errorf("get proxy Deployment %s: %w", wanted.Name, err)
	}
	if !metav1.IsControlledBy(existing, ep) {
		return nil, fmt.Errorf("deployment %s/%s is not owned by EgressProxy %s", existing.Namespace, existing.Name, ep.Name)
	}

	// Zero-write idempotency check: compare canonical spec hash plus drift-sensitive runtime fields
	// so API-server-defaulted PodTemplate fields never trigger an infinite patch loop.
	if existing.Annotations[v1alpha1.AnnotationSpecHash] == wanted.Annotations[v1alpha1.AnnotationSpecHash] &&
		!deploymentDrifted(existing, wanted) {
		return existing, nil
	}

	before := existing.DeepCopy()
	mergeManagedMeta(existing, wanted.Labels, wanted.Annotations)
	existing.Spec.Replicas = wanted.Spec.Replicas
	existing.Spec.Template = wanted.Spec.Template
	if err := r.Patch(ctx, existing, client.MergeFrom(before)); err != nil {
		return nil, fmt.Errorf("patch proxy Deployment %s: %w", wanted.Name, err)
	}
	log.Info("Updated managed proxy Deployment", "deployment", wanted.Name)
	r.recordEvent(ep, corev1.EventTypeNormal, "DeploymentUpdated", fmt.Sprintf("Updated managed proxy Deployment %s", wanted.Name))
	return existing, nil
}

func deploymentDrifted(existing, wanted *appsv1.Deployment) bool {
	if existing.Spec.Replicas == nil || wanted.Spec.Replicas == nil || *existing.Spec.Replicas != *wanted.Spec.Replicas {
		return true
	}
	if len(existing.Spec.Template.Spec.Containers) != len(wanted.Spec.Template.Spec.Containers) {
		return true
	}
	if len(wanted.Spec.Template.Spec.Containers) > 0 {
		ec := existing.Spec.Template.Spec.Containers[0]
		wc := wanted.Spec.Template.Spec.Containers[0]
		if ec.Image != wc.Image || !slices.Equal(ec.Command, wc.Command) || !slices.Equal(ec.Args, wc.Args) {
			return true
		}
	}
	for k, v := range wanted.Labels {
		if existing.Labels[k] != v {
			return true
		}
	}
	return false
}

func (r *EgressProxyReconciler) ensureService(ctx context.Context, ep *v1alpha1.EgressProxy) error {
	log := logf.FromContext(ctx)
	wanted := buildManagedService(ep)
	if err := controllerutil.SetControllerReference(ep, wanted, r.Scheme); err != nil {
		return fmt.Errorf("set owner reference on Service: %w", err)
	}

	existing := &corev1.Service{}
	key := client.ObjectKeyFromObject(wanted)
	if err := r.getManagedOrFallback(ctx, key, existing); err != nil {
		if apierrors.IsNotFound(err) {
			if createErr := r.Create(ctx, wanted); createErr != nil {
				if apierrors.IsAlreadyExists(createErr) {
					return r.reportOwnershipConflict(ctx, key, existing, ep, "service")
				}
				return fmt.Errorf("create proxy Service %s: %w", wanted.Name, createErr)
			}
			log.Info("Created managed proxy Service", "service", wanted.Name)
			return nil
		}
		return fmt.Errorf("get proxy Service %s: %w", wanted.Name, err)
	}
	if !metav1.IsControlledBy(existing, ep) {
		return fmt.Errorf("service %s/%s is not owned by EgressProxy %s", existing.Namespace, existing.Name, ep.Name)
	}

	if existing.Annotations[v1alpha1.AnnotationSpecHash] == wanted.Annotations[v1alpha1.AnnotationSpecHash] &&
		equality.Semantic.DeepEqual(existing.Spec.Ports, wanted.Spec.Ports) &&
		equality.Semantic.DeepEqual(existing.Spec.Selector, wanted.Spec.Selector) {
		return nil
	}

	before := existing.DeepCopy()
	mergeManagedMeta(existing, wanted.Labels, wanted.Annotations)
	existing.Spec.Selector = wanted.Spec.Selector
	existing.Spec.Ports = wanted.Spec.Ports
	existing.Spec.InternalTrafficPolicy = wanted.Spec.InternalTrafficPolicy
	if err := r.Patch(ctx, existing, client.MergeFrom(before)); err != nil {
		return fmt.Errorf("patch proxy Service %s: %w", wanted.Name, err)
	}
	log.Info("Updated managed proxy Service", "service", wanted.Name)
	return nil
}

func (r *EgressProxyReconciler) ensureNetworkPolicy(ctx context.Context, ep *v1alpha1.EgressProxy) error {
	key := client.ObjectKey{Namespace: ep.Namespace, Name: v1alpha1.ManagedNetPolName(ep.Name)}
	if !r.Config.EnableTenantProxyNetworkPolicy {
		return r.deleteOwnedObject(ctx, ep, key, &networkingv1.NetworkPolicy{}, "NetworkPolicy")
	}

	log := logf.FromContext(ctx)
	wanted := buildManagedNetworkPolicy(ep, r.Config)
	if err := controllerutil.SetControllerReference(ep, wanted, r.Scheme); err != nil {
		return fmt.Errorf("set owner reference on NetworkPolicy: %w", err)
	}

	existing := &networkingv1.NetworkPolicy{}
	if err := r.getManagedOrFallback(ctx, key, existing); err != nil {
		if apierrors.IsNotFound(err) {
			if createErr := r.Create(ctx, wanted); createErr != nil {
				if apierrors.IsAlreadyExists(createErr) {
					return r.reportOwnershipConflict(ctx, key, existing, ep, "networkPolicy")
				}
				return fmt.Errorf("create proxy NetworkPolicy %s: %w", wanted.Name, createErr)
			}
			log.Info("Created managed proxy NetworkPolicy", "networkPolicy", wanted.Name)
			return nil
		}
		return fmt.Errorf("get proxy NetworkPolicy %s: %w", wanted.Name, err)
	}
	if !metav1.IsControlledBy(existing, ep) {
		return fmt.Errorf("networkPolicy %s/%s is not owned by EgressProxy %s", existing.Namespace, existing.Name, ep.Name)
	}

	if existing.Annotations[v1alpha1.AnnotationSpecHash] == wanted.Annotations[v1alpha1.AnnotationSpecHash] &&
		equality.Semantic.DeepEqual(existing.Spec, wanted.Spec) {
		return nil
	}

	before := existing.DeepCopy()
	mergeManagedMeta(existing, wanted.Labels, wanted.Annotations)
	existing.Spec = wanted.Spec
	if err := r.Patch(ctx, existing, client.MergeFrom(before)); err != nil {
		return fmt.Errorf("patch proxy NetworkPolicy %s: %w", wanted.Name, err)
	}
	log.Info("Updated managed proxy NetworkPolicy", "networkPolicy", wanted.Name)
	return nil
}

func (r *EgressProxyReconciler) ensurePDB(ctx context.Context, ep *v1alpha1.EgressProxy, replicas int32) error {
	key := client.ObjectKey{Namespace: ep.Namespace, Name: v1alpha1.ManagedResourceName(ep.Name)}
	if !r.Config.EnableTenantProxyPDB || replicas <= 1 {
		return r.deleteOwnedObject(ctx, ep, key, &policyv1.PodDisruptionBudget{}, "PodDisruptionBudget")
	}

	log := logf.FromContext(ctx)
	wanted := buildManagedPDB(ep)
	if err := controllerutil.SetControllerReference(ep, wanted, r.Scheme); err != nil {
		return fmt.Errorf("set owner reference on PodDisruptionBudget: %w", err)
	}

	existing := &policyv1.PodDisruptionBudget{}
	if err := r.getManagedOrFallback(ctx, key, existing); err != nil {
		if apierrors.IsNotFound(err) {
			if createErr := r.Create(ctx, wanted); createErr != nil {
				if apierrors.IsAlreadyExists(createErr) {
					return r.reportOwnershipConflict(ctx, key, existing, ep, "podDisruptionBudget")
				}
				return fmt.Errorf("create proxy PodDisruptionBudget %s: %w", wanted.Name, createErr)
			}
			log.Info("Created managed proxy PodDisruptionBudget", "pdb", wanted.Name)
			return nil
		}
		return fmt.Errorf("get proxy PodDisruptionBudget %s: %w", wanted.Name, err)
	}
	if !metav1.IsControlledBy(existing, ep) {
		return fmt.Errorf("podDisruptionBudget %s/%s is not owned by EgressProxy %s", existing.Namespace, existing.Name, ep.Name)
	}

	if existing.Annotations[v1alpha1.AnnotationSpecHash] == wanted.Annotations[v1alpha1.AnnotationSpecHash] &&
		equality.Semantic.DeepEqual(existing.Spec, wanted.Spec) {
		return nil
	}

	before := existing.DeepCopy()
	mergeManagedMeta(existing, wanted.Labels, wanted.Annotations)
	existing.Spec = wanted.Spec
	if err := r.Patch(ctx, existing, client.MergeFrom(before)); err != nil {
		return fmt.Errorf("patch proxy PodDisruptionBudget %s: %w", wanted.Name, err)
	}
	log.Info("Updated managed proxy PodDisruptionBudget", "pdb", wanted.Name)
	return nil
}

func (r *EgressProxyReconciler) cleanupOwnedWorkloadResources(ctx context.Context, ep *v1alpha1.EgressProxy) error {
	baseKey := client.ObjectKey{Namespace: ep.Namespace, Name: v1alpha1.ManagedResourceName(ep.Name)}
	if err := r.deleteOwnedObject(ctx, ep, baseKey, &appsv1.Deployment{}, "Deployment"); err != nil {
		return err
	}
	if err := r.deleteOwnedObject(ctx, ep, baseKey, &corev1.Service{}, "Service"); err != nil {
		return err
	}
	if err := r.deleteOwnedObject(ctx, ep, baseKey, &policyv1.PodDisruptionBudget{}, "PodDisruptionBudget"); err != nil {
		return err
	}
	npKey := client.ObjectKey{Namespace: ep.Namespace, Name: v1alpha1.ManagedNetPolName(ep.Name)}
	return r.deleteOwnedObject(ctx, ep, npKey, &networkingv1.NetworkPolicy{}, "NetworkPolicy")
}

func (r *EgressProxyReconciler) deleteOwnedObject(
	ctx context.Context, ep *v1alpha1.EgressProxy, key client.ObjectKey, obj client.Object, kind string,
) error {
	if err := r.Get(ctx, key, obj); err != nil {
		if apierrors.IsNotFound(err) {
			return nil
		}
		return fmt.Errorf("get proxy %s %s: %w", kind, key.Name, err)
	}
	if !metav1.IsControlledBy(obj, ep) {
		return nil
	}
	if err := r.Delete(ctx, obj); err != nil && !apierrors.IsNotFound(err) {
		return fmt.Errorf("delete proxy %s %s: %w", kind, key.Name, err)
	}
	return nil
}

func (r *EgressProxyReconciler) getManagedOrFallback(ctx context.Context, key client.ObjectKey, obj client.Object) error {
	return r.Get(ctx, key, obj)
}

func (r *EgressProxyReconciler) reportOwnershipConflict(
	ctx context.Context, key client.ObjectKey, obj client.Object, ep *v1alpha1.EgressProxy, kind string,
) error {
	reader := r.APIReader
	if reader == nil {
		reader = r.Client
	}
	if err := reader.Get(ctx, key, obj); err == nil && !metav1.IsControlledBy(obj, ep) {
		return fmt.Errorf("%s %s/%s already exists and is not owned by EgressProxy %s", kind, key.Namespace, key.Name, ep.Name)
	}
	return fmt.Errorf("%s %s/%s already exists; will retry reconciliation", kind, key.Namespace, key.Name)
}

func mergeManagedMeta(dst client.Object, labels, annotations map[string]string) {
	dstLabels := dst.GetLabels()
	if dstLabels == nil {
		dstLabels = make(map[string]string, len(labels))
	}
	maps.Copy(dstLabels, labels)
	dst.SetLabels(dstLabels)

	dstAnn := dst.GetAnnotations()
	if dstAnn == nil {
		dstAnn = make(map[string]string, len(annotations))
	}
	maps.Copy(dstAnn, annotations)
	dst.SetAnnotations(dstAnn)
}

func (r *EgressProxyReconciler) patchStatus(
	ctx context.Context, ep *v1alpha1.EgressProxy, next *v1alpha1.EgressProxyStatus,
) error {
	if equality.Semantic.DeepEqual(ep.Status, *next) {
		return nil
	}
	before := ep.DeepCopy()
	ep.Status = *next
	if err := r.Status().Patch(ctx, ep, client.MergeFrom(before)); err != nil {
		return fmt.Errorf("patch EgressProxy status: %w", err)
	}
	return nil
}

func (r *EgressProxyReconciler) recordEvent(ep *v1alpha1.EgressProxy, eventType, reason, message string) {
	if r.Recorder == nil {
		return
	}
	r.Recorder.Eventf(ep, nil, eventType, reason, "Reconcile", "%s", message)
}

// SetupWithManager registers the EgressProxy controller with the Manager.
func (r *EgressProxyReconciler) SetupWithManager(mgr ctrl.Manager) error {
	concurrency := r.MaxConcurrentReconciles
	if concurrency <= 0 {
		concurrency = 8
	}
	return ctrl.NewControllerManagedBy(mgr).
		For(&v1alpha1.EgressProxy{}).
		Owns(&appsv1.Deployment{}).
		Owns(&corev1.Service{}).
		Owns(&networkingv1.NetworkPolicy{}).
		Owns(&policyv1.PodDisruptionBudget{}).
		WithOptions(ctrlcfg.Options{MaxConcurrentReconciles: concurrency}).
		Named("egressproxy").
		Complete(r)
}

func setReadyCondition(
	status *v1alpha1.EgressProxyStatus, gen int64, ready bool,
	okReason, okMsg, failReason, failMsg string,
) {
	if ready {
		meta.SetStatusCondition(&status.Conditions, metav1.Condition{
			Type:               v1alpha1.ConditionReady,
			Status:             metav1.ConditionTrue,
			ObservedGeneration: gen,
			Reason:             okReason,
			Message:            okMsg,
		})
		return
	}
	meta.SetStatusCondition(&status.Conditions, metav1.Condition{
		Type:               v1alpha1.ConditionReady,
		Status:             metav1.ConditionFalse,
		ObservedGeneration: gen,
		Reason:             failReason,
		Message:            failMsg,
	})
}
