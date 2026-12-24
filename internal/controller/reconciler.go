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
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/events"
	ctrl "sigs.k8s.io/controller-runtime"
	ctrlbuilder "sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	ctrlcfg "sigs.k8s.io/controller-runtime/pkg/controller"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	ctrlevent "sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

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

	notReadyReason := "ProxyNotReady"
	notReadyMsg := "Waiting for proxy Deployment to become ready"
	if desiredReplicas == 0 {
		notReadyReason = "ScaledToZero"
		notReadyMsg = "Proxy Deployment is scaled to 0 replicas"
	}
	setReadyCondition(next, ep.Generation, next.Ready, "WorkloadReady", "Proxy workload is ready", notReadyReason, notReadyMsg)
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

	// Read directly from the controller's synchronized cache rather than PolicyStore so
	// concurrent Informer event handler ordering can never produce stale DefaultUnique status.
	var candidates []*v1alpha1.EgressProxy
	list := &v1alpha1.EgressProxyList{}
	if err := r.List(ctx, list, client.InNamespace(ep.Namespace)); err == nil {
		for i := range list.Items {
			item := &list.Items[i]
			if item.Spec.Default && item.DeletionTimestamp.IsZero() {
				candidates = append(candidates, item)
			}
		}
		slices.SortFunc(candidates, func(a, b *v1alpha1.EgressProxy) int {
			if !a.CreationTimestamp.Equal(&b.CreationTimestamp) {
				if a.CreationTimestamp.Before(&b.CreationTimestamp) {
					return -1
				}
				return 1
			}
			return strings.Compare(a.Name, b.Name)
		})
	}

	if len(candidates) > 1 {
		conflicts := make([]string, len(candidates))
		for i, c := range candidates {
			conflicts[i] = c.Name
		}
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
			createErr := r.Create(ctx, wanted)
			if createErr == nil {
				log.Info("Created managed proxy Deployment", "deployment", wanted.Name)
				r.recordEvent(ep, corev1.EventTypeNormal, "DeploymentCreated", fmt.Sprintf("Created managed proxy Deployment %s", wanted.Name))
				return wanted, nil
			}
			if !apierrors.IsAlreadyExists(createErr) {
				return nil, fmt.Errorf("create proxy Deployment %s: %w", wanted.Name, createErr)
			}
			// Self-heal if an owned Deployment lost its managed-by label and dropped out of cache.
			if fetchErr := r.fetchOwnedOnAlreadyExists(ctx, key, existing, ep, "deployment"); fetchErr != nil {
				return nil, fetchErr
			}
		} else {
			return nil, fmt.Errorf("get proxy Deployment %s: %w", wanted.Name, err)
		}
	}
	if !metav1.IsControlledBy(existing, ep) {
		return nil, fmt.Errorf("deployment %s/%s is not owned by EgressProxy %s", existing.Namespace, existing.Name, ep.Name)
	}

	// Zero-write idempotency check: compare canonical spec hash plus all security-critical
	// and controller-managed fields without tripping on API-server-defaulted fields.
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

func labelsDrifted(existing, wanted map[string]string) bool {
	for k, v := range wanted {
		if existing[k] != v {
			return true
		}
	}
	return false
}

func deploymentDrifted(existing, wanted *appsv1.Deployment) bool {
	if existing.Spec.Replicas == nil || wanted.Spec.Replicas == nil || *existing.Spec.Replicas != *wanted.Spec.Replicas {
		return true
	}
	if labelsDrifted(existing.Labels, wanted.Labels) || labelsDrifted(existing.Spec.Template.Labels, wanted.Spec.Template.Labels) {
		return true
	}
	if existing.Spec.Template.Annotations[v1alpha1.AnnotationRestartedAt] != wanted.Spec.Template.Annotations[v1alpha1.AnnotationRestartedAt] {
		return true
	}
	return podSpecDrifted(&existing.Spec.Template.Spec, &wanted.Spec.Template.Spec)
}

func podSpecDrifted(existing, wanted *corev1.PodSpec) bool {
	if existing.HostNetwork || existing.HostPID || existing.HostIPC {
		return true
	}
	if existing.AutomountServiceAccountToken == nil || *existing.AutomountServiceAccountToken {
		return true
	}
	if existing.EnableServiceLinks == nil || *existing.EnableServiceLinks {
		return true
	}
	if len(existing.InitContainers) != 0 || len(existing.Containers) != len(wanted.Containers) {
		return true
	}
	if !maps.Equal(existing.NodeSelector, wanted.NodeSelector) ||
		!equality.Semantic.DeepEqual(existing.Tolerations, wanted.Tolerations) ||
		!equality.Semantic.DeepEqual(existing.ImagePullSecrets, wanted.ImagePullSecrets) ||
		!equality.Semantic.DeepEqual(existing.Affinity, wanted.Affinity) {
		return true
	}
	if podSecurityContextDrifted(existing.SecurityContext, wanted.SecurityContext) ||
		volumesDrifted(existing.Volumes, wanted.Volumes) {
		return true
	}
	if len(wanted.Containers) > 0 && containerDrifted(&existing.Containers[0], &wanted.Containers[0]) {
		return true
	}
	return false
}

func podSecurityContextDrifted(existing, wanted *corev1.PodSecurityContext) bool {
	if existing == nil || wanted == nil {
		return existing != wanted
	}
	if existing.RunAsNonRoot == nil || !*existing.RunAsNonRoot {
		return true
	}
	if !int64PtrEqual(existing.RunAsUser, wanted.RunAsUser) ||
		!int64PtrEqual(existing.RunAsGroup, wanted.RunAsGroup) ||
		!int64PtrEqual(existing.FSGroup, wanted.FSGroup) {
		return true
	}
	return !equality.Semantic.DeepEqual(existing.SeccompProfile, wanted.SeccompProfile)
}

func containerDrifted(existing, wanted *corev1.Container) bool {
	if existing.Name != wanted.Name || existing.Image != wanted.Image ||
		!slices.Equal(existing.Command, wanted.Command) || !slices.Equal(existing.Args, wanted.Args) {
		return true
	}
	if !equality.Semantic.DeepEqual(existing.Ports, wanted.Ports) ||
		envDrifted(existing.Env, wanted.Env) ||
		!equality.Semantic.DeepEqual(existing.Resources, wanted.Resources) ||
		!equality.Semantic.DeepEqual(existing.VolumeMounts, wanted.VolumeMounts) {
		return true
	}
	return containerSecurityContextDrifted(existing.SecurityContext, wanted.SecurityContext)
}

// envDrifted ensures all declared proxy env vars match and blocks forbidden dynamic-loader
// or downward-API env vars, while tolerating benign cluster-injected env vars such as
// NVIDIA_VISIBLE_DEVICES=void from GPU operators.
func envDrifted(existing, wanted []corev1.EnvVar) bool {
	existingByName := make(map[string]corev1.EnvVar, len(existing))
	for _, ev := range existing {
		if engine.IsForbiddenEnvName(ev.Name) {
			return true
		}
		if ev.ValueFrom != nil &&
			(ev.ValueFrom.FieldRef != nil || ev.ValueFrom.ResourceFieldRef != nil || ev.ValueFrom.FileKeyRef != nil) {
			return true
		}
		existingByName[ev.Name] = ev
	}
	for _, wv := range wanted {
		ev, ok := existingByName[wv.Name]
		if !ok || !equality.Semantic.DeepEqual(ev, wv) {
			return true
		}
	}
	return false
}

func containerSecurityContextDrifted(existing, wanted *corev1.SecurityContext) bool {
	if existing == nil || wanted == nil {
		return existing != wanted
	}
	if existing.Privileged != nil && *existing.Privileged {
		return true
	}
	if existing.AllowPrivilegeEscalation == nil || *existing.AllowPrivilegeEscalation {
		return true
	}
	if !boolPtrEqual(existing.ReadOnlyRootFilesystem, wanted.ReadOnlyRootFilesystem) {
		return true
	}
	if existing.RunAsNonRoot != nil && !*existing.RunAsNonRoot {
		return true
	}
	if existing.RunAsUser != nil && *existing.RunAsUser == 0 {
		return true
	}
	if existing.Capabilities == nil || len(existing.Capabilities.Add) != 0 ||
		!slices.Equal(existing.Capabilities.Drop, wanted.Capabilities.Drop) {
		return true
	}
	return false
}

// volumesDrifted verifies volume names and allowed sources (Secret, ConfigMap, EmptyDir)
// without failing on API-server defaulted fields such as Secret/ConfigMap defaultMode.
func volumesDrifted(existing, wanted []corev1.Volume) bool {
	if len(existing) != len(wanted) {
		return true
	}
	for i := range wanted {
		ev := existing[i]
		wv := wanted[i]
		if ev.Name != wv.Name {
			return true
		}
		if ev.HostPath != nil || ev.PersistentVolumeClaim != nil {
			return true
		}
		switch {
		case wv.Secret != nil:
			if ev.Secret == nil || ev.Secret.SecretName != wv.Secret.SecretName || ev.ConfigMap != nil || ev.EmptyDir != nil {
				return true
			}
		case wv.ConfigMap != nil:
			if ev.ConfigMap == nil || ev.ConfigMap.Name != wv.ConfigMap.Name || ev.Secret != nil || ev.EmptyDir != nil {
				return true
			}
		case wv.EmptyDir != nil:
			if ev.EmptyDir == nil || ev.Secret != nil || ev.ConfigMap != nil ||
				ev.EmptyDir.Medium != wv.EmptyDir.Medium ||
				!equality.Semantic.DeepEqual(ev.EmptyDir.SizeLimit, wv.EmptyDir.SizeLimit) {
				return true
			}
		}
	}
	return false
}

func int64PtrEqual(a, b *int64) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

func boolPtrEqual(a, b *bool) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

func equalTrafficPolicy(a, b *corev1.ServiceInternalTrafficPolicy) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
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
			createErr := r.Create(ctx, wanted)
			if createErr == nil {
				log.Info("Created managed proxy Service", "service", wanted.Name)
				return nil
			}
			if !apierrors.IsAlreadyExists(createErr) {
				return fmt.Errorf("create proxy Service %s: %w", wanted.Name, createErr)
			}
			if fetchErr := r.fetchOwnedOnAlreadyExists(ctx, key, existing, ep, "service"); fetchErr != nil {
				return fetchErr
			}
		} else {
			return fmt.Errorf("get proxy Service %s: %w", wanted.Name, err)
		}
	}
	if !metav1.IsControlledBy(existing, ep) {
		return fmt.Errorf("service %s/%s is not owned by EgressProxy %s", existing.Namespace, existing.Name, ep.Name)
	}

	if existing.Annotations[v1alpha1.AnnotationSpecHash] == wanted.Annotations[v1alpha1.AnnotationSpecHash] &&
		!labelsDrifted(existing.Labels, wanted.Labels) &&
		existing.Spec.Type == wanted.Spec.Type &&
		equalTrafficPolicy(existing.Spec.InternalTrafficPolicy, wanted.Spec.InternalTrafficPolicy) &&
		equality.Semantic.DeepEqual(existing.Spec.Ports, wanted.Spec.Ports) &&
		equality.Semantic.DeepEqual(existing.Spec.Selector, wanted.Spec.Selector) {
		return nil
	}

	before := existing.DeepCopy()
	mergeManagedMeta(existing, wanted.Labels, wanted.Annotations)
	existing.Spec.Type = wanted.Spec.Type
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
			createErr := r.Create(ctx, wanted)
			if createErr == nil {
				log.Info("Created managed proxy NetworkPolicy", "networkPolicy", wanted.Name)
				return nil
			}
			if !apierrors.IsAlreadyExists(createErr) {
				return fmt.Errorf("create proxy NetworkPolicy %s: %w", wanted.Name, createErr)
			}
			if fetchErr := r.fetchOwnedOnAlreadyExists(ctx, key, existing, ep, "networkPolicy"); fetchErr != nil {
				return fetchErr
			}
		} else {
			return fmt.Errorf("get proxy NetworkPolicy %s: %w", wanted.Name, err)
		}
	}
	if !metav1.IsControlledBy(existing, ep) {
		return fmt.Errorf("networkPolicy %s/%s is not owned by EgressProxy %s", existing.Namespace, existing.Name, ep.Name)
	}

	if existing.Annotations[v1alpha1.AnnotationSpecHash] == wanted.Annotations[v1alpha1.AnnotationSpecHash] &&
		!labelsDrifted(existing.Labels, wanted.Labels) &&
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
			createErr := r.Create(ctx, wanted)
			if createErr == nil {
				log.Info("Created managed proxy PodDisruptionBudget", "pdb", wanted.Name)
				return nil
			}
			if !apierrors.IsAlreadyExists(createErr) {
				return fmt.Errorf("create proxy PodDisruptionBudget %s: %w", wanted.Name, createErr)
			}
			if fetchErr := r.fetchOwnedOnAlreadyExists(ctx, key, existing, ep, "podDisruptionBudget"); fetchErr != nil {
				return fetchErr
			}
		} else {
			return fmt.Errorf("get proxy PodDisruptionBudget %s: %w", wanted.Name, err)
		}
	}
	if !metav1.IsControlledBy(existing, ep) {
		return fmt.Errorf("podDisruptionBudget %s/%s is not owned by EgressProxy %s", existing.Namespace, existing.Name, ep.Name)
	}

	if existing.Annotations[v1alpha1.AnnotationSpecHash] == wanted.Annotations[v1alpha1.AnnotationSpecHash] &&
		!labelsDrifted(existing.Labels, wanted.Labels) &&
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

// fetchOwnedOnAlreadyExists inspects the live object via uncached APIReader when Create
// returns AlreadyExists. If the object is owned by ep (e.g. its managed-by label was stripped
// so it fell out of the label-filtered cache), it populates obj so the caller can heal it in-place;
// otherwise it reports an ownership conflict without modifying the unmanaged resource.
func (r *EgressProxyReconciler) fetchOwnedOnAlreadyExists(
	ctx context.Context, key client.ObjectKey, obj client.Object, ep *v1alpha1.EgressProxy, kind string,
) error {
	reader := r.APIReader
	if reader == nil {
		reader = r.Client
	}
	if err := reader.Get(ctx, key, obj); err != nil {
		return fmt.Errorf("%s %s/%s already exists; failed to inspect existing object: %w", kind, key.Namespace, key.Name, err)
	}
	if !metav1.IsControlledBy(obj, ep) {
		return fmt.Errorf("%s %s/%s already exists and is not owned by EgressProxy %s", kind, key.Namespace, key.Name, ep.Name)
	}
	return nil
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
		Watches(
			&v1alpha1.EgressProxy{},
			handler.EnqueueRequestsFromMapFunc(r.enqueueSiblingDefaults),
			ctrlbuilder.WithPredicates(defaultFlagChangedPredicate()),
		).
		Owns(&appsv1.Deployment{}).
		Owns(&corev1.Service{}).
		Owns(&networkingv1.NetworkPolicy{}).
		Owns(&policyv1.PodDisruptionBudget{}).
		WithOptions(ctrlcfg.Options{MaxConcurrentReconciles: concurrency}).
		Named("egressproxy").
		Complete(r)
}

func (r *EgressProxyReconciler) enqueueSiblingDefaults(ctx context.Context, obj client.Object) []reconcile.Request {
	list := &v1alpha1.EgressProxyList{}
	if err := r.List(ctx, list, client.InNamespace(obj.GetNamespace())); err != nil {
		return nil
	}
	var reqs []reconcile.Request
	for i := range list.Items {
		item := &list.Items[i]
		if item.Name == obj.GetName() || !item.Spec.Default || !item.DeletionTimestamp.IsZero() {
			continue
		}
		reqs = append(reqs, reconcile.Request{
			NamespacedName: types.NamespacedName{Namespace: item.Namespace, Name: item.Name},
		})
	}
	return reqs
}

func defaultFlagChangedPredicate() predicate.Predicate {
	return predicate.Funcs{
		CreateFunc: func(e ctrlevent.CreateEvent) bool {
			ep, ok := e.Object.(*v1alpha1.EgressProxy)
			return ok && ep.Spec.Default
		},
		DeleteFunc: func(e ctrlevent.DeleteEvent) bool {
			ep, ok := e.Object.(*v1alpha1.EgressProxy)
			return ok && ep.Spec.Default
		},
		UpdateFunc: func(e ctrlevent.UpdateEvent) bool {
			oldEP, okOld := e.ObjectOld.(*v1alpha1.EgressProxy)
			newEP, okNew := e.ObjectNew.(*v1alpha1.EgressProxy)
			if !okOld || !okNew {
				return false
			}
			if oldEP.Spec.Default != newEP.Spec.Default {
				return true
			}
			return newEP.Spec.Default && oldEP.DeletionTimestamp.IsZero() != newEP.DeletionTimestamp.IsZero()
		},
		GenericFunc: func(_ ctrlevent.GenericEvent) bool {
			return false
		},
	}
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
