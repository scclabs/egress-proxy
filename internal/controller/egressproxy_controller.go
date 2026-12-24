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
// Deployment, Service, and anti-SSRF NetworkPolicy objects.
package controller

import (
	"context"
	"fmt"
	"maps"
	"strings"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/intstr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	v1alpha1 "github.com/scclabs/egress-proxy/api/v1alpha1"
	"github.com/scclabs/egress-proxy/internal/config"
	"github.com/scclabs/egress-proxy/internal/metrics"
)

const proxyContainerName = "proxy"

// EgressProxyReconciler reconciles an EgressProxy object.
type EgressProxyReconciler struct {
	client.Client
	APIReader client.Reader
	Scheme    *runtime.Scheme
	Config    config.RuntimeConfig
}

// +kubebuilder:rbac:groups=egress-proxy.scclabs.dev,resources=egressproxies,verbs=get;list;watch
// +kubebuilder:rbac:groups=egress-proxy.scclabs.dev,resources=egressproxies/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=apps,resources=deployments,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups="",resources=services,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=networking.k8s.io,resources=networkpolicies,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups="",resources=namespaces,verbs=get;list;watch
// +kubebuilder:rbac:groups="",resources=secrets,verbs=get
// +kubebuilder:rbac:groups="",resources=events,verbs=create;patch

// Reconcile brings the cluster state in line with the desired EgressProxy spec.
func (r *EgressProxyReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	log := logf.FromContext(ctx)

	ep := &v1alpha1.EgressProxy{}
	if err := r.Get(ctx, req.NamespacedName, ep); err != nil {
		if apierrors.IsNotFound(err) {
			metrics.EgressProxyReady.DeleteLabelValues(req.Namespace, req.Name, v1alpha1.ModeWorkload)
			metrics.EgressProxyReady.DeleteLabelValues(req.Namespace, req.Name, v1alpha1.ModeExternal)
			return ctrl.Result{}, nil
		}
		return ctrl.Result{}, fmt.Errorf("get EgressProxy: %w", err)
	}

	if !ep.DeletionTimestamp.IsZero() {
		return ctrl.Result{}, nil
	}

	switch {
	case ep.Spec.Workload != nil:
		return r.reconcileWorkload(ctx, ep)
	case ep.Spec.External != nil:
		return r.reconcileExternal(ctx, ep)
	default:
		log.Info("Skipped EgressProxy with neither workload nor external configured", "egressProxy", ep.Name)
		return ctrl.Result{}, nil
	}
}

func (r *EgressProxyReconciler) reconcileWorkload(ctx context.Context, ep *v1alpha1.EgressProxy) (ctrl.Result, error) {
	dep, err := r.ensureDeployment(ctx, ep)
	if err != nil {
		return ctrl.Result{}, err
	}
	if err := r.ensureService(ctx, ep); err != nil {
		return ctrl.Result{}, err
	}
	netpolReady, err := r.ensureNetworkPolicy(ctx, ep)
	if err != nil {
		return ctrl.Result{}, err
	}

	desiredReplicas := effectiveReplicas(ep.Spec.Workload.Replicas)
	depReady := desiredReplicas > 0 && dep.Status.ReadyReplicas > 0 &&
		dep.Status.ObservedGeneration >= dep.Generation
	endpoint := config.ManagedProxyServiceURL(ep.Namespace, ep.Name, ep.Spec.Workload.ProxyPort)

	next := ep.Status.DeepCopy()
	next.ObservedGeneration = ep.Generation
	next.Mode = v1alpha1.ModeWorkload
	next.Replicas = desiredReplicas
	next.ReadyReplicas = dep.Status.ReadyReplicas
	next.HTTPProxyURL = endpoint
	next.HTTPSProxyURL = endpoint
	next.Ready = depReady && netpolReady

	if depReady {
		meta.SetStatusCondition(&next.Conditions, metav1.Condition{
			Type:               v1alpha1.ConditionDeploymentReady,
			Status:             metav1.ConditionTrue,
			ObservedGeneration: ep.Generation,
			Reason:             "ReplicasReady",
			Message:            fmt.Sprintf("%d/%d proxy replicas ready", dep.Status.ReadyReplicas, desiredReplicas),
		})
	} else {
		meta.SetStatusCondition(&next.Conditions, metav1.Condition{
			Type:               v1alpha1.ConditionDeploymentReady,
			Status:             metav1.ConditionFalse,
			ObservedGeneration: ep.Generation,
			Reason:             "WaitingForReplicas",
			Message:            fmt.Sprintf("%d/%d proxy replicas ready", dep.Status.ReadyReplicas, desiredReplicas),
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
	meta.RemoveStatusCondition(&next.Conditions, v1alpha1.ConditionEndpointValid)

	setReadyCondition(next, ep.Generation, next.Ready, "WorkloadReady", "Proxy workload is ready", "ProxyNotReady", "Waiting for proxy Deployment to become ready")
	if err := r.patchStatus(ctx, ep, next); err != nil {
		return ctrl.Result{}, err
	}
	recordReadyMetric(ep.Namespace, ep.Name, v1alpha1.ModeWorkload, next.Ready)
	return ctrl.Result{}, nil
}

func (r *EgressProxyReconciler) reconcileExternal(ctx context.Context, ep *v1alpha1.EgressProxy) (ctrl.Result, error) {
	if err := r.cleanupOwnedWorkloadResources(ctx, ep); err != nil {
		return ctrl.Result{}, err
	}

	httpURL, httpsURL, resolveErr := ResolveExternalEndpoints(ctx, r.reader(), ep)

	next := ep.Status.DeepCopy()
	next.ObservedGeneration = ep.Generation
	next.Mode = v1alpha1.ModeExternal
	next.Replicas = 0
	next.ReadyReplicas = 0
	meta.RemoveStatusCondition(&next.Conditions, v1alpha1.ConditionDeploymentReady)
	meta.RemoveStatusCondition(&next.Conditions, v1alpha1.ConditionNetworkPolicyReady)

	if resolveErr != nil {
		next.Ready = false
		next.HTTPProxyURL = ""
		next.HTTPSProxyURL = ""
		meta.SetStatusCondition(&next.Conditions, metav1.Condition{
			Type:               v1alpha1.ConditionEndpointValid,
			Status:             metav1.ConditionFalse,
			ObservedGeneration: ep.Generation,
			Reason:             "InvalidEndpoint",
			Message:            resolveErr.Error(),
		})
		setReadyCondition(next, ep.Generation, false, "", "", "InvalidEndpoint", resolveErr.Error())
	} else {
		next.Ready = true
		next.HTTPProxyURL = config.SanitizeProxyURL(httpURL)
		next.HTTPSProxyURL = config.SanitizeProxyURL(httpsURL)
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
	recordReadyMetric(ep.Namespace, ep.Name, v1alpha1.ModeExternal, next.Ready)
	return ctrl.Result{}, nil
}

// ResolveExternalEndpoints loads and validates HTTP/HTTPS URLs from spec.external
// (reading authSecretRef directly when configured).
func ResolveExternalEndpoints(ctx context.Context, reader client.Reader, ep *v1alpha1.EgressProxy) (string, string, error) {
	ext := ep.Spec.External
	if ext == nil {
		return "", "", fmt.Errorf("external spec is nil")
	}
	httpURL := strings.TrimSpace(ext.HTTPProxy)
	httpsURL := strings.TrimSpace(ext.HTTPSProxy)

	if ext.AuthSecretRef != nil && strings.TrimSpace(ext.AuthSecretRef.Name) != "" {
		if reader == nil {
			return "", "", fmt.Errorf("cannot read authSecretRef %q without API reader", ext.AuthSecretRef.Name)
		}
		sec := &corev1.Secret{}
		key := client.ObjectKey{Namespace: ep.Namespace, Name: strings.TrimSpace(ext.AuthSecretRef.Name)}
		if err := reader.Get(ctx, key, sec); err != nil {
			return "", "", fmt.Errorf("get authSecretRef %q: %w", key.Name, err)
		}
		if v := strings.TrimSpace(string(sec.Data["HTTP_PROXY"])); v != "" {
			httpURL = v
		}
		if v := strings.TrimSpace(string(sec.Data["HTTPS_PROXY"])); v != "" {
			httpsURL = v
		}
	}

	if httpURL == "" {
		return "", "", fmt.Errorf("HTTP_PROXY endpoint is empty")
	}
	if err := config.ValidateProxyURL(httpURL); err != nil {
		return "", "", fmt.Errorf("invalid httpProxy: %w", err)
	}
	if httpsURL == "" {
		httpsURL = httpURL
	} else if err := config.ValidateProxyURL(httpsURL); err != nil {
		return "", "", fmt.Errorf("invalid httpsProxy: %w", err)
	}
	return httpURL, httpsURL, nil
}

func (r *EgressProxyReconciler) ensureDeployment(ctx context.Context, ep *v1alpha1.EgressProxy) (*appsv1.Deployment, error) {
	log := logf.FromContext(ctx)
	wanted := buildManagedDeployment(ep, r.Config)
	if err := controllerutil.SetControllerReference(ep, wanted, r.Scheme); err != nil {
		return nil, fmt.Errorf("set owner reference on Deployment: %w", err)
	}

	existing := &appsv1.Deployment{}
	key := client.ObjectKeyFromObject(wanted)
	if err := r.Get(ctx, key, existing); err != nil {
		if apierrors.IsNotFound(err) {
			if createErr := r.Create(ctx, wanted); createErr != nil {
				return nil, fmt.Errorf("create proxy Deployment %s: %w", wanted.Name, createErr)
			}
			log.Info("Created managed proxy Deployment", "deployment", wanted.Name)
			return wanted, nil
		}
		return nil, fmt.Errorf("get proxy Deployment %s: %w", wanted.Name, err)
	}
	if !metav1.IsControlledBy(existing, ep) {
		return nil, fmt.Errorf("deployment %s/%s is not owned by EgressProxy %s", existing.Namespace, existing.Name, ep.Name)
	}

	before := existing.DeepCopy()
	existing.Labels = wanted.Labels
	existing.Spec.Replicas = wanted.Spec.Replicas
	existing.Spec.Template = wanted.Spec.Template
	if equality.Semantic.DeepEqual(before.Spec, existing.Spec) && equality.Semantic.DeepEqual(before.Labels, existing.Labels) {
		return existing, nil
	}
	if err := r.Patch(ctx, existing, client.MergeFrom(before)); err != nil {
		return nil, fmt.Errorf("patch proxy Deployment %s: %w", wanted.Name, err)
	}
	log.Info("Updated managed proxy Deployment", "deployment", wanted.Name)
	return existing, nil
}

func (r *EgressProxyReconciler) ensureService(ctx context.Context, ep *v1alpha1.EgressProxy) error {
	log := logf.FromContext(ctx)
	wanted := buildManagedService(ep)
	if err := controllerutil.SetControllerReference(ep, wanted, r.Scheme); err != nil {
		return fmt.Errorf("set owner reference on Service: %w", err)
	}

	existing := &corev1.Service{}
	key := client.ObjectKeyFromObject(wanted)
	if err := r.Get(ctx, key, existing); err != nil {
		if apierrors.IsNotFound(err) {
			if createErr := r.Create(ctx, wanted); createErr != nil {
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

	before := existing.DeepCopy()
	existing.Labels = wanted.Labels
	existing.Spec.Selector = wanted.Spec.Selector
	existing.Spec.Ports = wanted.Spec.Ports
	existing.Spec.InternalTrafficPolicy = wanted.Spec.InternalTrafficPolicy
	if equality.Semantic.DeepEqual(before.Spec, existing.Spec) && equality.Semantic.DeepEqual(before.Labels, existing.Labels) {
		return nil
	}
	if err := r.Patch(ctx, existing, client.MergeFrom(before)); err != nil {
		return fmt.Errorf("patch proxy Service %s: %w", wanted.Name, err)
	}
	log.Info("Updated managed proxy Service", "service", wanted.Name)
	return nil
}

func (r *EgressProxyReconciler) ensureNetworkPolicy(ctx context.Context, ep *v1alpha1.EgressProxy) (bool, error) {
	key := client.ObjectKey{Namespace: ep.Namespace, Name: config.ManagedNetPolName(ep.Name)}
	if !r.Config.EnableTenantProxyNetworkPolicy {
		if err := r.deleteOwnedNetworkPolicy(ctx, ep, key); err != nil {
			return false, err
		}
		return true, nil
	}

	log := logf.FromContext(ctx)
	wanted := buildManagedNetworkPolicy(ep, r.Config)
	if err := controllerutil.SetControllerReference(ep, wanted, r.Scheme); err != nil {
		return false, fmt.Errorf("set owner reference on NetworkPolicy: %w", err)
	}

	existing := &networkingv1.NetworkPolicy{}
	if err := r.Get(ctx, key, existing); err != nil {
		if apierrors.IsNotFound(err) {
			if createErr := r.Create(ctx, wanted); createErr != nil {
				return false, fmt.Errorf("create proxy NetworkPolicy %s: %w", wanted.Name, createErr)
			}
			log.Info("Created managed proxy NetworkPolicy", "networkPolicy", wanted.Name)
			return true, nil
		}
		return false, fmt.Errorf("get proxy NetworkPolicy %s: %w", wanted.Name, err)
	}
	if !metav1.IsControlledBy(existing, ep) {
		return false, fmt.Errorf("networkPolicy %s/%s is not owned by EgressProxy %s", existing.Namespace, existing.Name, ep.Name)
	}

	before := existing.DeepCopy()
	existing.Labels = wanted.Labels
	existing.Spec = wanted.Spec
	if equality.Semantic.DeepEqual(before.Spec, existing.Spec) && equality.Semantic.DeepEqual(before.Labels, existing.Labels) {
		return true, nil
	}
	if err := r.Patch(ctx, existing, client.MergeFrom(before)); err != nil {
		return false, fmt.Errorf("patch proxy NetworkPolicy %s: %w", wanted.Name, err)
	}
	log.Info("Updated managed proxy NetworkPolicy", "networkPolicy", wanted.Name)
	return true, nil
}

func (r *EgressProxyReconciler) cleanupOwnedWorkloadResources(ctx context.Context, ep *v1alpha1.EgressProxy) error {
	name := config.ManagedResourceName(ep.Name)
	dep := &appsv1.Deployment{}
	if err := r.Get(ctx, client.ObjectKey{Namespace: ep.Namespace, Name: name}, dep); err == nil {
		if metav1.IsControlledBy(dep, ep) {
			if delErr := r.Delete(ctx, dep); delErr != nil && !apierrors.IsNotFound(delErr) {
				return fmt.Errorf("delete stale proxy Deployment %s: %w", name, delErr)
			}
		}
	} else if !apierrors.IsNotFound(err) {
		return fmt.Errorf("get stale proxy Deployment %s: %w", name, err)
	}

	svc := &corev1.Service{}
	if err := r.Get(ctx, client.ObjectKey{Namespace: ep.Namespace, Name: name}, svc); err == nil {
		if metav1.IsControlledBy(svc, ep) {
			if delErr := r.Delete(ctx, svc); delErr != nil && !apierrors.IsNotFound(delErr) {
				return fmt.Errorf("delete stale proxy Service %s: %w", name, delErr)
			}
		}
	} else if !apierrors.IsNotFound(err) {
		return fmt.Errorf("get stale proxy Service %s: %w", name, err)
	}

	return r.deleteOwnedNetworkPolicy(ctx, ep, client.ObjectKey{
		Namespace: ep.Namespace,
		Name:      config.ManagedNetPolName(ep.Name),
	})
}

func (r *EgressProxyReconciler) deleteOwnedNetworkPolicy(
	ctx context.Context, ep *v1alpha1.EgressProxy, key client.ObjectKey,
) error {
	existing := &networkingv1.NetworkPolicy{}
	if err := r.Get(ctx, key, existing); err != nil {
		if apierrors.IsNotFound(err) {
			return nil
		}
		return fmt.Errorf("get proxy NetworkPolicy %s: %w", key.Name, err)
	}
	if !metav1.IsControlledBy(existing, ep) {
		return nil
	}
	if err := r.Delete(ctx, existing); err != nil && !apierrors.IsNotFound(err) {
		return fmt.Errorf("delete proxy NetworkPolicy %s: %w", key.Name, err)
	}
	return nil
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

func (r *EgressProxyReconciler) reader() client.Reader {
	if r.APIReader != nil {
		return r.APIReader
	}
	return r.Client
}

// SetupWithManager registers the EgressProxy controller with the Manager.
func (r *EgressProxyReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		For(&v1alpha1.EgressProxy{}).
		Owns(&appsv1.Deployment{}).
		Owns(&corev1.Service{}).
		Owns(&networkingv1.NetworkPolicy{}).
		Named("egressproxy").
		Complete(r)
}

func managedSelectorLabels(crName string) map[string]string {
	return map[string]string{
		config.LabelManagedBy: config.ValueManagedBy,
		config.LabelProxyName: crName,
	}
}

func effectiveReplicas(ptr *int32) int32 {
	if ptr == nil {
		return 1
	}
	return *ptr
}

func effectiveUID(ptr *int64) int64 {
	if ptr == nil || *ptr <= 0 {
		return config.DefaultRunAsUID
	}
	return *ptr
}

func effectiveGID(ptr *int64) int64 {
	if ptr == nil || *ptr <= 0 {
		return config.DefaultRunAsGID
	}
	return *ptr
}

func effectiveResources(req *corev1.ResourceRequirements) corev1.ResourceRequirements {
	if req != nil && (len(req.Requests) > 0 || len(req.Limits) > 0) {
		return *req.DeepCopy()
	}
	return corev1.ResourceRequirements{
		Requests: corev1.ResourceList{
			corev1.ResourceCPU:    resource.MustParse("100m"),
			corev1.ResourceMemory: resource.MustParse("128Mi"),
		},
		Limits: corev1.ResourceList{
			corev1.ResourceCPU:    resource.MustParse("1"),
			corev1.ResourceMemory: resource.MustParse("1Gi"),
		},
	}
}

func buildManagedDeployment(ep *v1alpha1.EgressProxy, cfg config.RuntimeConfig) *appsv1.Deployment {
	w := ep.Spec.Workload
	replicas := effectiveReplicas(w.Replicas)
	uid := effectiveUID(w.RunAsUser)
	gid := effectiveGID(w.RunAsGroup)

	selector := managedSelectorLabels(ep.Name)
	podLabels := maps.Clone(selector)
	// Hard anti-loop guard: managed proxy pods must never be injected with proxy env vars.
	podLabels[config.LabelInject] = config.InjectFalse

	ports := make([]corev1.ContainerPort, 0, 1+len(w.ExtraPorts))
	ports = append(ports, corev1.ContainerPort{
		Name:          config.PrimaryPortName,
		ContainerPort: w.ProxyPort,
		Protocol:      corev1.ProtocolTCP,
	})
	for _, p := range w.ExtraPorts {
		ports = append(ports, corev1.ContainerPort{
			Name:          p.Name,
			ContainerPort: p.Port,
			Protocol:      corev1.ProtocolTCP,
		})
	}

	volumes := make([]corev1.Volume, 0, len(w.Volumes))
	mounts := make([]corev1.VolumeMount, 0, len(w.Volumes))
	for _, v := range w.Volumes {
		mounts = append(mounts, corev1.VolumeMount{
			Name:      v.Name,
			MountPath: v.MountPath,
			ReadOnly:  v.ReadOnly,
		})
		vol := corev1.Volume{Name: v.Name}
		switch {
		case v.SecretName != "":
			vol.VolumeSource = corev1.VolumeSource{
				Secret: &corev1.SecretVolumeSource{SecretName: v.SecretName},
			}
		case v.ConfigMapName != "":
			vol.VolumeSource = corev1.VolumeSource{
				ConfigMap: &corev1.ConfigMapVolumeSource{
					LocalObjectReference: corev1.LocalObjectReference{Name: v.ConfigMapName},
				},
			}
		default:
			empty := &corev1.EmptyDirVolumeSource{}
			if v.EmptyDir != nil {
				empty = v.EmptyDir.DeepCopy()
			}
			vol.VolumeSource = corev1.VolumeSource{EmptyDir: empty}
		}
		volumes = append(volumes, vol)
	}

	var affinity *corev1.Affinity
	if replicas > 1 {
		affinity = &corev1.Affinity{
			PodAntiAffinity: &corev1.PodAntiAffinity{
				PreferredDuringSchedulingIgnoredDuringExecution: []corev1.WeightedPodAffinityTerm{
					{
						Weight: 100,
						PodAffinityTerm: corev1.PodAffinityTerm{
							LabelSelector: &metav1.LabelSelector{MatchLabels: selector},
							TopologyKey:   corev1.LabelHostname,
						},
					},
				},
			},
		}
	}

	var nodeSelector map[string]string
	if len(cfg.TenantProxyNodeSelector) > 0 {
		nodeSelector = maps.Clone(cfg.TenantProxyNodeSelector)
	}

	probeHandler := corev1.ProbeHandler{
		TCPSocket: &corev1.TCPSocketAction{Port: intstr.FromInt32(w.ProxyPort)},
	}

	return &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{
			Name:      config.ManagedResourceName(ep.Name),
			Namespace: ep.Namespace,
			Labels:    selector,
		},
		Spec: appsv1.DeploymentSpec{
			Replicas: &replicas,
			Selector: &metav1.LabelSelector{MatchLabels: selector},
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Labels: podLabels},
				Spec: corev1.PodSpec{
					AutomountServiceAccountToken: new(false),
					HostNetwork:                  false,
					HostPID:                      false,
					HostIPC:                      false,
					NodeSelector:                 nodeSelector,
					Affinity:                     affinity,
					ImagePullSecrets:             append([]corev1.LocalObjectReference(nil), w.ImagePullSecrets...),
					SecurityContext: &corev1.PodSecurityContext{
						RunAsNonRoot: new(true),
						RunAsUser:    &uid,
						RunAsGroup:   &gid,
						FSGroup:      &gid,
						SeccompProfile: &corev1.SeccompProfile{
							Type: corev1.SeccompProfileTypeRuntimeDefault,
						},
					},
					Containers: []corev1.Container{
						{
							Name:         proxyContainerName,
							Image:        w.Image,
							Command:      append([]string(nil), w.Command...),
							Args:         append([]string(nil), w.Args...),
							Env:          append([]corev1.EnvVar(nil), w.Env...),
							Ports:        ports,
							Resources:    effectiveResources(w.Resources),
							VolumeMounts: mounts,
							SecurityContext: &corev1.SecurityContext{
								AllowPrivilegeEscalation: new(false),
								Capabilities: &corev1.Capabilities{
									Drop: []corev1.Capability{"ALL"},
								},
							},
							ReadinessProbe: &corev1.Probe{
								ProbeHandler:        probeHandler,
								InitialDelaySeconds: 2,
								PeriodSeconds:       5,
								TimeoutSeconds:      2,
							},
							LivenessProbe: &corev1.Probe{
								ProbeHandler:        probeHandler,
								InitialDelaySeconds: 10,
								PeriodSeconds:       15,
								TimeoutSeconds:      2,
							},
						},
					},
					Volumes: volumes,
				},
			},
		},
	}
}

func buildManagedService(ep *v1alpha1.EgressProxy) *corev1.Service {
	w := ep.Spec.Workload
	selector := managedSelectorLabels(ep.Name)
	ports := make([]corev1.ServicePort, 0, 1+len(w.ExtraPorts))
	ports = append(ports, corev1.ServicePort{
		Name:       config.PrimaryPortName,
		Protocol:   corev1.ProtocolTCP,
		Port:       w.ProxyPort,
		TargetPort: intstr.FromInt32(w.ProxyPort),
	})
	for _, p := range w.ExtraPorts {
		ports = append(ports, corev1.ServicePort{
			Name:       p.Name,
			Protocol:   corev1.ProtocolTCP,
			Port:       p.Port,
			TargetPort: intstr.FromInt32(p.Port),
		})
	}
	trafficPolicy := corev1.ServiceInternalTrafficPolicyCluster
	return &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{
			Name:      config.ManagedResourceName(ep.Name),
			Namespace: ep.Namespace,
			Labels:    selector,
		},
		Spec: corev1.ServiceSpec{
			Type:                  corev1.ServiceTypeClusterIP,
			InternalTrafficPolicy: &trafficPolicy,
			Selector:              selector,
			Ports:                 ports,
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

func recordReadyMetric(namespace, name, mode string, ready bool) {
	val := 0.0
	if ready {
		val = 1.0
	}
	metrics.EgressProxyReady.WithLabelValues(namespace, name, mode).Set(val)
}
