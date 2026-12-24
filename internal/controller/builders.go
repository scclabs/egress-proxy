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
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"maps"
	"slices"
	"strings"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	policyv1 "k8s.io/api/policy/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"

	v1alpha1 "github.com/scclabs/egress-proxy/api/v1alpha1"
	"github.com/scclabs/egress-proxy/internal/engine"
)

const (
	proxyContainerName        = "proxy"
	dnsServicePort      int32 = 53
	coreDNSServicePort  int32 = 5353
	namespaceNameLabel        = "kubernetes.io/metadata.name"
	kubeSystemNamespace       = "kube-system"
	defaultStartupSecs  int32 = 60
	startupProbePeriod  int32 = 2
	termGracePeriodSecs int64 = 15
)

var (
	defaultEmptyDirLimit         = resource.MustParse(engine.DefaultEmptyDirSizeLimit)
	maxEmptyDirLimit             = resource.MustParse(engine.MaxEmptyDirSizeLimit)
	defaultEphemeralStorageLimit = resource.MustParse(engine.DefaultEphemeralStorageLimit)
	defaultCPURequest            = resource.MustParse("100m")
	defaultMemRequest            = resource.MustParse("128Mi")
	defaultCPULimit              = resource.MustParse("1")
	defaultMemLimit              = resource.MustParse("1Gi")
	fallbackMaxCPU               = resource.MustParse(engine.DefaultTenantProxyMaxCPU)
	fallbackMaxMem               = resource.MustParse(engine.DefaultTenantProxyMaxMemory)
	fallbackMaxEph               = resource.MustParse(engine.DefaultTenantProxyMaxEphemeralStorage)
)

func managedSelectorLabels(crName string) map[string]string {
	return map[string]string{
		v1alpha1.LabelManagedBy: v1alpha1.ValueManagedBy,
		v1alpha1.LabelProxyName: crName,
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
		return v1alpha1.DefaultRunAsUID
	}
	return *ptr
}

func effectiveGID(ptr *int64) int64 {
	if ptr == nil || *ptr <= 0 {
		return v1alpha1.DefaultRunAsGID
	}
	return *ptr
}

func effectiveReadOnlyRootFS(ptr *bool) bool {
	if ptr == nil {
		return true
	}
	return *ptr
}

func effectiveStartupFailures(timeoutSecs *int32) int32 {
	secs := defaultStartupSecs
	if timeoutSecs != nil && *timeoutSecs > 0 {
		secs = *timeoutSecs
	}
	failures := (secs + startupProbePeriod - 1) / startupProbePeriod
	if failures < 1 {
		return 1
	}
	return failures
}

func minQuantity(a, b resource.Quantity) resource.Quantity {
	if a.Cmp(b) <= 0 {
		return a.DeepCopy()
	}
	return b.DeepCopy()
}

func maxQuantity(a, b resource.Quantity) resource.Quantity {
	if a.Cmp(b) >= 0 {
		return a.DeepCopy()
	}
	return b.DeepCopy()
}

func effectiveResourceCeilings(cfg *engine.CompiledConfig) (cpu, mem, eph resource.Quantity) {
	cpu = fallbackMaxCPU
	mem = fallbackMaxMem
	eph = fallbackMaxEph
	if cfg != nil {
		if cfg.TenantProxyMaxCPU.Sign() > 0 {
			cpu = cfg.TenantProxyMaxCPU
		}
		if cfg.TenantProxyMaxMemory.Sign() > 0 {
			mem = cfg.TenantProxyMaxMemory
		}
		if cfg.TenantProxyMaxEphemeralStorage.Sign() > 0 {
			eph = cfg.TenantProxyMaxEphemeralStorage
		}
	}
	return cpu, mem, eph
}

func buildResources(spec *v1alpha1.ProxyResources, cfg *engine.CompiledConfig) corev1.ResourceRequirements {
	maxCPU, maxMem, maxEph := effectiveResourceCeilings(cfg)

	defCPULim := minQuantity(defaultCPULimit, maxCPU)
	defMemLim := minQuantity(defaultMemLimit, maxMem)
	defEphLim := minQuantity(defaultEphemeralStorageLimit, maxEph)
	defCPUReq := minQuantity(defaultCPURequest, defCPULim)
	defMemReq := minQuantity(defaultMemRequest, defMemLim)

	reqs := corev1.ResourceList{}
	lims := corev1.ResourceList{}

	if spec != nil && spec.Requests != nil {
		if spec.Requests.CPU != nil {
			reqs[corev1.ResourceCPU] = spec.Requests.CPU.DeepCopy()
		}
		if spec.Requests.Memory != nil {
			reqs[corev1.ResourceMemory] = spec.Requests.Memory.DeepCopy()
		}
		if spec.Requests.EphemeralStorage != nil {
			reqs[corev1.ResourceEphemeralStorage] = spec.Requests.EphemeralStorage.DeepCopy()
		}
	}
	if spec != nil && spec.Limits != nil {
		if spec.Limits.CPU != nil {
			lims[corev1.ResourceCPU] = spec.Limits.CPU.DeepCopy()
		}
		if spec.Limits.Memory != nil {
			lims[corev1.ResourceMemory] = spec.Limits.Memory.DeepCopy()
		}
		if spec.Limits.EphemeralStorage != nil {
			lims[corev1.ResourceEphemeralStorage] = spec.Limits.EphemeralStorage.DeepCopy()
		}
	}

	// Always enforce CPU, memory, and ephemeral-storage limits bounded by cluster ceilings,
	// and keep requests <= limits so managed Deployments never fail admission or run unbounded.
	if _, ok := lims[corev1.ResourceCPU]; !ok {
		lim := defCPULim
		if req, hasReq := reqs[corev1.ResourceCPU]; hasReq {
			lim = minQuantity(maxQuantity(defCPULim, req), maxCPU)
		}
		lims[corev1.ResourceCPU] = lim
	}
	if _, ok := lims[corev1.ResourceMemory]; !ok {
		lim := defMemLim
		if req, hasReq := reqs[corev1.ResourceMemory]; hasReq {
			lim = minQuantity(maxQuantity(defMemLim, req), maxMem)
		}
		lims[corev1.ResourceMemory] = lim
	}
	if _, ok := lims[corev1.ResourceEphemeralStorage]; !ok {
		lim := defEphLim
		if req, hasReq := reqs[corev1.ResourceEphemeralStorage]; hasReq {
			lim = minQuantity(maxQuantity(defEphLim, req), maxEph)
		}
		lims[corev1.ResourceEphemeralStorage] = lim
	}
	if _, ok := reqs[corev1.ResourceCPU]; !ok {
		reqs[corev1.ResourceCPU] = minQuantity(defCPUReq, lims[corev1.ResourceCPU])
	}
	if _, ok := reqs[corev1.ResourceMemory]; !ok {
		reqs[corev1.ResourceMemory] = minQuantity(defMemReq, lims[corev1.ResourceMemory])
	}

	return corev1.ResourceRequirements{
		Requests: reqs,
		Limits:   lims,
	}
}

func buildContainerEnv(in []v1alpha1.ProxyEnvVar) []corev1.EnvVar {
	if len(in) == 0 {
		return nil
	}
	out := make([]corev1.EnvVar, 0, len(in))
	for _, e := range in {
		ev := corev1.EnvVar{
			Name:  e.Name,
			Value: e.Value,
		}
		if e.ValueFrom != nil {
			src := &corev1.EnvVarSource{}
			if e.ValueFrom.SecretKeyRef != nil {
				src.SecretKeyRef = &corev1.SecretKeySelector{
					LocalObjectReference: corev1.LocalObjectReference{Name: e.ValueFrom.SecretKeyRef.Name},
					Key:                  e.ValueFrom.SecretKeyRef.Key,
					Optional:             e.ValueFrom.SecretKeyRef.Optional,
				}
			} else if e.ValueFrom.ConfigMapKeyRef != nil {
				src.ConfigMapKeyRef = &corev1.ConfigMapKeySelector{
					LocalObjectReference: corev1.LocalObjectReference{Name: e.ValueFrom.ConfigMapKeyRef.Name},
					Key:                  e.ValueFrom.ConfigMapKeyRef.Key,
					Optional:             e.ValueFrom.ConfigMapKeyRef.Optional,
				}
			}
			ev.ValueFrom = src
		}
		out = append(out, ev)
	}
	return out
}

func buildManagedDeployment(ep *v1alpha1.EgressProxy, cfg *engine.CompiledConfig) *appsv1.Deployment {
	w := ep.Spec.Workload
	replicas := effectiveReplicas(w.Replicas)
	uid := effectiveUID(w.RunAsUser)
	gid := effectiveGID(w.RunAsGroup)
	readOnlyRoot := effectiveReadOnlyRootFS(w.ReadOnlyRootFilesystem)

	selector := managedSelectorLabels(ep.Name)
	podLabels := maps.Clone(selector)
	// Hard anti-loop guard: managed proxy pods must never be injected with proxy env vars.
	podLabels[v1alpha1.LabelInject] = v1alpha1.InjectFalse

	var podAnnotations map[string]string
	if restartedAt := strings.TrimSpace(ep.Annotations[v1alpha1.AnnotationRestartedAt]); restartedAt != "" {
		podAnnotations = map[string]string{
			v1alpha1.AnnotationRestartedAt: restartedAt,
		}
	}

	ports := make([]corev1.ContainerPort, 0, 1+len(w.ExtraPorts))
	ports = append(ports, corev1.ContainerPort{
		Name:          v1alpha1.PrimaryPortName,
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
		readOnly := v.ReadOnly || v.SecretName != "" || v.ConfigMapName != ""
		mounts = append(mounts, corev1.VolumeMount{
			Name:      v.Name,
			MountPath: v.MountPath,
			ReadOnly:  readOnly,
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
			sizeLimit := defaultEmptyDirLimit.DeepCopy()
			var medium corev1.StorageMedium
			if v.EmptyDir != nil {
				if v.EmptyDir.Medium == string(corev1.StorageMediumMemory) {
					medium = corev1.StorageMediumMemory
				}
				if v.EmptyDir.SizeLimit != nil && v.EmptyDir.SizeLimit.Sign() > 0 {
					sizeLimit = minQuantity(*v.EmptyDir.SizeLimit, maxEmptyDirLimit)
				}
			}
			vol.VolumeSource = corev1.VolumeSource{
				EmptyDir: &corev1.EmptyDirVolumeSource{
					Medium:    medium,
					SizeLimit: &sizeLimit,
				},
			}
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
	var tolerations []corev1.Toleration
	if cfg != nil {
		if len(cfg.TenantProxyNodeSelector) > 0 {
			nodeSelector = maps.Clone(cfg.TenantProxyNodeSelector)
		}
		if len(cfg.TenantProxyTolerations) > 0 {
			tolerations = slices.Clone(cfg.TenantProxyTolerations)
		}
	}

	probeHandler := corev1.ProbeHandler{
		TCPSocket: &corev1.TCPSocketAction{Port: intstr.FromInt32(w.ProxyPort)},
	}

	dep := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{
			Name:      v1alpha1.ManagedResourceName(ep.Name),
			Namespace: ep.Namespace,
			Labels:    selector,
		},
		Spec: appsv1.DeploymentSpec{
			Replicas: &replicas,
			Selector: &metav1.LabelSelector{MatchLabels: selector},
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{
					Labels:      podLabels,
					Annotations: podAnnotations,
				},
				Spec: corev1.PodSpec{
					AutomountServiceAccountToken:  new(false),
					EnableServiceLinks:            new(false),
					HostNetwork:                   false,
					HostPID:                       false,
					HostIPC:                       false,
					TerminationGracePeriodSeconds: new(termGracePeriodSecs),
					NodeSelector:                  nodeSelector,
					Tolerations:                   tolerations,
					Affinity:                      affinity,
					ImagePullSecrets:              slices.Clone(w.ImagePullSecrets),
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
							Command:      slices.Clone(w.Command),
							Args:         slices.Clone(w.Args),
							Env:          buildContainerEnv(w.Env),
							Ports:        ports,
							Resources:    buildResources(w.Resources, cfg),
							VolumeMounts: mounts,
							SecurityContext: &corev1.SecurityContext{
								AllowPrivilegeEscalation: new(false),
								ReadOnlyRootFilesystem:   &readOnlyRoot,
								Capabilities: &corev1.Capabilities{
									Drop: []corev1.Capability{"ALL"},
								},
							},
							StartupProbe: &corev1.Probe{
								ProbeHandler:     probeHandler,
								PeriodSeconds:    startupProbePeriod,
								TimeoutSeconds:   2,
								FailureThreshold: effectiveStartupFailures(w.StartupTimeoutSeconds),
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
	dep.Annotations = map[string]string{
		v1alpha1.AnnotationSpecHash: hashSpec(dep.Labels, dep.Spec),
	}
	return dep
}

func buildManagedService(ep *v1alpha1.EgressProxy) *corev1.Service {
	w := ep.Spec.Workload
	selector := managedSelectorLabels(ep.Name)
	ports := make([]corev1.ServicePort, 0, 1+len(w.ExtraPorts))
	ports = append(ports, corev1.ServicePort{
		Name:       v1alpha1.PrimaryPortName,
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
	svc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{
			Name:      v1alpha1.ManagedResourceName(ep.Name),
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
	svc.Annotations = map[string]string{
		v1alpha1.AnnotationSpecHash: hashSpec(svc.Labels, svc.Spec),
	}
	return svc
}

func buildManagedNetworkPolicy(ep *v1alpha1.EgressProxy, cfg *engine.CompiledConfig) *networkingv1.NetworkPolicy {
	w := ep.Spec.Workload
	ingressPorts := make([]networkingv1.NetworkPolicyPort, 0, 1+len(w.ExtraPorts))
	ingressPorts = append(ingressPorts, networkingv1.NetworkPolicyPort{
		Protocol: new(corev1.ProtocolTCP),
		Port:     new(intstr.FromInt32(w.ProxyPort)),
	})
	for _, p := range w.ExtraPorts {
		ingressPorts = append(ingressPorts, networkingv1.NetworkPolicyPort{
			Protocol: new(corev1.ProtocolTCP),
			Port:     new(intstr.FromInt32(p.Port)),
		})
	}

	var blockedV4, blockedV6 []string
	enableIPv6 := false
	if cfg != nil {
		blockedV4 = slices.Clone(cfg.BlockedCIDRsV4)
		blockedV6 = slices.Clone(cfg.BlockedCIDRsV6)
		enableIPv6 = cfg.EnableIPv6NetworkPolicy
	}

	egressRules := []networkingv1.NetworkPolicyEgressRule{
		{
			To: []networkingv1.NetworkPolicyPeer{
				{
					NamespaceSelector: &metav1.LabelSelector{
						MatchLabels: map[string]string{namespaceNameLabel: kubeSystemNamespace},
					},
					PodSelector: &metav1.LabelSelector{
						MatchExpressions: []metav1.LabelSelectorRequirement{
							{
								Key:      "k8s-app",
								Operator: metav1.LabelSelectorOpIn,
								Values:   []string{"kube-dns", "coredns"},
							},
						},
					},
				},
			},
			Ports: []networkingv1.NetworkPolicyPort{
				{Protocol: new(corev1.ProtocolUDP), Port: new(intstr.FromInt32(dnsServicePort))},
				{Protocol: new(corev1.ProtocolTCP), Port: new(intstr.FromInt32(dnsServicePort))},
				{Protocol: new(corev1.ProtocolUDP), Port: new(intstr.FromInt32(coreDNSServicePort))},
				{Protocol: new(corev1.ProtocolTCP), Port: new(intstr.FromInt32(coreDNSServicePort))},
			},
		},
		{
			To: []networkingv1.NetworkPolicyPeer{
				{IPBlock: &networkingv1.IPBlock{CIDR: "0.0.0.0/0", Except: blockedV4}},
			},
		},
	}

	if enableIPv6 {
		egressRules = append(egressRules, networkingv1.NetworkPolicyEgressRule{
			To: []networkingv1.NetworkPolicyPeer{
				{IPBlock: &networkingv1.IPBlock{CIDR: "::/0", Except: blockedV6}},
			},
		})
	}

	selector := managedSelectorLabels(ep.Name)
	np := &networkingv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{
			Name:      v1alpha1.ManagedNetPolName(ep.Name),
			Namespace: ep.Namespace,
			Labels:    selector,
		},
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{MatchLabels: selector},
			PolicyTypes: []networkingv1.PolicyType{
				networkingv1.PolicyTypeIngress,
				networkingv1.PolicyTypeEgress,
			},
			Ingress: []networkingv1.NetworkPolicyIngressRule{
				{
					From: []networkingv1.NetworkPolicyPeer{
						{PodSelector: &metav1.LabelSelector{}},
					},
					Ports: ingressPorts,
				},
			},
			Egress: egressRules,
		},
	}
	np.Annotations = map[string]string{
		v1alpha1.AnnotationSpecHash: hashSpec(np.Labels, np.Spec),
	}
	return np
}

func buildManagedPDB(ep *v1alpha1.EgressProxy) *policyv1.PodDisruptionBudget {
	selector := managedSelectorLabels(ep.Name)
	minAvailable := intstr.FromInt32(1)
	pdb := &policyv1.PodDisruptionBudget{
		ObjectMeta: metav1.ObjectMeta{
			Name:      v1alpha1.ManagedResourceName(ep.Name),
			Namespace: ep.Namespace,
			Labels:    selector,
		},
		Spec: policyv1.PodDisruptionBudgetSpec{
			MinAvailable: &minAvailable,
			Selector:     &metav1.LabelSelector{MatchLabels: selector},
		},
	}
	pdb.Annotations = map[string]string{
		v1alpha1.AnnotationSpecHash: hashSpec(pdb.Labels, pdb.Spec),
	}
	return pdb
}

func hashSpec(labels map[string]string, spec any) string {
	payload := struct {
		Labels map[string]string `json:"labels,omitempty"`
		Spec   any               `json:"spec"`
	}{
		Labels: labels,
		Spec:   spec,
	}
	raw, _ := json.Marshal(payload)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:16])
}
