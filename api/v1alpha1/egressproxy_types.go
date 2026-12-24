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

package v1alpha1

import (
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

const (
	// ModeWorkload indicates the controller manages a Deployment, Service, and NetworkPolicy.
	ModeWorkload = "Workload"
	// ModeExternal indicates the EgressProxy references an external or self-managed proxy endpoint.
	ModeExternal = "External"

	// ConditionReady summarizes whether the EgressProxy endpoint is ready for traffic.
	ConditionReady = "Ready"
	// ConditionDeploymentReady tracks the readiness of the managed proxy Deployment.
	ConditionDeploymentReady = "DeploymentReady"
	// ConditionNetworkPolicyReady tracks reconciliation of the managed anti-SSRF NetworkPolicy.
	ConditionNetworkPolicyReady = "NetworkPolicyReady"
	// ConditionEndpointValid tracks validation of external proxy URLs and credentials.
	ConditionEndpointValid = "EndpointValid"
)

// ProxyPort exposes an additional non-privileged TCP port on the managed proxy Service.
type ProxyPort struct {
	// name is the unique DNS_LABEL name of the port (e.g. "socks5").
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=15
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`
	Name string `json:"name"`

	// port is the unprivileged TCP port number (1024-65535).
	// +kubebuilder:validation:Minimum=1024
	// +kubebuilder:validation:Maximum=65535
	Port int32 `json:"port"`
}

// ProxyVolume mounts a Secret, ConfigMap, or EmptyDir into the managed proxy container.
// hostPath and PersistentVolumeClaim mounts are intentionally forbidden.
// +kubebuilder:validation:XValidation:rule="(has(self.secretName) && size(self.secretName) > 0 ? 1 : 0) + (has(self.configMapName) && size(self.configMapName) > 0 ? 1 : 0) + (has(self.emptyDir) ? 1 : 0) == 1",message="each volume must specify exactly one of secretName, configMapName, or emptyDir"
type ProxyVolume struct {
	// name is the unique volume name.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=63
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`
	Name string `json:"name"`

	// mountPath is the clean absolute path inside the proxy container.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=512
	// +kubebuilder:validation:XValidation:rule="self.startsWith('/') && self != '/' && !self.endsWith('/') && !self.contains('//') && !self.split('/').exists(seg, seg == '.' || seg == '..')",message="mountPath must be a clean non-root absolute path"
	MountPath string `json:"mountPath"`

	// readOnly mounts the volume read-only when true.
	// +optional
	ReadOnly bool `json:"readOnly,omitempty"`

	// secretName mounts an existing Secret in the same namespace.
	// +optional
	// +kubebuilder:validation:MaxLength=253
	SecretName string `json:"secretName,omitempty"`

	// configMapName mounts an existing ConfigMap in the same namespace.
	// +optional
	// +kubebuilder:validation:MaxLength=253
	ConfigMapName string `json:"configMapName,omitempty"`

	// emptyDir mounts a Pod-scoped ephemeral EmptyDir volume (e.g. /tmp).
	// +optional
	EmptyDir *corev1.EmptyDirVolumeSource `json:"emptyDir,omitempty"`
}

// ProxyWorkloadSpec describes a tenant-supplied unprivileged proxy container
// managed by the egress-proxy controller (Deployment + Service + NetworkPolicy).
// +kubebuilder:validation:XValidation:rule="!has(self.extraPorts) || self.extraPorts.all(p, p.port != self.proxyPort && p.name != 'http-proxy')",message="extraPorts must not collide with proxyPort or reserved name 'http-proxy'"
// +kubebuilder:validation:XValidation:rule="!has(self.volumes) || self.volumes.all(v, self.volumes.filter(w, w.mountPath == v.mountPath).size() == 1)",message="volumes[].mountPath must be unique"
type ProxyWorkloadSpec struct {
	// image is the tenant-supplied proxy container image reference.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=512
	Image string `json:"image"`

	// imagePullSecrets references pull secrets in the same namespace.
	// +optional
	// +listType=map
	// +listMapKey=name
	// +kubebuilder:validation:MaxItems=16
	ImagePullSecrets []corev1.LocalObjectReference `json:"imagePullSecrets,omitempty"`

	// command overrides the container ENTRYPOINT.
	// +optional
	// +kubebuilder:validation:MaxItems=64
	Command []string `json:"command,omitempty"`

	// args overrides the container CMD.
	// +optional
	// +kubebuilder:validation:MaxItems=128
	Args []string `json:"args,omitempty"`

	// proxyPort is the unprivileged HTTP/HTTPS CONNECT proxy port (1024-65535).
	// +kubebuilder:validation:Minimum=1024
	// +kubebuilder:validation:Maximum=65535
	ProxyPort int32 `json:"proxyPort"`

	// extraPorts exposes optional extra TCP ports (such as a separate SOCKS5 port).
	// +optional
	// +listType=map
	// +listMapKey=name
	// +kubebuilder:validation:MaxItems=8
	ExtraPorts []ProxyPort `json:"extraPorts,omitempty"`

	// replicas is the desired replica count of the managed proxy Deployment (0-10).
	// Defaults to 1 when omitted.
	// +optional
	// +kubebuilder:validation:Minimum=0
	// +kubebuilder:validation:Maximum=10
	Replicas *int32 `json:"replicas,omitempty"`

	// resources configures CPU and memory requests/limits for the proxy container.
	// +optional
	Resources *corev1.ResourceRequirements `json:"resources,omitempty"`

	// volumes mounts Secret, ConfigMap, or EmptyDir volumes into the proxy container.
	// +optional
	// +listType=map
	// +listMapKey=name
	// +kubebuilder:validation:MaxItems=16
	Volumes []ProxyVolume `json:"volumes,omitempty"`

	// env passes additional environment variables to the proxy container.
	// Dynamic loader override variables (LD_PRELOAD, LD_AUDIT, etc.) are forbidden.
	// +optional
	// +listType=map
	// +listMapKey=name
	// +kubebuilder:validation:MaxItems=64
	// +kubebuilder:validation:XValidation:rule="self.all(e, !(e.name in ['LD_PRELOAD', 'LD_AUDIT', 'LD_LIBRARY_PATH', 'LD_ORIGIN_PATH', 'LD_DEBUG_OUTPUT', 'LD_PROFILE', 'LD_PROFILE_OUTPUT', 'GLIBC_TUNABLES', 'GCONV_PATH', 'HOSTALIASES', 'NLSPATH']))",message="workload.env must not set forbidden dynamic loader variables"
	Env []corev1.EnvVar `json:"env,omitempty"`

	// runAsUser sets the non-root UID of the proxy container (defaults to 65532).
	// +optional
	// +kubebuilder:validation:Minimum=1
	RunAsUser *int64 `json:"runAsUser,omitempty"`

	// runAsGroup sets the non-root GID of the proxy container (defaults to 65532).
	// +optional
	// +kubebuilder:validation:Minimum=1
	RunAsGroup *int64 `json:"runAsGroup,omitempty"`
}

// ExternalProxySpec references an existing self-managed or corporate HTTP/HTTPS proxy endpoint.
// +kubebuilder:validation:XValidation:rule="(has(self.httpProxy) && size(self.httpProxy) > 0) || (has(self.authSecretRef) && has(self.authSecretRef.name) && size(self.authSecretRef.name) > 0)",message="external must specify httpProxy or authSecretRef"
type ExternalProxySpec struct {
	// httpProxy is the HTTP proxy URL (must use http:// or https://).
	// +optional
	// +kubebuilder:validation:MaxLength=512
	HTTPProxy string `json:"httpProxy,omitempty"`

	// httpsProxy is the HTTPS CONNECT proxy URL; defaults to httpProxy when omitted.
	// +optional
	// +kubebuilder:validation:MaxLength=512
	HTTPSProxy string `json:"httpsProxy,omitempty"`

	// authSecretRef optionally references a same-namespace Secret containing
	// HTTP_PROXY (and optional HTTPS_PROXY) keys when proxy credentials are required.
	// +optional
	AuthSecretRef *corev1.LocalObjectReference `json:"authSecretRef,omitempty"`
}

// EgressProxySpec defines the desired state of EgressProxy.
// +kubebuilder:validation:XValidation:rule="(has(self.workload) ? 1 : 0) + (has(self.external) ? 1 : 0) == 1",message="spec must specify exactly one of workload or external"
// +kubebuilder:validation:XValidation:rule="!has(self.autoInject) || (has(self.default) && self.default == true)",message="spec.autoInject may only be set when spec.default is true"
type EgressProxySpec struct {
	// default marks this EgressProxy as the namespace's default proxy target.
	// At most one EgressProxy per namespace may have default=true.
	// +optional
	Default bool `json:"default,omitempty"`

	// autoInject optionally controls whether workloads in this namespace receive
	// proxy injection by default when no Namespace-level inject label is set.
	// May only be set when default=true.
	// +optional
	AutoInject *bool `json:"autoInject,omitempty"`

	// extraNoProxy appends additional hostnames, domain suffixes, or CIDRs to
	// the cluster's mandatory NO_PROXY list. Mandatory entries can never be removed.
	// +optional
	// +kubebuilder:validation:MaxItems=64
	ExtraNoProxy []string `json:"extraNoProxy,omitempty"`

	// workload deploys and manages an unprivileged proxy Deployment, Service,
	// and anti-SSRF NetworkPolicy on internet-capable CPU nodes.
	// Mutually exclusive with external.
	// +optional
	Workload *ProxyWorkloadSpec `json:"workload,omitempty"`

	// external declares an already-running self-managed or corporate proxy endpoint.
	// Mutually exclusive with workload.
	// +optional
	External *ExternalProxySpec `json:"external,omitempty"`
}

// EgressProxyStatus defines the observed state of EgressProxy.
type EgressProxyStatus struct {
	// observedGeneration reflects the generation most recently reconciled.
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`

	// mode is either "Workload" or "External".
	// +optional
	Mode string `json:"mode,omitempty"`

	// ready reports whether the EgressProxy endpoint is ready to serve traffic.
	// +optional
	Ready bool `json:"ready,omitempty"`

	// readyReplicas is the number of ready proxy replicas in Workload mode.
	// +optional
	ReadyReplicas int32 `json:"readyReplicas,omitempty"`

	// replicas is the desired replica count in Workload mode.
	// +optional
	Replicas int32 `json:"replicas,omitempty"`

	// httpProxyURL is the sanitized effective HTTP_PROXY URL (credentials redacted).
	// +optional
	HTTPProxyURL string `json:"httpProxyURL,omitempty"`

	// httpsProxyURL is the sanitized effective HTTPS_PROXY URL (credentials redacted).
	// +optional
	HTTPSProxyURL string `json:"httpsProxyURL,omitempty"`

	// conditions report detailed readiness and reconciliation status.
	// +optional
	// +listType=map
	// +listMapKey=type
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:scope=Namespaced,shortName=eproxy
// +kubebuilder:printcolumn:name="Mode",type=string,JSONPath=`.status.mode`
// +kubebuilder:printcolumn:name="Default",type=boolean,JSONPath=`.spec.default`
// +kubebuilder:printcolumn:name="AutoInject",type=boolean,JSONPath=`.spec.autoInject`
// +kubebuilder:printcolumn:name="Ready",type=boolean,JSONPath=`.status.ready`
// +kubebuilder:printcolumn:name="Endpoint",type=string,JSONPath=`.status.httpProxyURL`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`

// EgressProxy declares a tenant-owned HTTP/HTTPS egress proxy (either managed
// as an unprivileged CPU Deployment or pointing to an external endpoint).
type EgressProxy struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitzero"`

	Spec   EgressProxySpec   `json:"spec"`
	Status EgressProxyStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// EgressProxyList contains a list of EgressProxy.
type EgressProxyList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitzero"`
	Items           []EgressProxy `json:"items"`
}
