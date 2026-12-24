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
	"fmt"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

const (
	// LabelDomain is the Kubernetes API group and label/annotation prefix owned by egress-proxy.
	LabelDomain = "egress-proxy.scclabs.dev"

	// LabelInject toggles proxy environment injection on a Namespace or Pod ("true" | "false").
	// A Pod-level label always overrides Namespace and cluster defaults.
	LabelInject = LabelDomain + "/inject"

	// LabelProxy selects an explicit proxy target on a Pod:
	//   - "platform": forces the cluster-wide public proxy (when enabled)
	//   - "<name>":   selects the named EgressProxy CR in the Pod's namespace
	// Setting a non-empty LabelProxy implicitly enables injection unless LabelInject="false".
	LabelProxy = LabelDomain + "/proxy"

	// LabelExempt marks a Namespace as hard-exempt from proxy injection when set to "true".
	LabelExempt = LabelDomain + "/exempt"

	// LabelManagedBy and LabelProxyName label all controller-managed resources.
	LabelManagedBy = "app.kubernetes.io/managed-by"
	ValueManagedBy = "egress-proxy"
	LabelProxyName = LabelDomain + "/name"

	// AnnotationRestartedAt is copied from EgressProxy metadata onto managed Pod templates
	// so tenants can trigger zero-downtime rolling restarts without Deployment write access.
	AnnotationRestartedAt = LabelDomain + "/restarted-at"

	// AnnotationSpecHash records the deterministic SHA-256 digest of the desired managed spec
	// to guarantee zero-write idempotency during steady-state reconciliation.
	AnnotationSpecHash = LabelDomain + "/spec-hash"

	// InjectTrue and InjectFalse are the canonical LabelInject values on Namespaces and Pods.
	InjectTrue  = "true"
	InjectFalse = "false"

	// ProxyTargetPlatform is the reserved LabelProxy value selecting the cluster public proxy.
	ProxyTargetPlatform = "platform"

	// ManagedResourcePrefix is prepended to EgressProxy names for owned Deployment/Service/PDB/NetPol objects.
	ManagedResourcePrefix = "eproxy-"
	// ManagedNetPolSuffix is appended to managed resource names for anti-SSRF NetworkPolicies.
	ManagedNetPolSuffix = "-netpol"
	// MaxEgressProxyNameLength keeps "eproxy-<name>-netpol" within the 63-char DNS label limit.
	MaxEgressProxyNameLength = 63 - len(ManagedResourcePrefix) - len(ManagedNetPolSuffix)

	// PrimaryPortName is the Service/Container port name for the primary HTTP/HTTPS proxy port.
	PrimaryPortName = "http-proxy"

	// DefaultRunAsUID and DefaultRunAsGID are the default non-root credentials for managed proxy pods.
	DefaultRunAsUID int64 = 65532
	DefaultRunAsGID int64 = 65532

	// DefaultAuthHTTPProxyKey is the default Secret key storing HTTP_PROXY when authSecretRef is used.
	DefaultAuthHTTPProxyKey = "HTTP_PROXY"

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
	// ConditionEndpointValid tracks validation of external proxy URLs and secret references.
	ConditionEndpointValid = "EndpointValid"
	// ConditionDefaultUnique reports whether this default EgressProxy is unique in its namespace.
	ConditionDefaultUnique = "DefaultUnique"
)

// ManagedResourceName returns the Deployment, Service, and PDB name for an EgressProxy CR.
func ManagedResourceName(crName string) string {
	return ManagedResourcePrefix + crName
}

// ManagedNetPolName returns the anti-SSRF NetworkPolicy name for an EgressProxy CR.
func ManagedNetPolName(crName string) string {
	return ManagedResourcePrefix + crName + ManagedNetPolSuffix
}

// ManagedProxyServiceURL returns the deterministic in-cluster HTTP proxy URL for a Workload-mode EgressProxy.
func ManagedProxyServiceURL(namespace, crName string, port int32) string {
	return fmt.Sprintf("http://%s.%s.svc.cluster.local:%d", ManagedResourceName(crName), namespace, port)
}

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

// ProxyEmptyDir configures a bounded Pod-scoped ephemeral EmptyDir volume.
type ProxyEmptyDir struct {
	// medium selects the backing storage medium ("" for node default, or "Memory").
	// +optional
	// +kubebuilder:validation:Enum="";Memory
	Medium string `json:"medium,omitempty"`

	// sizeLimit caps storage usage for this EmptyDir volume (defaults to 128Mi, max 512Mi).
	// +optional
	SizeLimit *resource.Quantity `json:"sizeLimit,omitempty"`
}

// ProxyVolume mounts a Secret, ConfigMap, or bounded EmptyDir into the managed proxy container.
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

	// emptyDir mounts a Pod-scoped bounded EmptyDir volume (e.g. /tmp).
	// +optional
	EmptyDir *ProxyEmptyDir `json:"emptyDir,omitempty"`
}

// ProxyKeyRef selects a key from a same-namespace Secret or ConfigMap.
type ProxyKeyRef struct {
	// name is the referent Secret or ConfigMap name in the same namespace.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	Name string `json:"name"`

	// key is the key to select from the referenced object.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	Key string `json:"key"`

	// optional specifies whether the referenced object or key must exist.
	// +optional
	Optional *bool `json:"optional,omitempty"`
}

// ProxyEnvVarSource selects an environment variable value from a same-namespace Secret or ConfigMap.
// Downward API fieldRef (which can expose hostIP/nodeName) and alpha fileKeyRef are intentionally excluded.
// +kubebuilder:validation:XValidation:rule="(has(self.secretKeyRef) ? 1 : 0) + (has(self.configMapKeyRef) ? 1 : 0) == 1",message="valueFrom must specify exactly one of secretKeyRef or configMapKeyRef"
type ProxyEnvVarSource struct {
	// secretKeyRef selects a key of a Secret in the same namespace.
	// +optional
	SecretKeyRef *ProxyKeyRef `json:"secretKeyRef,omitempty"`

	// configMapKeyRef selects a key of a ConfigMap in the same namespace.
	// +optional
	ConfigMapKeyRef *ProxyKeyRef `json:"configMapKeyRef,omitempty"`
}

// ProxyEnvVar defines an environment variable passed to the managed proxy container.
// +kubebuilder:validation:XValidation:rule="!(has(self.value) && size(self.value) > 0 && has(self.valueFrom))",message="env entry cannot specify both value and valueFrom"
type ProxyEnvVar struct {
	// name is the environment variable name.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	// +kubebuilder:validation:Pattern=`^[A-Za-z_][A-Za-z0-9_]*$`
	Name string `json:"name"`

	// value is the literal environment variable value.
	// +optional
	// +kubebuilder:validation:MaxLength=4096
	Value string `json:"value,omitempty"`

	// valueFrom sources the value from a same-namespace Secret or ConfigMap.
	// +optional
	ValueFrom *ProxyEnvVarSource `json:"valueFrom,omitempty"`
}

// ProxyResourceList specifies compute resources allowed for a managed proxy container.
// Extended resources (such as GPUs) and DRA resource claims are intentionally disallowed.
type ProxyResourceList struct {
	// cpu quantity (e.g. "200m", "1").
	// +optional
	CPU *resource.Quantity `json:"cpu,omitempty"`

	// memory quantity (e.g. "256Mi", "1Gi").
	// +optional
	Memory *resource.Quantity `json:"memory,omitempty"`

	// ephemeral-storage quantity (e.g. "256Mi", "1Gi").
	// +optional
	EphemeralStorage *resource.Quantity `json:"ephemeral-storage,omitempty"`
}

// ProxyResources configures CPU, memory, and ephemeral-storage requests/limits for the proxy container.
type ProxyResources struct {
	// requests describes the minimum compute resources required.
	// +optional
	Requests *ProxyResourceList `json:"requests,omitempty"`

	// limits describes the maximum compute resources allowed.
	// +optional
	Limits *ProxyResourceList `json:"limits,omitempty"`
}

// ProxyWorkloadSpec describes a tenant-supplied unprivileged proxy container
// managed by the egress-proxy controller (Deployment + Service + NetworkPolicy).
// +kubebuilder:validation:XValidation:rule="!has(self.extraPorts) || (self.extraPorts.all(p, p.port != self.proxyPort && p.name != 'http-proxy') && self.extraPorts.all(p, self.extraPorts.filter(q, q.port == p.port).size() == 1))",message="extraPorts must have unique ports and must not collide with proxyPort or reserved name 'http-proxy'"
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

	// resources configures CPU, memory, and ephemeral-storage requests/limits for the proxy container.
	// +optional
	Resources *ProxyResources `json:"resources,omitempty"`

	// volumes mounts Secret, ConfigMap, or bounded EmptyDir volumes into the proxy container.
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
	Env []ProxyEnvVar `json:"env,omitempty"`

	// runAsUser sets the non-root UID of the proxy container (defaults to 65532).
	// +optional
	// +kubebuilder:validation:Minimum=1
	RunAsUser *int64 `json:"runAsUser,omitempty"`

	// runAsGroup sets the non-root GID of the proxy container (defaults to 65532).
	// +optional
	// +kubebuilder:validation:Minimum=1
	RunAsGroup *int64 `json:"runAsGroup,omitempty"`

	// readOnlyRootFilesystem mounts the container root filesystem read-only (defaults to true).
	// Mount an emptyDir volume (e.g. /tmp) for writable runtime files.
	// +optional
	ReadOnlyRootFilesystem *bool `json:"readOnlyRootFilesystem,omitempty"`

	// startupTimeoutSeconds bounds the TCP startupProbe window before liveness checks begin (10-300, defaults to 60).
	// +optional
	// +kubebuilder:validation:Minimum=10
	// +kubebuilder:validation:Maximum=300
	StartupTimeoutSeconds *int32 `json:"startupTimeoutSeconds,omitempty"`
}

// ProxyAuthSecretRef references a same-namespace Secret storing authenticated proxy URLs.
// Injected into workload Pods via Kubernetes SecretKeyRef so credentials never appear in plaintext Pod specs.
type ProxyAuthSecretRef struct {
	// name is the same-namespace Secret name.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	Name string `json:"name"`

	// httpProxyKey is the Secret key storing the HTTP proxy URL (defaults to "HTTP_PROXY").
	// +optional
	// +kubebuilder:validation:MaxLength=253
	HTTPProxyKey string `json:"httpProxyKey,omitempty"`

	// httpsProxyKey optionally selects a separate Secret key for HTTPS_PROXY.
	// When omitted, HTTPS_PROXY reuses HTTP_PROXY via Kubernetes $(HTTP_PROXY) expansion.
	// +optional
	// +kubebuilder:validation:MaxLength=253
	HTTPSProxyKey string `json:"httpsProxyKey,omitempty"`
}

// ExternalProxySpec references an existing self-managed or corporate HTTP/HTTPS proxy endpoint.
// Use httpProxy/httpsProxy for unauthenticated URLs, or authSecretRef when proxy credentials are required.
// +kubebuilder:validation:XValidation:rule="(has(self.httpProxy) && size(self.httpProxy) > 0) != (has(self.authSecretRef) && size(self.authSecretRef.name) > 0)",message="external must specify either httpProxy or authSecretRef, not both"
// +kubebuilder:validation:XValidation:rule="!has(self.authSecretRef) || !has(self.httpsProxy) || size(self.httpsProxy) == 0",message="external.httpsProxy cannot be combined with authSecretRef"
// +kubebuilder:validation:XValidation:rule="!has(self.httpProxy) || !self.httpProxy.contains('@')",message="external.httpProxy must not embed credentials; use authSecretRef instead"
// +kubebuilder:validation:XValidation:rule="!has(self.httpsProxy) || !self.httpsProxy.contains('@')",message="external.httpsProxy must not embed credentials; use authSecretRef instead"
type ExternalProxySpec struct {
	// httpProxy is the unauthenticated HTTP proxy URL (must use http:// or https://).
	// +optional
	// +kubebuilder:validation:MaxLength=512
	HTTPProxy string `json:"httpProxy,omitempty"`

	// httpsProxy is the unauthenticated HTTPS CONNECT proxy URL; defaults to httpProxy when omitted.
	// +optional
	// +kubebuilder:validation:MaxLength=512
	HTTPSProxy string `json:"httpsProxy,omitempty"`

	// authSecretRef references a same-namespace Secret containing proxy URL(s) with credentials.
	// Mutually exclusive with httpProxy/httpsProxy.
	// +optional
	AuthSecretRef *ProxyAuthSecretRef `json:"authSecretRef,omitempty"`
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
	// +kubebuilder:validation:items:MinLength=1
	// +kubebuilder:validation:items:MaxLength=253
	// +kubebuilder:validation:items:Pattern=`^[A-Za-z0-9.*:/-]+$`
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

	// httpProxyURL is the effective HTTP_PROXY URL (or secret://<name>/<key> when backed by authSecretRef).
	// +optional
	HTTPProxyURL string `json:"httpProxyURL,omitempty"`

	// httpsProxyURL is the effective HTTPS_PROXY URL (or secret://<name>/<key> when backed by authSecretRef).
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
// +kubebuilder:validation:XValidation:rule="!(self.metadata.name in ['platform', 'none'])",message="metadata.name cannot be reserved name 'platform' or 'none'"
// +kubebuilder:validation:XValidation:rule="size(self.metadata.name) <= 49",message="metadata.name must be at most 49 characters so managed NetworkPolicy names stay within 63 characters"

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
