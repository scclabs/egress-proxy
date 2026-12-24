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

package engine

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/client-go/tools/cache"
	ctrl "sigs.k8s.io/controller-runtime"

	v1alpha1 "github.com/scclabs/egress-proxy/api/v1alpha1"
)

// ProxyKey uniquely identifies a namespaced EgressProxy CR.
type ProxyKey struct {
	Namespace string
	Name      string
}

// CompiledTarget holds pre-validated, pre-allocated proxy injection data for zero-alloc webhook hits.
type CompiledTarget struct {
	HTTPURL       string
	HTTPSURL      string
	MergedNoProxy string
	AuthSecretRef *v1alpha1.ProxyAuthSecretRef
	Ready         bool
	ReplicasZero  bool
	InvalidReason string
	FullEnv       []corev1.EnvVar
	NoProxyOnly   []corev1.EnvVar
}

// NamespacePolicy holds minimal extracted Namespace state for O(1) webhook reads.
type NamespacePolicy struct {
	Inject InjectState
	Exempt bool
}

// DefaultProxyEntry records the deterministically elected default EgressProxy in a Namespace.
type DefaultProxyEntry struct {
	Name       string
	AutoInject *bool
	Target     *CompiledTarget
}

// ProxyMetricSample is a point-in-time readiness snapshot exported by the live Prometheus Collector.
type ProxyMetricSample struct {
	Namespace string
	Name      string
	Mode      string
	Ready     bool
}

// PolicySnapshot is an immutable, lock-free view of all Namespace and EgressProxy policies.
type PolicySnapshot struct {
	Namespaces       map[string]NamespacePolicy
	ByKey            map[ProxyKey]*CompiledTarget
	DefaultByNS      map[string]*DefaultProxyEntry
	DefaultConflicts map[string][]string
	Metrics          []ProxyMetricSample
}

type proxyRecord struct {
	key        ProxyKey
	mode       string
	isDefault  bool
	autoInject *bool
	createdAt  time.Time
	deleting   bool
	ready      bool
	target     *CompiledTarget
}

// PolicyStore maintains an atomically published PolicySnapshot updated by Informer event handlers.
// Readers (PodMutator and Prometheus Collector) perform a single lock-free atomic.Pointer Load.
type PolicyStore struct {
	cfg *CompiledConfig

	mu             sync.Mutex
	namespaces     map[string]NamespacePolicy
	proxies        map[ProxyKey]*proxyRecord
	syncChecks     []cache.InformerSynced
	onProxyDeleted func(namespace, name string)

	snap atomic.Pointer[PolicySnapshot]
}

// NewPolicyStore creates an initialized PolicyStore backed by an empty immutable snapshot.
func NewPolicyStore(cfg *CompiledConfig) *PolicyStore {
	s := &PolicyStore{
		cfg:        cfg,
		namespaces: make(map[string]NamespacePolicy),
		proxies:    make(map[ProxyKey]*proxyRecord),
	}
	s.snap.Store(&PolicySnapshot{
		Namespaces:       make(map[string]NamespacePolicy),
		ByKey:            make(map[ProxyKey]*CompiledTarget),
		DefaultByNS:      make(map[string]*DefaultProxyEntry),
		DefaultConflicts: make(map[string][]string),
	})
	return s
}

// Load returns the latest immutable PolicySnapshot with zero locks and zero allocations.
func (s *PolicyStore) Load() *PolicySnapshot {
	return s.snap.Load()
}

// SetOnProxyDeleted registers an optional callback invoked when an EgressProxy
// is deleted from the informer cache.
func (s *PolicyStore) SetOnProxyDeleted(fn func(namespace, name string)) {
	s.mu.Lock()
	s.onProxyDeleted = fn
	s.mu.Unlock()
}

// HasSynced reports whether all attached informer event handlers have completed initial synchronization.
func (s *PolicyStore) HasSynced() bool {
	s.mu.Lock()
	checks := slices.Clone(s.syncChecks)
	s.mu.Unlock()
	if len(checks) == 0 {
		return false
	}
	for _, fn := range checks {
		if !fn() {
			return false
		}
	}
	return true
}

// UpsertNamespace updates Namespace injection/exempt state and publishes a new immutable snapshot.
// Namespaces with default (zero-value) policy are omitted from the map to avoid O(N^2) startup
// map copies and unnecessary steady-state memory overhead in large clusters.
func (s *PolicyStore) UpsertNamespace(ns *corev1.Namespace) {
	if ns == nil {
		return
	}
	pol := NamespacePolicy{
		Inject: ParseInjectLabel(ns.Labels[v1alpha1.LabelInject]),
		Exempt: strings.EqualFold(strings.TrimSpace(ns.Labels[v1alpha1.LabelExempt]), v1alpha1.InjectTrue),
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	cur, ok := s.namespaces[ns.Name]
	if pol == (NamespacePolicy{}) {
		if !ok {
			return
		}
		delete(s.namespaces, ns.Name)
		s.publishLocked()
		return
	}
	if ok && cur == pol {
		return
	}
	s.namespaces[ns.Name] = pol
	s.publishLocked()
}

// DeleteNamespace removes Namespace state and publishes a new immutable snapshot.
func (s *PolicyStore) DeleteNamespace(name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.namespaces[name]; !ok {
		return
	}
	delete(s.namespaces, name)
	s.publishLocked()
}

// UpsertEgressProxy compiles an EgressProxy CR into a pre-built CompiledTarget and publishes a snapshot.
func (s *PolicyStore) UpsertEgressProxy(ep *v1alpha1.EgressProxy) {
	if ep == nil {
		return
	}
	rec := s.compileProxyRecord(ep)

	s.mu.Lock()
	defer s.mu.Unlock()
	if cur, ok := s.proxies[rec.key]; ok && proxyRecordEqual(cur, rec) {
		return
	}
	s.proxies[rec.key] = rec
	s.publishLocked()
}

// DeleteEgressProxy removes an EgressProxy CR and publishes a new immutable snapshot.
func (s *PolicyStore) DeleteEgressProxy(namespace, name string) {
	key := ProxyKey{Namespace: namespace, Name: name}
	s.mu.Lock()
	cb := s.onProxyDeleted
	if _, ok := s.proxies[key]; !ok {
		s.mu.Unlock()
		if cb != nil {
			cb(namespace, name)
		}
		return
	}
	delete(s.proxies, key)
	s.publishLocked()
	s.mu.Unlock()
	if cb != nil {
		cb(namespace, name)
	}
}

// SyncWithManager attaches lightweight Informer EventHandlers for Namespace and EgressProxy
// so PolicyStore stays continuously synchronized with the controller-runtime cache.
func (s *PolicyStore) SyncWithManager(ctx context.Context, mgr ctrl.Manager) error {
	nsInformer, err := mgr.GetCache().GetInformer(ctx, &corev1.Namespace{})
	if err != nil {
		return fmt.Errorf("get Namespace informer: %w", err)
	}
	nsReg, err := nsInformer.AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc: func(obj any) {
			if ns, ok := extractNamespace(obj); ok {
				s.UpsertNamespace(ns)
			}
		},
		UpdateFunc: func(_, newObj any) {
			if ns, ok := extractNamespace(newObj); ok {
				s.UpsertNamespace(ns)
			}
		},
		DeleteFunc: func(obj any) {
			if ns, ok := extractNamespace(obj); ok {
				s.DeleteNamespace(ns.Name)
			}
		},
	})
	if err != nil {
		return fmt.Errorf("add Namespace event handler: %w", err)
	}

	epInformer, err := mgr.GetCache().GetInformer(ctx, &v1alpha1.EgressProxy{})
	if err != nil {
		return fmt.Errorf("get EgressProxy informer: %w", err)
	}
	epReg, err := epInformer.AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc: func(obj any) {
			if ep, ok := extractEgressProxy(obj); ok {
				s.UpsertEgressProxy(ep)
			}
		},
		UpdateFunc: func(_, newObj any) {
			if ep, ok := extractEgressProxy(newObj); ok {
				s.UpsertEgressProxy(ep)
			}
		},
		DeleteFunc: func(obj any) {
			if ep, ok := extractEgressProxy(obj); ok {
				s.DeleteEgressProxy(ep.Namespace, ep.Name)
			}
		},
	})
	if err != nil {
		return fmt.Errorf("add EgressProxy event handler: %w", err)
	}

	s.mu.Lock()
	s.syncChecks = append(s.syncChecks, nsReg.HasSynced, epReg.HasSynced)
	s.mu.Unlock()
	return nil
}

// TrimNamespaceTransform strips unneeded Namespace fields (annotations, managedFields, status, etc.)
// before objects enter the informer cache, slashing steady-state memory usage in large clusters.
func TrimNamespaceTransform(obj any) (any, error) {
	ns, ok := obj.(*corev1.Namespace)
	if !ok {
		return obj, nil
	}
	var keptLabels map[string]string
	if v, has := ns.Labels[v1alpha1.LabelInject]; has {
		keptLabels = make(map[string]string, 2)
		keptLabels[v1alpha1.LabelInject] = v
	}
	if v, has := ns.Labels[v1alpha1.LabelExempt]; has {
		if keptLabels == nil {
			keptLabels = make(map[string]string, 1)
		}
		keptLabels[v1alpha1.LabelExempt] = v
	}
	ns.Labels = keptLabels
	ns.Annotations = nil
	ns.ManagedFields = nil
	ns.Finalizers = nil
	ns.Spec = corev1.NamespaceSpec{}
	ns.Status = corev1.NamespaceStatus{}
	return ns, nil
}

func (s *PolicyStore) compileProxyRecord(ep *v1alpha1.EgressProxy) *proxyRecord {
	var autoInject *bool
	if ep.Spec.AutoInject != nil {
		v := *ep.Spec.AutoInject
		autoInject = &v
	}

	deleting := !ep.DeletionTimestamp.IsZero()
	rec := &proxyRecord{
		key:        ProxyKey{Namespace: ep.Namespace, Name: ep.Name},
		isDefault:  ep.Spec.Default,
		autoInject: autoInject,
		createdAt:  ep.CreationTimestamp.Time,
		deleting:   deleting,
		ready:      ep.Status.Ready && !deleting,
	}

	mergedNoProxy := s.cfg.MandatoryNoProxyStr
	if len(ep.Spec.ExtraNoProxy) > 0 {
		mergedNoProxy = MergeNoProxy(s.cfg.MandatoryNoProxy, ep.Spec.ExtraNoProxy)
	}

	switch {
	case ep.Spec.Workload != nil:
		rec.mode = v1alpha1.ModeWorkload
		replicasZero := ep.Spec.Workload.Replicas != nil && *ep.Spec.Workload.Replicas == 0
		url := v1alpha1.ManagedProxyServiceURL(ep.Namespace, ep.Name, ep.Spec.Workload.ProxyPort)
		rec.target = buildURLTarget(url, url, mergedNoProxy, rec.ready, replicasZero)
	case ep.Spec.External != nil:
		rec.mode = v1alpha1.ModeExternal
		ext := ep.Spec.External
		if ext.AuthSecretRef != nil && strings.TrimSpace(ext.AuthSecretRef.Name) != "" {
			rec.target = buildSecretTarget(ext.AuthSecretRef, mergedNoProxy, rec.ready)
		} else {
			httpURL := strings.TrimSpace(ext.HTTPProxy)
			httpsURL := strings.TrimSpace(ext.HTTPSProxy)
			if httpsURL == "" {
				httpsURL = httpURL
			}
			if err := ValidateProxyURL(httpURL, false); err != nil {
				rec.target = &CompiledTarget{InvalidReason: fmt.Sprintf("invalid httpProxy: %v", err)}
			} else if err := ValidateProxyURL(httpsURL, false); err != nil {
				rec.target = &CompiledTarget{InvalidReason: fmt.Sprintf("invalid httpsProxy: %v", err)}
			} else {
				rec.target = buildURLTarget(httpURL, httpsURL, mergedNoProxy, rec.ready, false)
			}
		}
	default:
		rec.target = &CompiledTarget{InvalidReason: "neither workload nor external is configured"}
	}
	return rec
}

func (s *PolicyStore) publishLocked() {
	nsCopy := make(map[string]NamespacePolicy, len(s.namespaces))
	maps.Copy(nsCopy, s.namespaces)

	byKey := make(map[ProxyKey]*CompiledTarget, len(s.proxies))
	defaultsByNS := make(map[string][]*proxyRecord)
	metricsSamples := make([]ProxyMetricSample, 0, len(s.proxies))

	for key, rec := range s.proxies {
		if rec.mode != "" {
			metricsSamples = append(metricsSamples, ProxyMetricSample{
				Namespace: key.Namespace,
				Name:      key.Name,
				Mode:      rec.mode,
				Ready:     rec.ready,
			})
		}
		if rec.deleting {
			continue
		}
		byKey[key] = rec.target
		if rec.isDefault {
			defaultsByNS[key.Namespace] = append(defaultsByNS[key.Namespace], rec)
		}
	}

	defaultEntries := make(map[string]*DefaultProxyEntry, len(defaultsByNS))
	conflicts := make(map[string][]string)

	for ns, candidates := range defaultsByNS {
		// Deterministic tie-breaking: earliest CreationTimestamp, then lexicographical Name.
		slices.SortFunc(candidates, func(a, b *proxyRecord) int {
			if !a.createdAt.Equal(b.createdAt) {
				if a.createdAt.Before(b.createdAt) {
					return -1
				}
				return 1
			}
			return strings.Compare(a.key.Name, b.key.Name)
		})
		winner := candidates[0]
		defaultEntries[ns] = &DefaultProxyEntry{
			Name:       winner.key.Name,
			AutoInject: winner.autoInject,
			Target:     winner.target,
		}
		if len(candidates) > 1 {
			names := make([]string, len(candidates))
			for i, c := range candidates {
				names[i] = c.key.Name
			}
			conflicts[ns] = names
		}
	}

	s.snap.Store(&PolicySnapshot{
		Namespaces:       nsCopy,
		ByKey:            byKey,
		DefaultByNS:      defaultEntries,
		DefaultConflicts: conflicts,
		Metrics:          metricsSamples,
	})
}

func proxyRecordEqual(a, b *proxyRecord) bool {
	if a == nil || b == nil {
		return a == b
	}
	if a.key != b.key || a.mode != b.mode || a.isDefault != b.isDefault ||
		a.deleting != b.deleting || a.ready != b.ready || !a.createdAt.Equal(b.createdAt) {
		return false
	}
	if (a.autoInject == nil) != (b.autoInject == nil) {
		return false
	}
	if a.autoInject != nil && *a.autoInject != *b.autoInject {
		return false
	}
	return compiledTargetEqual(a.target, b.target)
}

func compiledTargetEqual(a, b *CompiledTarget) bool {
	if a == nil || b == nil {
		return a == b
	}
	if a.HTTPURL != b.HTTPURL || a.HTTPSURL != b.HTTPSURL || a.MergedNoProxy != b.MergedNoProxy ||
		a.Ready != b.Ready || a.ReplicasZero != b.ReplicasZero || a.InvalidReason != b.InvalidReason {
		return false
	}
	if (a.AuthSecretRef == nil) != (b.AuthSecretRef == nil) {
		return false
	}
	if a.AuthSecretRef != nil && *a.AuthSecretRef != *b.AuthSecretRef {
		return false
	}
	return true
}

func extractNamespace(obj any) (*corev1.Namespace, bool) {
	switch t := obj.(type) {
	case *corev1.Namespace:
		return t, true
	case cache.DeletedFinalStateUnknown:
		ns, ok := t.Obj.(*corev1.Namespace)
		return ns, ok
	default:
		return nil, false
	}
}

func extractEgressProxy(obj any) (*v1alpha1.EgressProxy, bool) {
	switch t := obj.(type) {
	case *v1alpha1.EgressProxy:
		return t, true
	case cache.DeletedFinalStateUnknown:
		ep, ok := t.Obj.(*v1alpha1.EgressProxy)
		return ep, ok
	default:
		return nil, false
	}
}
