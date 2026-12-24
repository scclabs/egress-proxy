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

// Package metrics registers Prometheus metrics exported by egress-proxy.
package metrics

import (
	"sync/atomic"

	"github.com/prometheus/client_golang/prometheus"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/scclabs/egress-proxy/internal/engine"
)

var (
	// InjectionsTotal counts Pod proxy injection admission decisions by outcome and reason.
	InjectionsTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "egress_proxy_injections_total",
			Help: "Total number of Pod proxy injection admission decisions.",
		},
		[]string{"result", "reason"},
	)

	// WebhookDurationSeconds measures admission webhook handling latency with sub-millisecond buckets.
	WebhookDurationSeconds = prometheus.NewHistogramVec(
		prometheus.HistogramOpts{
			Name:    "egress_proxy_webhook_duration_seconds",
			Help:    "Duration of egress-proxy admission webhook requests in seconds.",
			Buckets: []float64{0.0001, 0.00025, 0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 3},
		},
		[]string{"webhook"},
	)

	egressProxyReadyDesc = prometheus.NewDesc(
		"egress_proxy_ready",
		"Readiness state of each live EgressProxy custom resource (1=ready, 0=not ready).",
		[]string{"namespace", "name", "mode"},
		nil,
	)

	defaultConflictsDesc = prometheus.NewDesc(
		"egress_proxy_default_conflicts",
		"Number of namespaces currently having multiple default EgressProxy custom resources.",
		nil,
		nil,
	)

	activeCollector = &policyStoreCollector{}
)

type policyStoreCollector struct {
	store atomic.Pointer[engine.PolicyStore]
}

func (c *policyStoreCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- egressProxyReadyDesc
	ch <- defaultConflictsDesc
}

func (c *policyStoreCollector) Collect(ch chan<- prometheus.Metric) {
	store := c.store.Load()
	if store == nil {
		return
	}
	snap := store.Load()
	for _, sample := range snap.Metrics {
		val := 0.0
		if sample.Ready {
			val = 1.0
		}
		ch <- prometheus.MustNewConstMetric(
			egressProxyReadyDesc,
			prometheus.GaugeValue,
			val,
			sample.Namespace,
			sample.Name,
			sample.Mode,
		)
	}
	ch <- prometheus.MustNewConstMetric(
		defaultConflictsDesc,
		prometheus.GaugeValue,
		float64(len(snap.DefaultConflicts)),
	)
}

// SetPolicyStore binds the live lock-free PolicyStore to the Prometheus collector.
// Because metrics are emitted directly from the immutable snapshot on every scrape,
// stale series can never leak across mode switches, CR deletions, or leader transitions.
func SetPolicyStore(store *engine.PolicyStore) {
	activeCollector.store.Store(store)
}

func init() {
	ctrlmetrics.Registry.MustRegister(
		InjectionsTotal,
		WebhookDurationSeconds,
		activeCollector,
	)
}
