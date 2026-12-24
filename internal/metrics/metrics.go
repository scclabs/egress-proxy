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
	"github.com/prometheus/client_golang/prometheus"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"
)

var (
	// InjectionsTotal counts Pod proxy injection decisions by outcome and reason.
	InjectionsTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "egress_proxy_injections_total",
			Help: "Total number of Pod proxy injection admission decisions.",
		},
		[]string{"result", "reason"},
	)

	// WebhookDurationSeconds measures admission webhook handling latency.
	WebhookDurationSeconds = prometheus.NewHistogramVec(
		prometheus.HistogramOpts{
			Name:    "egress_proxy_webhook_duration_seconds",
			Help:    "Duration of egress-proxy admission webhook requests in seconds.",
			Buckets: prometheus.DefBuckets,
		},
		[]string{"webhook"},
	)

	// EgressProxyReady reports 1 when an EgressProxy resource is ready, 0 otherwise.
	EgressProxyReady = prometheus.NewGaugeVec(
		prometheus.GaugeOpts{
			Name: "egress_proxy_ready",
			Help: "Readiness state of each EgressProxy custom resource (1=ready, 0=not ready).",
		},
		[]string{"namespace", "name", "mode"},
	)
)

func init() {
	ctrlmetrics.Registry.MustRegister(
		InjectionsTotal,
		WebhookDurationSeconds,
		EgressProxyReady,
	)
}
