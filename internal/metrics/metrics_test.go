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

package metrics

import (
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	v1alpha1 "github.com/scclabs/egress-proxy/api/v1alpha1"
	"github.com/scclabs/egress-proxy/internal/engine"
)

func TestPolicyStoreCollectorHasNoStaleSeriesOnModeSwitchOrDelete(t *testing.T) {
	cfg, err := engine.CompileConfig(engine.RawConfig{})
	if err != nil {
		t.Fatal(err)
	}
	store := engine.NewPolicyStore(cfg)
	col := &policyStoreCollector{}
	col.store.Store(store)

	reg := prometheus.NewRegistry()
	if err := reg.Register(col); err != nil {
		t.Fatal(err)
	}

	ep := &v1alpha1.EgressProxy{
		ObjectMeta: metav1.ObjectMeta{Name: "corp", Namespace: "tenant-a"},
		Spec: v1alpha1.EgressProxySpec{
			Workload: &v1alpha1.ProxyWorkloadSpec{Image: "img:v1", ProxyPort: 7890},
		},
		Status: v1alpha1.EgressProxyStatus{Ready: true},
	}
	store.UpsertEgressProxy(ep)

	// Switch to External mode: old Workload series must disappear immediately.
	ep.Spec.Workload = nil
	ep.Spec.External = &v1alpha1.ExternalProxySpec{HTTPProxy: "http://proxy.example.com:3128"}
	store.UpsertEgressProxy(ep)

	mfs, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	readyCount := 0
	for _, mf := range mfs {
		if mf.GetName() == "egress_proxy_ready" {
			readyCount = len(mf.GetMetric())
			if readyCount != 1 {
				t.Fatalf("expected 1 egress_proxy_ready series after mode switch, got %d", readyCount)
			}
		}
	}
	if readyCount != 1 {
		t.Fatalf("expected egress_proxy_ready metric family with 1 series, got %d", readyCount)
	}

	// Delete CR: series must be completely gone on next scrape.
	store.DeleteEgressProxy("tenant-a", "corp")
	mfs, err = reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, mf := range mfs {
		if mf.GetName() == "egress_proxy_ready" && len(mf.GetMetric()) != 0 {
			t.Fatalf("expected 0 egress_proxy_ready series after delete, got %d", len(mf.GetMetric()))
		}
	}
}
