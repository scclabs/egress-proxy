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

package e2e

import (
	"context"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	coordinationv1 "k8s.io/api/coordination/v1"
	eventsv1 "k8s.io/api/events/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	v1alpha1 "github.com/scclabs/egress-proxy/api/v1alpha1"
)

// TestE2E_LeaderElectionFailoverAndEvents verifies HA multi-replica operation:
//   - Two real egress-proxy processes run with --leader-elect=true
//   - Both pass /readyz (standby can serve webhook traffic immediately)
//   - Leader acquires the Lease in egress-proxy-system
//   - On leader graceful SIGTERM, LeaderElectionReleaseOnCancel releases the Lease immediately
//     and the standby promotes and reconciles a newly created EgressProxy + emits K8s Events.
func TestE2E_LeaderElectionFailoverAndEvents(t *testing.T) {
	c := startE2ECluster(t)
	ctx := context.Background()

	spawnHAReplica := func() *managerProcess {
		whPort := allocFreePort(t)
		mPort := allocFreePort(t)
		pPort := allocFreePort(t)
		replicaCluster := &e2eCluster{
			t:              t,
			env:            c.env,
			restCfg:        c.restCfg,
			client:         c.client,
			kubeconfigPath: c.kubeconfigPath,
			certDir:        c.certDir,
			caBundlePEM:    c.caBundlePEM,
			webhookPort:    whPort,
			metricsPort:    mPort,
			probePort:      pPort,
		}
		mp := &managerProcess{
			t:       t,
			cluster: replicaCluster,
			args: []string{
				"--leader-elect=true",
				fmt.Sprintf("--metrics-bind-address=127.0.0.1:%d", mPort),
				fmt.Sprintf("--health-probe-bind-address=127.0.0.1:%d", pPort),
				fmt.Sprintf("--webhook-port=%d", whPort),
				fmt.Sprintf("--webhook-cert-path=%s", c.certDir),
				"--default-inject-enabled=false",
			},
		}
		mp.launch()
		t.Cleanup(func() {
			mp.KillHard()
			if t.Failed() {
				t.Logf("HA replica logs (webhook=%d):\n%s", whPort, mp.Logs())
			}
		})
		mp.WaitReady(20 * time.Second)
		return mp
	}

	r1 := spawnHAReplica()
	leaseKey := types.NamespacedName{Namespace: operatorNamespace, Name: "egress-proxy.scclabs.dev"}
	var lease coordinationv1.Lease
	waitUntil(t, "first replica acquires leader lease", func(ctx context.Context) (bool, error) {
		if err := c.client.Get(ctx, leaseKey, &lease); err != nil {
			return false, nil
		}
		return lease.Spec.HolderIdentity != nil && *lease.Spec.HolderIdentity != "", nil
	})
	firstHolder := *lease.Spec.HolderIdentity

	// Start standby replica: must become /readyz even while not leader.
	r2 := spawnHAReplica()
	_ = r2

	// Stop active leader gracefully -> LeaderElectionReleaseOnCancel allows near-instant failover.
	if err := r1.StopGraceful(10 * time.Second); err != nil {
		t.Fatalf("graceful stop of first leader: %v", err)
	}

	waitUntil(t, "standby replica acquires leader lease", func(ctx context.Context) (bool, error) {
		got := &coordinationv1.Lease{}
		if err := c.client.Get(ctx, leaseKey, got); err != nil {
			return false, nil
		}
		return got.Spec.HolderIdentity != nil &&
			*got.Spec.HolderIdentity != "" &&
			*got.Spec.HolderIdentity != firstHolder, nil
	})

	// Create a new EgressProxy and verify the promoted standby reconciles it and emits K8s Events.
	ns := "e2e-ha-failover"
	c.ensureNamespace(ns, nil)
	ep := &v1alpha1.EgressProxy{
		ObjectMeta: metav1.ObjectMeta{Name: "after-failover", Namespace: ns},
		Spec: v1alpha1.EgressProxySpec{
			Workload: &v1alpha1.ProxyWorkloadSpec{Image: testProxyImage, ProxyPort: 7890},
		},
	}
	if err := c.client.Create(ctx, ep); err != nil {
		t.Fatalf("create EgressProxy after failover: %v", err)
	}

	depKey := types.NamespacedName{Namespace: ns, Name: v1alpha1.ManagedResourceName(ep.Name)}
	waitUntil(t, "promoted leader reconciles Deployment and records Event", func(ctx context.Context) (bool, error) {
		if err := c.client.Get(ctx, depKey, &appsv1.Deployment{}); err != nil {
			return false, nil
		}
		evList := &eventsv1.EventList{}
		if err := c.client.List(ctx, evList, client.InNamespace(ns)); err != nil {
			return false, nil
		}
		for i := range evList.Items {
			if evList.Items[i].Reason == "DeploymentCreated" {
				return true, nil
			}
		}
		return false, nil
	})

	if err := r2.StopGraceful(10 * time.Second); err != nil {
		t.Fatalf("graceful stop of promoted leader: %v", err)
	}
}

// TestE2E_ConcurrentDefaultRaceUnderWebhook fires 10 concurrent default=true creates against
// the live ValidatingWebhook to verify race safety and bounded conflict behavior.
func TestE2E_ConcurrentDefaultRaceUnderWebhook(t *testing.T) {
	c := startE2ECluster(t)
	mutURL, valURL := c.webhookURLs()
	c.installWebhooks(mutURL, valURL, 3)
	mp := c.startManager("--default-inject-enabled=false")

	ctx := context.Background()
	ns := "e2e-concurrent-default"
	c.ensureNamespace(ns, nil)

	const workers = 10
	var (
		wg        sync.WaitGroup
		succeeded atomic.Int32
		rejected  atomic.Int32
	)
	for i := range workers {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			ep := &v1alpha1.EgressProxy{
				ObjectMeta: metav1.ObjectMeta{
					Name:      fmt.Sprintf("race-def-%02d", idx),
					Namespace: ns,
				},
				Spec: v1alpha1.EgressProxySpec{
					Default:  true,
					External: &v1alpha1.ExternalProxySpec{HTTPProxy: fmt.Sprintf("http://proxy-%02d.example.com:3128", idx)},
				},
			}
			if err := c.client.Create(ctx, ep); err == nil {
				succeeded.Add(1)
			} else {
				rejected.Add(1)
			}
		}(i)
	}
	wg.Wait()

	if succeeded.Load() != 1 || rejected.Load() != workers-1 {
		t.Fatalf("expected 1 default CR to succeed and %d rejected under race, got succeeded=%d rejected=%d",
			workers-1, succeeded.Load(), rejected.Load())
	}

	// Verify cleanup of all created CRs leaves zero residual metrics.
	list := &v1alpha1.EgressProxyList{}
	if err := c.client.List(ctx, list, client.InNamespace(ns)); err != nil {
		t.Fatal(err)
	}
	for i := range list.Items {
		if err := c.client.Delete(ctx, &list.Items[i]); err != nil {
			t.Fatal(err)
		}
	}
	waitUntil(t, "all race CRs purged from metrics", func(_ context.Context) (bool, error) {
		return !strings.Contains(mp.ScrapeMetrics(), `namespace="e2e-concurrent-default"`), nil
	})
}

// TestE2E_HelmChartRenderedSecurityContract verifies the packaged Helm chart renders
// exact RBAC least-privilege, webhook selectors, HA templates, and anti-SSRF hardening.
func TestE2E_HelmChartRenderedSecurityContract(t *testing.T) {
	helmPath, err := exec.LookPath("helm")
	if err != nil {
		t.Skip("helm CLI not installed")
	}
	chartDir := filepath.Join("..", "..", "charts", "egress-proxy")
	cmd := exec.Command(helmPath, "template", "egress-proxy", chartDir, //nolint:gosec // local helm template verification
		"--namespace", operatorNamespace,
		"--set", "publicProxy.enabled=true",
		"--set", "publicProxy.imagePullSecrets[0].name=reg-pull",
		"--set", "publicProxy.hpa.enabled=true",
		"--set", "publicProxy.networkPolicy.ciliumNodeLocalDNS=true",
		"--set", "injector.defaultEnabled=true",
		"--set", "injector.tenantProxyNetworkPolicy.ciliumNodeLocalDNS=true",
		"--set", "webhook.certManager.enabled=true",
		"--set", "webhook.certManager.issuerRef.name=selfsigned-cluster-issuer",
	)
	outBytes, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("helm template failed: %v\n%s", err, string(outBytes))
	}
	rendered := string(outBytes)

	mustContain := []string{
		"kind: HorizontalPodAutoscaler",
		"kind: PodDisruptionBudget",
		"kind: CiliumNetworkPolicy",
		"kind: CiliumClusterwideNetworkPolicy",
		"enableServiceLinks: false",
		"buffered_logs on",
		"connect_timeout 10 seconds",
		"resourceNames: [\"egress-proxy.scclabs.dev\"]",
		`--skip-init-containers=`,
		`key: egress-proxy.scclabs.dev/exempt`,
		`name: reg-pull`,
		`::/96`,
	}
	for _, needle := range mustContain {
		if !strings.Contains(rendered, needle) {
			t.Errorf("rendered Helm chart missing required contract snippet: %q", needle)
		}
	}

	mustNotContain := []string{
		`resources: ["secrets"]`,
		`resources: ["configmaps"]`,
		"devbox-init",
		"devbox-system",
		"sshgw-system",
		"harbor",
	}
	for _, forbidden := range mustNotContain {
		if strings.Contains(rendered, forbidden) {
			t.Errorf("rendered Helm chart must NOT contain forbidden legacy/excessive entry: %q", forbidden)
		}
	}

	// Invalid publicProxy settings must fail fast during Helm rendering.
	const enablePublicProxy = "publicProxy.enabled=true"
	badHelmCases := []struct {
		name string
		sets []string
	}{
		{
			name: "missing CIDR prefix in blockedInternalCIDRs",
			sets: []string{enablePublicProxy, "publicProxy.blockedInternalCIDRs[0]=10.0.0.1"},
		},
		{
			name: "privileged publicProxy port 80",
			sets: []string{enablePublicProxy, "publicProxy.service.port=80"},
		},
		{
			name: "root publicProxy runAsUser 0",
			sets: []string{enablePublicProxy, "publicProxy.runAsUser=0"},
		},
	}
	for _, tc := range badHelmCases {
		args := []string{"template", "egress-proxy", chartDir, "--namespace", operatorNamespace}
		for _, s := range tc.sets {
			args = append(args, "--set", s)
		}
		badCmd := exec.Command(helmPath, args...) //nolint:gosec // local helm template negative check
		if out, err := badCmd.CombinedOutput(); err == nil {
			t.Errorf("expected helm template to fail for %s, succeeded:\n%s", tc.name, string(out))
		}
	}
}
