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
	"net"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	v1alpha1 "github.com/scclabs/egress-proxy/api/v1alpha1"
)

const (
	testNSFault       = "e2e-fault"
	testNSConflict    = "e2e-conflict"
	testNSBurst       = "e2e-burst"
	testNSRecovery    = "e2e-recovery"
	disableWebhookArg = "--webhook-port=-1"
	manualOwnerKey    = "owner"
	manualOwnerVal    = "manual"
)

// TestE2E_FailFastStartupValidation proves the real binary refuses to start silently
// when given malformed CIDRs, unsafe proxy URLs, or invalid tolerations.
func TestE2E_FailFastStartupValidation(t *testing.T) {
	badInvocations := []struct {
		name string
		args []string
	}{
		{
			name: "invalid blocked CIDR",
			args: []string{disableWebhookArg, "--tenant-proxy-blocked-cidrs=10.243.0.0/33"},
		},
		{
			name: "invalid API server endpoint CIDR",
			args: []string{disableWebhookArg, "--apiserver-endpoint-cidrs=not-a-cidr"},
		},
		{
			name: "IMDS default proxy URL",
			args: []string{disableWebhookArg, "--default-proxy-url=http://169.254.169.254:80"},
		},
		{
			name: "invalid toleration effect",
			args: []string{disableWebhookArg, "--tenant-proxy-tolerations=egress=internet:InvalidEffect"},
		},
		{
			name: "invalid max CPU quantity",
			args: []string{disableWebhookArg, "--tenant-proxy-max-cpu=-1"},
		},
		{
			name: "non-positive max-concurrent-reconciles",
			args: []string{disableWebhookArg, "--max-concurrent-reconciles=0"},
		},
		{
			name: "non-positive kube-api-qps",
			args: []string{disableWebhookArg, "--kube-api-qps=0"},
		},
		{
			name: "invalid tenant-proxy-node-selector label key",
			args: []string{disableWebhookArg, "--tenant-proxy-node-selector=bad key=val"},
		},
	}

	for _, tc := range badInvocations {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, sharedBinaryPath, tc.args...) //nolint:gosec // test binary built in TestMain
			out, err := cmd.CombinedOutput()
			if err == nil {
				t.Fatalf("expected non-zero exit code for %s, got exit 0; output:\n%s", tc.name, string(out))
			}
		})
	}
}

// TestE2E_FaultsConcurrencyRecoveryAndCleanup verifies:
//   - Invalid CRD inputs rejected end-to-end by CEL & live HTTPS ValidatingWebhook
//   - Concurrent duplicate-default race + deterministic conflict resolution + metric cleanup
//   - 50-way concurrent Pod creation burst through live HTTPS MutatingWebhook
//   - Ownership conflict blocking without hijacking unmanaged resources + auto-healing once blocker removed
//   - Abrupt SIGKILL crash, fail-open Pod creation during outage, blackhole webhook timeout fail-open,
//     cold process restart recovery, finalizer Terminating cleanup, NetPol toggle cleanup, and zero orphans.
func TestE2E_FaultsConcurrencyRecoveryAndCleanup(t *testing.T) {
	c := startE2ECluster(t)
	mutURL, valURL := c.webhookURLs()
	c.installWebhooks(mutURL, valURL, 3)

	mp := c.startManager(
		"--default-inject-enabled=true",
		"--default-proxy-url="+testPlatformURL,
		"--mandatory-no-proxy=localhost,127.0.0.1,.svc.cluster.local",
		"--allowed-proxy-image-registries=registry.example.com",
		"--tenant-proxy-max-cpu=2",
		"--tenant-proxy-max-memory=2Gi",
		"--enable-tenant-proxy-network-policy=true",
		"--enable-tenant-proxy-pdb=true",
	)

	t.Run("InvalidInputsRejectedAtAdmission", func(t *testing.T) {
		runInvalidInputsE2E(t, c)
	})

	t.Run("ConcurrentBurstPodInjection", func(t *testing.T) {
		runConcurrentPodBurstE2E(t, c)
	})

	t.Run("ConcurrentDuplicateDefaultAndConflictRecovery", func(t *testing.T) {
		runDuplicateDefaultAndConflictE2E(t, c, mp)
	})

	t.Run("OwnershipConflictAndSelfHealing", func(t *testing.T) {
		runOwnershipConflictSelfHealE2E(t, c)
	})

	t.Run("StrippedManagedByLabelSelfHealing", func(t *testing.T) {
		runStrippedManagedByLabelSelfHealE2E(t, c)
	})

	t.Run("CrashOutageBlackholeTimeoutAndRestartRecovery", func(t *testing.T) {
		runCrashTimeoutRestartRecoveryE2E(t, c, mp)
	})

	t.Run("FinalizerCleanupNetPolDisableAndZeroOrphans", func(t *testing.T) {
		runFinalizerAndCleanupE2E(t, c, mp)
	})
}

func runInvalidInputsE2E(t *testing.T, c *e2eCluster) {
	ctx := context.Background()
	c.ensureNamespace(testNSFault, nil)

	overEmpty := resource.MustParse("1Gi")
	overCPU := resource.MustParse("4")
	reqCPU := resource.MustParse("1")
	limCPU := resource.MustParse("500m")

	invalidCRs := []struct {
		name string
		ep   *v1alpha1.EgressProxy
	}{
		{
			name: "reserved name platform",
			ep: &v1alpha1.EgressProxy{
				ObjectMeta: metav1.ObjectMeta{Name: "platform", Namespace: testNSFault},
				Spec:       v1alpha1.EgressProxySpec{Workload: &v1alpha1.ProxyWorkloadSpec{Image: testProxyImage, ProxyPort: 7890}},
			},
		},
		{
			name: "reserved name none",
			ep: &v1alpha1.EgressProxy{
				ObjectMeta: metav1.ObjectMeta{Name: "none", Namespace: testNSFault},
				Spec:       v1alpha1.EgressProxySpec{Workload: &v1alpha1.ProxyWorkloadSpec{Image: testProxyImage, ProxyPort: 7890}},
			},
		},
		{
			name: "name longer than 49 chars",
			ep: &v1alpha1.EgressProxy{
				ObjectMeta: metav1.ObjectMeta{Name: strings.Repeat("x", 50), Namespace: testNSFault},
				Spec:       v1alpha1.EgressProxySpec{Workload: &v1alpha1.ProxyWorkloadSpec{Image: testProxyImage, ProxyPort: 7890}},
			},
		},
		{
			name: "privileged port 80",
			ep: &v1alpha1.EgressProxy{
				ObjectMeta: metav1.ObjectMeta{Name: "priv-port", Namespace: testNSFault},
				Spec:       v1alpha1.EgressProxySpec{Workload: &v1alpha1.ProxyWorkloadSpec{Image: testProxyImage, ProxyPort: 80}},
			},
		},
		{
			name: "forbidden LD_PRELOAD env",
			ep: &v1alpha1.EgressProxy{
				ObjectMeta: metav1.ObjectMeta{Name: "ld-preload", Namespace: testNSFault},
				Spec: v1alpha1.EgressProxySpec{
					Workload: &v1alpha1.ProxyWorkloadSpec{
						Image:     testProxyImage,
						ProxyPort: 7890,
						Env:       []v1alpha1.ProxyEnvVar{{Name: "LD_PRELOAD", Value: "/tmp/x.so"}},
					},
				},
			},
		},
		{
			name: "disallowed image registry",
			ep: &v1alpha1.EgressProxy{
				ObjectMeta: metav1.ObjectMeta{Name: "bad-reg", Namespace: testNSFault},
				Spec: v1alpha1.EgressProxySpec{
					Workload: &v1alpha1.ProxyWorkloadSpec{Image: "docker.io/evil/proxy:1", ProxyPort: 7890},
				},
			},
		},
		{
			name: "oversized emptyDir limit",
			ep: &v1alpha1.EgressProxy{
				ObjectMeta: metav1.ObjectMeta{Name: "big-empty", Namespace: testNSFault},
				Spec: v1alpha1.EgressProxySpec{
					Workload: &v1alpha1.ProxyWorkloadSpec{
						Image:     testProxyImage,
						ProxyPort: 7890,
						Volumes: []v1alpha1.ProxyVolume{
							{
								Name:      "tmp",
								MountPath: "/tmp",
								EmptyDir:  &v1alpha1.ProxyEmptyDir{SizeLimit: &overEmpty},
							},
						},
					},
				},
			},
		},
		{
			name: "CPU exceeding cluster ceiling",
			ep: &v1alpha1.EgressProxy{
				ObjectMeta: metav1.ObjectMeta{Name: "big-cpu", Namespace: testNSFault},
				Spec: v1alpha1.EgressProxySpec{
					Workload: &v1alpha1.ProxyWorkloadSpec{
						Image:     testProxyImage,
						ProxyPort: 7890,
						Resources: &v1alpha1.ProxyResources{Limits: &v1alpha1.ProxyResourceList{CPU: &overCPU}},
					},
				},
			},
		},
		{
			name: "CPU request greater than limit",
			ep: &v1alpha1.EgressProxy{
				ObjectMeta: metav1.ObjectMeta{Name: "req-gt-lim", Namespace: testNSFault},
				Spec: v1alpha1.EgressProxySpec{
					Workload: &v1alpha1.ProxyWorkloadSpec{
						Image:     testProxyImage,
						ProxyPort: 7890,
						Resources: &v1alpha1.ProxyResources{
							Requests: &v1alpha1.ProxyResourceList{CPU: &reqCPU},
							Limits:   &v1alpha1.ProxyResourceList{CPU: &limCPU},
						},
					},
				},
			},
		},
		{
			name: "decimal IMDS IP SSRF bypass",
			ep: &v1alpha1.EgressProxy{
				ObjectMeta: metav1.ObjectMeta{Name: "dec-imds", Namespace: testNSFault},
				Spec:       v1alpha1.EgressProxySpec{External: &v1alpha1.ExternalProxySpec{HTTPProxy: "http://2852039166:80"}},
			},
		},
		{
			name: "GCP IMDS hostname SSRF bypass",
			ep: &v1alpha1.EgressProxy{
				ObjectMeta: metav1.ObjectMeta{Name: "gcp-imds", Namespace: testNSFault},
				Spec: v1alpha1.EgressProxySpec{
					External: &v1alpha1.ExternalProxySpec{HTTPProxy: "http://metadata.google.internal:80"},
				},
			},
		},
		{
			name: "embedded plaintext credentials in external URL",
			ep: &v1alpha1.EgressProxy{
				ObjectMeta: metav1.ObjectMeta{Name: "cred-url", Namespace: testNSFault},
				Spec: v1alpha1.EgressProxySpec{
					External: &v1alpha1.ExternalProxySpec{
						HTTPProxy: fmt.Sprintf("http://%s:%s@corp.example.com:3128", "alice", "dummy"),
					},
				},
			},
		},
	}

	for _, tc := range invalidCRs {
		if err := c.client.Create(ctx, tc.ep); err == nil {
			t.Fatalf("expected invalid EgressProxy %q to be rejected at admission", tc.name)
		}
	}

	// Verify zero invalid CRs leaked into etcd.
	list := &v1alpha1.EgressProxyList{}
	if err := c.client.List(ctx, list, client.InNamespace(testNSFault)); err != nil {
		t.Fatal(err)
	}
	if len(list.Items) != 0 {
		t.Fatalf("expected 0 CRs persisted in %s after rejections, got %d", testNSFault, len(list.Items))
	}

	// Pod referencing a non-existent EgressProxy or typo inject label must NOT block Pod creation.
	pMissing := createTestPod(t, c, testNSFault, "pod-missing-ep",
		map[string]string{v1alpha1.LabelProxy: "does-not-exist"}, false,
		[]corev1.Container{{Name: testContainerApp, Image: testBusyboxImg}}, nil)
	if len(pMissing.Spec.Containers[0].Env) != 0 {
		t.Fatalf("pod referencing missing EgressProxy should skip cleanly, got %+v",
			pMissing.Spec.Containers[0].Env)
	}

	pTypo := createTestPod(t, c, testNSFault, "pod-typo-inject",
		map[string]string{v1alpha1.LabelInject: "yes"}, false,
		[]corev1.Container{{Name: testContainerApp, Image: testBusyboxImg}}, nil)
	if envMap(pTypo.Spec.Containers[0].Env)["HTTP_PROXY"].Value != testPlatformURL {
		t.Fatalf("pod with invalid inject typo should fall back safely, got %+v",
			pTypo.Spec.Containers[0].Env)
	}
}

func runConcurrentPodBurstE2E(t *testing.T, c *e2eCluster) {
	ctx := context.Background()
	c.ensureNamespace(testNSBurst, nil)

	const burstSize = 50
	var (
		wg       sync.WaitGroup
		errCount atomic.Int32
	)
	errs := make(chan error, burstSize)

	for i := range burstSize {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			pod := &corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{
					Name:      fmt.Sprintf("burst-pod-%02d", idx),
					Namespace: testNSBurst,
				},
				Spec: corev1.PodSpec{
					Containers: []corev1.Container{{Name: testContainerApp, Image: testBusyboxImg}},
				},
			}
			if err := c.client.Create(ctx, pod); err != nil {
				errCount.Add(1)
				errs <- fmt.Errorf("pod %d create: %w", idx, err)
				return
			}
			if envMap(pod.Spec.Containers[0].Env)["HTTP_PROXY"].Value != testPlatformURL {
				errCount.Add(1)
				errs <- fmt.Errorf("pod %d missing injected HTTP_PROXY: %+v", idx, pod.Spec.Containers[0].Env)
			}
		}(i)
	}
	wg.Wait()
	close(errs)

	if errCount.Load() > 0 {
		for e := range errs {
			t.Error(e)
		}
		t.Fatalf("%d/%d concurrent burst pods failed injection", errCount.Load(), burstSize)
	}
}

func runDuplicateDefaultAndConflictE2E(t *testing.T, c *e2eCluster, mp *managerProcess) {
	ctx := context.Background()
	c.ensureNamespace(testNSConflict, nil)

	// 1. Live ValidatingWebhook rejects a second default=true CR in the same namespace.
	first := &v1alpha1.EgressProxy{
		ObjectMeta: metav1.ObjectMeta{Name: "def-first", Namespace: testNSConflict},
		Spec: v1alpha1.EgressProxySpec{
			Default:  true,
			External: &v1alpha1.ExternalProxySpec{HTTPProxy: "http://proxy-first.example.com:3128"},
		},
	}
	if err := c.client.Create(ctx, first); err != nil {
		t.Fatalf("create first default CR: %v", err)
	}

	second := &v1alpha1.EgressProxy{
		ObjectMeta: metav1.ObjectMeta{Name: "def-second", Namespace: testNSConflict},
		Spec: v1alpha1.EgressProxySpec{
			Default:  true,
			External: &v1alpha1.ExternalProxySpec{HTTPProxy: "http://proxy-second.example.com:3128"},
		},
	}
	if err := c.client.Create(ctx, second); err == nil {
		t.Fatal("expected ValidatingWebhook to reject duplicate default=true EgressProxy")
	}

	// 2. Simulate TOCTOU bypass (temporarily removing ValidatingWebhook) and verify deterministic
	//    conflict handling: earliest-created wins, DefaultUnique=False reported, metric increments,
	//    and deleting the duplicate returns conflicts metric to 0.
	c.deleteValidatingWebhook()
	// Ensure second has strictly later creationTimestamp.
	time.Sleep(1100 * time.Millisecond)
	if err := c.client.Create(ctx, second); err != nil {
		t.Fatalf("create bypassed second default CR: %v", err)
	}

	waitUntil(t, "duplicate default conflict detected on both CRs and metrics", func(ctx context.Context) (bool, error) {
		gotFirst := &v1alpha1.EgressProxy{}
		gotSecond := &v1alpha1.EgressProxy{}
		if err := c.client.Get(ctx, client.ObjectKeyFromObject(first), gotFirst); err != nil {
			return false, nil
		}
		if err := c.client.Get(ctx, client.ObjectKeyFromObject(second), gotSecond); err != nil {
			return false, nil
		}
		m := mp.ScrapeMetrics()
		return meta.IsStatusConditionFalse(gotFirst.Status.Conditions, v1alpha1.ConditionDefaultUnique) &&
			meta.IsStatusConditionFalse(gotSecond.Status.Conditions, v1alpha1.ConditionDefaultUnique) &&
			containsMetricLine(m, "egress_proxy_default_conflicts", "1"), nil
	})

	// Unmarked Pod must deterministically pick earliest-created def-first.
	pDet := createTestPod(t, c, testNSConflict, "pod-deterministic-default", nil, false,
		[]corev1.Container{{Name: testContainerApp, Image: testBusyboxImg}}, nil)
	if envMap(pDet.Spec.Containers[0].Env)["HTTP_PROXY"].Value != "http://proxy-first.example.com:3128" {
		t.Fatalf("expected deterministic winner def-first, got %+v", pDet.Spec.Containers[0].Env)
	}

	// Clean up conflicting duplicate -> first must recover to DefaultUnique=True and metric returns to 0.
	if err := c.client.Delete(ctx, second); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, "first CR DefaultUnique recovers to True and conflict metric returns to 0",
		func(ctx context.Context) (bool, error) {
			gotFirst := &v1alpha1.EgressProxy{}
			if err := c.client.Get(ctx, client.ObjectKeyFromObject(first), gotFirst); err != nil {
				return false, nil
			}
			return meta.IsStatusConditionTrue(gotFirst.Status.Conditions, v1alpha1.ConditionDefaultUnique) &&
				containsMetricLine(mp.ScrapeMetrics(), "egress_proxy_default_conflicts", "0"), nil
		})

	mutURL, valURL := c.webhookURLs()
	c.installWebhooks(mutURL, valURL, 3)
}

func runOwnershipConflictSelfHealE2E(t *testing.T, c *e2eCluster) {
	ctx := context.Background()
	ns := "e2e-owner-conflict"
	c.ensureNamespace(ns, nil)

	blockerName := v1alpha1.ManagedResourceName("blocked")
	unmanaged := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{
			Name:      blockerName,
			Namespace: ns,
			Labels:    map[string]string{manualOwnerKey: manualOwnerVal},
		},
		Spec: appsv1.DeploymentSpec{
			Selector: &metav1.LabelSelector{MatchLabels: map[string]string{manualOwnerKey: manualOwnerVal}},
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{manualOwnerKey: manualOwnerVal}},
				Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: testContainerApp, Image: testBusyboxImg}}},
			},
		},
	}
	if err := c.client.Create(ctx, unmanaged); err != nil {
		t.Fatalf("create blocking unmanaged Deployment: %v", err)
	}
	blockerUID := unmanaged.UID

	ep := &v1alpha1.EgressProxy{
		ObjectMeta: metav1.ObjectMeta{Name: "blocked", Namespace: ns},
		Spec: v1alpha1.EgressProxySpec{
			Workload: &v1alpha1.ProxyWorkloadSpec{Image: testProxyImage, ProxyPort: 7890},
		},
	}
	if err := c.client.Create(ctx, ep); err != nil {
		t.Fatalf("create blocked EgressProxy: %v", err)
	}

	waitUntil(t, "ownership conflict written to EgressProxy status", func(ctx context.Context) (bool, error) {
		got := &v1alpha1.EgressProxy{}
		if err := c.client.Get(ctx, client.ObjectKeyFromObject(ep), got); err != nil {
			return false, nil
		}
		return !got.Status.Ready && meta.IsStatusConditionFalse(got.Status.Conditions, v1alpha1.ConditionDeploymentReady), nil
	})

	// Unmanaged Deployment must NOT have been hijacked or modified.
	checkBlocker := &appsv1.Deployment{}
	if err := c.client.Get(ctx, types.NamespacedName{Namespace: ns, Name: blockerName}, checkBlocker); err != nil {
		t.Fatal(err)
	}
	if checkBlocker.UID != blockerUID || metav1.IsControlledBy(checkBlocker, ep) {
		t.Fatal("controller hijacked pre-existing unmanaged Deployment")
	}

	// Remove blocker -> controller self-heals on retry and creates the properly owned Deployment.
	if err := c.client.Delete(ctx, checkBlocker); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, "self-heal managed Deployment after blocker deletion", func(ctx context.Context) (bool, error) {
		got := &appsv1.Deployment{}
		if err := c.client.Get(ctx, types.NamespacedName{Namespace: ns, Name: blockerName}, got); err != nil {
			return false, nil
		}
		return metav1.IsControlledBy(got, ep), nil
	})
}

func runStrippedManagedByLabelSelfHealE2E(t *testing.T, c *e2eCluster) {
	ctx := context.Background()
	ns := "e2e-label-heal"
	c.ensureNamespace(ns, nil)

	ep := &v1alpha1.EgressProxy{
		ObjectMeta: metav1.ObjectMeta{Name: "label-heal", Namespace: ns},
		Spec: v1alpha1.EgressProxySpec{
			Workload: &v1alpha1.ProxyWorkloadSpec{Image: testProxyImage, ProxyPort: 7890},
		},
	}
	if err := c.client.Create(ctx, ep); err != nil {
		t.Fatalf("create EgressProxy: %v", err)
	}

	npKey := types.NamespacedName{Namespace: ns, Name: v1alpha1.ManagedNetPolName(ep.Name)}
	waitUntil(t, "managed NetworkPolicy created", func(ctx context.Context) (bool, error) {
		return c.client.Get(ctx, npKey, &networkingv1.NetworkPolicy{}) == nil, nil
	})

	// Strip app.kubernetes.io/managed-by (evicting it from the label-filtered informer cache)
	// and clear its anti-SSRF egress rules; the controller must heal both instead of looping.
	np := &networkingv1.NetworkPolicy{}
	if err := c.client.Get(ctx, npKey, np); err != nil {
		t.Fatal(err)
	}
	delete(np.Labels, v1alpha1.LabelManagedBy)
	np.Spec.Egress = nil
	if err := c.client.Update(ctx, np); err != nil {
		t.Fatalf("tamper NetworkPolicy label and egress rules: %v", err)
	}

	waitUntil(t, "managed NetworkPolicy label and anti-SSRF egress self-healed",
		func(ctx context.Context) (bool, error) {
			got := &networkingv1.NetworkPolicy{}
			if err := c.client.Get(ctx, npKey, got); err != nil {
				return false, nil
			}
			return got.Labels[v1alpha1.LabelManagedBy] == v1alpha1.ValueManagedBy && len(got.Spec.Egress) >= 2, nil
		})
}

func runCrashTimeoutRestartRecoveryE2E(t *testing.T, c *e2eCluster, mp *managerProcess) {
	ctx := context.Background()
	c.ensureNamespace(testNSRecovery, nil)

	// 1. Hard-crash manager with SIGKILL (simulating OOMKill/node crash).
	mp.KillHard()

	// 2. During complete webhook outage, Pod creation MUST NOT block (failurePolicy: Ignore).
	pOutage := createTestPod(t, c, testNSRecovery, "pod-during-crash", nil, false,
		[]corev1.Container{{Name: testContainerApp, Image: testBusyboxImg}}, nil)
	if len(pOutage.Spec.Containers[0].Env) != 0 {
		t.Fatalf("expected uninjected fail-open pod while manager is down, got %+v", pOutage.Spec.Containers[0].Env)
	}

	// 3. Point MutatingWebhook to a hanging TCP blackhole (accepts connection, never writes response)
	//    with timeoutSeconds=1 to prove timeout fail-open resilience.
	blackholeLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen blackhole: %v", err)
	}
	var connsMu sync.Mutex
	var heldConns []net.Conn
	go func() {
		for {
			conn, acceptErr := blackholeLn.Accept()
			if acceptErr != nil {
				return
			}
			connsMu.Lock()
			heldConns = append(heldConns, conn)
			connsMu.Unlock()
		}
	}()
	defer func() {
		_ = blackholeLn.Close()
		connsMu.Lock()
		for _, conn := range heldConns {
			_ = conn.Close()
		}
		connsMu.Unlock()
	}()

	blackholeURL := fmt.Sprintf("https://%s/mutate--v1-pod", blackholeLn.Addr().String())
	c.installWebhooks(blackholeURL, "", 1)

	startTimeout := time.Now()
	pBlackhole := createTestPod(t, c, testNSRecovery, "pod-during-blackhole-timeout", nil, false,
		[]corev1.Container{{Name: testContainerApp, Image: testBusyboxImg}}, nil)
	elapsed := time.Since(startTimeout)
	if len(pBlackhole.Spec.Containers[0].Env) != 0 {
		t.Fatalf("expected fail-open pod during blackhole timeout, got %+v", pBlackhole.Spec.Containers[0].Env)
	}
	if elapsed > 6*time.Second {
		t.Fatalf("blackhole webhook timeout took too long (%s), expected fail-open near 1s timeout", elapsed)
	}

	// 4. Create an EgressProxy while manager is down (temporarily remove ValidatingWebhook so CR enters etcd).
	c.deleteValidatingWebhook()
	epWhileDown := &v1alpha1.EgressProxy{
		ObjectMeta: metav1.ObjectMeta{Name: "created-while-down", Namespace: testNSRecovery},
		Spec: v1alpha1.EgressProxySpec{
			Default:    true,
			AutoInject: new(true),
			Workload:   &v1alpha1.ProxyWorkloadSpec{Image: testProxyImage, ProxyPort: 7890},
		},
	}
	if err := c.client.Create(ctx, epWhileDown); err != nil {
		t.Fatalf("create EgressProxy while manager down: %v", err)
	}

	// 5. Restore real webhooks and cold-restart egress-proxy binary.
	mutURL, valURL := c.webhookURLs()
	c.installWebhooks(mutURL, valURL, 3)
	mp.Restart()

	// Verify CR created during outage is automatically reconciled and synced to PolicyStore after cold restart.
	depKey := types.NamespacedName{Namespace: testNSRecovery, Name: v1alpha1.ManagedResourceName(epWhileDown.Name)}
	waitUntil(t, "EgressProxy created during outage reconciled after restart", func(ctx context.Context) (bool, error) {
		gotDep := &appsv1.Deployment{}
		gotEP := &v1alpha1.EgressProxy{}
		return c.client.Get(ctx, depKey, gotDep) == nil &&
			c.client.Get(ctx, client.ObjectKeyFromObject(epWhileDown), gotEP) == nil &&
			gotEP.Status.Mode == v1alpha1.ModeWorkload &&
			strings.Contains(mp.ScrapeMetrics(), `name="created-while-down",namespace="e2e-recovery"`), nil
	})

	// Verify newly created Pod immediately receives accurate tenant proxy injection after restart.
	pRecovered := createTestPod(t, c, testNSRecovery, "pod-after-restart", nil, false,
		[]corev1.Container{{Name: testContainerApp, Image: testBusyboxImg}}, nil)
	wantURL := "http://eproxy-created-while-down.e2e-recovery.svc.cluster.local:7890"
	if envMap(pRecovered.Spec.Containers[0].Env)["HTTP_PROXY"].Value != wantURL {
		t.Fatalf("post-restart Pod expected %q, got %+v", wantURL, pRecovered.Spec.Containers[0].Env)
	}
}

func runFinalizerAndCleanupE2E(t *testing.T, c *e2eCluster, mp *managerProcess) {
	ctx := context.Background()
	epKey := types.NamespacedName{Namespace: testNSRecovery, Name: "created-while-down"}
	npKey := types.NamespacedName{Namespace: testNSRecovery, Name: v1alpha1.ManagedNetPolName("created-while-down")}

	// 1. Restart with --enable-tenant-proxy-network-policy=false -> controller cleans up existing managed NetPol.
	if err := mp.StopGraceful(10 * time.Second); err != nil {
		t.Fatalf("graceful SIGTERM shutdown failed: %v", err)
	}
	mp.Restart(
		"--default-inject-enabled=true",
		"--default-proxy-url="+testPlatformURL,
		"--mandatory-no-proxy=localhost,127.0.0.1,.svc.cluster.local",
		"--enable-tenant-proxy-network-policy=false",
		"--enable-tenant-proxy-pdb=true",
	)
	waitUntil(t, "managed NetworkPolicy deleted when feature disabled", func(ctx context.Context) (bool, error) {
		return apierrors.IsNotFound(c.client.Get(ctx, npKey, &networkingv1.NetworkPolicy{})), nil
	})

	// 2. Attach external finalizer and delete CR -> verify Status.Ready=false (Terminating)
	//    and PodMutator stops using terminating CR immediately.
	ep := &v1alpha1.EgressProxy{}
	if err := c.client.Get(ctx, epKey, ep); err != nil {
		t.Fatal(err)
	}
	ep.Finalizers = []string{"e2e.scclabs.dev/hold"}
	if err := c.client.Update(ctx, ep); err != nil {
		t.Fatal(err)
	}
	if err := c.client.Delete(ctx, ep); err != nil {
		t.Fatal(err)
	}

	waitUntil(t, "Terminating status set on deleting EgressProxy", func(ctx context.Context) (bool, error) {
		got := &v1alpha1.EgressProxy{}
		if err := c.client.Get(ctx, epKey, got); err != nil {
			return false, nil
		}
		cond := meta.FindStatusCondition(got.Status.Conditions, v1alpha1.ConditionReady)
		return !got.Status.Ready && cond != nil && cond.Reason == "Terminating", nil
	})

	// Unmarked Pod in testNSRecovery must fall back to platform proxy instead of terminating tenant CR.
	pFallback := createTestPod(t, c, testNSRecovery, "pod-while-cr-terminating", nil, false,
		[]corev1.Container{{Name: testContainerApp, Image: testBusyboxImg}}, nil)
	if envMap(pFallback.Spec.Containers[0].Env)["HTTP_PROXY"].Value != testPlatformURL {
		t.Fatalf("expected fallback to platform proxy while CR terminating, got %+v",
			pFallback.Spec.Containers[0].Env)
	}

	// 3. Remove finalizer -> CR fully deleted -> Prometheus metric disappears completely (zero zombie series!).
	if err := c.client.Get(ctx, epKey, ep); err != nil {
		t.Fatal(err)
	}
	ep.Finalizers = nil
	if err := c.client.Update(ctx, ep); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, "EgressProxy fully deleted and metric purged", func(ctx context.Context) (bool, error) {
		if !apierrors.IsNotFound(c.client.Get(ctx, epKey, &v1alpha1.EgressProxy{})) {
			return false, nil
		}
		return !strings.Contains(mp.ScrapeMetrics(), `name="created-while-down"`), nil
	})

	// 4. Verify graceful SIGTERM returns exit code 0 cleanly.
	if err := mp.StopGraceful(10 * time.Second); err != nil {
		t.Fatalf("final graceful SIGTERM shutdown failed: %v", err)
	}
}
