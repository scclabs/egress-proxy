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
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	v1alpha1 "github.com/scclabs/egress-proxy/api/v1alpha1"
)

const (
	testTenantProxy   = "overseas"
	testOlderProxy    = "zeta"
	testTenantNS      = "tenant-a"
	reasonClusterPlat = "cluster-default-platform"
)

func TestMergeNoProxyAndExistingMerge(t *testing.T) {
	mandatory := []string{"localhost", "127.0.0.1", ".svc.cluster.local"}
	got := MergeNoProxy(mandatory, []string{" .corp.internal , localhost ", "git.myteam.local", ".corp.internal"})
	want := "localhost,127.0.0.1,.svc.cluster.local,.corp.internal,git.myteam.local"
	if got != want {
		t.Fatalf("MergeNoProxy() = %q, want %q", got, want)
	}

	// Empty container NO_PROXY must be replaced with mandatory entries.
	merged, changed := MergeExistingNoProxy(want, "")
	if !changed || merged != want {
		t.Fatalf("MergeExistingNoProxy empty = (%q, %v), want (%q, true)", merged, changed, want)
	}

	// Partial container NO_PROXY merges mandatory entries first and preserves custom entries.
	merged, changed = MergeExistingNoProxy("localhost,.svc.cluster.local", "custom.internal,localhost")
	if !changed || merged != "localhost,.svc.cluster.local,custom.internal" {
		t.Fatalf("MergeExistingNoProxy partial = (%q, %v)", merged, changed)
	}

	// Already identical NO_PROXY reports no change.
	merged, changed = MergeExistingNoProxy(want, want)
	if changed || merged != want {
		t.Fatalf("MergeExistingNoProxy identical = (%q, %v)", merged, changed)
	}
}

func TestDefaultExemptNamespacesFreeOfExternalCoupling(t *testing.T) {
	exempt := DefaultExemptNamespaces("custom-proxy-ns")
	if !slices.Contains(exempt, "kube-system") || !slices.Contains(exempt, "custom-proxy-ns") {
		t.Fatalf("unexpected default exempt namespaces: %v", exempt)
	}
	for _, forbidden := range []string{"devbox-system", "sshgw-system", "harbor"} {
		if slices.Contains(exempt, forbidden) {
			t.Fatalf("default exempt namespaces must not hardcode external namespace %q", forbidden)
		}
	}
}

func TestValidateProxyURLSecurity(t *testing.T) {
	validUnauth := []string{
		"http://egress-proxy-public.egress-proxy-system.svc.cluster.local:3128",
		"https://proxy.corp.example:8443",
		"http://10.96.0.10:3128",
		"http://eproxy-overseas.tenant-a.svc.cluster.local:7890/",
		"http://my-proxy:3128",
	}
	for _, u := range validUnauth {
		if err := ValidateProxyURL(u, false); err != nil {
			t.Errorf("ValidateProxyURL(%q, false) unexpected error: %v", u, err)
		}
	}

	// Embedded credentials are rejected when allowCredentials=false, allowed when true.
	if err := ValidateProxyURL("http://user:pass@10.96.0.10:3128", false); err == nil {
		t.Error("expected embedded credentials to be rejected when allowCredentials=false")
	}
	if err := ValidateProxyURL("http://user:pass@10.96.0.10:3128", true); err != nil {
		t.Errorf("expected embedded credentials to pass when allowCredentials=true, got %v", err)
	}

	invalid := []string{
		"",
		"socks5://my-proxy:7890",
		"http://localhost:7890",
		"http://sub.localhost:7890",
		"http://127.0.0.1:7890",
		"http://[::1]:7890",
		"http://[::]:7890",
		"http://[::169.254.169.254]:80",
		"http://[::127.0.0.1]:80",
		"http://[2001:db8::1%25eth0]:80",
		"http://0.0.0.0:7890",
		"http://0.1.2.3:7890",
		"http://169.254.169.254:80",
		"http://100.100.100.200:80",
		"http://[fd00:ec2::254]:80",
		"http://[::ffff:169.254.169.254]:80",
		"http://[64:ff9b::169.254.169.254]:80",
		"http://[2002:a9fe:a9fe::]:80",
		"http://224.0.0.1:80",
		"http://[ff02::1]:80",
		// Non-standard numeric / octal / hex / shorthand IPv4 SSRF bypass attempts.
		"http://2852039166:80",
		"http://2130706433:80",
		"http://0x7f000001:80",
		"http://0177.0.0.1:80",
		"http://127.1:80",
		// Cloud IMDS and reverse-DNS domains.
		"http://metadata.google.internal:80",
		"http://metadata.goog:80",
		"http://instance-data:80",
		"http://1.0.0.127.in-addr.arpa:80",
		// Malformed URL structure / invalid ports / whitespace.
		"http://proxy.example.com:3128/subpath",
		"http://proxy.example.com:3128?foo=bar",
		"http://proxy.example.com:0",
		"http://proxy.example.com:70000",
		"http://proxy.example.com:",
		"http://:3128",
		"http://proxy.example.com:3128\nX-Injected: 1",
	}
	for _, u := range invalid {
		if err := ValidateProxyURL(u, true); err == nil {
			t.Errorf("ValidateProxyURL(%q) expected error, got nil", u)
		}
	}

	// Malformed URL containing credentials must never leak credentials in the error message.
	secretToken := "SuperSecretPass999"
	if err := ValidateProxyURL("http://alice:"+secretToken+"@bad[host:3128", true); err == nil {
		t.Fatal("expected malformed URL error, got nil")
	} else if strings.Contains(err.Error(), secretToken) {
		t.Fatalf("ValidateProxyURL error leaked credentials: %q", err.Error())
	}
}

func TestFoldCIDRsEliminatesRedundantSubnets(t *testing.T) {
	in := []netip.Prefix{
		netip.MustParsePrefix("100.64.0.0/10"),
		netip.MustParsePrefix("100.100.100.200/32"),
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("10.96.0.1/32"),
		netip.MustParsePrefix("198.51.100.1/32"),
	}
	got := FoldCIDRs(in)
	want := []string{"10.0.0.0/8", "100.64.0.0/10", "198.51.100.1/32"}
	if !slices.Equal(got, want) {
		t.Fatalf("FoldCIDRs() = %v, want %v", got, want)
	}
}

func TestCompileConfigFailFastAndParsers(t *testing.T) {
	// Invalid CIDR must fail fast instead of being silently dropped.
	if _, err := CompileConfig(RawConfig{TenantProxyBlockedCIDRs: []string{"10.243.0.0/33"}}); err == nil {
		t.Fatal("expected invalid CIDR in TenantProxyBlockedCIDRs to fail fast")
	}
	if _, err := CompileConfig(RawConfig{APIServerEndpointCIDRs: []string{"not-a-cidr"}}); err == nil {
		t.Fatal("expected invalid CIDR in APIServerEndpointCIDRs to fail fast")
	}

	tols, err := ParseTolerations("egress=internet:NoSchedule,dedicated:NoExecute")
	if err != nil {
		t.Fatalf("ParseTolerations unexpected error: %v", err)
	}
	if len(tols) != 2 || tols[0].Operator != corev1.TolerationOpEqual || tols[1].Operator != corev1.TolerationOpExists {
		t.Fatalf("unexpected parsed tolerations: %+v", tols)
	}
	if _, err := ParseTolerations("key=val:BogusEffect"); err == nil {
		t.Fatal("expected invalid toleration effect to error")
	}
	if _, err := ParseKVMap("bad key=value"); err == nil {
		t.Fatal("expected invalid label key in ParseKVMap to error")
	}
	if _, err := ParseKVMap("egress-pool=bad value"); err == nil {
		t.Fatal("expected invalid label value in ParseKVMap to error")
	}

	cfg, err := CompileConfig(RawConfig{
		DefaultInjectEnabled:           true,
		DefaultProxyURL:                "http://egress-proxy-public.egress-proxy-system.svc.cluster.local:3128",
		MandatoryNoProxy:               DefaultMandatoryNoProxy(),
		ExemptNamespaces:               DefaultExemptNamespaces("egress-proxy-system"),
		TenantProxyBlockedCIDRs:        []string{"100.100.100.200/32", "203.0.113.0/24"},
		APIServerEndpointCIDRs:         []string{"198.51.100.10/32"},
		EnableTenantProxyNetworkPolicy: true,
		EnableIPv6NetworkPolicy:        true,
		KubernetesServiceHost:          "198.51.100.11",
	})
	if err != nil {
		t.Fatalf("CompileConfig unexpected error: %v", err)
	}
	if slices.Contains(cfg.BlockedCIDRsV4, "100.100.100.200/32") {
		t.Fatalf("expected 100.100.100.200/32 to be folded into 100.64.0.0/10, got %v", cfg.BlockedCIDRsV4)
	}
	if !slices.Contains(cfg.BlockedCIDRsV4, "203.0.113.0/24") || !slices.Contains(cfg.BlockedCIDRsV4, "198.51.100.10/32") ||
		!slices.Contains(cfg.BlockedCIDRsV4, "198.51.100.11/32") || !slices.Contains(cfg.BlockedCIDRsV4, "224.0.0.0/4") {
		t.Fatalf("missing expected v4 blocked CIDRs: %v", cfg.BlockedCIDRsV4)
	}
	if !slices.Contains(cfg.BlockedCIDRsV6, "::/96") || !slices.Contains(cfg.BlockedCIDRsV6, "ff00::/8") {
		t.Fatalf("missing expected v6 blocked CIDRs: %v", cfg.BlockedCIDRsV6)
	}
}

func TestValidateImageAllowed(t *testing.T) {
	if err := ValidateImageAllowed("ubuntu/squid:latest", nil); err != nil {
		t.Fatalf("empty allowlist should permit any image, got %v", err)
	}
	if err := ValidateImageAllowed("   ", nil); err == nil {
		t.Fatal("whitespace-only image must be rejected")
	}
	if err := ValidateImageAllowed("registry.corp.example/proxy:v1 --extra", nil); err == nil {
		t.Fatal("image containing whitespace must be rejected")
	}
	allow := []string{"registry.corp.example", "ghcr.io/myorg"}
	if err := ValidateImageAllowed("registry.corp.example/proxy:v1", allow); err != nil {
		t.Fatalf("expected allowed registry to pass, got %v", err)
	}
	if err := ValidateImageAllowed("ghcr.io/myorg/proxy:v2", allow); err != nil {
		t.Fatalf("expected allowed prefix to pass, got %v", err)
	}
	if err := ValidateImageAllowed("ghcr.io/otherorg/proxy:v2", allow); err == nil {
		t.Fatal("expected disallowed org prefix to fail")
	}
	if err := ValidateImageAllowed("docker.io/library/nginx:latest", allow); err == nil {
		t.Fatal("expected disallowed registry to fail")
	}
	// Uppercase LOCALHOST must not be misclassified as docker.io.
	if err := ValidateImageAllowed("LOCALHOST/evil:v1", []string{"docker.io"}); err == nil {
		t.Fatal("expected uppercase LOCALHOST image to be rejected when only docker.io is allowed")
	}
}

func TestResolveDecisionMatrix(t *testing.T) {
	tests := []struct {
		name        string
		in          DecisionInput
		want        Decision
		wantWarning bool
	}{
		{
			name: "direct-egress default without proxy",
			in:   DecisionInput{ClusterDefaultEnabled: false, PlatformProxyEnabled: false},
			want: Decision{Inject: false, Kind: TargetNone, Reason: ReasonInjectionDisabled},
		},
		{
			name: "tenant proxy with autoInject=false skips unmarked pod",
			in: DecisionInput{
				ClusterDefaultEnabled: false,
				PlatformProxyEnabled:  false,
				DefaultTenantProxy:    testTenantProxy,
				DefaultTenantAuto:     new(false),
			},
			want: Decision{Inject: false, Kind: TargetNone, Reason: ReasonInjectionDisabled},
		},
		{
			name: "NS disabled but single pod opts in via inject=true",
			in: DecisionInput{
				ClusterDefaultEnabled: false,
				PlatformProxyEnabled:  false,
				NamespaceInjectState:  InjectOff,
				DefaultTenantProxy:    testTenantProxy,
				PodInjectLabel:        v1alpha1.InjectTrue,
			},
			want: Decision{Inject: true, Kind: TargetTenant, TenantProxyName: testTenantProxy, Reason: "namespace-default-tenant"},
		},
		{
			name: "NS disabled but single pod picks named proxy directly",
			in: DecisionInput{
				ClusterDefaultEnabled: false,
				PlatformProxyEnabled:  false,
				NamespaceInjectState:  InjectOff,
				PodProxyLabel:         "jp-exit",
			},
			want: Decision{Inject: true, Kind: TargetTenant, TenantProxyName: "jp-exit", Reason: "pod-explicit-tenant"},
		},
		{
			name: "tenant autoInject=true injects unmarked pod",
			in: DecisionInput{
				ClusterDefaultEnabled: false,
				PlatformProxyEnabled:  false,
				DefaultTenantProxy:    testTenantProxy,
				DefaultTenantAuto:     new(true),
			},
			want: Decision{Inject: true, Kind: TargetTenant, TenantProxyName: testTenantProxy, Reason: "namespace-default-tenant"},
		},
		{
			name: "tenant autoInject=true respects pod inject=false",
			in: DecisionInput{
				ClusterDefaultEnabled: false,
				PlatformProxyEnabled:  false,
				DefaultTenantProxy:    testTenantProxy,
				DefaultTenantAuto:     new(true),
				PodInjectLabel:        v1alpha1.InjectFalse,
			},
			want: Decision{Inject: false, Kind: TargetNone, Reason: "pod-opt-out"},
		},
		{
			name: "pod asks for platform when public proxy disabled",
			in: DecisionInput{
				ClusterDefaultEnabled: false,
				PlatformProxyEnabled:  false,
				PodProxyLabel:         v1alpha1.ProxyTargetPlatform,
			},
			want: Decision{Inject: false, Kind: TargetNone, Reason: "platform-proxy-unavailable"},
		},
		{
			name: "air-gapped default falls back to platform public proxy",
			in:   DecisionInput{ClusterDefaultEnabled: true, PlatformProxyEnabled: true},
			want: Decision{Inject: true, Kind: TargetPlatform, Reason: reasonClusterPlat},
		},
		{
			name: "air-gapped tenant default overridden to platform by training pod",
			in: DecisionInput{
				ClusterDefaultEnabled: true,
				PlatformProxyEnabled:  true,
				DefaultTenantProxy:    testTenantProxy,
				DefaultTenantAuto:     new(true),
				PodProxyLabel:         v1alpha1.ProxyTargetPlatform,
			},
			want: Decision{Inject: true, Kind: TargetPlatform, Reason: "pod-explicit-platform"},
		},
		{
			name: "NS admin label false overrides tenant autoInject=true",
			in: DecisionInput{
				ClusterDefaultEnabled: true,
				PlatformProxyEnabled:  true,
				NamespaceInjectState:  InjectOff,
				DefaultTenantProxy:    testTenantProxy,
				DefaultTenantAuto:     new(true),
			},
			want: Decision{Inject: false, Kind: TargetNone, Reason: ReasonInjectionDisabled},
		},
		{
			name: "Exempt namespace always skipped even with pod inject=true",
			in: DecisionInput{
				ClusterDefaultEnabled: true,
				PlatformProxyEnabled:  true,
				ExemptNamespace:       true,
				PodInjectLabel:        v1alpha1.InjectTrue,
			},
			want: Decision{Inject: false, Kind: TargetNone, Reason: "exempt-namespace"},
		},
		{
			name: "HostNetwork pod always skipped",
			in: DecisionInput{
				ClusterDefaultEnabled: true,
				PlatformProxyEnabled:  true,
				HostNetwork:           true,
				PodInjectLabel:        v1alpha1.InjectTrue,
			},
			want: Decision{Inject: false, Kind: TargetNone, Reason: "host-network"},
		},
		{
			name: "Invalid pod inject label emits warning and falls back to defaults",
			in: DecisionInput{
				ClusterDefaultEnabled: true,
				PlatformProxyEnabled:  true,
				PodInjectLabel:        "yes",
			},
			want:        Decision{Inject: true, Kind: TargetPlatform, Reason: reasonClusterPlat},
			wantWarning: true,
		},
		{
			name: "Invalid namespace inject label emits warning and falls back to defaults",
			in: DecisionInput{
				ClusterDefaultEnabled: true,
				PlatformProxyEnabled:  true,
				NamespaceInjectState:  InjectInvalid,
			},
			want:        Decision{Inject: true, Kind: TargetPlatform, Reason: reasonClusterPlat},
			wantWarning: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := ResolveDecision(tc.in)
			if tc.wantWarning {
				if got.Warning == "" {
					t.Fatal("expected non-empty Warning for invalid inject label")
				}
				got.Warning = ""
			} else if got.Warning != "" {
				t.Fatalf("unexpected Warning: %q", got.Warning)
			}
			if got != tc.want {
				t.Fatalf("ResolveDecision() = %+v, want %+v", got, tc.want)
			}
		})
	}
}

func TestPolicyStoreDeterministicDefaultsAndTrimTransform(t *testing.T) {
	cfg, err := CompileConfig(RawConfig{
		MandatoryNoProxy: []string{"localhost", ".svc.cluster.local"},
	})
	if err != nil {
		t.Fatal(err)
	}
	store := NewPolicyStore(cfg)
	if store.HasSynced() {
		t.Fatal("expected HasSynced() to be false before informer registrations")
	}

	// Unlabeled namespaces must not be retained in the snapshot map or trigger snapshot churn.
	snapBefore := store.Load()
	store.UpsertNamespace(&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "plain-ns"}})
	if store.Load() != snapBefore || len(store.Load().Namespaces) != 0 {
		t.Fatal("expected unlabeled namespace to be omitted without publishing a new snapshot")
	}

	ns := &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{
			Name:        "infra-ns",
			Labels:      map[string]string{v1alpha1.LabelExempt: "true", "other": "drop-me"},
			Annotations: map[string]string{"huge": strings.Repeat("x", 1024)},
		},
	}
	trimmedObj, err := TrimNamespaceTransform(ns)
	if err != nil {
		t.Fatal(err)
	}
	trimmedNS := trimmedObj.(*corev1.Namespace)
	if trimmedNS.Annotations != nil || trimmedNS.Labels["other"] != "" || trimmedNS.Labels[v1alpha1.LabelExempt] != "true" {
		t.Fatalf("TrimNamespaceTransform did not strip extraneous fields: %+v", trimmedNS)
	}
	store.UpsertNamespace(trimmedNS)
	if !store.Load().Namespaces["infra-ns"].Exempt {
		t.Fatal("expected infra-ns to be marked exempt in snapshot")
	}

	// Deterministic default tie-breaking: earlier creationTimestamp wins even if inserted second.
	t1 := metav1.NewTime(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	t2 := metav1.NewTime(time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC))
	epNewer := &v1alpha1.EgressProxy{
		ObjectMeta: metav1.ObjectMeta{Name: "alpha", Namespace: testTenantNS, CreationTimestamp: t2},
		Spec: v1alpha1.EgressProxySpec{
			Default:  true,
			Workload: &v1alpha1.ProxyWorkloadSpec{Image: "img:1", ProxyPort: 7890},
		},
		Status: v1alpha1.EgressProxyStatus{Ready: true},
	}
	epOlder := &v1alpha1.EgressProxy{
		ObjectMeta: metav1.ObjectMeta{Name: testOlderProxy, Namespace: testTenantNS, CreationTimestamp: t1},
		Spec: v1alpha1.EgressProxySpec{
			Default:  true,
			Workload: &v1alpha1.ProxyWorkloadSpec{Image: "img:1", ProxyPort: 7891},
		},
		Status: v1alpha1.EgressProxyStatus{Ready: true},
	}
	store.UpsertEgressProxy(epNewer)
	store.UpsertEgressProxy(epOlder)

	snap := store.Load()
	if snap.DefaultByNS[testTenantNS] == nil || snap.DefaultByNS[testTenantNS].Name != testOlderProxy {
		t.Fatalf("expected earliest-created %q to win default tie-break, got %+v", testOlderProxy, snap.DefaultByNS[testTenantNS])
	}
	if len(snap.DefaultConflicts[testTenantNS]) != 2 {
		t.Fatalf("expected 2 conflicting defaults recorded, got %v", snap.DefaultConflicts[testTenantNS])
	}

	// Switching mode updates metrics sample cleanly without retaining the old mode.
	epOlder.Spec.Workload = nil
	epOlder.Spec.External = &v1alpha1.ExternalProxySpec{
		AuthSecretRef: &v1alpha1.ProxyAuthSecretRef{Name: "corp-auth"},
	}
	store.UpsertEgressProxy(epOlder)
	snap = store.Load()
	modesForZeta := 0
	for _, m := range snap.Metrics {
		if m.Name == testOlderProxy {
			modesForZeta++
			if m.Mode != v1alpha1.ModeExternal {
				t.Fatalf("expected zeta metric mode External, got %s", m.Mode)
			}
		}
	}
	if modesForZeta != 1 {
		t.Fatalf("expected exactly 1 metric sample for zeta after mode switch, got %d", modesForZeta)
	}

	// Redundant identical UpsertEgressProxy must not allocate/publish a new snapshot.
	snapStable := store.Load()
	store.UpsertEgressProxy(epOlder)
	if store.Load() != snapStable {
		t.Fatal("expected identical UpsertEgressProxy to short-circuit without republishing snapshot")
	}

	// Delete callback fires with deleted (namespace, name).
	var deletedNS, deletedName string
	store.SetOnProxyDeleted(func(ns, name string) {
		deletedNS, deletedName = ns, name
	})
	store.DeleteEgressProxy(testTenantNS, testOlderProxy)
	if deletedNS != testTenantNS || deletedName != testOlderProxy {
		t.Fatalf("expected onProxyDeleted(%s, %s), got (%s, %s)", testTenantNS, testOlderProxy, deletedNS, deletedName)
	}
}
