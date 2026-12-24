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

package config

import "testing"

const testTenantProxy = "overseas"

func TestMergeNoProxyPreservesMandatoryAndDeduplicates(t *testing.T) {
	mandatory := []string{"localhost", "127.0.0.1", ".svc.cluster.local"}
	got := MergeNoProxy(mandatory, []string{" .corp.internal , localhost ", "git.myteam.local", ".corp.internal"})
	want := "localhost,127.0.0.1,.svc.cluster.local,.corp.internal,git.myteam.local"
	if got != want {
		t.Fatalf("MergeNoProxy() = %q, want %q", got, want)
	}
}

func TestIsReservedProxyName(t *testing.T) {
	if !IsReservedProxyName(ProxyTargetPlatform) || !IsReservedProxyName("none") {
		t.Fatal("expected platform and none to be reserved")
	}
	if IsReservedProxyName(testTenantProxy) {
		t.Fatal("expected overseas not to be reserved")
	}
}

func TestResolveDecisionMatrix(t *testing.T) {
	tests := []struct {
		name string
		in   DecisionInput
		want Decision
	}{
		{
			name: "RTX default direct without proxy",
			in:   DecisionInput{ClusterDefaultEnabled: false, PlatformProxyEnabled: false},
			want: Decision{Inject: false, Kind: TargetNone, Reason: ReasonInjectionDisabled},
		},
		{
			name: "RTX tenant proxy with autoInject=false skips unmarked pod",
			in: DecisionInput{
				ClusterDefaultEnabled: false,
				PlatformProxyEnabled:  false,
				DefaultTenantProxy:    testTenantProxy,
				DefaultTenantAuto:     new(false),
			},
			want: Decision{Inject: false, Kind: TargetNone, Reason: ReasonInjectionDisabled},
		},
		{
			name: "RTX NS disabled but single pod opts in via inject=true",
			in: DecisionInput{
				ClusterDefaultEnabled: false,
				PlatformProxyEnabled:  false,
				NamespaceInjectLabel:  InjectFalse,
				DefaultTenantProxy:    testTenantProxy,
				PodInjectLabel:        InjectTrue,
			},
			want: Decision{Inject: true, Kind: TargetTenant, TenantProxyName: testTenantProxy, Reason: "namespace-default-tenant"},
		},
		{
			name: "RTX NS disabled but single pod picks named proxy directly",
			in: DecisionInput{
				ClusterDefaultEnabled: false,
				PlatformProxyEnabled:  false,
				NamespaceInjectLabel:  InjectFalse,
				PodProxyLabel:         "jp-exit",
			},
			want: Decision{Inject: true, Kind: TargetTenant, TenantProxyName: "jp-exit", Reason: "pod-explicit-tenant"},
		},
		{
			name: "RTX tenant autoInject=true injects unmarked pod",
			in: DecisionInput{
				ClusterDefaultEnabled: false,
				PlatformProxyEnabled:  false,
				DefaultTenantProxy:    testTenantProxy,
				DefaultTenantAuto:     new(true),
			},
			want: Decision{Inject: true, Kind: TargetTenant, TenantProxyName: testTenantProxy, Reason: "namespace-default-tenant"},
		},
		{
			name: "RTX tenant autoInject=true respects pod inject=false",
			in: DecisionInput{
				ClusterDefaultEnabled: false,
				PlatformProxyEnabled:  false,
				DefaultTenantProxy:    testTenantProxy,
				DefaultTenantAuto:     new(true),
				PodInjectLabel:        InjectFalse,
			},
			want: Decision{Inject: false, Kind: TargetNone, Reason: "pod-opt-out"},
		},
		{
			name: "RTX pod asks for platform when public proxy disabled",
			in: DecisionInput{
				ClusterDefaultEnabled: false,
				PlatformProxyEnabled:  false,
				PodProxyLabel:         ProxyTargetPlatform,
			},
			want: Decision{Inject: false, Kind: TargetNone, Reason: "platform-proxy-unavailable"},
		},
		{
			name: "HB default falls back to platform public proxy",
			in:   DecisionInput{ClusterDefaultEnabled: true, PlatformProxyEnabled: true},
			want: Decision{Inject: true, Kind: TargetPlatform, Reason: "cluster-default-platform"},
		},
		{
			name: "HB tenant default proxy overridden to platform by training pod",
			in: DecisionInput{
				ClusterDefaultEnabled: true,
				PlatformProxyEnabled:  true,
				DefaultTenantProxy:    testTenantProxy,
				DefaultTenantAuto:     new(true),
				PodProxyLabel:         ProxyTargetPlatform,
			},
			want: Decision{Inject: true, Kind: TargetPlatform, Reason: "pod-explicit-platform"},
		},
		{
			name: "HB NS admin label false overrides tenant autoInject=true",
			in: DecisionInput{
				ClusterDefaultEnabled: true,
				PlatformProxyEnabled:  true,
				NamespaceInjectLabel:  InjectFalse,
				DefaultTenantProxy:    testTenantProxy,
				DefaultTenantAuto:     new(true),
			},
			want: Decision{Inject: false, Kind: TargetNone, Reason: ReasonInjectionDisabled},
		},
		{
			name: "HB NS admin label false still allows pod proxy=platform",
			in: DecisionInput{
				ClusterDefaultEnabled: true,
				PlatformProxyEnabled:  true,
				NamespaceInjectLabel:  InjectFalse,
				PodProxyLabel:         ProxyTargetPlatform,
			},
			want: Decision{Inject: true, Kind: TargetPlatform, Reason: "pod-explicit-platform"},
		},
		{
			name: "Exempt namespace always skipped even with pod inject=true",
			in: DecisionInput{
				ClusterDefaultEnabled: true,
				PlatformProxyEnabled:  true,
				ExemptNamespace:       true,
				PodInjectLabel:        InjectTrue,
			},
			want: Decision{Inject: false, Kind: TargetNone, Reason: "exempt-namespace"},
		},
		{
			name: "HostNetwork pod always skipped",
			in: DecisionInput{
				ClusterDefaultEnabled: true,
				PlatformProxyEnabled:  true,
				HostNetwork:           true,
				PodInjectLabel:        InjectTrue,
			},
			want: Decision{Inject: false, Kind: TargetNone, Reason: "host-network"},
		},
		{
			name: "Pod inject=false wins over pod proxy label",
			in: DecisionInput{
				ClusterDefaultEnabled: true,
				PlatformProxyEnabled:  true,
				PodInjectLabel:        InjectFalse,
				PodProxyLabel:         testTenantProxy,
			},
			want: Decision{Inject: false, Kind: TargetNone, Reason: "pod-opt-out"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := ResolveDecision(tc.in)
			if got != tc.want {
				t.Fatalf("ResolveDecision() = %+v, want %+v", got, tc.want)
			}
		})
	}
}
