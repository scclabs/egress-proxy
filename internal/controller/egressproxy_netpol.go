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

package controller

import (
	"net/netip"
	"os"
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"

	v1alpha1 "github.com/scclabs/egress-proxy/api/v1alpha1"
	"github.com/scclabs/egress-proxy/internal/config"
)

const (
	dnsServicePort             int32 = 53
	coreDNSServicePort         int32 = 5353
	namespaceMetadataNameLabel       = "kubernetes.io/metadata.name"
	kubeSystemNamespace              = "kube-system"
)

// buildManagedNetworkPolicy constructs the dedicated anti-SSRF NetworkPolicy for
// a Workload-mode EgressProxy Deployment:
//   - Ingress: only same-namespace Pods on the declared proxyPort and extraPorts
//     (blocking accidental exposure of proxy admin/controller ports).
//   - Egress: only kube-system CoreDNS/kube-dns plus public internet CIDRs
//     (blocking RFC1918, CGNAT, loopback, link-local, cloud IMDS, K8s API server,
//     and operator-configured blocked internal CIDRs).
func buildManagedNetworkPolicy(ep *v1alpha1.EgressProxy, cfg config.RuntimeConfig) *networkingv1.NetworkPolicy {
	w := ep.Spec.Workload
	ingressPorts := make([]networkingv1.NetworkPolicyPort, 0, 1+len(w.ExtraPorts))
	ingressPorts = append(ingressPorts, networkingv1.NetworkPolicyPort{
		Protocol: new(corev1.ProtocolTCP),
		Port:     new(intstr.FromInt32(w.ProxyPort)),
	})
	for _, p := range w.ExtraPorts {
		ingressPorts = append(ingressPorts, networkingv1.NetworkPolicyPort{
			Protocol: new(corev1.ProtocolTCP),
			Port:     new(intstr.FromInt32(p.Port)),
		})
	}

	exceptV4 := []string{
		"0.0.0.0/8",
		"10.0.0.0/8",
		"100.64.0.0/10",
		"100.100.100.200/32",
		"127.0.0.0/8",
		"169.254.0.0/16",
		"172.16.0.0/12",
		"192.168.0.0/16",
		"198.18.0.0/15",
		"240.0.0.0/4",
	}
	exceptV6 := []string{
		"::1/128",
		"64:ff9b::/96",
		"64:ff9b:1::/48",
		"2002::/16",
		"fc00::/7",
		"fd00:ec2::254/128",
		"fe80::/10",
	}

	if k8sHost := strings.TrimSpace(os.Getenv("KUBERNETES_SERVICE_HOST")); k8sHost != "" {
		if addr, err := netip.ParseAddr(k8sHost); err == nil {
			addr = addr.Unmap()
			if addr.Is4() {
				exceptV4 = appendUnique(exceptV4, addr.String()+"/32")
			} else if addr.Is6() {
				exceptV6 = appendUnique(exceptV6, addr.String()+"/128")
			}
		}
	}
	for _, raw := range cfg.TenantProxyBlockedCIDRs {
		if pfx, err := netip.ParsePrefix(strings.TrimSpace(raw)); err == nil {
			masked := pfx.Masked()
			if masked.Addr().Is4() {
				exceptV4 = appendUnique(exceptV4, masked.String())
			} else {
				exceptV6 = appendUnique(exceptV6, masked.String())
			}
		}
	}
	slices.Sort(exceptV4)
	slices.Sort(exceptV6)

	selector := managedSelectorLabels(ep.Name)
	return &networkingv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{
			Name:      config.ManagedNetPolName(ep.Name),
			Namespace: ep.Namespace,
			Labels:    selector,
		},
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{MatchLabels: selector},
			PolicyTypes: []networkingv1.PolicyType{
				networkingv1.PolicyTypeIngress,
				networkingv1.PolicyTypeEgress,
			},
			Ingress: []networkingv1.NetworkPolicyIngressRule{
				{
					From: []networkingv1.NetworkPolicyPeer{
						{PodSelector: &metav1.LabelSelector{}},
					},
					Ports: ingressPorts,
				},
			},
			Egress: []networkingv1.NetworkPolicyEgressRule{
				{
					To: []networkingv1.NetworkPolicyPeer{
						{
							NamespaceSelector: &metav1.LabelSelector{
								MatchLabels: map[string]string{namespaceMetadataNameLabel: kubeSystemNamespace},
							},
							PodSelector: &metav1.LabelSelector{
								MatchExpressions: []metav1.LabelSelectorRequirement{
									{
										Key:      "k8s-app",
										Operator: metav1.LabelSelectorOpIn,
										Values:   []string{"kube-dns", "coredns"},
									},
								},
							},
						},
					},
					Ports: []networkingv1.NetworkPolicyPort{
						{Protocol: new(corev1.ProtocolUDP), Port: new(intstr.FromInt32(dnsServicePort))},
						{Protocol: new(corev1.ProtocolTCP), Port: new(intstr.FromInt32(dnsServicePort))},
						{Protocol: new(corev1.ProtocolUDP), Port: new(intstr.FromInt32(coreDNSServicePort))},
						{Protocol: new(corev1.ProtocolTCP), Port: new(intstr.FromInt32(coreDNSServicePort))},
					},
				},
				{
					To: []networkingv1.NetworkPolicyPeer{
						{IPBlock: &networkingv1.IPBlock{CIDR: "0.0.0.0/0", Except: exceptV4}},
					},
				},
				{
					To: []networkingv1.NetworkPolicyPeer{
						{IPBlock: &networkingv1.IPBlock{CIDR: "::/0", Except: exceptV6}},
					},
				},
			},
		},
	}
}

func appendUnique(dst []string, v string) []string {
	if v == "" || slices.Contains(dst, v) {
		return dst
	}
	return append(dst, v)
}
