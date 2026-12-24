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

func TestValidateProxyURL(t *testing.T) {
	valid := []string{
		"http://egress-proxy.egress-proxy-system.svc.cluster.local:3128",
		"https://proxy.corp.example:8443",
		"http://user:pass@10.96.0.10:3128",
		"http://eproxy-overseas.tenant-a.svc.cluster.local:7890/",
	}
	for _, u := range valid {
		if err := ValidateProxyURL(u); err != nil {
			t.Errorf("ValidateProxyURL(%q) unexpected error: %v", u, err)
		}
	}

	invalid := []string{
		"",
		"socks5://my-proxy:7890",
		"http://localhost:7890",
		"http://sub.localhost:7890",
		"http://127.0.0.1:7890",
		"http://[::1]:7890",
		"http://0.0.0.0:7890",
		"http://169.254.169.254:80",
		"http://100.100.100.200:80",
		"http://[fd00:ec2::254]:80",
		"http://proxy.example.com:3128/subpath",
		"http://proxy.example.com:3128?foo=bar",
		"http://:3128",
	}
	for _, u := range invalid {
		if err := ValidateProxyURL(u); err == nil {
			t.Errorf("ValidateProxyURL(%q) expected error, got nil", u)
		}
	}
}

func TestSanitizeProxyURL(t *testing.T) {
	got := SanitizeProxyURL("http://alice:supersecret@proxy.example.com:3128")
	want := "http://REDACTED@proxy.example.com:3128"
	if got != want {
		t.Fatalf("SanitizeProxyURL() = %q, want %q", got, want)
	}
	plain := "http://eproxy-overseas.tenant-a.svc.cluster.local:7890"
	if SanitizeProxyURL(plain) != plain {
		t.Fatalf("SanitizeProxyURL(%q) unexpectedly modified plain URL", plain)
	}
}

func TestParseKVMapAndCSV(t *testing.T) {
	m, err := ParseKVMap("network.scclabs.dev/egress=internet, pool=cpu ")
	if err != nil {
		t.Fatalf("ParseKVMap unexpected error: %v", err)
	}
	if m["network.scclabs.dev/egress"] != "internet" || m["pool"] != "cpu" {
		t.Fatalf("ParseKVMap got %+v", m)
	}
	if _, err := ParseKVMap("missing-equals"); err == nil {
		t.Fatal("expected error for malformed key=value entry")
	}
	parts := ParseCSV(" a , , b,c ")
	if len(parts) != 3 || parts[0] != "a" || parts[1] != "b" || parts[2] != "c" {
		t.Fatalf("ParseCSV got %v", parts)
	}
	if !IsForbiddenEnvName("LD_PRELOAD") || IsForbiddenEnvName("HTTP_PROXY") {
		t.Fatal("IsForbiddenEnvName mismatch")
	}
}
