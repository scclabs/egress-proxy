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

package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/scclabs/egress-proxy/internal/config"
)

func main() {
	var (
		bindAddr       string
		defaultHTTP    string
		defaultEnabled bool
	)
	flag.StringVar(&bindAddr, "bind-address", ":9443", "Webhook HTTPS listen address")
	flag.BoolVar(&defaultEnabled, "default-inject-enabled", false,
		"Default namespace injection state when unset (true for H/B air-gapped, false for RTX)")
	flag.StringVar(&defaultHTTP, "default-proxy-url", "",
		"Cluster-wide public HTTP/HTTPS proxy URL (empty on direct-internet clusters without a public proxy)")
	flag.Parse()

	fmt.Fprintf(os.Stderr,
		"egress-proxy bootstrap scaffold (bind=%s, defaultEnabled=%t, defaultProxy=%q, labels=%s|%s): "+
			"EgressProxy controller and webhook implementation are scheduled in Phase 2 (see docs/implementation-plan.md)\n",
		bindAddr, defaultEnabled, defaultHTTP, config.LabelInject, config.LabelProxy,
	)
	os.Exit(1)
}
