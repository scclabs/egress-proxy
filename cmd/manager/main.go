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
	"crypto/tls"
	"flag"
	"os"
	"strings"

	"k8s.io/apimachinery/pkg/runtime"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/healthz"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
	ctrlwebhook "sigs.k8s.io/controller-runtime/pkg/webhook"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"

	v1alpha1 "github.com/scclabs/egress-proxy/api/v1alpha1"
	"github.com/scclabs/egress-proxy/internal/config"
	"github.com/scclabs/egress-proxy/internal/controller"
	"github.com/scclabs/egress-proxy/internal/webhook"
)

var scheme = runtime.NewScheme()

func init() {
	utilruntime.Must(clientgoscheme.AddToScheme(scheme))
	utilruntime.Must(v1alpha1.AddToScheme(scheme))
}

func main() {
	var (
		metricsAddr        string
		probeAddr          string
		enableLeaderElect  bool
		webhookPort        int
		webhookCertDir     string
		defaultInject      bool
		defaultProxyURL    string
		mandatoryNoProxy   string
		extraNoProxy       string
		exemptNamespaces   string
		tenantNodeSelector string
		enableTenantNetPol bool
		tenantBlockedCIDRs string
		skipInitContainers string
	)

	flag.StringVar(&metricsAddr, "metrics-bind-address", ":8080", "The address the metrics endpoint binds to.")
	flag.StringVar(&probeAddr, "health-probe-bind-address", ":8081", "The address the probe endpoint binds to.")
	flag.BoolVar(&enableLeaderElect, "leader-elect", false, "Enable leader election for controller manager.")
	flag.IntVar(&webhookPort, "webhook-port", 9443, "Port for the admission webhook HTTPS server (-1 disables).")
	flag.StringVar(&webhookCertDir, "webhook-cert-path", "/tmp/k8s-webhook-server/serving-certs",
		"Directory containing webhook tls.crt and tls.key.")
	flag.BoolVar(&defaultInject, "default-inject-enabled", false,
		"Default namespace injection state when unset (true for H/B air-gapped, false for RTX direct-internet).")
	flag.StringVar(&defaultProxyURL, "default-proxy-url", "",
		"Cluster-wide public HTTP/HTTPS proxy URL (empty on direct-internet clusters without a public proxy).")
	flag.StringVar(&mandatoryNoProxy, "mandatory-no-proxy", strings.Join(config.DefaultMandatoryNoProxy(), ","),
		"Comma-separated mandatory NO_PROXY destinations merged into every injected Pod.")
	flag.StringVar(&extraNoProxy, "extra-mandatory-no-proxy", "",
		"Additional comma-separated in-cluster mirror/service entries appended to mandatory NO_PROXY.")
	flag.StringVar(&exemptNamespaces, "exempt-namespaces", strings.Join(config.DefaultExemptNamespaces(), ","),
		"Comma-separated system namespaces skipped by proxy injection.")
	flag.StringVar(&tenantNodeSelector, "tenant-proxy-node-selector", "",
		"Comma-separated key=value nodeSelector applied to EgressProxy managed Deployments.")
	flag.BoolVar(&enableTenantNetPol, "enable-tenant-proxy-network-policy", true,
		"Automatically reconcile anti-SSRF NetworkPolicies for EgressProxy managed Deployments.")
	flag.StringVar(&tenantBlockedCIDRs, "tenant-proxy-blocked-cidrs", "",
		"Extra comma-separated internal IPv4/IPv6 CIDRs blocked from EgressProxy managed Deployment egress.")
	flag.StringVar(&skipInitContainers, "skip-init-containers", "devbox-init",
		"Comma-separated initContainer names skipped during proxy environment injection.")

	opts := zap.Options{Development: false}
	opts.BindFlags(flag.CommandLine)
	flag.Parse()

	ctrl.SetLogger(zap.New(zap.UseFlagOptions(&opts)))
	setupLog := ctrl.Log.WithName("setup")

	if strings.TrimSpace(defaultProxyURL) != "" {
		if err := config.ValidateProxyURL(defaultProxyURL); err != nil {
			setupLog.Error(err, "Invalid --default-proxy-url")
			os.Exit(1)
		}
	}

	nodeSel, err := config.ParseKVMap(tenantNodeSelector)
	if err != nil {
		setupLog.Error(err, "Invalid --tenant-proxy-node-selector")
		os.Exit(1)
	}

	noProxyList := append(config.ParseCSV(mandatoryNoProxy), config.ParseCSV(extraNoProxy)...)
	runtimeCfg := config.RuntimeConfig{
		DefaultInjectEnabled:           defaultInject,
		DefaultProxyURL:                strings.TrimSpace(defaultProxyURL),
		MandatoryNoProxy:               noProxyList,
		ExemptNamespaces:               config.ParseCSV(exemptNamespaces),
		TenantProxyNodeSelector:        nodeSel,
		EnableTenantProxyNetworkPolicy: enableTenantNetPol,
		TenantProxyBlockedCIDRs:        config.ParseCSV(tenantBlockedCIDRs),
		SkipInitContainers:             config.ParseCSV(skipInitContainers),
	}

	mgrOpts := ctrl.Options{
		Scheme:                 scheme,
		Metrics:                metricsserver.Options{BindAddress: metricsAddr},
		HealthProbeBindAddress: probeAddr,
		LeaderElection:         enableLeaderElect,
		LeaderElectionID:       "egress-proxy.scclabs.dev",
	}
	if webhookPort >= 0 {
		mgrOpts.WebhookServer = ctrlwebhook.NewServer(ctrlwebhook.Options{
			Port:    webhookPort,
			CertDir: webhookCertDir,
			TLSOpts: []func(*tls.Config){
				func(c *tls.Config) {
					c.MinVersion = tls.VersionTLS12
				},
			},
		})
	}

	mgr, err := ctrl.NewManager(ctrl.GetConfigOrDie(), mgrOpts)
	if err != nil {
		setupLog.Error(err, "Unable to create manager")
		os.Exit(1)
	}

	reconciler := &controller.EgressProxyReconciler{
		Client:    mgr.GetClient(),
		APIReader: mgr.GetAPIReader(),
		Scheme:    mgr.GetScheme(),
		Config:    runtimeCfg,
	}
	if err := reconciler.SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "Unable to create controller", "controller", "EgressProxy")
		os.Exit(1)
	}

	if webhookPort >= 0 {
		validator := &webhook.EgressProxyValidator{Client: mgr.GetClient()}
		if err := validator.SetupWithManager(mgr); err != nil {
			setupLog.Error(err, "Unable to register validating webhook", "webhook", "EgressProxy")
			os.Exit(1)
		}

		mutator := &webhook.PodMutator{
			Client:    mgr.GetClient(),
			APIReader: mgr.GetAPIReader(),
			Decoder:   admission.NewDecoder(mgr.GetScheme()),
			Config:    runtimeCfg,
		}
		mgr.GetWebhookServer().Register(webhook.MutatePodPath, &admission.Webhook{Handler: mutator})
	}

	if err := mgr.AddHealthzCheck("healthz", healthz.Ping); err != nil {
		setupLog.Error(err, "Unable to set up health check")
		os.Exit(1)
	}
	readyCheck := healthz.Ping
	if webhookPort >= 0 {
		readyCheck = mgr.GetWebhookServer().StartedChecker()
	}
	if err := mgr.AddReadyzCheck("readyz", readyCheck); err != nil {
		setupLog.Error(err, "Unable to set up ready check")
		os.Exit(1)
	}

	setupLog.Info("Starting egress-proxy manager",
		"defaultInjectEnabled", runtimeCfg.DefaultInjectEnabled,
		"platformProxyConfigured", runtimeCfg.DefaultProxyURL != "",
		"tenantProxyNetworkPolicy", runtimeCfg.EnableTenantProxyNetworkPolicy,
		"webhookPort", webhookPort,
	)
	if err := mgr.Start(ctrl.SetupSignalHandler()); err != nil {
		setupLog.Error(err, "Problem running manager")
		os.Exit(1)
	}
}
