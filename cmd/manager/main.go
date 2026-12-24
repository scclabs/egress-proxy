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
	"errors"
	"flag"
	"net/http"
	"os"
	"strings"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	policyv1 "k8s.io/api/policy/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/healthz"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
	ctrlwebhook "sigs.k8s.io/controller-runtime/pkg/webhook"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"

	v1alpha1 "github.com/scclabs/egress-proxy/api/v1alpha1"
	"github.com/scclabs/egress-proxy/internal/controller"
	"github.com/scclabs/egress-proxy/internal/engine"
	"github.com/scclabs/egress-proxy/internal/metrics"
	"github.com/scclabs/egress-proxy/internal/webhook"
)

var scheme = runtime.NewScheme()

func init() {
	utilruntime.Must(clientgoscheme.AddToScheme(scheme))
	utilruntime.Must(v1alpha1.AddToScheme(scheme))
}

func main() {
	var (
		metricsAddr             string
		probeAddr               string
		enableLeaderElect       bool
		webhookPort             int
		webhookCertDir          string
		defaultInject           bool
		defaultProxyURL         string
		mandatoryNoProxy        string
		extraNoProxy            string
		exemptNamespaces        string
		extraExemptNamespaces   string
		skipInitContainers      string
		skipContainers          string
		tenantNodeSelector      string
		tenantTolerations       string
		enableTenantNetPol      bool
		enableIPv6NetPol        bool
		enableTenantPDB         bool
		tenantBlockedCIDRs      string
		apiServerEndpointCIDRs  string
		allowedImageRegistries  string
		tenantMaxCPU            string
		tenantMaxMemory         string
		tenantMaxEphemeral      string
		maxConcurrentReconciles int
		kubeAPIQPS              float64
		kubeAPIBurst            int
	)

	operatorNS := strings.TrimSpace(os.Getenv("POD_NAMESPACE"))
	if operatorNS == "" {
		operatorNS = engine.DefaultOperatorNamespace
	}
	defaultExempt := strings.Join(engine.DefaultExemptNamespaces(operatorNS), ",")

	flag.StringVar(&metricsAddr, "metrics-bind-address", ":8080", "The address the metrics endpoint binds to.")
	flag.StringVar(&probeAddr, "health-probe-bind-address", ":8081", "The address the probe endpoint binds to.")
	flag.BoolVar(&enableLeaderElect, "leader-elect", false, "Enable leader election for controller manager.")
	flag.IntVar(&webhookPort, "webhook-port", 9443, "Port for the admission webhook HTTPS server (-1 disables).")
	flag.StringVar(&webhookCertDir, "webhook-cert-path", "/tmp/k8s-webhook-server/serving-certs",
		"Directory containing webhook tls.crt and tls.key.")
	flag.BoolVar(&defaultInject, "default-inject-enabled", false,
		"Default namespace injection state when unset (true for air-gapped clusters, false for direct-egress clusters).")
	flag.StringVar(&defaultProxyURL, "default-proxy-url", "",
		"Cluster-wide public HTTP/HTTPS proxy URL (empty on direct-egress clusters without a public proxy).")
	flag.StringVar(&mandatoryNoProxy, "mandatory-no-proxy", strings.Join(engine.DefaultMandatoryNoProxy(), ","),
		"Comma-separated mandatory NO_PROXY destinations merged into every injected Pod.")
	flag.StringVar(&extraNoProxy, "extra-mandatory-no-proxy", "",
		"Additional comma-separated in-cluster mirror/service entries appended to mandatory NO_PROXY.")
	flag.StringVar(&exemptNamespaces, "exempt-namespaces", defaultExempt,
		"Comma-separated system namespaces skipped by proxy injection.")
	flag.StringVar(&extraExemptNamespaces, "extra-exempt-namespaces", "",
		"Additional comma-separated infrastructure namespaces appended to exempt-namespaces.")
	flag.StringVar(&skipInitContainers, "skip-init-containers", "",
		"Comma-separated initContainer names skipped during proxy environment injection.")
	flag.StringVar(&skipContainers, "skip-containers", "",
		"Comma-separated container names (e.g. infrastructure sidecars) skipped during proxy environment injection.")
	flag.StringVar(&tenantNodeSelector, "tenant-proxy-node-selector", "",
		"Comma-separated key=value nodeSelector applied to EgressProxy managed Deployments.")
	flag.StringVar(&tenantTolerations, "tenant-proxy-tolerations", "",
		"Comma-separated tolerations (key=value:Effect or key:Effect) applied to EgressProxy managed Deployments.")
	flag.BoolVar(&enableTenantNetPol, "enable-tenant-proxy-network-policy", true,
		"Automatically reconcile anti-SSRF NetworkPolicies for EgressProxy managed Deployments.")
	flag.BoolVar(&enableIPv6NetPol, "enable-ipv6-network-policy", true,
		"Include IPv6 (::/0) egress rules in managed anti-SSRF NetworkPolicies.")
	flag.BoolVar(&enableTenantPDB, "enable-tenant-proxy-pdb", true,
		"Automatically reconcile PodDisruptionBudgets for EgressProxy managed Deployments with replicas > 1.")
	flag.StringVar(&tenantBlockedCIDRs, "tenant-proxy-blocked-cidrs", "",
		"Extra comma-separated internal IPv4/IPv6 CIDRs blocked from EgressProxy managed Deployment egress.")
	flag.StringVar(&apiServerEndpointCIDRs, "apiserver-endpoint-cidrs", "",
		"Extra comma-separated Kubernetes API Server host endpoint CIDRs blocked from managed Deployment egress.")
	flag.StringVar(&allowedImageRegistries, "allowed-proxy-image-registries", "",
		"Optional comma-separated container image registry allowlist for EgressProxy.spec.workload.image.")
	flag.StringVar(&tenantMaxCPU, "tenant-proxy-max-cpu", engine.DefaultTenantProxyMaxCPU,
		"Maximum per-container CPU request/limit allowed for tenant EgressProxy workloads.")
	flag.StringVar(&tenantMaxMemory, "tenant-proxy-max-memory", engine.DefaultTenantProxyMaxMemory,
		"Maximum per-container memory request/limit allowed for tenant EgressProxy workloads.")
	flag.StringVar(&tenantMaxEphemeral, "tenant-proxy-max-ephemeral-storage", engine.DefaultTenantProxyMaxEphemeralStorage,
		"Maximum per-container ephemeral-storage request/limit allowed for tenant EgressProxy workloads.")
	flag.IntVar(&maxConcurrentReconciles, "max-concurrent-reconciles", 8,
		"Number of concurrent workers for the EgressProxy reconciler.")
	flag.Float64Var(&kubeAPIQPS, "kube-api-qps", 100, "Kubernetes API client QPS limit.")
	flag.IntVar(&kubeAPIBurst, "kube-api-burst", 200, "Kubernetes API client burst limit.")

	opts := zap.Options{Development: false}
	opts.BindFlags(flag.CommandLine)
	flag.Parse()

	ctrl.SetLogger(zap.New(zap.UseFlagOptions(&opts)))
	setupLog := ctrl.Log.WithName("setup")

	if maxConcurrentReconciles <= 0 {
		setupLog.Error(errors.New("must be positive"),
			"Invalid --max-concurrent-reconciles", "value", maxConcurrentReconciles)
		os.Exit(1)
	}
	if kubeAPIQPS <= 0 {
		setupLog.Error(errors.New("must be positive"), "Invalid --kube-api-qps", "value", kubeAPIQPS)
		os.Exit(1)
	}
	if kubeAPIBurst <= 0 {
		setupLog.Error(errors.New("must be positive"), "Invalid --kube-api-burst", "value", kubeAPIBurst)
		os.Exit(1)
	}

	nodeSel, err := engine.ParseKVMap(tenantNodeSelector)
	if err != nil {
		setupLog.Error(err, "Invalid --tenant-proxy-node-selector")
		os.Exit(1)
	}
	tolerations, err := engine.ParseTolerations(tenantTolerations)
	if err != nil {
		setupLog.Error(err, "Invalid --tenant-proxy-tolerations")
		os.Exit(1)
	}

	compiledCfg, err := engine.CompileConfig(engine.RawConfig{
		DefaultInjectEnabled:           defaultInject,
		DefaultProxyURL:                defaultProxyURL,
		MandatoryNoProxy:               append(engine.ParseCSV(mandatoryNoProxy), engine.ParseCSV(extraNoProxy)...),
		ExemptNamespaces:               append(engine.ParseCSV(exemptNamespaces), engine.ParseCSV(extraExemptNamespaces)...),
		SkipInitContainers:             engine.ParseCSV(skipInitContainers),
		SkipContainers:                 engine.ParseCSV(skipContainers),
		TenantProxyNodeSelector:        nodeSel,
		TenantProxyTolerations:         tolerations,
		EnableTenantProxyNetworkPolicy: enableTenantNetPol,
		EnableIPv6NetworkPolicy:        enableIPv6NetPol,
		EnableTenantProxyPDB:           enableTenantPDB,
		TenantProxyBlockedCIDRs:        engine.ParseCSV(tenantBlockedCIDRs),
		APIServerEndpointCIDRs:         engine.ParseCSV(apiServerEndpointCIDRs),
		AllowedImageRegistries:         engine.ParseCSV(allowedImageRegistries),
		TenantProxyMaxCPU:              tenantMaxCPU,
		TenantProxyMaxMemory:           tenantMaxMemory,
		TenantProxyMaxEphemeralStorage: tenantMaxEphemeral,
	})
	if err != nil {
		setupLog.Error(err, "Invalid runtime configuration")
		os.Exit(1)
	}

	if compiledCfg.DefaultInjectEnabled && compiledCfg.PlatformTarget == nil {
		setupLog.Info("Warning: --default-inject-enabled=true without --default-proxy-url; " +
			"unmarked Pods will only be injected in namespaces with a default EgressProxy")
	}
	if len(compiledCfg.TenantProxyNodeSelector) == 0 {
		setupLog.Info("Warning: --tenant-proxy-node-selector is empty; " +
			"tenant EgressProxy workloads are not pinned to dedicated egress CPU nodes")
	}

	restCfg := ctrl.GetConfigOrDie()
	restCfg.QPS = float32(kubeAPIQPS)
	restCfg.Burst = kubeAPIBurst

	// Restrict informer cache to controller-managed resources only (O(CRs) instead of O(cluster)),
	// and strip heavy metadata from cached Namespace objects.
	managedSelector := labels.SelectorFromSet(labels.Set{
		v1alpha1.LabelManagedBy: v1alpha1.ValueManagedBy,
	})
	mgrOpts := ctrl.Options{
		Scheme:                        scheme,
		Metrics:                       metricsserver.Options{BindAddress: metricsAddr},
		HealthProbeBindAddress:        probeAddr,
		LeaderElection:                enableLeaderElect,
		LeaderElectionID:              "egress-proxy.scclabs.dev",
		LeaderElectionNamespace:       operatorNS,
		LeaderElectionReleaseOnCancel: true,
		Cache: cache.Options{
			ByObject: map[client.Object]cache.ByObject{
				&appsv1.Deployment{}:            {Label: managedSelector},
				&corev1.Service{}:               {Label: managedSelector},
				&networkingv1.NetworkPolicy{}:   {Label: managedSelector},
				&policyv1.PodDisruptionBudget{}: {Label: managedSelector},
				&corev1.Namespace{}:             {Transform: engine.TrimNamespaceTransform},
			},
		},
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

	mgr, err := ctrl.NewManager(restCfg, mgrOpts)
	if err != nil {
		setupLog.Error(err, "Unable to create manager")
		os.Exit(1)
	}

	ctx := ctrl.SetupSignalHandler()

	store := engine.NewPolicyStore(compiledCfg)
	if err := store.SyncWithManager(ctx, mgr); err != nil {
		setupLog.Error(err, "Unable to attach PolicyStore informer watchers")
		os.Exit(1)
	}
	metrics.SetPolicyStore(store)

	reconciler := &controller.EgressProxyReconciler{
		Client:                  mgr.GetClient(),
		APIReader:               mgr.GetAPIReader(),
		Scheme:                  mgr.GetScheme(),
		Config:                  compiledCfg,
		Store:                   store,
		Recorder:                mgr.GetEventRecorder("egress-proxy-controller"),
		MaxConcurrentReconciles: maxConcurrentReconciles,
	}
	if err := reconciler.SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "Unable to create controller", "controller", "EgressProxy")
		os.Exit(1)
	}

	if webhookPort >= 0 {
		validator := &webhook.EgressProxyValidator{
			Reader: mgr.GetAPIReader(),
			Config: compiledCfg,
		}
		store.SetOnProxyDeleted(validator.ReleaseDefaultReservation)
		if err := validator.SetupWithManager(mgr); err != nil {
			setupLog.Error(err, "Unable to register validating webhook", "webhook", "EgressProxy")
			os.Exit(1)
		}

		mutator := &webhook.PodMutator{
			Config: compiledCfg,
			Store:  store,
		}
		mgr.GetWebhookServer().Register(webhook.MutatePodPath, &admission.Webhook{Handler: mutator})
	}

	if err := mgr.AddHealthzCheck("healthz", healthz.Ping); err != nil {
		setupLog.Error(err, "Unable to set up health check")
		os.Exit(1)
	}
	if err := mgr.AddReadyzCheck("policy-store-synced", func(_ *http.Request) error {
		if !store.HasSynced() {
			return errors.New("policy store cache not synced yet")
		}
		return nil
	}); err != nil {
		setupLog.Error(err, "Unable to set up policy store readiness check")
		os.Exit(1)
	}
	if webhookPort >= 0 {
		if err := mgr.AddReadyzCheck("webhook", mgr.GetWebhookServer().StartedChecker()); err != nil {
			setupLog.Error(err, "Unable to set up webhook ready check")
			os.Exit(1)
		}
	}

	setupLog.Info("Starting egress-proxy manager",
		"defaultInjectEnabled", compiledCfg.DefaultInjectEnabled,
		"platformProxyConfigured", compiledCfg.PlatformTarget != nil,
		"tenantProxyNetworkPolicy", compiledCfg.EnableTenantProxyNetworkPolicy,
		"tenantProxyPDB", compiledCfg.EnableTenantProxyPDB,
		"maxConcurrentReconciles", maxConcurrentReconciles,
		"webhookPort", webhookPort,
	)
	if err := mgr.Start(ctx); err != nil {
		setupLog.Error(err, "Problem running manager")
		os.Exit(1)
	}
}
