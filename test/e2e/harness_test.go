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

// Package e2e executes full end-to-end tests running the compiled egress-proxy
// manager binary against a real kube-apiserver and etcd (envtest) with live TLS
// MutatingWebhookConfiguration, ValidatingWebhookConfiguration, and HTTP probes/metrics.
package e2e

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/go-logr/logr"
	admissionregv1 "k8s.io/api/admissionregistration/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/wait"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
	clientcmdapi "k8s.io/client-go/tools/clientcmd/api"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"

	v1alpha1 "github.com/scclabs/egress-proxy/api/v1alpha1"
)

const (
	mutatingWebhookConfigName   = "egress-proxy-e2e-mutating"
	validatingWebhookConfigName = "egress-proxy-e2e-validating"
	operatorNamespace           = "egress-proxy-system"
	envtestContextName          = "envtest"
	testPlatformURL             = "http://egress-proxy-public.egress-proxy-system.svc.cluster.local:3128"
	testProxyImage              = "registry.example.com/proxy:v1"
	testNodeLabelKey            = "egress-pool"
	testNodeLabelVal            = "internet"
	defaultPollInterval         = 100 * time.Millisecond
	defaultPollTimeout          = 20 * time.Second
)

var (
	sharedBinaryPath string
	sharedScheme     *runtime.Scheme
)

func TestMain(m *testing.M) {
	ctrl.SetLogger(logr.Discard())
	sharedScheme = runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(sharedScheme); err != nil {
		fmt.Fprintf(os.Stderr, "add client-go scheme: %v\n", err)
		os.Exit(1)
	}
	if err := v1alpha1.AddToScheme(sharedScheme); err != nil {
		fmt.Fprintf(os.Stderr, "add v1alpha1 scheme: %v\n", err)
		os.Exit(1)
	}

	tmpDir, err := os.MkdirTemp("", "egress-proxy-e2e-bin-*")
	if err != nil {
		fmt.Fprintf(os.Stderr, "create temp dir for manager binary: %v\n", err)
		os.Exit(1)
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()

	sharedBinaryPath = filepath.Join(tmpDir, "egress-proxy")
	repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		fmt.Fprintf(os.Stderr, "resolve repo root: %v\n", err)
		os.Exit(1)
	}

	buildCmd := exec.Command("go", "build", "-o", sharedBinaryPath, "./cmd/manager") //nolint:gosec // static repo build
	buildCmd.Dir = repoRoot
	buildCmd.Stdout = os.Stdout
	buildCmd.Stderr = os.Stderr
	if err := buildCmd.Run(); err != nil {
		fmt.Fprintf(os.Stderr, "build egress-proxy manager binary: %v\n", err)
		os.Exit(1)
	}

	os.Exit(m.Run())
}

// e2eCluster encapsulates an isolated envtest kube-apiserver + etcd, TLS webhook certs,
// kubeconfig, and lifecycle helpers for spawning/restarting the real egress-proxy binary.
type e2eCluster struct {
	t              *testing.T
	env            *envtest.Environment
	restCfg        *rest.Config
	client         client.Client
	kubeconfigPath string
	certDir        string
	caBundlePEM    []byte
	webhookPort    int
	metricsPort    int
	probePort      int
}

func startE2ECluster(t *testing.T) *e2eCluster {
	t.Helper()

	crdDir := filepath.Join("..", "..", "charts", "egress-proxy", "crds")
	env := &envtest.Environment{
		CRDDirectoryPaths:     []string{crdDir},
		ErrorIfCRDPathMissing: true,
	}
	restCfg, err := env.Start()
	if err != nil {
		t.Fatalf("start envtest cluster: %v", err)
	}

	cl, err := client.New(restCfg, client.Options{Scheme: sharedScheme})
	if err != nil {
		_ = env.Stop()
		t.Fatalf("create k8s client: %v", err)
	}

	workDir := t.TempDir()
	kubeconfigPath := filepath.Join(workDir, "kubeconfig")
	if err := writeKubeconfig(restCfg, kubeconfigPath); err != nil {
		_ = env.Stop()
		t.Fatalf("write kubeconfig: %v", err)
	}

	certDir := filepath.Join(workDir, "certs")
	caPEM, err := generateWebhookCerts(certDir)
	if err != nil {
		_ = env.Stop()
		t.Fatalf("generate webhook TLS certs: %v", err)
	}

	c := &e2eCluster{
		t:              t,
		env:            env,
		restCfg:        restCfg,
		client:         cl,
		kubeconfigPath: kubeconfigPath,
		certDir:        certDir,
		caBundlePEM:    caPEM,
		webhookPort:    allocFreePort(t),
		metricsPort:    allocFreePort(t),
		probePort:      allocFreePort(t),
	}

	c.ensureNamespace(operatorNamespace, nil)

	t.Cleanup(func() {
		if stopErr := env.Stop(); stopErr != nil {
			t.Errorf("stop envtest cluster: %v", stopErr)
		}
	})

	return c
}

func (c *e2eCluster) ensureNamespace(name string, labels map[string]string) {
	c.t.Helper()
	ctx := context.Background()
	ns := &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{
			Name:   name,
			Labels: labels,
		},
	}
	if err := c.client.Create(ctx, ns); err != nil && !apierrors.IsAlreadyExists(err) {
		c.t.Fatalf("create namespace %s: %v", name, err)
	}
}

func (c *e2eCluster) installWebhooks(mutatingURL, validatingURL string, mutatingTimeout int32) {
	c.t.Helper()
	ctx := context.Background()

	if mutatingTimeout <= 0 {
		mutatingTimeout = 3
	}

	ignorePolicy := admissionregv1.Ignore
	failPolicy := admissionregv1.Fail
	sideEffectsNone := admissionregv1.SideEffectClassNone
	reinvokeIfNeeded := admissionregv1.IfNeededReinvocationPolicy

	mwc := &admissionregv1.MutatingWebhookConfiguration{
		ObjectMeta: metav1.ObjectMeta{Name: mutatingWebhookConfigName},
		Webhooks: []admissionregv1.MutatingWebhook{
			{
				Name:                    "mpod.egress-proxy.scclabs.dev",
				AdmissionReviewVersions: []string{"v1"},
				ClientConfig: admissionregv1.WebhookClientConfig{
					URL:      &mutatingURL,
					CABundle: c.caBundlePEM,
				},
				FailurePolicy:      &ignorePolicy,
				TimeoutSeconds:     &mutatingTimeout,
				ReinvocationPolicy: &reinvokeIfNeeded,
				SideEffects:        &sideEffectsNone,
				// Mirrors charts/egress-proxy/templates/webhook.yaml:
				// exclude system namespaces and exempt=true, NEVER exclude inject=false tenant namespaces.
				NamespaceSelector: &metav1.LabelSelector{
					MatchExpressions: []metav1.LabelSelectorRequirement{
						{
							Key:      v1alpha1.LabelExempt,
							Operator: metav1.LabelSelectorOpNotIn,
							Values:   []string{"true"},
						},
						{
							Key:      "kubernetes.io/metadata.name",
							Operator: metav1.LabelSelectorOpNotIn,
							Values:   []string{"kube-system", "kube-public", "kube-node-lease", operatorNamespace},
						},
					},
				},
				ObjectSelector: &metav1.LabelSelector{
					MatchExpressions: []metav1.LabelSelectorRequirement{
						{
							Key:      v1alpha1.LabelInject,
							Operator: metav1.LabelSelectorOpNotIn,
							Values:   []string{"false"},
						},
					},
				},
				Rules: []admissionregv1.RuleWithOperations{
					{
						Operations: []admissionregv1.OperationType{admissionregv1.Create},
						Rule: admissionregv1.Rule{
							APIGroups:   []string{""},
							APIVersions: []string{"v1"},
							Resources:   []string{"pods"},
						},
					},
				},
			},
		},
	}

	existingMWC := &admissionregv1.MutatingWebhookConfiguration{}
	if err := c.client.Get(ctx, client.ObjectKey{Name: mutatingWebhookConfigName}, existingMWC); err == nil {
		mwc.ResourceVersion = existingMWC.ResourceVersion
		if err := c.client.Update(ctx, mwc); err != nil {
			c.t.Fatalf("update MutatingWebhookConfiguration: %v", err)
		}
	} else {
		if err := c.client.Create(ctx, mwc); err != nil {
			c.t.Fatalf("create MutatingWebhookConfiguration: %v", err)
		}
	}

	if validatingURL == "" {
		return
	}

	valTimeout := int32(3)
	vwc := &admissionregv1.ValidatingWebhookConfiguration{
		ObjectMeta: metav1.ObjectMeta{Name: validatingWebhookConfigName},
		Webhooks: []admissionregv1.ValidatingWebhook{
			{
				Name:                    "vegressproxy.egress-proxy.scclabs.dev",
				AdmissionReviewVersions: []string{"v1"},
				ClientConfig: admissionregv1.WebhookClientConfig{
					URL:      &validatingURL,
					CABundle: c.caBundlePEM,
				},
				FailurePolicy:  &failPolicy,
				TimeoutSeconds: &valTimeout,
				SideEffects:    &sideEffectsNone,
				Rules: []admissionregv1.RuleWithOperations{
					{
						Operations: []admissionregv1.OperationType{admissionregv1.Create, admissionregv1.Update},
						Rule: admissionregv1.Rule{
							APIGroups:   []string{"egress-proxy.scclabs.dev"},
							APIVersions: []string{"v1alpha1"},
							Resources:   []string{"egressproxies"},
						},
					},
				},
			},
		},
	}

	existingVWC := &admissionregv1.ValidatingWebhookConfiguration{}
	if err := c.client.Get(ctx, client.ObjectKey{Name: validatingWebhookConfigName}, existingVWC); err == nil {
		vwc.ResourceVersion = existingVWC.ResourceVersion
		if err := c.client.Update(ctx, vwc); err != nil {
			c.t.Fatalf("update ValidatingWebhookConfiguration: %v", err)
		}
	} else {
		if err := c.client.Create(ctx, vwc); err != nil {
			c.t.Fatalf("create ValidatingWebhookConfiguration: %v", err)
		}
	}
}

func (c *e2eCluster) deleteValidatingWebhook() {
	c.t.Helper()
	ctx := context.Background()
	vwc := &admissionregv1.ValidatingWebhookConfiguration{ObjectMeta: metav1.ObjectMeta{Name: validatingWebhookConfigName}}
	if err := c.client.Delete(ctx, vwc); err != nil && !apierrors.IsNotFound(err) {
		c.t.Fatalf("delete ValidatingWebhookConfiguration: %v", err)
	}
}

func (c *e2eCluster) webhookURLs() (string, string) {
	base := fmt.Sprintf("https://127.0.0.1:%d", c.webhookPort)
	return base + "/mutate--v1-pod", base + "/validate-egress-proxy-scclabs-dev-v1alpha1-egressproxy"
}

// managerProcess manages the lifecycle of a real compiled egress-proxy OS process.
type managerProcess struct {
	t       *testing.T
	cluster *e2eCluster
	args    []string

	mu     sync.Mutex
	cmd    *exec.Cmd
	logs   *syncBuffer
	doneCh chan error
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func (c *e2eCluster) startManager(extraArgs ...string) *managerProcess {
	c.t.Helper()
	baseArgs := make([]string, 0, 5+len(extraArgs))
	baseArgs = append(baseArgs,
		"--leader-elect=false",
		fmt.Sprintf("--metrics-bind-address=127.0.0.1:%d", c.metricsPort),
		fmt.Sprintf("--health-probe-bind-address=127.0.0.1:%d", c.probePort),
		fmt.Sprintf("--webhook-port=%d", c.webhookPort),
		fmt.Sprintf("--webhook-cert-path=%s", c.certDir),
	)
	baseArgs = append(baseArgs, extraArgs...)

	mp := &managerProcess{
		t:       c.t,
		cluster: c,
		args:    baseArgs,
	}
	mp.launch()

	c.t.Cleanup(func() {
		mp.KillHard()
		if c.t.Failed() {
			c.t.Logf("egress-proxy manager logs:\n%s", mp.Logs())
		}
	})

	mp.WaitReady(20 * time.Second)
	return mp
}

func (p *managerProcess) launch() {
	p.t.Helper()
	p.mu.Lock()
	defer p.mu.Unlock()

	logs := &syncBuffer{}
	cmd := exec.Command(sharedBinaryPath, p.args...) //nolint:gosec // test binary built in TestMain
	cmd.Env = append(os.Environ(),
		"KUBECONFIG="+p.cluster.kubeconfigPath,
		"POD_NAMESPACE="+operatorNamespace,
	)
	cmd.Stdout = logs
	cmd.Stderr = logs

	if err := cmd.Start(); err != nil {
		p.t.Fatalf("start egress-proxy binary: %v", err)
	}

	doneCh := make(chan error, 1)
	go func() {
		doneCh <- cmd.Wait()
	}()

	p.cmd = cmd
	p.logs = logs
	p.doneCh = doneCh
}

func (p *managerProcess) Logs() string {
	p.mu.Lock()
	logs := p.logs
	p.mu.Unlock()
	if logs == nil {
		return ""
	}
	return logs.String()
}

func (p *managerProcess) WaitReady(timeout time.Duration) {
	p.t.Helper()
	readyURL := fmt.Sprintf("http://127.0.0.1:%d/readyz", p.cluster.probePort)
	healthURL := fmt.Sprintf("http://127.0.0.1:%d/healthz", p.cluster.probePort)
	httpClient := &http.Client{Timeout: 1 * time.Second}

	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		select {
		case err := <-p.doneCh:
			p.t.Fatalf("egress-proxy exited prematurely before ready (err=%v):\n%s", err, p.Logs())
		default:
		}
		if httpStatusOK(httpClient, healthURL) && httpStatusOK(httpClient, readyURL) {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	p.t.Fatalf("timed out waiting for egress-proxy /readyz:\n%s", p.Logs())
}

// StopGraceful sends SIGTERM and verifies clean zero-exit shutdown within timeout.
func (p *managerProcess) StopGraceful(timeout time.Duration) error {
	p.mu.Lock()
	cmd := p.cmd
	doneCh := p.doneCh
	p.cmd = nil
	p.mu.Unlock()

	if cmd == nil || cmd.Process == nil {
		return nil
	}
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil && !errors.Is(err, os.ErrProcessDone) {
		return fmt.Errorf("send SIGTERM: %w", err)
	}
	select {
	case err := <-doneCh:
		return err
	case <-time.After(timeout):
		_ = cmd.Process.Kill()
		<-doneCh
		return fmt.Errorf("egress-proxy did not exit gracefully within %s", timeout)
	}
}

// KillHard simulates an abrupt process crash (SIGKILL / OOMKill) and reaps the child cleanly.
func (p *managerProcess) KillHard() {
	p.mu.Lock()
	cmd := p.cmd
	doneCh := p.doneCh
	p.cmd = nil
	p.mu.Unlock()

	if cmd == nil || cmd.Process == nil {
		return
	}
	_ = cmd.Process.Kill()
	select {
	case <-doneCh:
	case <-time.After(5 * time.Second):
	}
}

// Restart spawns a fresh manager process with optional replacement extra args on the same ports.
func (p *managerProcess) Restart(overrideExtraArgs ...string) {
	p.t.Helper()
	if len(overrideExtraArgs) > 0 {
		baseArgs := make([]string, 0, 5+len(overrideExtraArgs))
		baseArgs = append(baseArgs,
			"--leader-elect=false",
			fmt.Sprintf("--metrics-bind-address=127.0.0.1:%d", p.cluster.metricsPort),
			fmt.Sprintf("--health-probe-bind-address=127.0.0.1:%d", p.cluster.probePort),
			fmt.Sprintf("--webhook-port=%d", p.cluster.webhookPort),
			fmt.Sprintf("--webhook-cert-path=%s", p.cluster.certDir),
		)
		p.args = append(baseArgs, overrideExtraArgs...)
	}
	p.launch()
	p.WaitReady(20 * time.Second)
}

func (p *managerProcess) ScrapeMetrics() string {
	p.t.Helper()
	url := fmt.Sprintf("http://127.0.0.1:%d/metrics", p.cluster.metricsPort)
	httpClient := &http.Client{Timeout: 2 * time.Second}
	resp, err := httpClient.Get(url)
	if err != nil {
		p.t.Fatalf("GET %s: %v", url, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		p.t.Fatalf("GET %s status=%d", url, resp.StatusCode)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		p.t.Fatalf("read metrics body: %v", err)
	}
	return string(body)
}

func httpStatusOK(httpClient *http.Client, url string) bool {
	resp, err := httpClient.Get(url)
	if err != nil {
		return false
	}
	_ = resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}

func allocFreePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("allocate free port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func writeKubeconfig(cfg *rest.Config, outPath string) error {
	apiCfg := clientcmdapi.Config{
		Clusters: map[string]*clientcmdapi.Cluster{
			envtestContextName: {
				Server:                   cfg.Host,
				CertificateAuthorityData: cfg.CAData,
			},
		},
		AuthInfos: map[string]*clientcmdapi.AuthInfo{
			"admin": {
				ClientCertificateData: cfg.CertData,
				ClientKeyData:         cfg.KeyData,
				Token:                 cfg.BearerToken,
			},
		},
		Contexts: map[string]*clientcmdapi.Context{
			envtestContextName: {
				Cluster:  envtestContextName,
				AuthInfo: "admin",
			},
		},
		CurrentContext: envtestContextName,
	}
	return clientcmd.WriteToFile(apiCfg, outPath)
}

func generateWebhookCerts(dir string) ([]byte, error) {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, err
	}

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "egress-proxy-e2e-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		return nil, err
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})

	srvKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	srvTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, caTmpl, &srvKey.PublicKey, caKey)
	if err != nil {
		return nil, err
	}
	srvCertPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srvDER})
	srvKeyDER, err := x509.MarshalECPrivateKey(srvKey)
	if err != nil {
		return nil, err
	}
	srvKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: srvKeyDER})

	if err := os.WriteFile(filepath.Join(dir, "tls.crt"), srvCertPEM, 0o600); err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(dir, "tls.key"), srvKeyPEM, 0o600); err != nil {
		return nil, err
	}
	return caPEM, nil
}

func waitUntil(t *testing.T, desc string, cond func(ctx context.Context) (bool, error)) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), defaultPollTimeout)
	defer cancel()
	if err := wait.PollUntilContextTimeout(ctx, defaultPollInterval, defaultPollTimeout, true, cond); err != nil {
		t.Fatalf("timed out waiting for %s: %v", desc, err)
	}
}

func envMap(envs []corev1.EnvVar) map[string]corev1.EnvVar {
	m := make(map[string]corev1.EnvVar, len(envs))
	for _, e := range envs {
		m[e.Name] = e
	}
	return m
}

func containsMetricLine(metricsText, prefix, wantValue string) bool {
	for line := range strings.SplitSeq(metricsText, "\n") {
		if strings.HasPrefix(line, prefix) && strings.HasSuffix(strings.TrimSpace(line), " "+wantValue) {
			return true
		}
	}
	return false
}
