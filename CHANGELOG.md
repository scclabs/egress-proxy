# Changelog

All notable changes to `egress-proxy` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.0] - 2026-12-24

### Added
- **Lock-free policy engine (`internal/engine`)**: Replaced `internal/config` with an acyclic `internal/engine` package featuring `atomic.Pointer[PolicySnapshot]` snapshots, pre-compiled targets, partial Pod JSON decoding, 6-bit env var masking, and direct RFC 6902 JSON Patch generation (**18.6× faster single-core, 34.2× faster parallel, -97.2% B/op, -97.9% allocs/op**).
- **Generic Namespace exemption label**: Added `egress-proxy.scclabs.dev/exempt: "true"` for cluster-agnostic Namespace opt-out, decoupling `egress-proxy` from external platform namespaces.
- **Managed proxy reliability & guardrails**:
  - Auto-managed `PodDisruptionBudget` (`minAvailable: 1`) for managed `EgressProxy` Deployments with `replicas > 1` (`injector.tenantProxyPDB.enabled`).
  - Configurable `spec.workload.startupTimeoutSeconds` (10–300s) driving TCP `startupProbe` before liveness checks begin.
  - Configurable `injector.tenantProxyTolerations`, `injector.allowedProxyImageRegistries`, and per-container resource ceilings (`injector.tenantProxyLimits.maxCPU`/`maxMemory`/`maxEphemeralStorage`).
  - Optional public Squid proxy HPA (`publicProxy.hpa`) and graceful `preStop` shutdown hooks.
- **Automated real-binary E2E test suite (`test/e2e/`)**: Added `make test-e2e` running the compiled `egress-proxy` binary against real `envtest` (`kube-apiserver` + `etcd`) with live TLS webhooks, covering full lifecycle, orthogonal decision matrix, invalid-input rejection, 50-Pod concurrent bursts, 10-way concurrent `default: true` admission races, ownership conflict self-healing, `SIGKILL` crash & fail-open timeout recovery, HA leader failover, finalizer cleanup, and Helm security contracts.
- **Automated release pipeline (`.github/workflows/release.yml`)**: Tag-triggered (`v*`) quality gates, multi-arch (`linux/amd64`, `linux/arm64`) GHCR container image publishing, OCI Helm chart publishing (`oci://ghcr.io/scclabs/charts/egress-proxy`), and GitHub Release creation.

### Changed
- **Zero-coupling defaults**: Removed hardcoded external project names (`devbox-init`, `devbox-system`, `sshgw-system`, `harbor`) from Go code defaults, Helm values, and baseline manifests; kept generic cluster-configurable hooks (`extraExemptNamespaces`, `skipInitContainers`, `skipContainers`, `extraMandatoryNoProxy`).
- **Slimmed `EgressProxy` CRD schema**: Replaced unconstrained `corev1.EnvVar` and `corev1.ResourceRequirements` with dedicated `ProxyEnvVar` (excluding `fieldRef`/`fileKeyRef`) and `ProxyResources` (CPU/memory/ephemeral-storage only; no extended/DRA claims), and tightened OpenAPI/CEL validation.
- **Controller scalability & zero-write steady state**: Scoped controller-runtime informer cache via `cache.ByObject` label selector (`app.kubernetes.io/managed-by=egress-proxy`) and `TrimNamespaceTransform`, added deterministic `egress-proxy.scclabs.dev/spec-hash` comparison to eliminate server-defaulted patch loops, enabled `LeaderElectionReleaseOnCancel`, and switched Prometheus gauge reporting to a live snapshot collector with zero zombie series.
- **Documentation alignment**: Synchronized `README.md`, `docs/architecture.md`, `docs/tenant-byop-guide.md`, and `docs/implementation-plan.md` with current CRD fields, flags, metrics, and Helm values.

### Security
- **Zero-plaintext `authSecretRef` injection & least-privilege RBAC**: Switched `spec.external.authSecretRef` injection to native Kubernetes `SecretKeyRef` + `$(HTTP_PROXY)`/`$(HTTPS_PROXY)` expansion; removed cluster-wide `secrets: [get]` from `ClusterRole`, removed `configmaps` from leader-election `Role`, and scoped `leases` to `resourceNames: ["egress-proxy.scclabs.dev"]`.
- **Mandatory `NO_PROXY` enforcement**: Fixed bypass when containers pre-define `NO_PROXY`/`no_proxy` (now forcefully merged via RFC 6902 `add` so tenants can only append and never drop mandatory entries).
- **Hardened anti-SSRF URL validation**: Rejected numeric/octal/hex/shorthand IPv4, IPv4-mapped IPv6, NAT64/6to4, multicast, cloud IMDS hostnames, and embedded plaintext credentials in `spec.external.httpProxy`/`httpsProxy`.
- **Hardened proxy containers & Cilium policies**: Enforced `enableServiceLinks: false`, default `readOnlyRootFilesystem: true`, bounded `emptyDir.sizeLimit` (max `512Mi`), forbidden dynamic loader env vars (`LD_PRELOAD`, etc.), and tightened `CiliumClusterwideNetworkPolicy` (`egress-proxy-tenant-nodelocal-dns`) and public proxy selectors.
- **Closed concurrent `default: true` admission race**: Serialized same-namespace `default: true` admission checks with bounded-TTL in-flight reservations (skipping `DryRun`).

### Breaking Changes
- `EgressProxy.spec.workload.env` now uses `ProxyEnvVar` (`value` / `secretKeyRef` / `configMapKeyRef` only; `fieldRef`/`resourceFieldRef` removed) and `spec.workload.resources` uses `ProxyResources` (`cpu`, `memory`, `ephemeral-storage` only).
- `CiliumClusterwideNetworkPolicy` for tenant NodeLocalDNS was renamed from `egress-proxy-nodelocal-dns` to `egress-proxy-tenant-nodelocal-dns` with stricter endpoint selectors.
- `injector.extraExemptNamespaces` and `injector.skipInitContainers` default to `[]`; clusters that previously relied on built-in defaults must configure them explicitly in Helm values.

## [0.1.0] - 2026-12-24

### Added
- Initial `EgressProxy` CRD (`egress-proxy.scclabs.dev/v1alpha1`) supporting both managed `spec.workload` (Deployment, Service, anti-SSRF NetworkPolicy) and `spec.external` modes (#1).
- Orthogonal two-label Pod Mutating Webhook (`egress-proxy.scclabs.dev/inject` & `egress-proxy.scclabs.dev/proxy`) with default `failurePolicy: Ignore` and CRD Validating Webhook (#1).
- Optional Layer-1 platform public forward proxy (Squid 7.2, non-root, L7 ACL + L3 anti-SSRF NetworkPolicy, no caching, no TLS MITM) disabled by default for direct-egress clusters (#1).
- Helm chart (`charts/egress-proxy`), CI workflow (`.github/workflows/ci.yml`), and architecture/tenant BYOP documentation (#1).
