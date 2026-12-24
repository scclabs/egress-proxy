# egress-proxy 分阶段实施计划（v2）

本文档定义 `scclabs/egress-proxy`（轻量化 Kubebuilder Operator + 一体化 Helm Chart）的 3 阶段交付路线、验收矩阵与回滚策略。完整设计见 [架构与方案设计](./architecture.md)。

---

## 1. 阶段总览

| 阶段 | 目标 | 核心交付物 | 预计周期 |
| --- | --- | --- | --- |
| **Phase 1** | 平台公共代理（可选）与节点/安全基线 | 节点打标规范、Helm Chart 公共 Squid 模板（受 `publicProxy.enabled` 开关控制）、L7 ACL + L3 NetPol 双重防 SSRF、租户通用 NetPol 基线模板 | 1–2 天 |
| **Phase 2** | `EgressProxy` Operator 与正交注入器 | `api/v1alpha1` `EgressProxy` CRD（CEL 校验）、`EgressProxyReconciler`（Deployment/Service/NetPol/Status）、Pod Mutating + CRD Validating Webhook、单测 + envtest + `bz1-dev1` 联调 | 4–6 天 |
| **Phase 3** | 可观测性、审计与多集群发布 | Prometheus 业务指标与 `ServiceMonitor`、Squid 结构化审计日志、GitHub Actions 多架构镜像与 OCI Helm Chart 发布 | 2 天 |

---

## 2. Phase 1：平台公共代理与安全基线

### 2.1 交付清单

1. **节点打标规范**：可上网 CPU / Egress 节点标 `network.scclabs.dev/egress=internet`；无公网 H/B GPU 节点标 `network.scclabs.dev/egress=none`。
2. **Helm Chart 公共代理模板（`publicProxy.enabled: true` 时渲染，RTX 集群置 `false` 跳过）**：
   - `proxy-configmap.yaml`：加固 `squid.conf`（`cache deny all`、拒绝全部 RFC1918/CGNAT/IMDS/Pod/Service/Node/存储/K8s API 网段、`SSL_ports` 仅放 `443`、JSON 结构化 `access_log`、单源 IP 限流）。
   - `proxy-deployment.yaml` + `proxy-service.yaml`：非 root 只读根文件系统、CPU `nodeSelector` + 反亲和 + HPA + PDB；`ClusterIP` `:3128` 显式设 `internalTrafficPolicy: Cluster`。
   - `proxy-netpol.yaml`：Ingress 仅放租户 NS `:3128`；Egress 仅放 CoreDNS + 公网段（防 DNS Rebinding）。
3. **租户 NS 通用基线参考（`deploy/tenant-baseline/`）**：全 Pod（`podSelector: {}`）Egress `NetworkPolicy` + PSA `baseline`/`restricted` 示例。

### 2.2 Phase 1 验收标准

- **H/B 模式**：无网 GPU Pod 经 `egress-proxy.egress-proxy-system.svc.cluster.local:3128` 访问公网 HTTPS 返回 `200`；访问 `169.254.169.254`、`100.100.100.200`、K8s API Server、跨租户 Pod 及非白名单 `CONNECT` 端口均被 L7 返回 `403` 且在代理 Pod 内被 L3 NetPol 阻断。
- **RTX 模式**：`helm template --set publicProxy.enabled=false` 不渲染任何 Squid Deployment/Service/ConfigMap。

---

## 3. Phase 2：`EgressProxy` CRD、Controller 与 Webhook

### 3.1 代码目录规划

```text
egress-proxy/
├── api/v1alpha1/
│   └── egressproxy_types.go        # EgressProxy CRD（workload/external CEL 互斥、端口 >= 1024、禁止 hostPath/runAsUser=0）
├── cmd/manager/main.go             # 单二进制入口：Controller Manager + Webhook Server + /healthz /readyz /metrics
├── internal/
│   ├── config/                     # 标签常量、集群配置（defaultEnabled / defaultProxyURL / mandatoryNoProxy）、MergeNoProxy
│   ├── controller/
│   │   ├── egressproxy_controller.go   # 调谐 Deployment / Service / <name>-netpol / Status
│   │   └── egressproxy_netpol.go       # 生成托管代理专属防 SSRF NetworkPolicy
│   └── webhook/
│       ├── pod_mutator.go          # 两步正交裁决（开关 + 目标）与 JSON Patch 注入
│       └── egressproxy_validator.go    # 校验单 NS 唯一 default、禁用保留名 platform/none、external URL 安全校验
└── charts/egress-proxy/            # crds/ + 公共代理模板 + Operator/Webhook 模板（cert-manager 可选）
```

### 3.2 关键实现约束

1. **安全与合规校验（CRD CEL + Validating Webhook）**：
   - `spec.workload` 与 `spec.external` 严格二选一；
   - 名称禁止 `platform`、`none`；每 NS 最多一个 `spec.default: true`；仅 `spec.default: true` 时允许设置 `spec.autoInject`；
   - `spec.workload.proxyPort` 与 `extraPorts` 范围 `1024..65535`，`runAsUser` 禁止 `0`；卷仅限 `secretName`/`configMapName`/`emptyDir`，严禁 `hostPath`/PVC；`env` 禁止 `LD_PRELOAD` 等动态链接器变量；
   - `spec.external` URL 仅允许 `http://` / `https://`，拒绝回环与云 IMDS 地址。
2. **Webhook 选择器与高可用**：
   - `namespaceSelector` **仅排除系统硬豁免 NS**（保留 `inject=false` 的租户 NS，确保单 Workload 显式开启 `inject=true` 或 `proxy=<name>` 可达 Webhook）；
   - `objectSelector` 排除 `egress-proxy.scclabs.dev/inject=false`（自动在 API Server 侧跳过托管代理 Pod 与显式关闭的 Pod）；
   - `failurePolicy: Ignore`、`timeoutSeconds: 3`、2 副本跑在 CPU 节点。
3. **RBAC 收敛**：
   - Controller 仅管理 `deployments`、`services`、`networkpolicies`（托管资源设 `OwnerReference`）与 `egressproxies/status`；
   - Webhook 仅读 `namespaces` 与 `egressproxies`（仅当 `spec.external.authSecretRef` 启用时才需按需读取指定 Secret）。

### 3.3 `devbox` 联动配置（零源码改动）

```yaml
defaults:
  allowedPodLabels:
    - egress-proxy.scclabs.dev/inject
    - egress-proxy.scclabs.dev/proxy

networkPolicy:
  tenant:
    enabled: true
    allowedEgressNamespaces:
      - harbor
      - egress-proxy-system   # 仅 H/B 集群需要
```

### 3.4 Phase 2 验收矩阵

| 层级 | 核心用例 |
| --- | --- |
| **单元测试（`go test -race`）** | 两步正交裁决全矩阵（H/B & RTX × NS 开/关/未设 × CR `autoInject` × Pod `inject`/`proxy`）；`MergeNoProxy` 不可删减与去重；容器手写 env 保留；非法 URL/保留名/多 default 拦截 |
| **envtest 集成测试** | 创建 `EgressProxy(workload)` 自动生成 Deployment（含 `inject=false`、CPU `nodeSelector`、非 root、drop ALL）、Service、`<name>-netpol` 并回写 `status.httpProxyURL`；修改 `image`/`args` 触发滚更且 Service 不变；删除 CR 级联清理 |
| **开发集群 `bz1-dev1` 联调** | 1. **RTX 配置（`publicProxy=false, defaultEnabled=false`）**：普通 DevBox 直连无注入 → 租户建 `EgressProxy(autoInject=false)` → 普通 DevBox 仍直连，单台标 `inject=true` 或 `proxy=<name>` 的 DevBox 自动注入且 SSH 生效；<br>2. **H/B 配置（`publicProxy=true, defaultEnabled=true`）**：普通 DevBox 走公共代理 → 租户建 `EgressProxy(default=true, autoInject=true)` → 新 DevBox 走租户代理，另建标 `proxy=platform` 与 `inject=false` 的 DevBox 分别走公共代理与无代理；<br>3. 租户热更新 `EgressProxy.spec.workload.image` → 运行中 DevBox 零重启生效；`devbox` 无 Pod 漂移重建 |

---

## 4. Phase 3：可观测性、审计与发布

- **Prometheus 指标**：`egress_proxy_injections_total{result="platform|tenant|skip|error"}`、`egress_proxy_webhook_duration_seconds`、`egress_proxy_ready{namespace,name}`。
- **告警基线**：公共代理副本不足 / 5xx 异常激增、Webhook 错误或超时升高、`EgressProxy` 长时间 `Ready=False`。
- **CI 发布**：`go test -race`、`golangci-lint`、`helm lint`、多架构（`linux/amd64`, `linux/arm64`）镜像推 `ghcr.io/scclabs/egress-proxy`、Helm Chart 推 `oci://ghcr.io/scclabs/charts/egress-proxy`。

---

## 5. 风险与回滚

| 风险 | 缓解与回滚 |
| --- | --- |
| Webhook 异常或证书过期 | `failurePolicy: Ignore` + cert-manager 自动轮换；紧急时删除 `MutatingWebhookConfiguration` 秒级回滚 |
| 租户 `EgressProxy` 配置错误或镜像拉取失败 | 独立 `status.conditions` 清晰暴露原因；未就绪或配置非法时不破坏同 NS 其他工作负载创建 |
| 托管代理被用作内网探测跳板 | Controller 自动生成专属 `<name>-netpol` 封死非声明端口与内网/IMDS Egress，叠加 NS 通用安全基线 |
