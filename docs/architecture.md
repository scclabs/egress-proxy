# egress-proxy 架构与方案设计

> 状态：已落地实施并完成安全/性能加固重构  
> 适用范围：多租户异构 GPU 集群（无公网隔离集群如 H/B 系列 & 直连公网集群如 RTX 系列），统一覆盖 DevBox、Training Job、Notebook、推理服务等全部标准 Kubernetes 工作负载。

---

## 1. 背景与设计目标

1. **异构集群网络差异**：
   - **无公网隔离集群（Air-Gapped，如 H/B 系列）**：GPU 节点仅接入内部管理/存储/RDMA 网络，禁止直连公网；可上网 CPU 节点允许访问常规互联网。集群按需部署**平台公共出口代理**作为默认兜底。
   - **直连公网集群（Direct-Egress，如 RTX 系列）**：GPU 节点可直接访问常规互联网，**不部署平台公共代理**，默认流量直连。
2. **合规边界与技术无关（BYOP）**：
   - 平台公共代理仅提供**常规互联网**访问；自定义出口由租户在自有 Namespace 内的 CPU 节点自建自担。
   - 平台不内置、不绑定任何代理客户端镜像与分流规则（任意遵循标准 HTTP/HTTPS 正向代理协议的容器镜像均可）。
3. **极简租户接入 + 安全内建**：
   - 提供协议中立的 **`EgressProxy` CRD**，租户只需填写镜像、启动命令、代理端口与配置卷，`Deployment`/`Service`/`PodDisruptionBudget`/CPU 节点调度/非 root 与只读根文件系统加固/防环路/防 SSRF `NetworkPolicy` 全部由 Operator 自动完成；同时支持声明外部已有代理端点（零明文 `SecretKeyRef` 凭据注入）。
4. **灵活的正交注入开关**：
   - 支持按集群、Namespace 开关默认注入；**即使关闭 Namespace 注入，仍允许单个 Workload 显式开启注入或指定代理**；反之 Namespace 开启时，单个 Workload 也可显式关闭。
5. **与业务算子完全解耦**：
   - 不读取任何业务 CRD，不硬编码外部业务命名空间或业务 initContainer 名称，仅面向标准 Kubernetes `Pod`、`Namespace`、`NetworkPolicy` 与 `EgressProxy` CR 工作。

---

## 2. 关键技术选型决策

- **为何不做 Pod Sidecar 透明代理**：Sidecar TUN/TPROXY 必须授予 `CAP_NET_ADMIN` 或挂载 `/dev/net/tun`，破坏工作负载零特权安全基线；Fake-IP 默认段 `198.18.0.0/15` 与租户 `NetworkPolicy` 冲突；黑盒排障难且内存随 Pod 线性放大。
- **为何主推 HTTP CONNECT 而不全局注入 `ALL_PROXY=socks5://`**：`curl`、`pip`/`uv`、`npm`、`apt`、Node/Go/Rust 等工具链原生支持 `http://` 正向代理；全局注入 `ALL_PROXY=socks5://` 会导致未安装 `socksio` 的 Python `httpx` 等库崩溃。SOCKS5 仅作为可选 `extraPorts` 由用户按需显式使用 `socks5h://`。
- **为何无网 GPU 节点通过代理即可工作**：HTTP CONNECT 与 `socks5h://` 的外网 DNS 解析与外网 TCP 建连全部在 **CPU 节点上的代理 Pod** 内完成；GPU Pod 只需通过 CoreDNS 解析代理的集群内 Service 域名即可连通。
- **为何采用独立 Operator（CRD + Controller + 无锁 Mutating/Validating Webhook）**：
  - 统一覆盖全集群 GPU/CPU 负载，零侵入业务算子；
  - 通过 Webhook 直接对 `Pod.spec.containers[].env` 生成 RFC 6902 JSON Patch，规避 K8s `env` 覆盖 `envFrom` 陷阱，且**强制合并集群必选 `NO_PROXY`**（即使用户容器预设了 `NO_PROXY` 也会合并保留集群必选项）；
  - `EgressProxy` CR 作为单一事实源，自带强类型 OpenAPI/CEL 校验、`Status.Conditions` 与 Kubernetes Events；认证代理采用原生 `SecretKeyRef` 注入，Operator 无需任何集群 `secrets` 读权限。

---

## 3. 总体架构与多集群模式

```text
                       ┌────────────────────────────────────────────────────────────┐
                       │    egress-proxy Operator (egress-proxy-system, CPU, 2+HA)  │
                       │  • PolicyStore:          atomic.Pointer 无锁只读策略快照    │
                       │  • EgressProxy Controller: Deployment/Svc/PDB/NetPol/Event │
                       │  • Pod Mutating Webhook:   Partial 解码 + 直接 JSON Patch  │
                       │  • Validating Webhook:     APIReader 唯一 default + SSRF   │
                       └─────────────┬───────────────────────────────┬──────────────┘
                                     │ 幂等调谐托管代理                │ Pod CREATE 注入 env
                                     ▼                               ▼
┌───────────────────────────────────────────┐   ┌──────────────────────────────────────────┐
│           工作负载 / GPU 节点池            │   │          可上网 CPU / Egress 节点池       │
│ • 无公网集群：默认走平台公共代理             │   │   按集群配置 nodeSelector / tolerations   │
│ • 直连集群：默认直连公网，按需注入           │   │                                          │
│                                           │   │ [平台 NS: egress-proxy-system] (可选)     │
│ [租户 Pod: DevBox / Job / Notebook]       ├───┼─► 平台公共代理 (<fullname>-public:3128)   │
│  • 默认继承集群 / NS 开关                  │   │   • 无缓存、无 TLS MITM、PDB + 可选 HPA   │
│  • 单 Pod 精确覆盖：                       │   │   • L7 ACL + L3 NetPol 双重防 SSRF       │
│    - inject: "true" | "false"             │   │                                          │
│    - proxy:  "platform" | "<eproxyName>"  │   │ [租户 NS: tenant-a]                      │
│                                           ├───┼─► EgressProxy 托管代理 (任意镜像/技术栈)   │
│                                           │   │   • 非 root / 只读根盘 / 禁 ServiceLinks  │
│                                           │   │   • 自动打 inject=false 防环路 + PDB      │
│                                           │   │   • 自动生成专属防 SSRF NetPol           │
└───────────────────────────────────────────┘   └──────────────────────────────────────────┘
```

### 3.1 多集群配置组合（两个集群级开关）

通过 Helm Chart 两个独立开关，同一套镜像与 Chart 原生适配两类集群：

| 集群模式 | `publicProxy.enabled` | `injector.defaultEnabled` | 默认行为 |
| --- | --- | --- | --- |
| **无公网集群（Air-Gapped，如 H/B）** | `true` | `true` | 部署平台 Squid 公共代理（`http://<fullname>-public.<ns>.svc.cluster.local:3128`）；未自建代理的租户自动注入公共代理 |
| **直连集群（Direct-Egress，如 RTX）** | `false` | `false` | 不部署公共代理；默认不注入（直连公网），按 NS 或单 Workload 按需注入租户代理 |

---

## 4. 核心组件设计

### 4.1 平台公共代理（可选：无公网集群开启，直连集群关闭）

- **技术选型**：默认 **Squid**（合规中立正向代理；也可在 Chart 外对接已有企业正向代理并配置 `injector.defaultProxyURL`）。
- **部署与高可用**：部署在安装命名空间（默认 `egress-proxy-system`），`replicas >= 2` + 跨节点反亲和 + `PodDisruptionBudget` + 可选 `HorizontalPodAutoscaler`；支持 `publicProxy.imagePullSecrets` 拉取私有仓镜像；容器启用 `enableServiceLinks: false`、`readOnlyRootFilesystem: true`、`preStop` 优雅摘流、`buffered_logs on` 与超时收敛；通过 `publicProxy.nodeSelector` / `tolerations` 固定在可上网 CPU 节点；`ClusterIP` Service（`<fullname>-public:3128`）**必须保持 `internalTrafficPolicy: Cluster`**。
- **无状态与无侵入**：强制 `cache deny all` 与 `cache_mem 0 MB`（防跨租户缓存泄露），**不做 TLS MITM**（纯 `CONNECT` 透传）。
- **防 SSRF 双重锁**：
  1. **L7 Squid ACL**：拒绝全部 RFC1918、CGNAT（含 `100.100.100.200`）、Loopback、Link-Local（含云 IMDS）、组播（`224.0.0.0/4`, `ff00::/8`）、保留段、IPv4-compatible（`::/96`）/IPv4-mapped/NAT64/6to4/ULA 以及 `.localhost`/`.local`/`.svc`/`.internal`/`.arpa`/`.metadata.goog`/`.instance-data`/`metadata` 等域名；明文 HTTP 端口受 `publicProxy.allowedHttpPorts`（默认 `[80]`）约束，`CONNECT` 仅放行 `publicProxy.allowedConnectPorts`（默认 `[443]`）；额外内部网段或非私网 API Server 通过 `publicProxy.blockedInternalCIDRs` 阻断。
  2. **L3/L4 `NetworkPolicy`**：Ingress 仅放行指定命名空间访问 `:3128`；Egress 仅放行 CoreDNS + 公网段（`0.0.0.0/0` 与可选 `::/0` 排除全部私网/IMDS/组播/保留段及 `blockedInternalCIDRs`），在内核/CNI 层根治 **DNS Rebinding**。
- **审计与连接护栏**：缓冲结构化 JSON 访问日志（源 IP、`method`、`target`、状态码、字节数、耗时）+ 单源 IP 并发连接上限 `publicProxy.maxClientConnections`（默认 `1024`；启用较低阈值前需确认 CNI 保留客户端 Pod 源 IP、未发生 Node SNAT）。

---

### 4.2 `EgressProxy` CRD（单一事实源与安全内建）

API：`egress-proxy.scclabs.dev/v1alpha1`，Kind：`EgressProxy`（Namespaced，简称 `eproxy`）。

支持两种**互斥模式**（由 CRD OpenAPI + CEL 强校验）：
- **`spec.workload`（托管模式，推荐）**：声明镜像、启动命令、非特权端口（`1024-65535`）与受限配置卷，Controller 自动托管加固后的 `Deployment`、`Service`、`PodDisruptionBudget`（`replicas > 1`）与专属防 SSRF `NetworkPolicy`。
- **`spec.external`（外部/自管模式）**：声明无鉴权 HTTP/HTTPS 代理 URL，或通过 `authSecretRef` 引用同 NS Secret（与 `httpProxy`/`httpsProxy` 互斥，禁止在 CR Spec 中明文嵌入 `user:pass@`）。

```yaml
apiVersion: egress-proxy.scclabs.dev/v1alpha1
kind: EgressProxy
metadata:
  name: overseas
  namespace: tenant-a
  annotations:
    # 可选：更新此注解可触发托管代理零中断滚动重启（无需 Deployment 写权限）
    egress-proxy.scclabs.dev/restarted-at: "2026-12-24T18:00:00Z"
spec:
  # 是否为本 NS 的默认代理（每 NS 最多 1 个 default: true）
  default: true
  # 仅 default=true 时可设；NS 未被管理员标签覆盖时，控制本 NS 默认是否自动注入
  autoInject: false
  # 可选：追加直连域名/CIDR（自动与集群强制 NO_PROXY 合并，字符集受 CRD 正则约束）
  extraNoProxy:
    - ".mycorp.internal"

  # 模式 A：托管部署（与 external 二选一）
  workload:
    image: registry.example.com/tenant-a/my-proxy:v1.0
    imagePullSecrets:
      - name: my-regcred
    command: ["/usr/local/bin/proxy"]
    args: ["-c", "/etc/proxy/config.yaml"]
    proxyPort: 7890            # 必填（1024-65535），提供 HTTP/HTTPS CONNECT 代理
    extraPorts:                # 可选，如独立 SOCKS5 端口（不自动注入 ALL_PROXY）
      - name: socks5
        port: 7891
    replicas: 2                # 省略时默认 1；生产高可用建议 >= 2（自动生成 PDB + 反亲和）
    resources:                 # 仅允许 cpu / memory / ephemeral-storage，受集群上限护栏约束
      requests: { cpu: 200m, memory: 256Mi }
      limits: { cpu: "1", memory: 1Gi }
    # 仅允许 secretName / configMapName / 有界 emptyDir（默认 128Mi，上限 512Mi；禁止 hostPath / PVC）
    volumes:
      - name: config
        mountPath: /etc/proxy
        readOnly: true
        secretName: my-proxy-config
      - name: tmp
        mountPath: /tmp
        emptyDir:
          sizeLimit: 128Mi
    env: []                    # 仅支持 literal / secretKeyRef / configMapKeyRef；禁止 fieldRef 与 LD_PRELOAD 等变量
    runAsUser: 65532           # 可选，默认 65532，禁止 0
    runAsGroup: 65532          # 可选，默认 65532，禁止 0
    readOnlyRootFilesystem: true # 可选，默认 true
    startupTimeoutSeconds: 60  # 可选，默认 60（10-300），控制 TCP startupProbe 启动宽限期

  # 模式 B：外部/自管代理端点（与 workload 二选一；httpProxy 与 authSecretRef 二选一）
  # external:
  #   httpProxy: "http://corp-proxy.tenant-a.svc.cluster.local:3128"
  #   httpsProxy: "http://corp-proxy.tenant-a.svc.cluster.local:3128"
  #   # 或使用同 NS Secret（Pod 侧原生 SecretKeyRef + $(HTTP_PROXY) 注入，零明文落盘）：
  #   # authSecretRef:
  #   #   name: corp-proxy-auth
  #   #   httpProxyKey: HTTP_PROXY      # 可选，默认 HTTP_PROXY
  #   #   httpsProxyKey: HTTPS_PROXY    # 可选，省略时复用 $(HTTP_PROXY)
```

#### Controller 自动托管与安全红线（`spec.workload`）

| 托管资源 | 自动施加的安全与运维保障 |
| --- | --- |
| `Deployment` (`eproxy-<name>`) | 自动加 `egress-proxy.scclabs.dev/inject: "false"`（防环路）；自动注入集群配置的 `tenantProxyNodeSelector` 与 `tenantProxyTolerations`；强制 `runAsNonRoot: true`、`readOnlyRootFilesystem: true`（可按需关闭）、`allowPrivilegeEscalation: false`、`capabilities.drop: [ALL]`、`seccompProfile: RuntimeDefault`、`automountServiceAccountToken: false`、`enableServiceLinks: false`、`hostNetwork: false`、默认 CPU/内存/`ephemeral-storage` 上限（受集群 `tenantProxyLimits` 约束且始终保证 `requests <= limits`）与有界 `emptyDir.sizeLimit`；自动配置 TCP `startupProbe` / `readinessProbe` / `livenessProbe`；`replicas > 1` 时自动加跨节点反亲和；基于 `spec-hash` 与全量安全字段漂移检测实现稳态零写放大与被篡改自动自愈 |
| `Service` (`eproxy-<name>`) | `ClusterIP` + `internalTrafficPolicy: Cluster`，稳定端点 `http://eproxy-<name>.<ns>.svc.cluster.local:<proxyPort>`；滚动更新镜像/配置时业务负载零重启 |
| `PodDisruptionBudget` (`eproxy-<name>`) | `replicas > 1` 且 `tenantProxyPDB.enabled=true` 时自动维护 `minAvailable: 1` |
| `NetworkPolicy` (`eproxy-<name>-netpol`) | Ingress 仅允许同 NS Pod 访问声明的 `proxyPort`/`extraPorts`；Egress 仅放行 CoreDNS + 公网段（屏蔽全部私网/CGNAT/IMDS/组播/保留段、`KUBERNETES_SERVICE_HOST`、`tenantProxyNetworkPolicy.blockedCIDRs` 与 `apiServerEndpointCIDRs`） |
| `EgressProxy.status` & Events | 实时回写 `Ready` / `DeploymentReady` / `NetworkPolicyReady` / `EndpointValid` / `DefaultUnique` 条件、`readyReplicas` 与生效端点，并在创建、更新、所有权冲突、多 `default` 冲突等关键节点记录 Kubernetes Events |

> **安全边界提示**：在异构 GPU 集群部署时，务必在 Helm `values` 中显式配置 `injector.tenantProxyNodeSelector`（以及必要时的 `tenantProxyTolerations`）将托管代理固定在可上网 CPU 节点池，并确保集群 CNI 启用了 `NetworkPolicy` 强执行。

---

### 4.3 正交注入模型（极简标签契约）

全系统暴露 **3 个标准标签**（核心业务仅需前 2 个）：

| 标签 | 作用域 | 可选值 | 含义 |
| --- | --- | --- | --- |
| `egress-proxy.scclabs.dev/inject` | Namespace / Pod | `"true"` \| `"false"` | 显式开启或关闭代理环境变量注入 |
| `egress-proxy.scclabs.dev/proxy` | Pod | `"platform"` \| `"<eproxyName>"` | 指定目标代理（`"platform"` 走平台公共代理；其他值指向同 NS 同名 `EgressProxy`）；**指定该标签隐式开启注入**（除非同时设 `inject: "false"`） |
| `egress-proxy.scclabs.dev/exempt` | Namespace | `"true"` | 运维标记基础设施/系统 Namespace 硬豁免（直接在 API Server Webhook 选择器侧跳过） |

#### 裁决分两步正交执行

**步骤 A：裁决「是否开启注入」（`ON` vs `OFF`）**
1. **硬豁免（不可覆盖）**：硬豁免系统 NS（`kube-system`/`kube-public`/`kube-node-lease`/Operator 安装 NS/`extraExemptNamespaces`）、带 `egress-proxy.scclabs.dev/exempt: "true"` 的 NS，或 `hostNetwork: true` → **`OFF`**。
2. **Workload 显式开关（优先级高于 NS 开关）**：
   - Pod 标 `inject: "false"` → **`OFF`**（托管代理与公共代理 Pod 自动携带此标签）；
   - Pod 标 `inject: "true"` 或设置了 `proxy: "<target>"` → **`ON`**（**即使所在 NS 关闭默认注入也会生效**）。
3. **Namespace 默认开关**（Pod 未显式声明时）：
   - Namespace 上设置了 `egress-proxy.scclabs.dev/inject: "true" | "false"` → 按 NS 标签生效；
   - 否则若本 NS 存在 `default: true` 的 `EgressProxy` 且设置了 `spec.autoInject` → 按 `spec.autoInject` 生效；
   - 否则 → 继承集群默认 `injector.defaultEnabled`。

**步骤 B：当步骤 A 为 `ON` 时，裁决「注入哪个代理」**
1. Pod 指定 `proxy: "platform"` → 使用平台公共代理（未启用则跳过并记录指标）；
2. Pod 指定 `proxy: "<name>"` → 使用同 NS `EgressProxy/<name>`（不存在或非法则跳过并附带非阻塞 Warning；未就绪或 `replicas: 0` 时附带 Warning 提示）；
3. Pod 未指定 `proxy` → 优先使用本 NS `default: true` 的 `EgressProxy`（若因极端并发出现多个 default，按最早 `CreationTimestamp` + 名称字典序确定性裁决）→ 其次回落平台公共代理（仅当启用）→ 否则跳过注入（直连）。

#### 环境变量写入与 Webhook 工程规范

- **写入的 6 个变量**：`HTTP_PROXY`、`HTTPS_PROXY`、`http_proxy`、`https_proxy`、`NO_PROXY`、`no_proxy`；**永不注入 `ALL_PROXY`**。
- **保留用户手写代理值 + 强制合并 `NO_PROXY`**：若容器已显式定义 `HTTP_PROXY`/`HTTPS_PROXY`（大小写任一），保留用户代理值不覆盖；无论是否手写代理值，均**强制合并集群必选 `NO_PROXY`**——若容器已有静态 `NO_PROXY`/`no_proxy`，将集群必选项置顶合并后替换回写，租户只能追加不能删减。
- **Webhook 零开销过滤与高可用**：
  - `namespaceSelector` **仅排除硬豁免系统 NS 与 `exempt=true` 的 NS，绝不排除 `inject=false` 的租户 NS**；
  - `objectSelector` 排除 `egress-proxy.scclabs.dev/inject NotIn ["false"]`；
  - `failurePolicy: Ignore`、`timeoutSeconds: 3`、默认 `2` 副本 + 反亲和 + `PodDisruptionBudget`；
  - 支持通过 `injector.skipInitContainers` 与 `injector.skipContainers` 按需跳过特定初始化容器或基础设施 Sidecar（默认均为空列表，零外部业务耦合）。

---

## 5. 与业务算子及集群生态集成

`egress-proxy` 与所有上层业务算子（如 `scclabs/devbox`、Kubeflow Training Operator、Notebook 等）**零代码耦合**。

以与 `scclabs/devbox` 集成为例，仅需在集群部署配置中声明透传标签与可选跳过项：

```yaml
# 1) devbox Helm values.yaml（允许将代理标签透传至 Pod）
defaults:
  allowedPodLabels:
    - egress-proxy.scclabs.dev/inject
    - egress-proxy.scclabs.dev/proxy

networkPolicy:
  tenant:
    enabled: true
    allowedEgressNamespaces:
      - egress-proxy-system   # 仅无公网集群启用平台公共代理时需要

# 2) egress-proxy 集群 overlay values（按需将业务系统 NS 与 initContainer 外置配置）
injector:
  extraExemptNamespaces:
    - devbox-system
    - sshgw-system
    - harbor
  skipInitContainers:
    - devbox-init
```

- **大流量分流与内网 RPC 兼容**：容器镜像与内网包源域名建议写入 `injector.extraMandatoryNoProxy`；纯离线分布式训练直接标 `egress-proxy.scclabs.dev/inject: "false"`。
- **租户安全兜底**：除 `EgressProxy` 自动生成的专属 `<name>-netpol` 外，参考 [deploy/tenant-baseline/namespace-egress-netpol.yaml](../deploy/tenant-baseline/namespace-egress-netpol.yaml) 为租户 NS 维持通用 Egress 基线与 PSA `baseline`/`restricted`。

---

## 6. 可观测性指标

Prometheus 端点（默认 `:8080/metrics`，可选 `ServiceMonitor`）导出：
- `egress_proxy_injections_total{result,reason}`：Pod 注入决策计数（`result` 取值 `platform`/`tenant`/`skip`/`error`）；
- `egress_proxy_webhook_duration_seconds{webhook}`：含亚毫秒级分桶（`0.1ms`–`3s`）的 Webhook 延迟直方图；
- `egress_proxy_ready{namespace,name,mode}`：直接由无锁内存快照实时生成的就绪状态指标（零僵尸时间序列残留）；
- `egress_proxy_default_conflicts`：当前存在多个 `default: true` 冲突的 Namespace 数量。
