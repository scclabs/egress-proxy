# egress-proxy 架构与方案设计（v2）

> 状态：方案定稿（v2）  
> 适用范围：多租户异构 GPU 集群（无公网 H/B 系列集群 & 直连公网 RTX 系列集群），统一覆盖 [`scclabs/devbox`](https://github.com/scclabs/devbox)、Training Job、Notebook、推理等全部工作负载。

---

## 1. 背景与设计目标

1. **异构集群网络差异**：
   - **H/B 系列无公网集群**：GPU 节点仅接入内部管理/存储/RDMA 网络，禁止直连公网；CPU 节点允许访问常规互联网。集群需提供**公共出口代理**作为默认兜底。
   - **RTX 系列直连集群**：GPU 节点默认可直接访问常规互联网，**不需要部署平台公共代理**，默认流量直连。
2. **合规边界与技术无关（BYOP）**：
   - 平台公共代理仅提供**常规互联网**访问；海外访问涉及合规责任，必须由租户在自有 Namespace 内的 CPU 节点自建自担。
   - 平台不内置、不绑定任何代理客户端镜像与分流规则（Clash/mihomo、sing-box、xray、Squid、企业回程代理均可）。
3. **极简租户接入 + 安全内建**：
   - 提供协议中立的 **`EgressProxy` CRD**，租户只需填写镜像、启动命令、代理端口与配置卷，Deployment/Service/CPU 节点锚定/非 root 加固/防环路/防 SSRF NetworkPolicy 全部由 Operator 自动完成；同时支持声明外部已有代理端点。
4. **灵活的注入开关控制**：
   - 支持按集群、Namespace 开关默认注入；**即使关闭 Namespace 注入，仍允许单个 Workload 显式开启注入或指定代理**；反之 Namespace 开启时，单个 Workload 也可显式关闭。
5. **与 `devbox` 及业务算子完全解耦**：
   - 不读取 `devbox.scclabs.dev` 等业务 CRD，仅面向标准 K8s Pod、Namespace 与 `EgressProxy` CR 工作。

---

## 2. 关键技术选型决策

- **为何不做 Pod Sidecar 透明代理**：Sidecar TUN/TPROXY 必须授予 `CAP_NET_ADMIN` 或挂载 `/dev/net/tun`，破坏 DevBox 零特权安全基线；Fake-IP 默认段 `198.18.0.0/15` 与租户 `NetworkPolicy` 冲突；黑盒排障难且内存随 Pod 线性放大。
- **为何主推 HTTP CONNECT 而不全局注入 `ALL_PROXY=socks5://`**：`curl`、`pip`/`uv`、`npm`、`apt`、Node/Go/Rust、AI CLI 几乎 100% 原生支持 `http://` 代理；而全局注入 `ALL_PROXY=socks5://` 会导致未装 `socksio` 的 Python `httpx` 等库直接崩溃。SOCKS5 仅作为可选端口由用户按需显式使用 `socks5h://`。
- **为何无网 GPU 节点通过代理即可工作**：HTTP CONNECT 与 `socks5h://` 的外网 DNS 解析与外网 TCP 建连全部在 **CPU 节点上的代理 Pod** 内完成；GPU Pod 只需通过 CoreDNS 解析代理的集群内 Service 域名即可连通。
- **为何采用独立 Operator（CRD + Controller + Mutating/Validating Webhook）**：
  - 统一覆盖全集群 GPU/CPU 负载，不侵入 `devbox`；
  - 通过 Webhook 直接写入 `Pod.spec.containers[].env`，规避 K8s `env` 覆盖 `envFrom` 陷阱，且可强制合并集群 `NO_PROXY`；
  - `EgressProxy` CR 成为单一事实源，自带 OpenAPI/CEL 校验与 `Status` 可观测性，并收紧 RBAC 权限。

---

## 3. 总体架构与多集群模式

```text
                       ┌───────────────────────────────────────────────────────┐
                       │    egress-proxy Operator (egress-proxy-system, CPU)   │
                       │  • EgressProxy Controller: 托管 Deployment/Svc/NetPol │
                       │  • Pod Mutating Webhook:   正交裁决开关与代理目标      │
                       │  • Validating Webhook:     校验 CRD 安全基线与唯一默认 │
                       └───────────┬─────────────────────────────┬─────────────┘
                                   │ 调谐托管代理                  │ Pod CREATE 注入 env
                                   ▼                             ▼
┌───────────────────────────────────────────┐   ┌──────────────────────────────────────────┐
│           GPU 节点池                       │   │         可上网 CPU / Egress 节点池        │
│ • H/B 集群：无公网，默认走平台公共代理       │   │   label: network.scclabs.dev/egress=     │
│ • RTX 集群：直连公网，默认不注入代理         │   │            internet                      │
│                                           │   │                                          │
│ [租户 Pod: DevBox / Job / Notebook]       │   │ [平台 NS: egress-proxy-system] (可选)     │
│  • 默认继承集群/NS 开关                    ├───┼─► 平台公共代理 (Squid, 仅 H/B 集群开启)    │
│  • 单 Pod 可用 2 个标签精确覆盖：           │   │   • 无状态、无缓存、无 TLS MITM           │
│    - inject: "true" | "false"             │   │   • L7 ACL + L3 NetPol 双重防 SSRF       │
│    - proxy:  "platform" | "<eproxyName>"  │   │                                          │
│                                           │   │ [租户 NS: tenant-a]                      │
│                                           ├───┼─► EgressProxy 托管代理 (任意镜像/技术栈)   │
│                                           │   │   • 自动非 root / 禁特权 / 锚定 CPU       │
│                                           │   │   • 自动打 inject=false 防环路           │
│                                           │   │   • 自动生成专属防 SSRF NetPol           │
└───────────────────────────────────────────┘   └──────────────────────────────────────────┘
```

### 3.1 多集群配置组合（两个集群级开关）

通过 Helm Chart 两个独立开关，同一套镜像与 Chart 原生适配两类集群：

| 集群类型 | `publicProxy.enabled` | `injector.defaultEnabled` | 默认行为 |
| --- | --- | --- | --- |
| **H/B 无公网集群** | `true` | `true` | 部署平台 Squid 公共代理；未自建代理的租户自动注入公共代理 |
| **RTX 直连集群** | `false` | `false` | 不部署公共代理；默认不注入（直连公网），按 NS 或单 Workload 按需注入租户代理 |

---

## 4. 核心组件设计

### 4.1 平台公共代理（可选：H/B 集群开启，RTX 集群关闭）

- **技术选型**：默认 **Squid**（成熟企业级正向代理，100% 合规中立；亦可在 Chart 外对接已有 Envoy/企业正向代理并配置 `injector.defaultProxyURL`）。
- **部署与高可用**：独立命名空间 `egress-proxy-system`，`replicas >= 2` + HPA + PDB；通过 `nodeSelector: { network.scclabs.dev/egress: "internet" }` + 跨节点反亲和运行在可上网 CPU 节点；`ClusterIP` Service（`:3128`）**必须保持 `internalTrafficPolicy: Cluster`**（GPU 节点无本地副本）。
- **无状态与无侵入**：强制 `cache deny all`（防跨租户缓存泄露），**不做 TLS MITM**（纯 `CONNECT` 透传）。
- **防 SSRF 双重锁**：
  1. **L7 Squid ACL**：拒绝全部 RFC1918、CGNAT、Loopback、云 IMDS（`169.254.0.0/16`、`100.100.100.200/32`、`fd00:ec2::254/128`）、Pod/Service/Node/存储/RDMA 网段及 K8s API Server；`CONNECT` 仅放行白名单端口（默认 `443`）。
  2. **L3/L4 `NetworkPolicy`**：Ingress 仅放行租户 NS 访问 `:3128`；Egress 仅放行 CoreDNS + 公网段（`0.0.0.0/0` / `::/0` 排除全部私网/IMDS/API Server），在内核/CNI 层根治 **DNS Rebinding**。
- **审计与限流**：结构化 JSON 访问日志（源 IP、`CONNECT host:port`、状态码、字节数）+ 单源 IP 并发/带宽上限。

---

### 4.2 `EgressProxy` CRD（简化租户自建 + 单一事实源）

API：`egress-proxy.scclabs.dev/v1alpha1`，Kind：`EgressProxy`（Namespaced，简称 `eproxy`）。

支持两种**互斥模式**（由 CRD CEL 强校验）：
- **`spec.workload`（托管模式，推荐）**：用户仅声明镜像、启动命令、代理端口与配置卷，Controller 自动托管加固后的 `Deployment`、`Service` 与专属 `NetworkPolicy`。
- **`spec.external`（外部/自管模式）**：用户自行管理代理部署或复用外部企业代理，仅在此声明 HTTP/HTTPS 代理端点（含凭据时通过同 NS `authSecretRef` 引用）。

```yaml
apiVersion: egress-proxy.scclabs.dev/v1alpha1
kind: EgressProxy
metadata:
  name: overseas
  namespace: tenant-a
spec:
  # 是否为本 NS 的默认代理（每 NS 最多 1 个 default: true）
  default: true
  # 仅 default=true 时可设；NS 未被管理员标签覆盖时，控制本 NS 默认是否自动注入
  autoInject: false
  # 可选：追加本代理的直连域名（自动与集群强制 NO_PROXY 合并，不可删减集群内网段）
  extraNoProxy:
    - ".mycorp.internal"

  # 模式 A：托管部署（与 external 二选一）
  workload:
    image: registry.example.com/tenant-a/my-proxy:v1.0
    imagePullSecrets:
      - name: my-regcred
    command: ["/usr/local/bin/proxy"]
    args: ["-c", "/etc/proxy/config.yaml"]
    proxyPort: 7890            # 必填（1024-65535），必须提供 HTTP CONNECT 代理
    extraPorts:                # 可选，如独立 SOCKS5 端口（不自动注入 ALL_PROXY）
      - name: socks5
        port: 7891
    replicas: 2
    resources:
      requests: { cpu: 200m, memory: 256Mi }
      limits: { cpu: "1", memory: 1Gi }
    # 仅允许 secretName / configMapName / emptyDir（严格禁止 hostPath / PVC）
    volumes:
      - name: config
        mountPath: /etc/proxy
        readOnly: true
        secretName: my-proxy-config
      - name: tmp
        mountPath: /tmp
        emptyDir: {}
    env: []                    # 禁止 LD_PRELOAD 等动态链接器劫持变量
    runAsUser: 65532           # 可选，默认 65532，禁止 0

  # 模式 B：外部/自管代理端点（与 workload 二选一）
  # external:
  #   httpProxy: "http://corp-proxy.tenant-a.svc.cluster.local:3128"
  #   httpsProxy: "http://corp-proxy.tenant-a.svc.cluster.local:3128"
  #   authSecretRef:
  #     name: corp-proxy-auth
```

#### Controller 自动托管与安全红线（`spec.workload`）

| 托管资源 | 自动施加的安全与运维保障 |
| --- | --- |
| `Deployment` (`eproxy-<name>`) | 自动加 `egress-proxy.scclabs.dev/inject: "false"`（彻底防环路）；自动注入 `nodeSelector: { network.scclabs.dev/egress: "internet" }`（锚定 CPU）；强制 `runAsNonRoot: true`、`allowPrivilegeEscalation: false`、`capabilities.drop: [ALL]`、`seccompProfile: RuntimeDefault`、`automountServiceAccountToken: false`、`hostNetwork: false`；默认对 `proxyPort` 生成 TCP 探针；`replicas > 1` 时自动加跨节点反亲和 |
| `Service` (`eproxy-<name>`) | `ClusterIP` + `internalTrafficPolicy: Cluster`，生成稳定端点 `http://eproxy-<name>.<ns>.svc.cluster.local:<proxyPort>`；原地更新镜像/命令/配置时滚动升级，**GPU 负载零重启** |
| `NetworkPolicy` (`eproxy-<name>-netpol`) | Ingress 仅允许同 NS Pod 访问声明的 `proxyPort`/`extraPorts`（自动封死误暴露的代理管理端口）；Egress 仅放行 CoreDNS + 公网段（屏蔽私网/IMDS/K8s API/存储网段，防 SSRF 跳板） |
| `EgressProxy.status` | 回写 `Ready` / `DeploymentReady` / `NetworkPolicyReady` 条件、`readyReplicas` 与生效 `httpProxyURL` / `httpsProxyURL` |

> **保留名校验**：Validating Webhook 禁止创建名为 `platform` 或 `none` 的 `EgressProxy` CR，避免与代理选择保留关键字冲突；每个 Namespace 最多允许一个 `spec.default: true`；仅 `spec.default: true` 的 CR 允许设置 `spec.autoInject`，杜绝多 CR 开关冲突。

---

### 4.3 正交注入模型（极简双标签契约）

全系统仅暴露 **2 个标准标签**，一套语义同时覆盖集群、Namespace 与单个 Workload：

| 标签 | 作用域 | 可选值 | 含义 |
| --- | --- | --- | --- |
| `egress-proxy.scclabs.dev/inject` | Namespace / Pod | `"true"` \| `"false"` | 显式开启或关闭代理环境变量注入 |
| `egress-proxy.scclabs.dev/proxy` | Pod | `"platform"` \| `"<eproxyName>"` | 指定目标代理（`"platform"` 走平台公共代理；其他值指向同 NS 同名 `EgressProxy`）；**指定该标签隐式开启注入**（除非同时设 `inject: "false"`） |

#### 裁决分两步正交执行

**步骤 A：裁决「是否开启注入」（`ON` vs `OFF`）**
1. **硬豁免（不可覆盖）**：系统 NS（`kube-system`/`egress-proxy-system`/`devbox-system`/`harbor` 等）或 `hostNetwork: true` → **`OFF`**。
2. **Workload 显式开关（优先级高于 NS 开关）**：
   - Pod 标 `inject: "false"` → **`OFF`**（托管代理 Pod 自动携带此标签，实现零开销防环路）；
   - Pod 标 `inject: "true"` 或设置了 `proxy: "<target>"` → **`ON`**（**即使所在 NS 关闭默认注入也会生效**）。
3. **Namespace 默认开关**（Pod 未显式声明时）：
   - 管理员在 Namespace 上设置了 `egress-proxy.scclabs.dev/inject: "true" | "false"` → 按 NS 标签生效；
   - 否则若本 NS 存在 `default: true` 的 `EgressProxy` 且设置了 `spec.autoInject` → 按 `spec.autoInject` 生效（租户无需改 NS 权限即可自助控制本 NS 默认开关）；
   - 否则 → 继承集群默认 `injector.defaultEnabled`（H/B 集群 `true`，RTX 集群 `false`）。

**步骤 B：当步骤 A 为 `ON` 时，裁决「注入哪个代理」**
1. Pod 指定 `proxy: "platform"` → 使用平台公共代理（若集群未启用公共代理，则跳过注入并记录指标/告警）；
2. Pod 指定 `proxy: "<name>"` → 使用同 NS `EgressProxy/<name>`（校验合法 URL，不可用时按策略跳过并告警）；
3. Pod 未指定 `proxy` → 优先使用本 NS `default: true` 的 `EgressProxy` → 其次回落平台公共代理（仅当 `publicProxy.enabled=true`）→ 否则无代理可用、跳过注入（RTX 直连）。

#### 典型场景全景对照表

| 集群类型 | NS 开关 / `EgressProxy` 状态 | Workload 标签 | 最终结果 |
| --- | --- | --- | --- |
| **RTX**（默认关、无公共代理） | 无 `EgressProxy`，NS 默认关 | 无标签 | **直连公网（不注入）** |
| **RTX** | 建 `eproxy/overseas`（`default: true, autoInject: false`）或 NS 标 `inject=false` | 无标签 | **直连公网（不注入）** |
| **RTX** | 同上（NS 关闭默认注入） | `inject: "true"` 或 `proxy: "overseas"` | **单 Workload 生效，注入 `overseas`** |
| **RTX** | 建 `eproxy/overseas`（`default: true, autoInject: true`） | 无标签 / 某 Pod 标 `inject: "false"` | 默认全 NS 走 `overseas` / 标 `false` 的 Pod **直连** |
| **H/B**（默认开、有公共代理） | 建 `eproxy/overseas`（`default: false`） | 无标签 / 某 DevBox 标 `proxy: "overseas"` | 普通 Pod 继续走**平台公共代理** / 该 DevBox 走 **`overseas`** |
| **H/B** | 建 `eproxy/overseas`（`default: true, autoInject: true`） | 64 卡训练标 `proxy: "platform"` 或 `inject: "false"` | 大流量训练切回**平台公共代理**或**完全关闭** |
| **H/B** | 管理员给高敏离线 NS 标 `inject: "false"` | 无标签 / 某调试 Pod 标 `proxy: "platform"` | 默认全 NS 离线 / 调试 Pod **按需走平台公共代理** |

#### 环境变量写入规范与 Webhook 工程细节

- **写入的 6 个变量**：`HTTP_PROXY`、`HTTPS_PROXY`、`http_proxy`、`https_proxy`、`NO_PROXY`、`no_proxy`；**永不注入 `ALL_PROXY`**。
- **保留容器手写配置**：若容器 `spec.containers[].env` 已显式定义 `HTTP_PROXY`/`HTTPS_PROXY`（大小写任一），保留用户值不覆盖，仅补齐缺失的 `NO_PROXY`。
- **强制 `NO_PROXY` 合并**：`MergeNoProxy(集群强制 NO_PROXY, EgressProxy.spec.extraNoProxy)` 去重取并集，租户只能追加不能删减。
- **Webhook 选择器避坑**：
  - `namespaceSelector` **仅排除硬豁免的系统 NS，绝不能排除 `inject=false` 的租户 NS**，否则 NS 关闭但单 Workload 开启的场景会被 API Server 跳过；
  - `objectSelector` 排除 `egress-proxy.scclabs.dev/inject NotIn ["false"]`，在 API Server 侧直接跳过所有显式关闭的 Pod 与托管代理 Pod；
  - `failurePolicy: Ignore`、`timeoutSeconds: 3`、2+ 副本部署在 CPU 节点，确保绝不阻塞全集群 Pod 创建。

---

## 5. 与 `scclabs/devbox` 及 GPU 集群生态集成

与 `scclabs/devbox` **零代码耦合**，仅需在 `devbox` Helm `values.yaml` 配置：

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
      - egress-proxy-system   # 仅 H/B 集群启用平台公共代理时需要
```

- **零重建循环**：`devbox` 的 `podSpecHash` 基于 `DevBox` Spec 计算，Webhook 注入 Pod `env` 不触发重建。
- **SSH AI Agent 开箱生效**：`devbox-init` 内置 SSH 原生继承容器环境变量。
- **大流量分流与内网 RPC 兼容**：
  - 容器镜像、PyPI/HF/apt 大包优先走集群内网 Harbor（`defaults.registryMirrors`）与内网镜像源，并将域名写入集群 `extraMandatoryNoProxy`；
  - Python `urllib`/部分 gRPC/Java 不支持 CIDR 形式的 `NO_PROXY`，集群内 HTTP/gRPC 通信优先用 `*.svc.cluster.local`，纯离线分布式训练直接标 `egress-proxy.scclabs.dev/inject: "false"`。
- **租户安全兜底**：除 `EgressProxy` 自动生成的专属 `<name>-netpol` 外，仍建议集群为租户 NS 维持 PSA `baseline`/`restricted` 与通用 Egress 基线，覆盖任何绕开 CRD 手工创建的 `spec.external` 代理 Pod。

---

## 6. 后续演进（非一期范围）

若未来存在大量**完全忽略代理环境变量的闭源二进制或 UDP 流量**，基于 **Cilium Egress Gateway** 按 Namespace/Pod 标签做基础设施层透明 SNAT 路由，仍保持 Pod 零特权与无 Sidecar。
