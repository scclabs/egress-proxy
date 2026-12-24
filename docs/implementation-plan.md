# egress-proxy 项目演进与简化实施方案

> **文档性质**：基于当前代码库、外部依赖、公开接口与现有文档的全面技术审计与演进重构蓝图（仅方案设计，不直接修改业务代码）。  
> **审计基线**：分支 `main`（commit `4c2efa9`），Go `1.26.0`，`k8s.io/* v0.37.0`，`sigs.k8s.io/controller-runtime v0.25.0`，Helm Chart `0.1.0`。  
> **合规前提**：本方案严格遵循 [AGENTS.md](../AGENTS.md) 全部红线——保持合规中立（BYOP）、与 `devbox` 及业务算子零耦合、多集群零假设、强化防 SSRF 双重锁、坚持双标签正交注入与 `failurePolicy: Ignore`。

---

## 0. 代码库现状与核心诊断摘要

### 0.1 代码库与公开接口全景

当前仓库体量精干（手写 Go 代码约 1,375 行、单测与 envtest 约 893 行、Helm 模板与配置约 740 行、生成 CRD 668 行），公开契约包含 7 个暴露面：

| 暴露面 | 核心载体 | 关键内容 |
| --- | --- | --- |
| **CRD API** | `api/v1alpha1/egressproxy_types.go` | `EgressProxy`（Namespaced，shortName `eproxy`），`spec.workload` 与 `spec.external` 互斥 |
| **标签契约** | `internal/config/config.go` | `egress-proxy.scclabs.dev/inject`（`true`/`false`）、`egress-proxy.scclabs.dev/proxy`（`platform`/`<name>`） |
| **Webhook 端点** | `charts/egress-proxy/templates/webhook.yaml` | `/mutate--v1-pod`（Pod CREATE，`Ignore`）、`/validate-egress-proxy-scclabs-dev-v1alpha1-egressproxy`（CRD CREATE/UPDATE，`Fail`） |
| **CLI Flags** | `cmd/manager/main.go` | 13 个自定义参数 + zap 日志参数 |
| **Helm Values** | `charts/egress-proxy/values.yaml` | `publicProxy.*`、`injector.*`、`webhook.*`、`metrics.*`、`serviceAccount.*` |
| **Prometheus 指标** | `internal/metrics/metrics.go` | `egress_proxy_injections_total`、`egress_proxy_webhook_duration_seconds`、`egress_proxy_ready` |
| **RBAC 权限** | `charts/egress-proxy/templates/rbac.yaml` & `leader-election-rbac.yaml` | ClusterRole（含 `deployments`/`services`/`networkpolicies`/`namespaces`/`secrets:get`/`events`）+ LeaderElection Role（含 `configmaps`/`leases`） |

### 0.2 Top 5 阻塞性根因发现（P0 级）

1. **安全与合规红线破口**：`PodMutator` 将 `external.authSecretRef` 的 Secret **明文写入 Pod `env.value`**（导致凭证落盘 etcd 及权限扩散），且需要全集群 `secrets: [get]` 权限；容器预置 `NO_PROXY` 时 Webhook **直接跳过不合并集群强制 `NO_PROXY`**；默认部署缺失托管代理 CPU `nodeSelector`；`ValidateProxyURL` 可被十进制/十六进制 IP 与 GCP IMDS 域名绕过。
2. **Controller 无限热更新循环**：`ensureDeployment`（`internal/controller/egressproxy_controller.go:273-282`）用未填充 API Server 默认值的 `wanted.Spec.Template` 覆盖 `existing.Spec.Template` 后做 `DeepEqual`，导致每次调谐必不相等并持续向 kube-apiserver 发送 Patch，触发 Watch 循环风暴。
3. **大规模集群内存爆炸与突发雪崩**：Manager 未配置 `cache.ByObject` 标签过滤，导致 `Owns(Deployment/Service/NetworkPolicy)` **全量缓存全集群所有业务资源**（轻易撑爆 256Mi limit）；`PodMutator` 每次 Pod CREATE 都全量 `List + DeepCopy` `EgressProxy`、做 3 次全 Pod JSON 反序列化 + 整树 Diff，且 `External.authSecretRef` 绕过缓存同步直连 API Server，在默认 `client-go` `QPS=20/Burst=30` 下突发建 Pod 直接雪崩超时。
4. **残留外部业务耦合与配置黑洞**：代码与 Chart 默认硬编码 `devbox-init`、`devbox-system`、`sshgw-system`、`harbor`；且 `deployment.yaml` 对空列表使用 `{{- if ... }}` 判空，导致用户通过 Helm 置空 `skipInitContainers: []` 或 `exemptNamespaces: []` 时**静默回退到 Go 内置业务默认值**。
5. **文档与实现存在 16 处显著漂移**：包括公共代理服务名不匹配、承诺的 HPA/PDB 缺失、`External` 模式失败后永久卡死 `Ready=False`、模式切换导致 Prometheus 指标僵尸残留等。

---

## 一、增删评估

### 1.1 建议补齐的核心功能（附理由与 ROI）

| 优先级 | 功能项 | 现状与痛点（含代码定位） | 实施要点 | 理由与 ROI |
| --- | --- | --- | --- | --- |
| **P0** | **强制合并已有容器 `NO_PROXY` 环境变量** | `internal/webhook/pod_mutator.go:237-255` 仅在容器不存在 `NO_PROXY`/`no_proxy` 时才写入；用户设置 `NO_PROXY=""` 即可彻底绕过集群强制内网直连段 | 若容器已定义静态 `NO_PROXY`/`no_proxy`，强制执行 `MergeNoProxy(mandatory, extra, existing)` 并原地替换；若为 `ValueFrom` 则发出 Admission Warning | **ROI：极高**。直接堵住违反 `AGENTS.md` 核心红线的合规/稳定性缺口，改动 <30 行 |
| **P0** | **基于 `SecretKeyRef` 的零明文凭据注入** | `internal/webhook/pod_mutator.go:159,190-200` 同步读 Secret 并把带密码的 URL 明文写入 `Pod.spec.containers[].env[].value` | 改为向 Pod 注入 `EnvVar.ValueFrom.SecretKeyRef`（`HTTP_PROXY` 必选、`HTTPS_PROXY` 可选或通过 K8s `$(HTTP_PROXY)` 依赖展开回落），彻底消除 Pod 明文密码、全集群 `secrets:get` 风险与 API Server 突发雪崩 | **ROI：极高**。一举解决最高危凭证泄露 + 高并发雪崩 + 高危 RBAC 收缩三大问题 |
| **P0** | **托管代理集群级 `Tolerations` 与强制 CPU 调度护栏** | `RuntimeConfig` 仅有 `TenantProxyNodeSelector`（且默认为空 `""`），无 `TenantProxyTolerations`；生产集群 CPU/Egress 节点若带专用污点，所有租户代理全部 `Pending` | 新增 `--tenant-proxy-tolerations`（及 Helm `injector.tenantProxyTolerations`）；为托管代理补充默认 `enableServiceLinks: false`、`readOnlyRootFilesystem: true`（可选关闭开关兼容特殊镜像）、`emptyDir` 默认 `sizeLimit`（128Mi）与容器 `ephemeral-storage` 上限 | **ROI：极高**。生产异构 GPU 集群刚需，防止租户代理漂移至 GPU 节点或写爆出网节点根盘 |
| **P0** | **生产级高可用模板补齐（HPA / PDB / Operator 反亲和 / 优雅停机）** | `docs/architecture.md:82,208` 承诺公共代理带 HPA+PDB、Operator 2+ 副本高可用，但 `charts/egress-proxy/templates/` 完全缺失 HPA/PDB，Operator 无 `podAntiAffinity`，公共代理缺少 `preStop` 钩子 | 为 `publicProxy` 补齐 `HPA`、`PDB` 与 `preStop: sleep 5`；为 Operator 补齐 `podAntiAffinity` 与 `PDB`；为 `EgressProxy`（`replicas > 1`）可选生成 `PDB` | **ROI：极高**。消除集群滚动维护与节点 Drain 期间的全局代理闪断和 Webhook 中断 |
| **P1** | **`External` 失败自愈重试 + `Workload` 零改 Spec 触发平滑滚更** | `egressproxy_controller.go:161-206` 在 `authSecretRef` 暂缺或校验失败时直接返回 `nil`，CR 永久卡死 `Ready=False`；`Workload` 更新配置 Secret 后租户无手段通过 CRD 触发代理 Pod 滚动重启 | 1) `External` 区分瞬时 API 错误（直接返回 `err` 指数退避）与业务错误（`RequeueAfter: 30s` 复检）；<br>2) `Workload` 支持将 CR 上特定注解（如 `egress-proxy.scclabs.dev/restarted-at`）透传至 PodTemplate，租户无需 Deployment 写权限即可触发零中断滚更 | **ROI：高**。根治 `External` 竞态卡死与日常更新配置无法热重启的高频运维痛点 |
| **P1** | **Kubernetes Events 落盘 + 非阻塞 Admission Warnings 完善** | RBAC 已声明 `events: [create, patch]` 但全库零调用；Pod 指向未就绪/`replicas=0` 的 `EgressProxy` 或标签拼错（如 `inject: "yes"`）时静默处理无任何提示 | 1) Controller 接入 `mgr.GetEventRecorderFor("egress-proxy-controller")`，对创建、滚更、OwnerRef 冲突、多 `default` 冲突、Secret 异常发结构化 Event；<br>2) `PodMutator` 对非法 `inject` 标签值、目标 CR `Ready=False` 或 `replicas=0` 返回非阻塞 `WithWarnings` | **ROI：高**。实现成本极低（~60 行），大幅缩短多租户日常排障时长 |
| **P1** | **租户代理资源配额护栏与 `skipContainers`（Sidecar 兼容）** | 租户可在 `EgressProxy.spec.workload.resources` 申请任意超大 CPU/内存甚至 `nvidia.com/gpu`；`reinvocationPolicy: IfNeeded` 下无法跳过第三方基础设施 Sidecar 容器 | 1) CRD 资源字段收敛为仅允许 `cpu`/`memory`/`ephemeral-storage`，Operator 支持 `--tenant-proxy-max-cpu`/`--tenant-proxy-max-memory` 硬上限；<br>2) 新增通用 `--skip-containers` 配置（兼容 `istio-proxy`、`vault-agent` 等 Sidecar） | **ROI：高**。防止单租户饿死公共 CPU 出网节点池，避免与 Service Mesh 冲突 |
| **P1** | **租户代理 `startupProbe` 与可调探针参数** | `egressproxy_controller.go:618-629` 写死 `livenessProbe`（`initialDelaySeconds: 10, periodSeconds: 15`，约 55s 内即杀容器），冷启动慢的 BYOP 镜像容易 `CrashLoopBackOff` | 为托管代理补充轻量 `startupProbe`（如 `failureThreshold: 30, periodSeconds: 2`，给予 60s 宽裕启动窗口）并在 CRD 暴露可选 `startupTimeoutSeconds` | **ROI：中高**。显著降低租户自带重型代理镜像的接入失败率 |
| **P2** | **CI/CD 发布流水线与供应链安全（Release Workflow + 镜像 Digest 固定）** | `.github/workflows/ci.yml` 仅有 PR 检查，无多架构镜像发布、OCI Helm Chart 推送与基准测试回归 | 新增 `release.yml`（tag 触发 `linux/amd64` + `linux/arm64` 构建推送 + SBOM/Cosign 签名 + OCI Chart 发布）；基础镜像固定 digest；CI 新增 `go test -bench` 回归门禁 | **ROI：中**。补齐交付闭环与供应链合规 |
| **P2** | **单栈 IPv4 集群 NetworkPolicy 兼容开关** | `egressproxy_netpol.go:158-162` 与 `public-proxy-netpol.yaml:63-68` 无条件渲染 `::/0` IPv6 规则 | 增加 `--enable-ipv6-network-policy`（默认 `true`，纯 IPv4 老旧 CNI 集群可显式关闭） | **ROI：中低**。视目标集群双栈普及率按需实施 |

---

### 1.2 建议移除的冗余功能、历史遗留设计与死代码

| 类别 | 精准位置 | 现状问题 | 处理建议 |
| --- | --- | --- | --- |
| **硬编码业务耦合** | `cmd/manager/main.go:88`、`charts/egress-proxy/values.yaml:104-105` | 默认 `--skip-init-containers=devbox-init` 耦合外部业务项目 `devbox` | 移除代码与 Chart 默认值（置空 `""`/`[]`），交由业务集群部署覆盖层（overlay values）注入 |
| **硬编码业务 NS** | `internal/config/validate.go:85-87`、`charts/egress-proxy/values.yaml:86-88`、`deploy/tenant-baseline/namespace-egress-netpol.yaml:46-50` | 硬编码豁免 `devbox-system`、`sshgw-system`、`harbor` | 代码默认值仅保留 K8s 核心系统 NS + 运行时自身 NS（通过 `POD_NAMESPACE` 自动感知），其余全部外置到集群配置 |
| **未使用的死常量** | `internal/config/config.go:51-53` | `DefaultEgressNodeLabelKey` 与 `DefaultEgressNodeLabelValue` 仅在单元测试中使用，生产代码零引用 | 若决定默认启用则接入 `main.go`/`values.yaml`；否则删除死常量，避免造成“已默认启用”的误解 |
| **导出死常量** | `internal/webhook/egressproxy_validator.go:39` | `ValidateEgressProxyPath` 导出常量全仓库零引用 | 删除或显式用于手动路由注册与单测断言 |
| **遗留高危 RBAC** | `charts/egress-proxy/templates/leader-election-rbac.yaml:9-11` | 为 LeaderElection 授予同 NS `configmaps` 全部读写删权限（`controller-runtime v0.25` 仅使用 `leases`，且该权限可篡改同 NS 下的 Squid `ConfigMap`！） | **立即删除** `configmaps` 规则，并将 `leases` 权限收窄至 `resourceNames: ["egress-proxy.scclabs.dev"]` |
| **重复静态校验代码** | `internal/webhook/egressproxy_validator.go:84-218` vs `api/v1alpha1/egressproxy_types.go` | `workload`/`external` 互斥、`autoInject` 依赖、`proxyPort` 范围、`runAsUser/Group > 0`、11 个 `LD_*` 禁用变量、`volumes` 三选一等在 CEL 和 Go Validator 两处重复维护（且 `mountPath` 校验规则和 `extraPorts` 端口去重已出现细微漂移） | 静态单对象规则 100% 统一下沉至 CRD OpenAPI + CEL；Go Validating Webhook 仅保留跨对象（单 NS 唯一 `default`）与复杂网络解析（`ValidateProxyURL`） |
| **热路径冗余校验** | `internal/webhook/pod_mutator.go:144-148` | 每次 Pod CREATE 命中平台代理时重复调用 `config.ValidateProxyURL(m.Config.DefaultProxyURL)`，而该值在 `main.go:98-103` 启动时已校验且不可变 | 移除热路径校验，统一在启动期预编译阶段校验一次 |
| **冗余配置字段** | `internal/config/config.go:134` (`DecisionInput.ExemptNamespace`) | 唯一生产调用方 `pod_mutator.go:120` 永远传 `false`（82 行已提前返回），导致两套平行豁免路径 | 统一合并至 `ResolveDecision` 入口或从 `DecisionInput` 移除，避免双路径维护 |
| **不可达静默分支** | `internal/controller/egressproxy_controller.go:89-92` | `default` 分支（既无 `workload` 也无 `external`）在 CEL 下不可达，且静默返回 `nil` 不写任何错误状态 | 改为写入 `Ready=False`（Reason `InvalidSpec`）+ Event，或精简防御分支 |
| **冗余重叠加黑 CIDR** | `internal/controller/egressproxy_netpol.go:66,80`、`public-proxy-netpol.yaml:4-5`、`namespace-egress-netpol.yaml:59,75` | `100.100.100.200/32` 已被 `100.64.0.0/10` 包含、`fd00:ec2::254/128` 已被 `fc00::/7` 包含（`public-proxy-configmap.yaml:44-46` 已刻意去除，但三处 NetPol 仍残留） | 统一由单一 CIDR 集合去重/包含折叠（CIDR Containment Folding），消除冗余规则 |
| **冗余且误导的双 Cilium 开关** | `charts/egress-proxy/values.yaml:48,80` vs `templates/cilium-nodelocaldns-policy.yaml:1` | 两个独立布尔值在模板中被 `or` 合并成同一个全局 `CiliumClusterwideNetworkPolicy`，造成“局部开启、全局放行”的语义欺骗 | 拆分为精确匹配各自 Pod 的独立规则，或合并为单一明确配置项 |
| **重复维护的 `config/rbac/role.yaml`** | `config/rbac/role.yaml` vs `charts/egress-proxy/templates/rbac.yaml` | `Makefile` 生成 `config/rbac/role.yaml` 但部署仅使用 Helm 模板，缺乏自动一致性校验 | 在 `Makefile` `verify-generated` 中增加 Helm RBAC 与 `config/rbac/role.yaml` 规则一致性校验，或统一以 Helm Chart 为唯一发布物并精简孤立 `config/rbac/` |
| **CRD 膨胀的原生 K8s 嵌入式大类型** | `api/v1alpha1/egressproxy_types.go:86,137,153`（生成 668 行 CRD YAML） | 直接嵌入 `corev1.EnvVar`、`corev1.ResourceRequirements`、`corev1.EmptyDirVolumeSource` 引入 `fileKeyRef`、`fieldRef`、DRA `claims`、`emptyDir.mode` 等与代理无关且含安全隐患/跨版本不兼容的字段 | 替换为极简强类型自研 struct（`ProxyEnvVar`、`ProxyResources`、`ProxyEmptyDir`），将 CRD YAML 压缩 ~60%（668 行 → ~240 行） |

---

## 二、解耦与简化

### 2.1 外部项目与特定基础设施耦合剥离路径

| 耦合点 | 当前耦合方式 | 剥离改造路径 |
| --- | --- | --- |
| **`scclabs/devbox`** | `main.go:88` 与 `values.yaml:104-105` 默认 `skipInitContainers: ["devbox-init"]`；`validate.go:85` 硬编码豁免 `devbox-system`；`webhook_test.go:258` 绑定 `devbox-init` | 1) 代码与默认 `values.yaml` 中将 `skipInitContainers` 置空、移除 `devbox-system`；<br>2) `devbox` 侧如需跳过特定 initContainer，通过运维集群 overlay values 配置 `--skip-init-containers=devbox-init` 或通过 Pod 通用注解声明；<br>3) `docs/tenant-byop-guide.md:101-112` 改用标准 K8s `Deployment`/`Pod` 示例，`devbox` 集成说明统一收口至独立章节并注明依赖 `allowedPodLabels` 透传 |
| **`sshgw` / `harbor`** | `validate.go:86-87` 与 `values.yaml:87-88` 硬编码豁免 `sshgw-system`、`harbor`；`deploy/tenant-baseline/namespace-egress-netpol.yaml:46-50` 硬编码放行 `harbor` | 1) 内置默认豁免收敛为标准 K8s 系统 NS（`kube-system`、`kube-public`、`kube-node-lease`）+ 环境变量 `POD_NAMESPACE` 自动获取的 Operator 所在 NS；<br>2) 拆出 `injector.extraExemptNamespaces: []` 供不同集群按需追加基础设施 NS，同时支持通过标准标签 `egress-proxy.scclabs.dev/exempt: "true"` 在 Namespace 上自助声明硬豁免；<br>3) `deploy/tenant-baseline/` 中将 `harbor` 替换为注释化的 `<internal-registry-namespace>` 占位符 |
| **硬件代号（H/B、RTX）与私有节点标签** | `main.go:72`、`values.yaml:3-5`、`NOTES.txt:11` 绑定公司内部机型代号；`config.go:51-53` 存在未引用的 `network.scclabs.dev/egress=internet` | CLI、Helm Values 与代码注释抽象为通用网络拓扑术语：`air-gapped`（无公网，启用默认代理）与 `direct-egress`（直连公网，按需代理）；私有标签与机型映射仅保留在企业文档示例或外部 `values-airgapped.yaml` / `values-direct.yaml` 中 |
| **Cilium / NodeLocalDNS** | `templates/cilium-nodelocaldns-policy.yaml` 内嵌于主 Chart 且使用过宽标签匹配 `managed-by in [egress-proxy, Helm]` | 将策略收窄为严格匹配本 Release 的 `public-proxy` Pod 标签与 `egress-proxy` 托管代理专属标签（`egress-proxy.scclabs.dev/name` Exists），避免影响集群中其他任何 Helm 组件 |

---

### 2.2 架构层级压缩与极简模块边界重构

#### 现状依赖问题（存在反向耦合与“上帝配置包”）

```text
cmd/manager/main.go
  ├── internal/config      [杂糅：标签契约 + 决策引擎 + RuntimeConfig + URL校验 + CLI解析 + 托管资源命名]
  ├── internal/controller  [702+173 行：同时混杂资源构造、调谐与 ResolveExternalEndpoints]
  ├── internal/webhook     ──(反向依赖!)──► internal/controller.ResolveExternalEndpoints
  └── internal/metrics     [全局变量，无生命周期回收，模式切换泄漏]
```

#### 目标极简架构（4 个单向无环内聚模块）

```text
cmd/manager/main.go (仅组装：CLI Flag ──► CompileConfig ──► Cache + Store + Controller + Webhook)
  │
  ├── api/v1alpha1              [单一 API 事实源：精简强类型 CRD + 完整 CEL + 共享标签/命名常量]
  │
  ├── internal/engine           [核心无依赖领域层，取代原 config + 抽取的解析逻辑]
  │     ├── config.go           # CompiledConfig（启动一次性校验、预合并 NO_PROXY、预建 Map/CIDR 集合）
  │     ├── decide.go           # 两步正交裁决纯函数（短路优先，零堆分配）
  │     ├── validate.go         # 严格防 SSRF URL 校验（含非标准 IP/IMDS 域名拦截）与脱敏
  │     └── store.go            # 进程内无锁只读快照（atomic.Pointer[Snapshot]），供 Webhook O(1) 直读
  │
  ├── internal/controller       [仅依赖 api/v1alpha1 + internal/engine + internal/metrics]
  │     ├── reconciler.go       # SSA/spec-hash 幂等调谐（Deployment/Service/NetPol/PDB/Status/Events）
  │     └── builders.go         # 纯函数资源构造器（Deployment + Service + NetPol，零副作用易单测）
  │
  ├── internal/webhook          [彻底切断对 controller 的依赖！仅依赖 api/v1alpha1 + internal/engine]
  │     ├── pod_mutator.go      # Partial 解码 + O(1) 无锁快照读取 + 6-bit 位掩码 + 直接 JSON Patch
  │     └── validator.go        # 极简：仅做同 NS 唯一 default 校验（APIReader）与 URL 语义校验
  │
  └── internal/metrics          [Prometheus Counter/Histogram + 基于 Store 快照的实时 Collector]
```

#### 关键简化决策

1. **彻底消除 `webhook → controller` 反向依赖**：随着 `External.authSecretRef` 改用 `SecretKeyRef` 注入，`PodMutator` 不再需要读取 Secret；公共的 `ValidateProxyURL` 与托管 Service URL 拼接全部收口至 `internal/engine`。
2. **启动期预编译 `CompiledConfig`**：将所有 CSV 切分、KV 解析、URL 校验、CIDR 解析去重/包含折叠、`KUBERNETES_SERVICE_HOST` 采集、`ExemptNamespaces` / `SkipInitContainers` / `SkipContainers` 哈希表构造、以及默认 `NO_PROXY` 拼接全部前移至进程启动期（Fail-Fast），运行期 100% 只读不可变。
3. **Helm 与 Go CLI 参数契约统一**：在 `charts/egress-proxy/templates/deployment.yaml` 中对所有列表参数**始终显式传参**（例如 `--skip-init-containers={{ join "," .Values.injector.skipInitContainers }}`），彻底消除"置空列表 `[]` 回退到二进制硬编码默认值"的陷阱；进一步可将复杂配置收敛为单个挂载的不可变 JSON/YAML 配置文件（`--config=/etc/egress-proxy/config.yaml`）以减少 13+ 个 CLI flag 的拼装错误面。
4. **CRD CEL 与 Validating Webhook 职责清晰切分**：
   - **CRD OpenAPI + CEL 负责全部单对象静态规则**：`workload`/`external` 互斥、`autoInject` 依赖 `default=true`、保留名 `platform`/`none`、名称长度 `<= 49`、端口范围与 `extraPorts` 内部去重、`runAsUser/Group >= 1`、禁用 `LD_*` 环境变量、`volumes` 三选一与 `mountPath` 唯一、`extraNoProxy` 元素长度与字符正则、`httpProxy`/`httpsProxy` 禁止内嵌明文 `userinfo`。
   - **Validating Webhook 仅保留两件事**：1) 同 Namespace 唯一 `spec.default=true`（使用 `APIReader` 避免缓存滞后）；2) `spec.external` URL 的 `netip`/非标准 IP/IMDS 域名深度安全校验。

---

### 2.3 代码实现、接口设计与文档不一致全量修正清单

| # | 不一致项 | 文档 / 规范宣称 | 代码 / Chart 实际实现 | 精准位置 | 修正方案 |
| --- | --- | --- | --- | --- | --- |
| 1 | **公共代理 Service 域名不一致** | 原 v2 实施计划写为 `egress-proxy.egress-proxy-system.svc.cluster.local:3128` | Helm 模板生成 `<fullname>-public`，实际为 `egress-proxy-public.egress-proxy-system.svc.cluster.local:3128` | 原 v2 `docs/implementation-plan.md`（commit `4c2efa9`）vs `charts/egress-proxy/templates/_helpers.tpl:43-53` | 全仓文档统一修正为 `<fullname>-public.<ns>.svc.cluster.local:<port>` |
| 2 | **托管代理默认缺失 CPU `nodeSelector`（红线落空）** | 宣称自动注入 `nodeSelector: { network.scclabs.dev/egress: "internet" }` 固定锚定 CPU 出网节点 | `main.go:82` 默认 `""`、`values.yaml:24,75` 默认 `{}`；`config.go:51-53` 的常量为死代码未接入 | `AGENTS.md:12`、`docs/architecture.md:82,153`、`cmd/manager/main.go:82`、`values.yaml:24,75` | 明确强约束：在 Helm Profile/校验中要求非单节点开发环境显式配置出网 CPU `nodeSelector`（或在生产 values 强制非空）并同步更新文档 |
| 3 | **公共代理缺少 HPA / PDB 与带宽限流** | 宣称包含 `HPA + PDB` 及“单源 IP 并发/带宽上限” | 无 HPA/PDB 模板；`squid.conf` 仅配并发连接数 `maxconn 256`，无带宽限流 | `docs/architecture.md:82,87`、`charts/egress-proxy/templates/public-proxy-deployment.yaml`、`public-proxy-configmap.yaml:70` | 补齐 HPA/PDB 模板；文档将 Squid 限流诚实修正为“单源 IP 并发连接上限”（带宽限流归入中长期数据面演进） |
| 4 | **Operator 副本数与反亲和缺失** | 宣称 Webhook/Operator `2+ 副本` 部署于 CPU 节点 | `values.yaml:52` 默认 `replicas: 1`，`deployment.yaml` 无 `podAntiAffinity` 与 PDB | `docs/architecture.md:208`、`values.yaml:52,59`、`templates/deployment.yaml:19-42` | 为 Operator 补充 `podAntiAffinity` + PDB，生产默认 `replicas: 2` |
| 5 | **容器手写 `NO_PROXY` 绕过集群强制合并** | 红线要求“强制合并集群 `NO_PROXY`（租户只能追加不能删减）” | `addIfMissing` 检测到容器已有 `NO_PROXY` 直接跳过 | `AGENTS.md:16`、`docs/architecture.md:204`、`internal/webhook/pod_mutator.go:237-255` | 改为强制合并既有静态 `NO_PROXY`/`no_proxy` 并回写，禁止删减集群必选项 |
| 6 | **Prometheus 指标标签不一致** | 原 v2 实施计划写 `egress_proxy_injections_total{result}`、`egress_proxy_ready{namespace,name}` | 实际标签为 `{result,reason}` 与 `{namespace,name,mode}` | 原 v2 `docs/implementation-plan.md`（commit `4c2efa9`）vs `internal/metrics/metrics.go:25-50` | 文档与告警基线以实现为准同步修正（同时通过 Collector 根除 `mode` 切换残留） |
| 7 | **`README.md` 项目状态过时** | 仍写“当前仓库处于初始化与 v2 方案定稿阶段” | Operator、Webhook、CRD、Helm Chart、envtest、CI 已合入 `main` | `README.md:19` | 更新 `README.md` 反映实际完成度并提供安装与验证命令 |
| 8 | **托管容器安全字段与文档错位** | 文档未提 `runAsGroup`；公共代理开启 `readOnlyRootFilesystem: true`，托管代理未开启 | CRD 有 `runAsGroup`；托管容器未设置 `readOnlyRootFilesystem` 与 `enableServiceLinks: false` | `api/v1alpha1/egressproxy_types.go:163`、`egressproxy_controller.go:585-617`、`public-proxy-deployment.yaml:77` | 对齐 CRD 文档字段，默认开启 `enableServiceLinks: false` 与可配置 `readOnlyRootFilesystem`（默认 `true`） |
| 9 | **托管代理默认 `replicas` 文档未说明** | 示例均写 `replicas: 2` | 代码省略时默认 `1`（无反亲和、无 HA） | `docs/architecture.md:125`、`docs/tenant-byop-guide.md:44`、`egressproxy_types.go:133` | 文档显式注明默认值 `1`、生产高可用建议 `>=2` |
| 10 | **公共代理 Squid L7 ACL 放行端口 80 且未自动屏蔽非 RFC1918 API Server** | 宣称仅放 `443` 且屏蔽 K8s API Server | `squid.conf:37` 硬编码放行明文 HTTP `80`；未自动注入 `KUBERNETES_SERVICE_HOST`（仅静态屏蔽通用私网段） | `docs/architecture.md:85`、`templates/public-proxy-configmap.yaml:37-64` | 暴露 `allowedHttpPorts`（默认 `[80]`）并文档化；支持将 API Server CIDR 注入 `blockedInternalCIDRs` |
| 11 | **Helm 空列表覆盖 Go CLI 默认值失效** | `values.yaml` 暴露列表项供覆盖 | `deployment.yaml:72-90` 用 `{{- if .Values... }}` 导致置空 `[]` 时不传参数、静默回落 Go 内置默认值 | `templates/deployment.yaml:72-90` vs `cmd/manager/main.go:76-89` | 始终显式传递 flag（含空串），使 `[]` 真实生效 |
| 12 | **Cilium NodeLocalDNS 双开关合并失真** | `values.yaml` 提供两个独立开关分别控制公共代理与租户代理 | 模板用 `or` 合并为单个全局 `CiliumClusterwideNetworkPolicy` 且选择器过宽 | `values.yaml:48,80` vs `templates/cilium-nodelocaldns-policy.yaml:1-29` | 拆分为各自精确匹配标签的独立规则，做到开关名副其实 |
| 13 | **`extraPorts` 端口重复未在 CRD CEL 校验** | CRD CEL 仅校验不与 `proxyPort` 冲突 | 允许 `extraPorts` 内两个不同 `name` 绑定相同 `port`（仅 Go Validator 拦截） | `api/v1alpha1/egressproxy_types.go:91` vs `egressproxy_validator.go:155-158` | 补全 CEL `extraPorts` 端口唯一性规则 |
| 14 | **RBAC 最小权限声明与实际不符** | 原 v2 文档宣称 RBAC 已极简收敛 | `events` 申请未用；`leader-election-rbac.yaml` 多余 `configmaps` 全权限；`secrets:get` 全集群过宽 | `templates/rbac.yaml`、`templates/leader-election-rbac.yaml`、`egressproxy_controller.go:64` | 删除多余 `configmaps` 权限、落地 EventRecorder、借助 `SecretKeyRef` 移除全集群 `secrets:get` |
| 15 | **租户指南 `DevBox` 标签示例易误导** | 将标签直接写在 `DevBox.metadata.labels` 未提示透传前提 | Webhook 仅检查 **Pod** 标签，不读取 `DevBox` CR | `docs/tenant-byop-guide.md:101-112` | 改用标准 `Pod`/`Deployment` 示例，注明 `DevBox` 依赖 `allowedPodLabels` 透传 |
| 16 | **`Status` 条件在调谐失败时未更新（假就绪）** | 宣称 `Status` 清晰暴露失败原因且含 `NetworkPolicyReady` | 子资源创建/更新失败直接 return err 不回写 Status；`NetworkPolicyReady` 从未设为 `False` | `egressproxy_controller.go:95-150`、`docs/architecture.md:156` | 任意子资源失败均先回写对应 `ConditionFalse` + `Ready=False` + Event 再返回错误重试 |

---

## 三、极限性能与规模设计

### 3.1 吞吐、延迟、内存/CPU 与并发规模根本瓶颈定位

假设目标大规模多租户 GPU 集群基线：**5,000 节点、1,000 租户 Namespace、50,000 业务 Pod/Deployment、1,000 个 `EgressProxy` CR、分布式训练突发建 Pod 峰值 2,000 Pod/s**。当前实现存在 6 个结构性天花板：

| # | 瓶颈域 | 精准位置 | 根本成因 | 规模/压测失效后果 |
| --- | --- | --- | --- | --- |
| **B1** | **Informer 全集群缓存内存爆炸** | `cmd/manager/main.go:123-146`、`egressproxy_controller.go:439-447` | `Owns(Deployment/Service/NetworkPolicy)` 未配置 `cache.ByObject` LabelSelector，Manager 会全量 List/Watch 集群中**全部业务** Deployment、Service、NetworkPolicy 及完整 Namespace 对象 | 万级资源集群下常驻 RSS 轻松突破 `500MiB–2GiB`，触发 `values.yaml:67` 的 `256Mi` memory limit 反复 **OOMKill**，全集群 Webhook 失效 |
| **B2** | **PodMutator 热路径 `O(N)` List + DeepCopy + 错误短路顺序** | `internal/webhook/pod_mutator.go:88-131` | 每次 Pod CREATE 均先执行 `Client.Get(Namespace)`（DeepCopy）和 `Client.List(EgressProxy)`（对同 NS 全部 CR 做 DeepCopy + 建临时 Map），**之后**才判断 `HostNetwork`、`podProxy == "platform"` 或 `NS inject == "false"` | 即使绝大多数 Pod 在 RTX 集群应跳过、或仅走平台代理，依然承受 O(N) DeepCopy 与 GC 压力 |
| **B3** | **PodMutator 3× 全量 JSON 反序列化 + 整树递归 Diff** | `internal/webhook/pod_mutator.go:72,180,187` | `Decoder.Decode`（全 Pod 反序列化）→ `json.Marshal(pod)`（全 Pod 序列化）→ `PatchResponseFromRaw` 内部调用 `jsonpatch.CreatePatch`（再把原/新 JSON 全部反序列化为 `map[string]any` 并递归整树 Diff） | 仅追加 6 个 EnvVar 却产生 ~80–200 KB/req 堆分配；2,000 Pod/s 突发时 GC 分配率高达 **200–400 MB/s**，P99 延迟突破 3s 触发 `Ignore` 静默漏注入 |
| **B4** | **External `authSecretRef` 同步直连 API Server + 默认 QPS=20 雪崩** | `pod_mutator.go:159,190-200`、`cmd/manager/main.go:142` | 每次注入 External 认证代理都绕过缓存直调 `APIReader.Get(Secret)`，无 `singleflight`/缓存，且 `rest.Config` 使用默认 `QPS=20, Burst=30` | 提交 500 副本训练 Job 时瞬间产生 500 次穿透 etcd 的 Secret GET，第 31 个 Pod 起客户端限流排队 1.5–25s，**>90% Pod 超过 `timeoutSeconds: 3` 静默丢失代理配置** |
| **B5** | **Controller 无限热 Patch 循环 & 单 Worker 串行调谐** | `egressproxy_controller.go:273-282,439-447` | `wanted.Spec.Template` 缺少 API Server 自动填充字段（`restartPolicy`、`terminationMessagePath`、`imagePullPolicy`、`defaultMode` 等），覆盖后 `DeepEqual` 恒为 `false` 导致每次 Reconcile 必发 Patch 触发 Watch 死循环；且 `MaxConcurrentReconciles` 默认为 `1` | 稳态下持续产生大量无效 API Server 写请求与 etcd 写放大；批量建 200 个 CR 时串行排队收敛慢 |
| **B6** | **数据面 Squid 单核单进程 + 同步 stdout 日志 + `maxconn` SNAT 陷阱** | `public-proxy-deployment.yaml:60`、`public-proxy-configmap.yaml:25,33,70` | `squid -N` 关闭 SMP 仅用 1 核（`limits.cpu: "2"` 浪费 50%）；`stdio:/dev/stdout` 同步写管道受日志采集背压卡顿主循环；`max_filedescriptors 16384` 上限 ~7,500 隧道；若 CNI 未保留 Pod 源 IP（发生 Node SNAT），整台 GPU 节点所有租户共享 `maxconn 256` 直接 403 | 单副本无法利用多核，高并发下载/拉依赖时延迟飙升或整节点触发 403 限流 |

---

### 3.2 算法复杂度降维、并发无锁化/批处理与内存零冗余分配方案

#### 优化一：Cache 服务端下推过滤 + Namespace 内存裁剪（内存复杂度 `O(集群全量)` → `O(CR数)`）

1. **Manager Cache 配置 `ByObject` 标签过滤**：
   - 对 `appsv1.Deployment`、`corev1.Service`、`networkingv1.NetworkPolicy` 统一设置服务端 `Label: app.kubernetes.io/managed-by=egress-proxy`，kube-apiserver 直接过滤掉 99.9% 的业务对象。
   - 仅当 `Create` 返回 `AlreadyExists`（罕见的同名非托管对象冲突）时，才使用 `APIReader.Get` 核验 `OwnerReference` 并写入冲突 Condition。
2. **Namespace Informer `Transform` 裁剪**：
   - 注册 `cache.ByObject{Transform: trimNamespace}`，在对象进入本地 Informer 缓存前剥离 `ManagedFields`、`Annotations`、`Finalizers`、`Spec`、`Status`，仅保留 `Name` 与 `Labels["egress-proxy.scclabs.dev/inject"]`，单 Namespace 缓存内存从 ~4 KB 降至 <200 B。

#### 优化二：Webhook 热路径全无锁快照（RCU / `atomic.Pointer`）+ 决策短路重排（`O(N)` DeepCopy → `O(1)` 零拷贝）

1. **只读不可变策略快照 `PolicySnapshot`**：
   - 通过 Informer EventHandler（或轻量定时/事件合并刷新，短时间窗口批处理 `debounce 5ms` 合并突发更新）构建不可变快照并用 `atomic.Pointer[PolicySnapshot]` 原子发布：
     ```go
     type CompiledTarget struct {
         HTTPURL       string
         HTTPSURL      string
         MergedNoProxy string
         AuthSecret    string              // 非空时注入 SecretKeyRef，零 API 读取
         Ready         bool
         ReplicasZero  bool
         // 预构造标准 6 元组 EnvVar（无已有代理/NO_PROXY 冲突时直接引用，零分配）
         FullEnv       []corev1.EnvVar
         NoProxyOnly   []corev1.EnvVar
     }
     type PolicySnapshot struct {
         NSInject    map[string]InjectState              // ns -> unset/true/false
         ByKey       map[NamespaceName]*CompiledTarget   // (ns, name) -> target
         DefaultByNS map[string]*DefaultEntry            // ns -> {name, autoInject, target}
         Conflicts   map[string][]string                 // 多 default 冲突记录
     }
     ```
   - `PodMutator.Handle` 只需**一次无锁原子指针加载 `snap := m.store.Load()`**，彻底消除热路径的 `Client.Get`、`Client.List`、`DeepCopy`、临时 `map` 分配、`MergeNoProxy` 字符串拼接与 `ValidateProxyURL`！
2. **决策短路重排（最快失败优先）**：
   - `ExemptNamespace`（O(1) `map[string]struct{}` 查表，甚至先于完整反序列化！）
   - → `HostNetwork == true`（直接跳过）
   - → `Pod.Labels[inject] == "false"`（直接跳过）
   - → `Pod.Labels[proxy] == "platform"`（直接命中预编译平台代理，**无需查 Namespace 也不用查 EgressProxy**！）
   - → 查 `snap.NSInject[ns]` 与 `snap.DefaultByNS[ns]`（纯内存 O(1) 哈希查找）。

#### 优化三：Partial Pod 解码 + 6-bit 位掩码 + 直接 RFC 6902 JSON Patch（彻底消灭全 Pod Marshal & 整树 Diff）

1. **Partial Pod 轻量解码**：
   - `PodMutator` 不再反序列化几十 KB 的完整 `corev1.Pod`，而是定义极简结构体 `minimalPod`（仅含 `metadata.{namespace,labels}` 与 `spec.{hostNetwork,containers[].{name,env},initContainers[].{name,env}}`），跳过 `volumes`、`affinity`、`tolerations`、`securityContext`、`annotations` 等 85%+ 无关字节。
2. **6-bit 位掩码零分配扫描**：
   - 遍历 `c.Env` 一次，用 `uint8` 位掩码记录 6 个目标变量的存在状态，并记录已有 `NO_PROXY` / `no_proxy` 的数组下标与原始值（**0 次 `make(map)` 分配**）。
3. **直接生成 RFC 6902 `jsonpatch.Operation`**：
   - 若容器原 `len(c.Env) == 0`：生成 1 条 `{"op":"add","path":"/spec/containers/<i>/env","value":compiled.FullEnv}`；
   - 若原 `len(c.Env) > 0`：仅对新增项发 `add .../env/-`，对已有且需补全集群强制项的 `NO_PROXY`/`no_proxy` 发 `replace .../env/<j>/value`；
   - 直接调用 `admission.Patched("", ops...)` 返回，**完全消除 `json.Marshal(pod)` 与 `jsonpatch.CreatePatch` 两次整树反序列化与递归 Diff**！

#### 优化四：Eliminate External Secret 惊群 + Controller 并发与幂等调谐

1. **`External.authSecretRef` 零穿透**：采用 `SecretKeyRef` 后，PodMutator 热路径对 API Server 的 Secret 读取降为 **0**；若 Controller 侧需定期校验 Secret 存在性，采用 `singleflight.Group` 合并并发校验 + 可配置 `rest.Config.QPS=100, Burst=200`。
2. **终结 Controller 无限热 Patch 循环**：
   - 将 `ensureDeployment`、`ensureService`、`ensureNetworkPolicy` 改造为 **Server-Side Apply（`client.Apply` + `FieldOwner("egress-proxy-controller")`）**，或仅在 managed 对象注解 `egress-proxy.scclabs.dev/spec-hash`（基于 `wanted` 规范化序列化计算的 SHA256）变化时才执行 Patch；
   - 配合 `predicate.GenerationChangedPredicate`（`For(&EgressProxy{})`）和子资源精细 Predicate，确保稳态下 API Server 写 QPS 严格为 **0**；
   - 将 `MaxConcurrentReconciles` 提升并开放配置（默认 `8`，支持调至 `16–32`）。

#### 优化五：数据面（公共代理）吞吐与并发演进路线

- **短期（基于 Squid 零架构切换调优）**：
  - 将单 Pod `limits.cpu` 收敛为 `"1"`（匹配 `squid -N` 单核架构）并通过 HPA 按 CPU/连接数水平扩容多副本，或关闭 `-N` 启用 SMP `workers` 模式（配合 `cache deny all` 无共享缓存锁争用）；
  - 启用 `buffered_logs on`，显式配置 `connect_timeout 10 seconds`、`request_timeout 30 seconds`、`read_timeout 5 minutes`、`pconn_timeout 60 seconds` 防慢连接耗尽 FD；
  - 容器启动校验 `ulimit -n >= 65536`，同步提升 `max_filedescriptors 65536`；
  - 在文档中强制注明：启用 `maxconn` 需确认 CNI 保留客户端 Pod 源 IP（未发生 Node SNAT），并按实际并发调优（如默认放宽至 `1024` 或按需关闭）。
- **中长期（极限吞吐数据面可选引擎）**：
  - 提供可选的**纯 Go / Envoy 无状态合规正向代理**（单二进制、纯 HTTP/HTTPS CONNECT、多核 epoll/goroutine 事件循环、零磁盘 I/O、原生 `/metrics` Prometheus 暴露、异步 Ring-Buffer JSON 审计日志、内置热更新 CIDR Trie 树防 SSRF），替代单线程 Squid 应对 10Gbps+/万级并发 H/B 超大集群。

---

### 3.3 可量化压测目标与验收门禁

| 压测维度 | 基准场景 | 改造前估算/现状 | 改造后量化目标（SLO） | 验证工具 |
| --- | --- | --- | --- | --- |
| **Webhook 单副本吞吐** | 10 KB 典型 Pod（2 容器 + 1 Init），命中注入 | ~300–500 req/s（Full Marshal+Diff） | **≥ 2,500 req/s**（双副本 ≥ 5,000 req/s） | Go `BenchmarkPodMutator` + `vegeta` 压测 HTTPS Webhook |
| **Webhook 延迟（P95 / P99 / P99.9）** | 2,000 Pod/s 突发创建 | 突发 >30 req/s 时 External 模式超时 >3s；普通模式 P99 ~30–80ms | **P50 ≤ 0.5 ms、P95 ≤ 2 ms、P99 ≤ 5 ms、P99.9 ≤ 15 ms** | Prometheus `egress_proxy_webhook_duration_seconds` |
| **Webhook 单请求内存分配** | 命中注入（2 容器） | ~80–200 KB/op，>1,000 allocs/op | **≤ 4 KB/op，≤ 40 allocs/op**（降幅 >90%） | `go test -bench=BenchmarkPodMutator -benchmem` |
| **External Secret 突发创建穿透** | 1,000 Pod/s 同 `authSecretRef` | 1,000 次 API Server Secret GET（限流雪崩） | **0 次/s**（`SecretKeyRef` 零穿透）；Controller 校验 ≤ 1 req/30s | kube-apiserver audit / client-go metrics |
| **Operator 大规模常驻内存** | 50,000 业务 Deploy/Svc/NetPol + 1,000 NS + 1,000 `EgressProxy` | >500 MiB – 2 GiB（OOMKill） | **RSS ≤ 128 MiB**（与业务 Pod/Deploy 总数无关） | `bz1-dev1` + kwok/模拟对象压测 `container_memory_working_set_bytes` |
| **Controller 稳态写放大** | 1,000 个就绪 `EgressProxy`，无 spec 变更观察 10 分钟 | 持续热 Patch 循环（数十~数百 writes/s） | **0 writes/s**（严格幂等） | `rest_client_requests_total{method=~"PATCH\|PUT"}` |
| **Controller 批量收敛速度** | 同时创建 200 个 `EgressProxy` CR | 单 worker 串行（受限且含热循环） | **P99 全量调谐完成 ≤ 5 s**（`MaxConcurrentReconciles=16`） | envtest / `bz1-dev1` 计时脚本 |
| **数据面公共代理（Squid 单副本 1C/512M）** | HTTPS CONNECT 并发隧道与透传 | ~7,500 FD 极限，受同步日志阻塞 | **≥ 3,000 并发隧道、≥ 1,500 new conn/s、≥ 2 Gbps、附加延迟 P99 ≤ 5 ms** | `wrk`/`hey` + 并发 CONNECT 压测 |
| **数据面演进目标（Go/Envoy 2C/512M）** | 高密集群大规模拉包/AI 并发 | — | **≥ 30,000 并发隧道、≥ 10,000 new conn/s、≥ 10 Gbps、附加延迟 P99 ≤ 1 ms** | 同上 |

---

## 四、安全与健壮性审计清单

> 严重级别定义：`P0 Critical`（红线突破/直接凭证泄露/可利用 SSRF/服务雪崩）、`P1 High`（权限过宽/高发故障/策略绕过）、`P2 Medium`（边界缺陷/观测失真/竞态）、`P3 Low`（工程健壮性加固）。

### 4.1 权限泄露与凭证暴露

| ID | 级别 | 审计发现 | 精准代码位置 | 攻击/风险路径 | 根治方案 |
| --- | --- | --- | --- | --- | --- |
| **SEC-01** | **P0** | **`authSecretRef` 凭证以明文写入 Pod `env.value` + 全集群 `secrets:get` 权限过宽** | `pod_mutator.go:159,190-200,248-251`、`rbac.yaml:14-16`、`config/rbac/role.yaml:22-26` | 1) 任何拥有 Pod `get` 权限的实体（无 Secret 权限）均可通过 `kubectl get pod -o yaml` 窃取代理密码；明文落盘 etcd 与审计日志；<br>2) 同 NS 内无 Secret 读权限但有 `EgressProxy` 写权限者可借 Operator 代读 Secret 并回显到自己 Pod；<br>3) Operator 一旦失陷可读取全集群（含 `kube-system`、TLS 私钥）任意 Secret | 1) `PodMutator` 改用 `ValueFrom.SecretKeyRef` 注入，绝不明文落盘；<br>2) 移除 ClusterRole 全集群 `secrets:get` 权限（或仅允许显式 opt-in 且配合 RBAC 限制） |
| **SEC-02** | **P1** | **LeaderElection Role 赋予同 NS `configmaps` 全权限，可篡改 Squid 防 SSRF 配置** | `charts/egress-proxy/templates/leader-election-rbac.yaml:9-11` | Operator 位于 `egress-proxy-system` 与公共代理同 NS；若 Operator 被攻陷，可利用多余的 `configmaps: update/patch` 改写 `egress-proxy-public-config` 拆除公共代理全部 L7 ACL | 删除 `configmaps` 权限，仅保留 `coordination.k8s.io/leases` 并限定 `resourceNames: ["egress-proxy.scclabs.dev"]` |
| **SEC-03** | **P1** | **`EgressProxy` 可作为 H/B 离线 NS 的公网数据外泄跳板 + `workload.env` 允许 `fieldRef`/`fileKeyRef`** | `api/v1alpha1/egressproxy_types.go:137,153`、`egressproxy_controller.go:608` | 1) 持有 `EgressProxy` 写权限的用户可在公网 CPU 节点拉起任意镜像挂载同 NS 任意 Secret 并直接外传；<br>2) `env[].valueFrom.fieldRef` 可泄露宿主机 `status.hostIP` 与 `spec.nodeName` | 1) 精简 CRD `ProxyEnvVar`，禁用 `fieldRef` 与 `fileKeyRef`；<br>2) 权限指南明确将 `EgressProxy` 写权限限定为租户管理员；<br>3) 提供可选 `--allowed-proxy-image-registries` 企业镜像仓白名单 |
| **SEC-04** | **P1** | **`CiliumClusterwideNetworkPolicy` 选择器过宽，误放行无关 Helm Pod 直连宿主机 `:53`** | `charts/egress-proxy/templates/cilium-nodelocaldns-policy.yaml:10-20` | 匹配 `managed-by in [egress-proxy, Helm]` + `inject=false`，会将集群内所有 Helm 部署的离线/高敏 Pod 一并放行访问 `host:53`，成为 DNS 隧道外泄通道 | 拆分为独立策略并严格收窄标签选择器（公共代理绑定本 NS + `component=public-proxy` + `instance`；托管代理绑定 `managed-by=egress-proxy` + `egress-proxy.scclabs.dev/name` Exists） |

### 4.2 安全漏洞与防 SSRF 绕过

| ID | 级别 | 审计发现 | 精准代码位置 | 攻击/风险路径 | 根治方案 |
| --- | --- | --- | --- | --- | --- |
| **SEC-05** | **P0** | **容器预置 `NO_PROXY` 绕过集群强制合并红线** | `internal/webhook/pod_mutator.go:237-255` | Pod 预设 `NO_PROXY=""` 或任意值即跳过注入，导致集群内网/IMDS/服务域名流量全部打向代理或打破内网隔离 | 检测到容器已有静态 `NO_PROXY`/`no_proxy` 时，强制 `MergeNoProxy(mandatory, tenantExtra, existing)` 并替换回写 |
| **SEC-06** | **P0** | **托管代理默认未注入 CPU `nodeSelector`、未禁 `ServiceLinks`、未开只读根文件系统** | `cmd/manager/main.go:82`、`values.yaml:75`、`egressproxy_controller.go:585-617` | 1) 默认无 `nodeSelector`，托管代理被调度到 GPU 节点打破隔离红线；<br>2) `enableServiceLinks` 默认 `true`，向租户镜像暴露同 NS 所有内部 Service IP/Port；<br>3) 根文件系统可写且 `emptyDir` 无 `sizeLimit`，可写爆出网 CPU 节点磁盘造成全节点 DoS | 1) 生产 Profile 强校验 `tenantProxyNodeSelector` 非空；<br>2) 托管代理与公共代理统一设 `enableServiceLinks: false`；<br>3) 默认 `readOnlyRootFilesystem: true`（可选关闭）+ 强制 `emptyDir.sizeLimit` 上限 + 默认 `ephemeral-storage` limit |
| **SEC-07** | **P0** | **`ValidateProxyURL` 可被非标准 IP 编码、NAT64/6to4、云 IMDS 域名绕过，且放行明文密码** | `internal/config/validate.go:114-150`、`validate_test.go:25` | 1) `http://2852039166:80`（十进制 `169.254.169.254`）、`http://0x7f000001:80`、`http://127.1:80` 绕过 `netip.ParseAddr`；<br>2) `http://[64:ff9b::169.254.169.254]:80`（NAT64）、`http://[2002:a9fe:a9fe::]:80`（6to4）、`0.1.2.3`、多播段绕过；<br>3) `metadata.google.internal`、`metadata.goog`、`instance-data` 未拦；<br>4) 放行 `spec.external.httpProxy` 中嵌入 `user:pass@` 明文落盘 GitOps/etcd；<br>5) 未校验端口号合法性 | 1) 严格限制 Host 仅允许规范 IPv4/IPv6 或合规 RFC 1123 域名（拒绝纯数字/八进制/十六进制/缩略 IPv4）；<br>2) 复用与 NetPol 同源的完整禁止 CIDR 前缀表（含 `0.0.0.0/8`、NAT64、6to4、多播）；<br>3) 拦截云 IMDS 保留域名与非法端口；<br>4) 拒绝 `spec.external.httpProxy/httpsProxy` 中的内嵌 `userinfo`（强制走 `authSecretRef`） |
| **SEC-08** | **P1** | **Squid ACL 与 NetworkPolicy 防 SSRF 规则缺口 + 模板配置注入风险 + API Server Endpoint 盲区** | `public-proxy-configmap.yaml:37-77`、`public-proxy-netpol.yaml:4-68`、`egressproxy_netpol.go:62-102` | 1) 遗漏阻断 `224.0.0.0/4`、`ff00::/8`、`::/128`、`::ffff:0:0/96`、`.arpa` 及云元数据域名；<br>2) `public-proxy-configmap.yaml:62-64` 直接拼接 `blockedInternalCIDRs` 未校验格式，含换行符将触发 Squid 配置注入；<br>3) `public-proxy` 缺少 Slowloris 超时防护（`connect_timeout`/`request_timeout`）且未排除非 RFC1918 API Server IP；<br>4) 托管代理仅排除 `KUBERNETES_SERVICE_HOST`（ClusterIP），未覆盖 DNAT 后的 Master 真实宿主机 IP（若为非私网 IP） | 1) 补齐全部组播/保留/IPv4-mapped CIDR 与元数据/`.arpa` 域名；<br>2) Helm 模板使用正则校验每条 `blockedInternalCIDRs`；<br>3) Squid 补齐全套连接/请求超时；<br>4) 运维支持配置 `--apiserver-endpoint-cidrs` 并在文档明确 CNI 须启用 NetworkPolicy 强执行 |
| **SEC-09** | **P1** | **租户代理 `resources` 无资源类型与上限校验 + `extraNoProxy` 无长度/字符校验** | `api/v1alpha1/egressproxy_types.go:137,204`、`egressproxy_controller.go:477-491` | 1) 租户可在托管代理中申请 `nvidia.com/gpu`、DRA `claims` 或超大 `cpu/memory` 饿死出网 CPU 节点池；<br>2) `extraNoProxy` 可注入超长字符串或 `\r\n` 控制字符破坏下游 env 解析 | 1) CRD 收敛为仅允许 `cpu`/`memory`/`ephemeral-storage`，Validator 强制 `requests <= limits` 与集群级单副本上限；<br>2) `extraNoProxy` 限制单项 `maxLength: 253` 且正则仅允许 `[a-zA-Z0-9._:/-]` |

### 4.3 并发竞态与状态一致性

| ID | 级别 | 审计发现 | 精准代码位置 | 竞态/一致性失效路径 | 根治方案 |
| --- | --- | --- | --- | --- | --- |
| **RACE-01** | **P0** | **Controller 无限热更新循环（API Server 默认字段漂移）** | `internal/controller/egressproxy_controller.go:273-282` | `existing.Spec.Template = wanted.Spec.Template` 抹除 API Server 自动填充字段，使 `DeepEqual` 恒为 `false`，每次调谐必发 Patch 触发 Watch 死循环与并发 409 Conflict 风暴 | 改用 Server-Side Apply（SSA）或基于 `spec-hash` 注解的幂等对比，并仅合并 owned labels（不抹除 GitOps/第三方标签） |
| **RACE-02** | **P1** | **唯一 `default: true` 校验存在缓存滞后与 TOCTOU 竞态，冲突时裁决不确定** | `egressproxy_validator.go:110-128`、`cmd/manager/main.go:160`、`pod_mutator.go:112-115` | 1) Validator 使用带缓存的 `mgr.GetClient()` 而非 `APIReader`，多副本/并发提交时双 `default: true` 可同时通过；<br>2) 一旦出现双 `default`，`PodMutator` 遍历取首个遇到者，多副本行为可能分裂 | 1) Validator 改用 `APIReader` 缩小竞态窗口；<br>2) `PolicySnapshot` 按 `CreationTimestamp` 最早 + `Name` 字典序确定性选举唯一生效者；<br>3) Reconciler 检测到冲突时在后创建 CR 写入 `DefaultConflict` Condition 与 Warning Event |
| **RACE-03** | **P2** | **Prometheus `egress_proxy_ready` 模式切换僵尸指标 + Leader 切换脏指标** | `egressproxy_controller.go:157,205,696-702`、`internal/metrics/metrics.go:44-50` | 1) `Workload ↔ External` 切换后未清理旧 `mode` 标签序列，监控同时出现两条指标；<br>2) 删除事件丢失或 Leader 卸任后旧进程持续暴露陈旧 Gauge 值 | 替换为基于只读 `PolicySnapshot` 的实时 `prometheus.Collector`，每次抓取直接按当前活对象输出，彻底杜绝僵尸指标 |
| **RACE-04** | **P2** | **`reinvocationPolicy: IfNeeded` 与第三方 Sidecar 注入器交互盲区** | `charts/egress-proxy/templates/webhook.yaml:71`、`pod_mutator.go:202-218` | 后续 Webhook 注入的系统 Sidecar（如 `istio-proxy`、`vault-agent`）被二次重入强制注入租户代理，可能引发 Mesh 控制面断连或流量环路 | 新增 `--skip-containers` 支持跳过第三方基础设施 Sidecar，并补充重入幂等性单元测试 |

### 4.4 异常处理与运维健壮性盲区

| ID | 级别 | 审计发现 | 精准代码位置 | 盲区与生产后果 | 根治方案 |
| --- | --- | --- | --- | --- | --- |
| **ROB-01** | **P1** | **`External` 模式解析失败永不重试，永久卡死 `Ready=False`** | `internal/controller/egressproxy_controller.go:161-206` | `authSecretRef` 晚于 CR 创建或 API Server 瞬时超时时，写入 `Ready=False` 后返回 `nil`，不再 Requeue，CR 永久不可用 | 区分瞬时 API 错误（返回 `err` 指数退避）与 Secret 缺失/非法（写入 Status + Event 并返回 `RequeueAfter: 30s`） |
| **ROB-02** | **P1** | **`Workload` 子资源调谐失败不更新 Status，造成“假就绪”** | `internal/controller/egressproxy_controller.go:95-106` | Deployment/Service/NetPol 创建或更新失败（如配额满、OwnerRef 冲突）直接 return err，CR Status 保持旧的 `Ready=True` 或空白 | 失败路径统一先回写 `DeploymentReady`/`NetworkPolicyReady`/`Ready=False` 与错误 Reason/Message + Warning Event，再返回 err |
| **ROB-03** | **P1** | **启动参数 `--tenant-proxy-blocked-cidrs` 非法值静默丢弃 + Helm 空列表回退默认值** | `egressproxy_netpol.go:94-102`、`templates/deployment.yaml:72-90` | 1) 运维手误写错 CIDR（如 `10.243.0.0/33`）被 `err == nil` 静默忽略，内网保护静默失效；<br>2) Helm 置空 `skipInitContainers: []` 静默回退 `devbox-init` | 1) 启动期在 `main.go` 强制校验全部 CIDR，失败立即 `os.Exit(1)`（Fail-Fast）；<br>2) Helm 始终显式传递列表 flag（含空串） |
| **ROB-04** | **P2** | **非法标签值、目标未就绪、`replicas=0` 与 Secret 存在性错误泄露** | `pod_mutator.go:149-167`、`egressproxy_controller.go:175-187` | 1) 用户拼错 `inject: "True"` 或 `"yes"` 静默忽略无告警；<br>2) 目标 `EgressProxy` `Ready=False` 或 `replicas=0` 仍静默注入死端点；<br>3) `Status.Message` 直接回显 `reader.Get` 原始错误，构成 Secret 存在性探测通道 | 1) 非法 `inject` 标签值与未就绪/`replicas=0` 目标返回非阻塞 `AdmissionResponse.Warnings`；<br>2) Status 错误信息脱敏，避免暴露底层敏感细节 |
| **ROB-05** | **P2** | **`EgressProxy` 处于 Terminating（带自定义 Finalizer）时状态仍报 `Ready=True`** | `internal/controller/egressproxy_controller.go:80-82` | 若外部系统挂载了 Finalizer 导致 CR 停留在删除中，`PodMutator` 已停止使用但 Status 与指标仍报 `Ready=True` | `DeletionTimestamp != nil` 时将 Status `Ready` 置为 `false`（Reason `Terminating`），指标自动反映未就绪 |
| **ROB-06** | **P3** | **非 cert-manager 模式下缺少 Webhook 证书配置前置校验** | `charts/egress-proxy/templates/webhook.yaml:1-10`、`deployment.yaml:129-137` | 关闭 `certManager.enabled` 且未配置 `caBundle` 或未预先建好 TLS Secret 时，Chart 静默渲染成功，部署后 Webhook 证书不匹配且 Pod 卡 `ContainerCreating` | 在 `webhook.yaml` 与 `NOTES.txt` 中对 `!certManager.enabled && !caBundle` 发出显式校验/告警提示 |

---

## 五、分阶段实施路线图与验收/回滚策略

本方案按“**先止血安全与死循环 → 再解耦极简重构 → 再极致性能压测 → 最后数据面与发布闭环**”划分为 4 个渐进式里程碑，避免大爆炸式重写引入回归风险：

| 里程碑 | 核心目标 | 包含事项（对应前文编号） | 兼容性说明 | 验收门槛 |
| --- | --- | --- | --- | --- |
| **M0：安全止血与死循环修复**（1–2 天） | 消除全部 P0 安全/红线漏洞与生产热循环故障 | `SEC-01`（`SecretKeyRef` 零明文注入 + 收敛 `secrets:get`）、`SEC-02`（删 `configmaps` 权限）、`SEC-05`（强制合并已有 `NO_PROXY`）、`SEC-06`（`enableServiceLinks: false` + `nodeSelector` 护栏 + `emptyDir.sizeLimit`）、`SEC-07`（加固 `ValidateProxyURL`）、`RACE-01`（SSA/spec-hash 终结热 Patch 循环）、`ROB-01/02/03`（Fail-Fast 校验 + Status 失败回写 + External 重试 + Helm 空列表传参） | `External` 使用 `authSecretRef` 时 Pod 侧从明文 `Value` 平滑切为 `SecretKeyRef`（向后兼容，需明确 `HTTP_PROXY` 必选键、`HTTPS_PROXY` 依赖 `$(HTTP_PROXY)` 回落） | 1) 新增针对 7 项 P0 漏洞的回归单测 + envtest；<br>2) `bz1-dev1` 实测稳态 Patch QPS = **0**；<br>3) `make fmt vet test lint helm-lint` 全绿 |
| **M1：解耦简化与文档对齐**（2–3 天） | 剥离 `devbox`/`harbor`/`sshgw` 耦合、压缩模块边界、收敛 CRD 与修正全部 16 项文档漂移 | 清除 `devbox-init` 与业务 NS 默认值；模块重构为 `internal/engine`（切断 `webhook → controller` 反向依赖）；精简 CRD 强类型 struct + 补全 CEL（`extraPorts` 端口去重、`extraNoProxy` 校验、资源上限）并瘦身 Go Validator；修复 `SEC-03/04/08/09`、`RACE-02/04`、`ROB-04/05/06`；落地 EventRecorder；补齐公共代理 HPA/PDB 与 Operator 反亲和/PDB；修正 `README.md` 与全部 `docs/*.md` | CRD 保持 `v1alpha1`（收紧 `workload.env`/`resources` 字段前若已有存量集群，需在 Release Notes 标注变更并提供迁移检查命令）；Helm values 保留原键名并新增 `extraExemptNamespaces`、`tenantProxyTolerations`、`skipContainers` | 1) `git grep -i devbox cmd/ internal/ charts/` 零业务默认耦合；<br>2) `make verify-generated` 通过且 CRD YAML 显著瘦身；<br>3) `bz1-dev1` 全矩阵（air-gapped & direct-egress）验收通过 |
| **M2：极限性能与大规模压测**（2–3 天） | 实现热路径 O(1) 无锁化、直接 JSON Patch、Cache 过滤与可量化压测达标 | Cache `ByObject` LabelSelector 过滤 + Namespace `Transform` 裁剪；`atomic.Pointer[PolicySnapshot]` 无锁索引 + 决策短路重排；Partial Pod 解码 + 6-bit 位掩码 + 直接 RFC 6902 JSON Patch；`prometheus.Collector` 根除 `RACE-03`；`MaxConcurrentReconciles` 与 `client-go` QPS/Burst 调优；CI 增加 Benchmark 门禁 | 对外部 API 100% 透明兼容 | 全部满足第 3.3 节控制面压测 SLO（单副本 Webhook ≥ 2,500 req/s、P99 ≤ 5 ms、alloc ≤ 4 KB/op、万级对象集群 RSS ≤ 128 MiB） |
| **M3：数据面增强与发布闭环**（2–3 天） | 公共代理性能调优、多架构镜像与 OCI Chart 自动化发布 | Squid 调优（`buffered_logs`、超时收敛、`ulimit`/FD、`preStop`）；`.github/workflows/release.yml`（多架构镜像 + SBOM/签名 + OCI Helm Chart）；评估并原型验证可选 Go/Envoy 高性能无状态正向代理引擎 | 默认维持 Squid 兼容，新引擎以可选 `publicProxy.engine` 方式平滑引入 | 满足第 3.3 节数据面压测目标；tag 发布流水线端到端跑通 |

### 变更回滚策略

- **Webhook 紧急止损**：保持 Pod `failurePolicy: Ignore` 与 `timeoutSeconds: 3`；异常时删除 `MutatingWebhookConfiguration` 秒级回滚，零阻塞全集群建 Pod。
- **Helm 发布回滚**：`helm rollback egress-proxy <revision>` 一键回退 Operator、Public Proxy 与 Webhook 配置；CRD 位于 `charts/egress-proxy/crds/` 永不被 `helm uninstall` 删除，保障租户存量 `EgressProxy` 与托管 Deployment 数据安全。
- **性能/重构灰度开关**：M2 引入的 Partial 解码与直接 JSON Patch 路径通过与旧全量解码路径的**双跑 Fuzz/Golden 对比测试**（覆盖所有容器组合、已有 `NO_PROXY` 合并、initContainer 跳过、`reinvocationPolicy` 重入）100% 校验字节级语义等价后再上线。

---

## 附录：提交前标准化校验命令

```bash
make verify-generated
make fmt vet test
make lint
make helm-lint helm-template
# M2 落地后补充性能基准回归校验：
go test -run=^$ -bench=. -benchmem ./internal/engine ./internal/webhook
```
