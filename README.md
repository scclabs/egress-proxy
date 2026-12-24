# egress-proxy

面向多租户异构 GPU 集群（无公网隔离集群如 H/B 系列 & 直连公网集群如 RTX 系列）的 Kubernetes 双层出口代理与协议中立注入 Operator（API Group：`egress-proxy.scclabs.dev/v1alpha1`，默认命名空间：`egress-proxy-system`）。

## 核心能力

- **多集群零假设原生适配**：
  - **无公网集群（Air-Gapped，如 H/B 系列）**（`publicProxy.enabled=true, injector.defaultEnabled=true`）：部署高可用 Squid 常规互联网公共代理（`Deployment` + `Service` + `PDB` + 可选 `HPA` + L7 ACL / L3 `NetworkPolicy` 双重防 SSRF、无缓存、无 TLS MITM、异步缓冲 JSON 审计日志）作为默认兜底。
  - **直连公网集群（Direct-Egress，如 RTX 系列）**（`publicProxy.enabled=false, injector.defaultEnabled=false`）：不部署公共代理，默认直连公网，按 Namespace 或单 Workload 按需启用租户自建代理。
- **合规中立、安全内建的 `EgressProxy` CRD（BYOP）**：
  - **`spec.workload`（托管模式）**：租户仅声明镜像、启动命令、非特权端口（`>= 1024`）与受限配置卷（仅允许 `secretName`/`configMapName`/有界 `emptyDir`），Operator 自动托管加固后的 `Deployment`（`runAsNonRoot`、`readOnlyRootFilesystem`、`enableServiceLinks: false`、`capabilities.drop: [ALL]`、`startupProbe`、`inject: "false"` 防环路、可配 CPU `nodeSelector`/`tolerations`）、`Service`、`PodDisruptionBudget`（`replicas > 1`）与专属防 SSRF `NetworkPolicy`，并支持通过 `egress-proxy.scclabs.dev/restarted-at` 注解零中断滚动重启。
  - **`spec.external`（外部模式）**：声明无鉴权 HTTP/HTTPS 代理 URL，或通过 `authSecretRef` 以 Kubernetes 原生 `SecretKeyRef` + `$(HTTP_PROXY)` 方式注入认证代理——**Pod Spec 零明文密码落盘，Operator 无需任何集群 `secrets` 读权限**。
- **极简正交标签与高性能无锁注入**：
  - 仅通过 `egress-proxy.scclabs.dev/inject`（`"true"|"false"`）、`egress-proxy.scclabs.dev/proxy`（`"platform"|"<eproxyName>"`）以及 Namespace 硬豁免标签 `egress-proxy.scclabs.dev/exempt: "true"` 控制全集群流量；强制合并集群必选 `NO_PROXY`（即使容器已预置 `NO_PROXY` 也会强制补齐，不可删减）；永不全局注入 `ALL_PROXY=socks5://`。
  - Webhook 热路径采用 `atomic.Pointer` 无锁只读快照 + Partial Pod 轻量解码 + 直接 RFC 6902 JSON Patch 生成；Informer 缓存按 `app.kubernetes.io/managed-by=egress-proxy` 服务端下推过滤与 Namespace 字段裁剪，与业务算子零代码耦合。

## 快速安装

```bash
# 直连公网集群（默认）
helm upgrade --install egress-proxy ./charts/egress-proxy \
  --namespace egress-proxy-system --create-namespace

# 无公网 GPU 集群（开启公共代理与默认注入，并锚定可上网 CPU 节点池）
helm upgrade --install egress-proxy ./charts/egress-proxy \
  --namespace egress-proxy-system --create-namespace \
  --set publicProxy.enabled=true \
  --set injector.defaultEnabled=true \
  --set publicProxy.nodeSelector.egress-pool=internet \
  --set injector.tenantProxyNodeSelector.egress-pool=internet
```

## 文档索引

| 文档 | 内容 |
| --- | --- |
| [架构与方案设计](./docs/architecture.md) | 异构集群模式、`EgressProxy` CRD 规范、正交裁决矩阵、防 SSRF 双重锁与生态集成 |
| [项目演进与简化实施方案](./docs/implementation-plan.md) | 架构审计、解耦简化路径、极限性能与压测目标、安全与健壮性审计清单 |
| [租户自建代理（BYOP）接入指南](./docs/tenant-byop-guide.md) | 面向租户的两步 `EgressProxy` 接入、平滑滚更、单 Workload 开关与常见排障 |

## 本地校验

```bash
make verify-generated
make fmt vet test
make test-e2e
make lint
make helm-lint helm-template
make bench
```

## 许可

Apache License 2.0
