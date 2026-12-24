# egress-proxy

面向多租户异构 GPU 集群（无公网 H/B 集群 & 直连公网 RTX 集群）的 Kubernetes 双层出口代理与协议中立注入 Operator（API Group：`egress-proxy.scclabs.dev/v1alpha1`，命名空间：`egress-proxy-system`）。

## 核心能力

- **多集群原生适配**：
  - **H/B 无公网集群**（`publicProxy.enabled=true, injector.defaultEnabled=true`）：内置高可用 Squid 常规互联网公共代理（L7 ACL + L3 NetPol 双重防 SSRF、无缓存、无 TLS MITM、访问审计）作为默认兜底。
  - **RTX 直连集群**（`publicProxy.enabled=false, injector.defaultEnabled=false`）：不部署公共代理，默认直连公网，按 Namespace 或单 Workload 按需启用租户自建代理。
- **合规中立的 `EgressProxy` CRD（BYOP）**：
  - 支持 **`spec.workload`（托管模式）**：租户只填镜像、启动命令、非特权代理端口与配置卷，Operator 自动托管加固后的 CPU 节点 `Deployment`、`Service`、防环路标签与专属防 SSRF `NetworkPolicy`，支持零重启切换底层代理软件（Clash/mihomo、sing-box、xray、Squid 等不限）。
  - 支持 **`spec.external`（外部模式）**：直接声明自管或企业已有 HTTP/HTTPS 代理端点。
- **极简双标签正交注入控制**：
  - 仅通过 `egress-proxy.scclabs.dev/inject`（`"true"|"false"`）与 `egress-proxy.scclabs.dev/proxy`（`"platform"|"<eproxyName>"`），完整支持 **NS 开启（单 Pod 可关）** 与 **NS 关闭（单 Pod 可按需开启或指定代理）**；自动合并集群强制 `NO_PROXY`，与 [`scclabs/devbox`](https://github.com/scclabs/devbox) 及各类训练/推理算子零代码耦合。

> 当前仓库处于初始化与 v2 方案定稿阶段，详细设计与分阶段实施计划见下方文档。

## 文档索引

| 文档 | 内容 |
| --- | --- |
| [架构与方案设计（v2）](./docs/architecture.md) | 异构集群模式、`EgressProxy` CRD 设计、双标签正交裁决矩阵、防 SSRF 双重锁与 `devbox` 集成 |
| [分阶段实施计划（v2）](./docs/implementation-plan.md) | Phase 1–3 实施路线、Operator 目录规划、安全校验红线、测试与 `bz1-dev1` 验收矩阵 |
| [租户自建代理（BYOP）接入指南](./docs/tenant-byop-guide.md) | 面向租户的两步 `EgressProxy` 接入、单 Workload 开关控制与常见排障 |

## 本地校验

```bash
make fmt vet test
make lint
make helm-lint
```

## 许可

Apache License 2.0
