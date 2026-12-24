# egress-proxy — Agent 研发红线

完整架构方案、实施路线与租户 BYOP 接入规范见 [README.md](./README.md) 与 [docs/](./docs/)。本文件列出本仓库必须遵守的架构与合规红线。

## 核心红线

- **合规中立与技术无关（BYOP）**：严禁在本仓库内置、默认引用或编排任何跨境/翻墙代理客户端镜像（Clash/mihomo、sing-box、xray 等）、订阅解析或分流规则。平台公共代理仅提供合规的常规互联网 HTTP/HTTPS 正向代理；`EgressProxy` CRD 仅为协议中立的通用代理容器托管与端点声明。
- **与 `devbox` 及业务算子完全解耦**：不读取 `devbox.scclabs.dev` 等业务 CRD；仅面向标准 Kubernetes `Pod`、`Namespace`、`NetworkPolicy` 与本仓库 `EgressProxy` CRD 工作。
- **多集群零假设**：严禁假设集群一定部署了平台公共代理（RTX 集群 `publicProxy.enabled=false` 时无默认代理，缺省直连不得注入无效/空 URL）。
- **防 SSRF 与托管代理安全加固**：
  - 平台公共代理与 `EgressProxy` 托管代理均须实施防 SSRF 隔离（L3 `NetworkPolicy` 封死内网/IMDS/K8s API/存储 Egress；公共代理叠加 L7 ACL，禁止缓存与 TLS MITM）；
  - `EgressProxy.spec.workload` 托管 Pod 必须强制 `runAsNonRoot: true`（禁止 UID `0`）、`proxyPort >= 1024`、`allowPrivilegeEscalation: false`、`capabilities.drop: [ALL]`、`automountServiceAccountToken: false`、`hostNetwork: false`、固定 CPU 出网 `nodeSelector` 与 `inject: "false"` 防环路，且卷仅允许 `secret`/`configMap`/`emptyDir`（严禁 `hostPath`/PVC）。
- **正交注入与 Webhook 选择器规范**：
  - `MutatingWebhookConfiguration.namespaceSelector` 仅排除硬豁免系统 NS，**绝不能排除 `inject=false` 的租户 NS**（确保 NS 关闭时单 Workload 显式开启仍能被拦截注入）；
  - 默认 `failurePolicy: Ignore` 防单点故障阻塞集群建 Pod；
  - 强制合并集群 `NO_PROXY`（租户只能追加不能删减）；严禁全局注入 `ALL_PROXY=socks5://`。

## 提交前校验

```bash
make fmt vet test
make lint
make helm-lint
```
