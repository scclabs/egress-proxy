# 租户自建代理（BYOP）接入指南

在不同网络拓扑的集群中，默认行为如下：
- **无公网集群（Air-Gapped，如 H/B 系列）**：默认自动接入**平台公共出口代理**（常规互联网）。
- **直连公网集群（Direct-Egress，如 RTX 系列）**：默认**不注入代理、直连互联网**。

如果您需要自定义出口（例如访问特定包源、外部 API 或经企业回程代理访问），只需在自有 Namespace 中创建一个 **`EgressProxy`** 资源，填写您自行准备的镜像、启动命令和配置卷即可；CPU 节点调度、非 root 与只读根文件系统加固、防环路、高可用 PDB 与防 SSRF 网络隔离均由平台自动完成。

> **合规边界**：平台不内置、不提供、不托管任何代理客户端镜像、订阅或分流规则；租户自行准备的镜像、配置与上游端点由租户自行负责。

---

## 1. 两步快速部署（推荐：`spec.workload` 托管模式）

### 第 1 步：准备您的代理配置 Secret

将您所选代理软件的配置文件放入同 Namespace 的 `Secret`（请确保监听 **非特权端口 `>= 1024`** 的 HTTP/HTTPS 正向代理，并关闭或仅在 `127.0.0.1` 监听管理接口）：

```bash
kubectl -n tenant-a create secret generic my-proxy-config \
  --from-file=config.yaml=./config.yaml
```

### 第 2 步：创建 `EgressProxy` 资源

> 注意：托管代理默认开启 `readOnlyRootFilesystem: true`（只读根文件系统），请按需挂载 `emptyDir`（如 `/tmp`，默认上限 `128Mi`，最大 `512Mi`）；`replicas` 省略时默认为 `1`，生产高可用建议设为 `2`（自动生成 `PodDisruptionBudget` 与跨节点反亲和）。

```yaml
apiVersion: egress-proxy.scclabs.dev/v1alpha1
kind: EgressProxy
metadata:
  name: overseas
  namespace: tenant-a
spec:
  default: true
  # true：本 NS 下新建 Workload 默认全部自动注入（单 Pod 可标 inject="false" 跳过）
  # false：本 NS 默认不注入，仅单 Pod 标 inject="true" 或 proxy="overseas" 时注入
  autoInject: false
  extraNoProxy:
    - ".mycorp.internal"
  workload:
    image: <your-registry>/<your-proxy-image>:<tag>
    command: ["/usr/local/bin/proxy"]
    args: ["-c", "/etc/proxy/config.yaml"]
    proxyPort: 7890
    replicas: 2
    volumes:
      - name: config
        mountPath: /etc/proxy
        readOnly: true
        secretName: my-proxy-config
      - name: tmp
        mountPath: /tmp
        emptyDir:
          sizeLimit: 128Mi
```

检查就绪状态与自动生成的稳定端点：

```bash
kubectl -n tenant-a get eproxy overseas
kubectl -n tenant-a describe eproxy overseas
```

### 零中断热更新与配置重载

- **切换镜像或启动参数**：直接修改 `EgressProxy.spec.workload.image` / `command` / `args`，底层 `Service` 地址不变，**运行中的业务 Pod 零重启**。
- **更新 Secret 后触发滚动重启**（无需对托管 `Deployment` 的写权限）：

```bash
kubectl -n tenant-a annotate eproxy overseas \
  egress-proxy.scclabs.dev/restarted-at="$(date -Iseconds)" --overwrite
```

---

## 2. 复用已有/外部代理（可选：`spec.external` 模式）

如果您已有外部企业代理或自管代理，可使用 `spec.external`（与 `spec.workload` 互斥）。

- **无鉴权端点**：直接填写 `httpProxy`（可选 `httpsProxy`，禁止在 URL 中明文嵌入 `user:pass@`）。
- **带认证端点**：将带凭据的完整 URL 放入同 Namespace 的 `Secret`（默认键名 `HTTP_PROXY`，可选独立 `HTTPS_PROXY`），通过 `authSecretRef` 引用。平台会以 Kubernetes 原生 `SecretKeyRef` 方式注入业务 Pod，**明文凭据永不写入 Pod Spec**。

```bash
kubectl -n tenant-a create secret generic corp-proxy-auth \
  --from-literal=HTTP_PROXY='http://<user>:<password>@corp-proxy.example.com:3128'
```

```yaml
apiVersion: egress-proxy.scclabs.dev/v1alpha1
kind: EgressProxy
metadata:
  name: corp
  namespace: tenant-a
spec:
  default: true
  autoInject: false
  external:
    # 方式 A：无鉴权 URL
    # httpProxy: "http://corp-proxy.tenant-a.svc.cluster.local:3128"
    # 方式 B：带凭据 Secret（与 httpProxy 互斥）
    authSecretRef:
      name: corp-proxy-auth
      # httpProxyKey: HTTP_PROXY    # 可选，默认 HTTP_PROXY
      # httpsProxyKey: HTTPS_PROXY  # 可选，省略时 HTTPS_PROXY 自动复用 $(HTTP_PROXY)
```

> 若自建了未由 `EgressProxy` 托管的代理 Deployment，请务必给该代理 Pod 加上标签 `egress-proxy.scclabs.dev/inject: "false"`（防代理环路）并调度到可上网 CPU 节点。

---

## 3. 按 Namespace 或单个 Workload 灵活开关

全集群使用统一的标签契约：

| 用法 | 作用域 | 标签 | 效果 |
| --- | --- | --- | --- |
| **关闭某 Pod 注入** | Pod | `egress-proxy.scclabs.dev/inject: "false"` | 即使 NS 开启默认注入，该 Pod 也不注入代理 |
| **单独开启某 Pod 注入** | Pod | `egress-proxy.scclabs.dev/inject: "true"` | **即使 NS 关闭默认注入**，该 Pod 也会启用本 NS 默认代理（或平台公共代理） |
| **指定某 Pod 使用特定代理** | Pod | `egress-proxy.scclabs.dev/proxy: "overseas"` | 隐式开启注入，并使用名为 `overseas` 的 `EgressProxy` |
| **强制某 Pod 走平台公共代理** | Pod | `egress-proxy.scclabs.dev/proxy: "platform"` | 在无公网集群中让大流量任务走平台公共代理，避免压垮租户小规格代理 |
| **硬豁免基础设施 NS** | Namespace | `egress-proxy.scclabs.dev/exempt: "true"` | 整个 Namespace 永不触发代理注入（不可被 Pod 标签覆盖） |

标准 Kubernetes `Deployment` 示例（在直连集群且 NS 默认关闭注入时，仅对单个工作负载启用 `overseas` 代理）：

```yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: coding-agent
  namespace: tenant-a
spec:
  replicas: 1
  selector:
    matchLabels:
      app: coding-agent
  template:
    metadata:
      labels:
        app: coding-agent
        egress-proxy.scclabs.dev/proxy: overseas
    spec:
      containers:
        - name: app
          image: ubuntu:24.04
          command: ["sleep", "infinity"]
```

> 若通过上层业务 CRD（如 `DevBox`、`PyTorchJob` 等）创建工作负载，请将上述标签写在 Pod Template 的 `metadata.labels` 上（或确保对应业务算子已配置将 CR 标签透传至 Pod，例如 `devbox` 的 `defaults.allowedPodLabels`）。

---

## 4. 常见排障速查

1. **验证注入是否生效**：在容器内执行 `env | grep -i proxy` 与 `curl -I https://pypi.org`（环境变量仅在 Pod 创建时注入，变更标签后需重建 Pod 生效）。
2. **`NO_PROXY` 不可删减规则**：即使容器 Spec 中手写了 `NO_PROXY`，Webhook 也会自动将集群必选内网段合并到最前面，防止集群内网与 IMDS 流量误入代理。
3. **`git clone git@github.com:...` 不走 `HTTP_PROXY`**：优先使用 HTTPS 克隆，或在 `~/.ssh/config` 为 `github.com` 配置 `ssh.github.com:443` + `ProxyCommand nc -X connect -x eproxy-overseas.tenant-a.svc.cluster.local:7890 %h %p`。
4. **容器内 `docker build` 联网**：构建时显式传递 `--build-arg HTTP_PROXY="$HTTP_PROXY" --build-arg HTTPS_PROXY="$HTTPS_PROXY" --build-arg NO_PROXY="$NO_PROXY"`。
5. **按需使用 SOCKS5**：平台不全局注入 `ALL_PROXY=socks5://`（防 Python `httpx` 无 `socksio` 崩溃）；单条命令按需指定 `ALL_PROXY=socks5h://eproxy-overseas.tenant-a.svc.cluster.local:7891`（带 `h` 由代理侧解析 DNS）。
6. **查看代理异常原因**：执行 `kubectl -n <ns> describe eproxy <name>` 查看 `Conditions` 与 `Events`；若创建 Pod 时收到 `Warning: egress-proxy: ...`，请按提示检查目标 `EgressProxy` 名称、副本数或标签拼写。
