# 租户自建代理（BYOP）接入指南

在不同 GPU 集群中，默认网络行为如下：
- **H/B 无公网集群**：默认自动接入**平台公共出口代理**（仅访问常规互联网）。
- **RTX 直连集群**：默认**不注入代理、直连常规互联网**。

如果您需要自定义出口（例如访问海外包源、登录海外 AI 订阅账号或经企业出口访问），只需在自有 Namespace 中创建一个 **`EgressProxy`** 资源，填写您自行准备的镜像、启动命令和配置卷即可，CPU 节点调度、非 root 加固、防环路与防 SSRF 网络隔离均由平台自动完成。

> **合规边界**：平台不内置、不提供、不托管任何代理客户端镜像、订阅或分流规则；租户自行准备的镜像、配置与上游节点由租户自行负责。

---

## 1. 两步快速部署（推荐：`spec.workload` 托管模式）

### 第 1 步：准备您的代理配置 Secret

将您所选代理软件（Clash/mihomo、sing-box、xray、Squid 等任意实现）的配置文件放入同 Namespace 的 `Secret`（请确保监听 **非特权端口 `>= 1024`** 的 HTTP/HTTPS 正向代理，并关闭或仅在 `127.0.0.1` 监听管理接口）：

```bash
kubectl -n tenant-a create secret generic my-proxy-config \
  --from-file=config.yaml=./config.yaml
```

### 第 2 步：创建 `EgressProxy` 资源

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
        emptyDir: {}
```

检查就绪状态与自动生成的端点：

```bash
kubectl -n tenant-a get eproxy overseas
```

> **零重启热切换**：以后只需修改同一个 `EgressProxy` 的 `spec.workload.image` / `command` / `args`（或更新 Secret 并滚动重启代理 Deployment），底层 `Service` 地址不变，**正在运行的 GPU DevBox 与任务完全无需重启**。

---

## 2. 复用已有/外部代理（可选：`spec.external` 模式）

如果您已经通过自己的 Helm Chart 部署了代理，或希望指向外部企业代理，只需使用 `spec.external`（与 `spec.workload` 二选一）：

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
    httpProxy: "http://corp-proxy.tenant-a.svc.cluster.local:3128"
    # 如代理带用户名密码，请改用同 NS Secret（包含 HTTP_PROXY / HTTPS_PROXY 键）：
    # authSecretRef:
    #   name: corp-proxy-auth
```

> 若自建了未由 `EgressProxy` 托管的代理 Deployment，请务必给该代理 Pod 加上标签 `egress-proxy.scclabs.dev/inject: "false"`（防代理环路）并加上 `nodeSelector: { network.scclabs.dev/egress: "internet" }`。

---

## 3. 按 Namespace 或单个 Workload 灵活开关

全集群仅需记住 **2 个标签**：

| 用法 | 标签 | 效果 |
| --- | --- | --- |
| **关闭某 Pod / DevBox 注入** | `egress-proxy.scclabs.dev/inject: "false"` | 即使 NS 开启默认注入，该 Workload 也不注入代理 |
| **单独开启某 Pod / DevBox 注入** | `egress-proxy.scclabs.dev/inject: "true"` | **即使 NS 关闭默认注入**，该 Workload 也会启用本 NS 默认代理（或 H/B 公共代理） |
| **指定某 Pod / DevBox 使用特定代理** | `egress-proxy.scclabs.dev/proxy: "overseas"` | 隐式开启注入，并使用名为 `overseas` 的 `EgressProxy` |
| **强制某 Pod / DevBox 走平台公共代理** | `egress-proxy.scclabs.dev/proxy: "platform"` | 在 H/B 集群中让大流量训练任务走平台公共代理，避免压垮租户小规格代理 |

示例（在 RTX 集群且 NS 默认关闭注入时，仅对单台 DevBox 启用名为 `overseas` 的代理）：

```yaml
apiVersion: devbox.scclabs.dev/v1alpha1
kind: DevBox
metadata:
  name: coding-agent
  namespace: tenant-a
  labels:
    egress-proxy.scclabs.dev/proxy: overseas
spec:
  # ...
```

---

## 4. 常见排障速查

1. **验证注入是否生效**：SSH 登录 DevBox 后执行 `env | grep -i proxy` 与 `curl -I https://pypi.org`（已运行的 DevBox 变更注入开关后需关机再开机生效）。
2. **海外 AI CLI 登录（Claude Code / Codex / Gemini CLI）**：建议为 AI 域名绑定固定纯净出口防风控；平台强制 `NO_PROXY` 已含 `localhost,127.0.0.1,::1`，可直接配合 SSH 本地端口转发完成 OAuth 回调。
3. **`git clone git@github.com:...` 不走 `HTTP_PROXY`**：优先使用 HTTPS 克隆，或在 `~/.ssh/config` 为 `github.com` 配置 `ssh.github.com:443` + `ProxyCommand nc -X connect -x eproxy-overseas.tenant-a.svc.cluster.local:7890 %h %p`。
4. **容器内 `docker build` 联网**：构建时显式传递 `--build-arg HTTP_PROXY="$HTTP_PROXY" --build-arg HTTPS_PROXY="$HTTPS_PROXY" --build-arg NO_PROXY="$NO_PROXY"`。
5. **按需使用 SOCKS5**：平台不全局注入 `ALL_PROXY=socks5://`（防 Python `httpx` 无 `socksio` 崩溃）；单条命令按需指定 `ALL_PROXY=socks5h://eproxy-overseas.tenant-a.svc.cluster.local:7890`（注意带 `h` 由代理侧解析 DNS）。
