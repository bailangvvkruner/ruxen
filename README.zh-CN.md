# ruxen

**一个用 Rust 从零编写的、兼容 nginx 配置的 HTTP 服务器与反向代理。**

[English](README.md) · 中文

ruxen 直接读取 nginx 的配置，按 nginx 的方式提供服务：TLS 终止、带缓存的反向代理、静态文件，支持 HTTP/1.1、HTTP/2 与 HTTP/3。它用惯用的 Rust 重新实现 nginx 的架构与配置语义，而不是逐行翻译 C 代码。

它只支持 Linux，采用 thread-per-core 模型，运行在 [monoio](https://github.com/bytedance/monoio) 与 `io_uring` 之上；`io_uring` 不可用时退回 epoll。

ruxen 覆盖 nginx 的一个子集，而不是全部（见[已实现功能](#已实现功能)与[限制](#限制)）；`ruxen --compat` 会告诉你自己的配置是否落在这个子集里。项目尚未到 1.0，支持的接口范围会随版本继续扩大。

> 本文档是 [`README.md`](README.md) 的中文对照版，以英文原版为准。两者的差异属于翻译滞后，请以英文版为准并在 issue 中指出。

## 为什么会有 ruxen

nginx 服务了互联网的很大一部分，而边缘服务器整天都在解析不可信输入——这正是内存安全缺陷危害最大的地方。市面上已有的 Rust 服务器要么要求你重写配置，要么只是给你搭反向代理用的库。ruxen 保留你的 nginx 配置，用 Rust 的所有权模型与类型系统复现 nginx 的行为，而不是复刻它的 C 实现。

三条主线：

- **nginx 兼容性**——支持 nginx 配置与行为中真正有用的子集；
- **外部验证**——跑上游 [`nginx-tests`](https://github.com/nginx/nginx-tests) 测试集，而不只是项目自己的测试；
- **性能作为约束**——在整个开发过程中，都在可复现的工作负载上对比 ruxen 与 nginx。

架构说明与各项设计决策的理由见 [`DESIGN.md`](DESIGN.md)。

## 当前状态

版本 0.2.3。简而言之：

- 仅 Linux，x86_64 与 aarch64
- HTTP/1.1；客户端侧 HTTP/2（`http2 on`；TLS 下走 ALPN，明文走 prior knowledge）；以及 QUIC 上的 HTTP/3（`listen … quic`、`http3 on`）
- 基于 monoio 的 `io_uring` thread-per-core worker；`io_uring` 不可用时用 epoll
- 手写的 HTTP/1.1 解析器
- nginx 风格配置，可用 `--compat` 对照自己的配置
- 静态文件、带 upstream 的反向代理、WebSocket 隧道与代理缓存
- 通过 rustls 做 TLS 1.2/1.3 终止；TCP 与 QUIC 上支持 TLS 1.3 0-RTT（`ssl_early_data on`），并可选用内核 TLS（`ssl_conf_command Options KTLS`）
- 配置重载不断连（`SIGHUP`、`-s reload`）
- 没有动态模块

上游 `nginx-tests` 测试集被当作兼容性测试使用。**ruxen 目前选入的 223 个测试文件中，212 个端到端通过**（v0.2.3；v0.2.2 为 197 个中的 182 个）。

逐文件状态见 [`NGINX_TEST_PROGRESS.md`](NGINX_TEST_PROGRESS.md)，ruxen 的方向见 [`ROADMAP.md`](ROADMAP.md)：先做一个能直接吃你 nginx 配置、内存安全的边缘服务器（TLS 终止、反向代理、静态文件）。

## 快速开始

### 环境要求

- Linux，x86_64 或 aarch64。ruxen 跑在 `io_uring` 上，在 6.x–7.0 内核上开发与测试。`io_uring` 不可用时（被 seccomp 策略拒绝、`kernel.io_uring_disabled` sysctl 关闭、或内核过旧），它改用 epoll，速度更慢，并会在 error log 里以 `notice` 级别说明一次。`RUXEN_DRIVER=epoll` 强制走 epoll；`RUXEN_DRIVER=io_uring` 在没有 `io_uring` 时拒绝启动。
- 从源码构建（含 `cargo install`）：Rust 1.88 或更新，外加 `cmake` 与 C 编译器，供 rustls 使用的 `aws-lc-rs` 加密后端编译。aws-lc 拒绝 GCC 9（`Your compiler (cc) is not supported due to a memcmp related bug`）；在 Ubuntu 20.04 上安装 `gcc-10 g++-10` 并用 `CC=gcc-10 CXX=g++-10` 构建。
- `curl`，用来试服务器。

### 安装

**预编译二进制**，来自 [GitHub Releases](https://github.com/gvozdetsky/ruxen/releases)：

| tarball | 运行环境 |
| --- | --- |
| `ruxen-x86_64-linux-gnu.tar.gz` | x86_64，glibc 2.35 或更新（Ubuntu 22.04、Debian 12 及之后） |
| `ruxen-aarch64-linux-gnu.tar.gz` | ARM64，glibc 2.35 或更新（Graviton、Ampere、跑 64 位系统的树莓派 5） |
| `ruxen-x86_64-linux-musl.tar.gz` | 任意 x86_64 Linux，静态链接（Alpine、较旧的 glibc）。性能说明见发行说明。 |

```bash
curl -LO https://github.com/gvozdetsky/ruxen/releases/latest/download/ruxen-x86_64-linux-gnu.tar.gz
tar xzf ruxen-x86_64-linux-gnu.tar.gz
cd ruxen-v*-x86_64-linux-gnu
./ruxen -V
```

tarball 里还有本 README、`examples/`，以及[作为服务运行](#作为服务运行)一节提到的 systemd unit、logrotate 配置与 seccomp 策略（放在 `contrib/` 下）。

glibc 低于 2.35 时，gnu 构建会报 ``version `GLIBC_2.34' not found``：请用 musl 构建，或从源码构建。每个发行版还提供带版本号的 tarball（`ruxen-v<version>-<target>.tar.gz`）、每个目标一份 CycloneDX SBOM（`ruxen-v<version>-<target>.cdx.json`）以及 `SHA256SUMS`。tarball 附带构建来源与 SBOM 证明，由发布工作流的身份签名：`gh attestation verify ruxen-x86_64-linux-gnu.tar.gz -R gvozdetsky/ruxen`。二进制内嵌了自身的 crate 清单（`cargo audit bin ruxen`、Trivy 与 Syft 可读取）。

**容器镜像**（amd64 与 arm64，因此在 Apple Silicon 上的 Docker Desktop 也能跑），0.1.2 之后的每个发行版都发布：

```bash
docker run --rm -p 8080:8080 ghcr.io/gvozdetsky/ruxen
curl http://127.0.0.1:8080/      # hello from ruxen
# 使用自己的配置（监听 1024 以上的端口）：
docker run --rm -p 8080:8080 -v "$PWD/my.conf:/etc/ruxen/ruxen.conf:ro" ghcr.io/gvozdetsky/ruxen
```

在 Docker 默认 seccomp 策略下 ruxen 走 epoll；要启用 `io_uring`，见[作为服务运行](#作为服务运行)中的 Docker 小节。

**从 crates.io：**

```bash
cargo install ruxen --locked
```

**从源码：**

```bash
git clone https://github.com/gvozdetsky/ruxen.git
cd ruxen
cargo build --release
# 二进制在 target/release/ruxen
```

以 root 启动时，ruxen 先绑定端口、打开证书与日志，然后在接受任何连接之前切换到配置里的 `user`（nginx 默认是 `nobody`），与 nginx 的 worker 一致。ruxen 的 worker 是同一进程内的线程，因此整个服务进程会一起切换。之后 nginx 的 master 仍以 root 做的那点事情，由一个很小的辅助进程代劳：它保持 root，在 `SIGUSR1` 时重建被 logrotate 移走的日志文件并交给该用户，并在 ruxen 退出时删除 pid 文件。它只接受来自服务端的固定单字节命令，并随服务一起退出。以非特权用户启动时（如下面的服务与容器方案），ruxen 会像 nginx 那样给出警告并忽略 `user`。

### 运行

[`examples/minimal.conf`](examples/minimal.conf) 是最小可用的配置：

```nginx
worker_processes 1;

events {
    worker_connections 1024;
}

http {
    server {
        listen 8080;
        server_name _;

        location / {
            return 200 "hello from ruxen\n";
        }
    }
}
```

先检查配置，然后前台启动：

```bash
ruxen -t -c examples/minimal.conf
ruxen -c examples/minimal.conf
```

与 nginx 一样，合法配置会打印 `… syntax is ok` 与 `… test is successful`（输出到 stderr；`-q` 可静默），并以状态码 0 退出。

不带 `-c` 时，ruxen 读取 `/etc/ruxen/ruxen.conf`，即 systemd unit 与容器镜像使用的路径。`ruxen -h` 列出所有选项，它们是 nginx 的选项加上 `--compat`。

然后在另一个终端：

```bash
curl -i http://127.0.0.1:8080/
```

应该得到 `200` 响应，内容为：

```text
hello from ruxen
```

[`examples/static.conf`](examples/static.conf) 从目录提供文件，[`examples/proxy.conf`](examples/proxy.conf) 用带 keep-alive 的上游连接反代到两个后端。

至此你已经在用 ruxen 服务一份 nginx 风格的配置。

### 检查你的 nginx 配置

`--compat` 会读取整份配置，逐条列出 ruxen 与 nginx 的差异（带文件名与行号），而不是像 `-t` 那样遇到第一个问题就停：

```bash
ruxen --compat -c /etc/nginx/nginx.conf
```

```text
ruxen 0.2.3: checking /etc/nginx/nginx.conf
/etc/nginx/sites-enabled/app:14: unsupported: fastcgi_pass unix:/run/php/php-fpm.sock — unknown directive in a location block (FastCGI isn't in ruxen: README, Limitations)
/etc/nginx/nginx.conf:52: differs: http3_hq on — HTTP/0.9 over QUIC (hq-interop) is not served; HTTP/3 (h3) is
-: differs: "ssl_protocols": TLSv1, TLSv1.1 not supported and ignored, rustls speaks TLSv1.2 and TLSv1.3 only
ignored: 2 tuning directives with no effect in ruxen: tcp_nopush, types_hash_max_size
what to do: https://github.com/gvozdetsky/ruxen/blob/v0.2.3/docs/migrating.md#fastcgi-uwsgi-scgi-memcached
what to do: https://github.com/gvozdetsky/ruxen/blob/v0.2.3/docs/migrating.md#http3-and-quic
what to do: https://github.com/gvozdetsky/ruxen/blob/v0.2.3/docs/migrating.md#ssl_protocols
ruxen does not start with this configuration: 1 unsupported, 2 behaving differently
```

- **unsupported：** ruxen 拒绝以此配置启动。包括未知指令，以及 ruxen 目前无法强制执行的访问限制。
- **differs：** ruxen 能启动，但行为与 nginx 不同。该指令被接受，但在其取值有意义的地方被忽略。被设为 nginx 默认值的指令（例如 `ssi off`）不会列出。
- **ignored：** 无可见效果的调优参数。
- **what to do：** 迁移指南 [`docs/migrating.md`](docs/migrating.md) 中对应每一类发现的章节：ruxen 实际怎么做、什么时候会有影响、该怎么办、以及跟踪该问题的 issue。指南也覆盖在 nginx 的位置上跑 ruxen 的事项（systemd、`user`、重载、日志轮转、容器）。

若没有 unsupported 项，配置会按 `-t` 的方式加载（证书、根目录、日志文件）。ruxen 能用该配置启动时退出码为 0。`#N` 指向跟踪该缺口的 GitHub issue。`-t` 的错误也会带上 nginx 的 ` in file:line`。

### 在真实流量上试跑（挂在 nginx 后面）

你的 nginx 可以继续应答所有请求，同时让 ruxen 在旁路各答一份副本：nginx 的 `mirror` 把每个 `GET` 与 `HEAD` 发给 ruxen，ruxen 的响应被丢弃，`scripts/shadow-report.py` 比较两份 access log 并列出 ruxen 回答不同的地方。[`docs/shadow.md`](docs/shadow.md) 有搭建方法与其代价（重复的 `GET` 会两次到达你的应用；卡住的 ruxen 会让 keep-alive 连接上的下一个请求最多延迟一个 mirror 超时）。

### 作为服务运行

ruxen 保持在前台（`daemon` 被忽略）。`SIGQUIT` 优雅停止，`SIGTERM` 立即停止，`SIGUSR1` 重新打开日志文件，`SIGHUP`（或 `ruxen -s reload`）重载配置：新 worker 在同一批监听 socket 上带着新配置启动，旧 worker 处理完手上的请求后退出。加载失败的配置不会影响正在运行的配置。

**systemd：** [`contrib/systemd/ruxen.service`](contrib/systemd/ruxen.service) 以动态非特权用户运行 `/usr/local/bin/ruxen -c /etc/ruxen/ruxen.conf`（该用户可绑定 1024 以下端口），启动前先检查配置，用 `SIGQUIT` 停止，并把 `systemctl reload` 映射为配置重载。[`contrib/logrotate/ruxen`](contrib/logrotate/ruxen) 轮转 `/var/log/ruxen/*.log`，并用 `SIGUSR1` 让 ruxen 重新打开它们。

**Docker：** 默认 seccomp 策略拒绝 `io_uring`，所以在那里 ruxen 走 epoll。要用 `io_uring`，请用 [`contrib/docker/seccomp-io_uring.json`](contrib/docker/seccomp-io_uring.json)：Docker 默认策略（[moby/profiles](https://github.com/moby/profiles) `6fe7deb`）加上 `io_uring_setup`、`io_uring_enter` 与 `io_uring_register`，以及只带 `CLONE_FILES` 的 `unshare`（每个 worker 自己的 fd 表；不涉及 namespace）；用它而不是 `seccomp=unconfined`（后者会关掉过滤）。[`contrib/docker/Dockerfile`](contrib/docker/Dockerfile) 构建一个以非特权用户在 8080 端口运行 ruxen 的镜像：

```bash
docker build -f contrib/docker/Dockerfile -t ruxen .
docker run --rm -p 8080:8080 ruxen       # epoll
curl http://127.0.0.1:8080/              # hello from ruxen
docker run --rm -p 8080:8080 \
    --security-opt seccomp=contrib/docker/seccomp-io_uring.json \
    -v "$PWD/my.conf:/etc/ruxen/ruxen.conf:ro" ruxen    # io_uring，使用自己的配置
```

**Kubernetes：** `RuntimeDefault` seccomp 策略同样拒绝 `io_uring`，因此在那里 ruxen 走 epoll。要用 `io_uring`，请把 `seccomp-io_uring.json` 安装到节点上（放在 kubelet 的 `seccomp/` 目录下），并用 `securityContext.seccompProfile: {type: Localhost, localhostProfile: seccomp-io_uring.json}` 引用它。

## 已实现功能

### HTTP 与路由

- 手写的 HTTP/1.1 解析器
- 客户端侧 HTTP/2：`http2 on`、`listen … http2`、ALPN `h2`、明文 prior-knowledge HTTP/2、`http2_max_concurrent_streams`、`http2_body_preread_size`、`http2_chunk_size`
- 客户端侧 QUIC 上的 HTTP/3：`listen … quic`、`http3 on|off`、ALPN `h3`、`$http3`、`http3_max_concurrent_streams`、`http3_stream_buffer_size`、`quic_retry`、`quic_gso`（`UDP_SEGMENT`）、`quic_bpf`（非特权的 `SO_ATTACH_REUSEPORT_CBPF` CID steering，支持连接迁移）、`quic_host_key`、`quic_active_connection_id_limit`
- 持久连接与 nginx 风格的 keep-alive 行为
- 多个 `listen` 地址上的虚拟主机
- `server_name` 的精确、通配符与正则匹配
- nginx 风格的 `location` 匹配：
  - 精确（`=`）
  - 最长前缀
  - `^~`
  - 正则（`~`、`~*`）
  - 命名 location
- `internal` location
- `listen` 端口区间、`listen unix:` 与 `listen … proxy_protocol`（PROXY protocol v1 与 v2，`$proxy_protocol_*`）
- `worker_connections`、`client_header_timeout`、`client_body_timeout`、`send_timeout`
- 任意 `client_max_body_size` 的请求体，溢出到私有临时文件（`client_body_temp_path`），并支持提前 413
- `limit_rate`、`limit_rate_after` 与 `$limit_rate`
- `limit_req` 与 `limit_conn`，其 zone 在 worker 间共享并在重载后保留
- `stub_status` 与 `$connections_*` 变量
- `ruxen_metrics`（ruxen 自有）：同样的计数器，按 server、upstream peer、limit zone 与 cache zone 以 Prometheus 文本格式输出（[`docs/metrics.md`](docs/metrics.md)）
- gzip 压缩（`gzip`、`gzip_types`、`gzip_min_length`、`gzip_comp_level`、`gzip_vary`、`gzip_http_version`、`gzip_proxied`、`gzip_disable`），覆盖静态文件、`return`、错误页与反代响应，判定方式与 nginx 一致：相同的状态码、类型、`Accept-Encoding` q 值、弱 `ETag`、不带 `Accept-Ranges`。被 gzip 压缩的文件即使遇到 `Range` 请求也整体发送，与 nginx 相同。`gzip_static on|always` 直接发送预压缩的 `file.gz`。尚未支持：`gunzip`、`$gzip_ratio`，以及 `limit_rate` 下的 gzip（这类响应不做限速）。

### 静态文件

- `root` 与 `alias`，支持变量与正则捕获
- `index`
- `try_files`
- ETag 与 `Last-Modified`
- 条件请求
- 字节范围请求，多个范围以 `multipart/byteranges` 响应（`max_ranges`；`0` 关闭）
- 大文件流式发送
- 零拷贝 `sendfile on|off`（明文 TCP，以及带 `ssl_conf_command Options KTLS` 的 TLS）
- `aio threads[=pool]` 与 `thread_pool`：文件读取与 `sendfile` 交给每 worker 的线程池，慢磁盘不会拖住 worker
- URI 解码与规范化
- 结尾斜杠重定向
- `autoindex`

### 反向代理与上游

ruxen 支持 nginx 代理功能的逐步扩大的子集，包括：

- `proxy_pass`，支持变量（字面地址、`upstream` 名、`unix:` 路径，以及通过 `resolver` / `resolver_timeout` 的域名），到 TCP 与 `unix:` 上游
- HTTPS 上游（`proxy_pass https://`）：`proxy_ssl_server_name`、`proxy_ssl_name`、`proxy_ssl_session_reuse`、`proxy_ssl_protocols`，默认值同 nginx（不发 SNI、复用会话、不校验证书）；用 `proxy_ssl_verify`、`proxy_ssl_trusted_certificate`、`proxy_ssl_verify_depth` 与 `proxy_ssl_crl` 校验证书，规则同 OpenSSL（AWS-LC 的 X.509 代码：commonName 回退、深度、CRL）并给出 nginx 的 error log 行；用 `proxy_ssl_certificate` / `proxy_ssl_certificate_key` 向发上游出示客户端证书（`""` 取消继承来的证书，加密私钥用 `proxy_ssl_password_file`；含变量的路径按请求渲染，空证书表示不带）
- 具名 `upstream` 块
- 路径重写
- 加权轮询、`least_conn`、`hash`（含 `consistent`）与 `ip_hash`
- 会话保持：`sticky cookie|route|learn`、`server … route=` 与 `drain`
- backup 与 down peer
- `max_fails` / `fail_timeout`、`max_conns`，以及 worker 间共享 peer 状态的 `zone`
- `server … resolve`：通过 upstream 的 `resolver` 跟随 DNS 的 peer
- 每 worker 的上游 keep-alive 连接池
- `proxy_bind`（含 `transparent`）
- WebSocket 及其他 `Upgrade` 连接，在上游返回 101 之后转为隧道
- 响应边到达边转发（同样写入缓存，gzip 开启时顺带压缩）；在 `proxy_buffering`（默认开）下，慢客户端没读完的部分先放 `proxy_buffers`，再落到临时文件（`proxy_temp_path`、`proxy_max_temp_file_size`），body 全部落位后即释放上游
- `proxy_http_version`（`2`：到上游的 HTTP/2，h2c 或 ALPN `h2`）、`proxy_method`、`proxy_pass_trailers`、`early_hints`（转发 103 Early Hints）
- `proxy_set_header`
- 请求体转发与 `proxy_set_body`；`proxy_request_buffering off` 边收边转发给上游
- `proxy_next_upstream`（含 `_tries` / `_timeout`）
- `proxy_intercept_errors`
- 客户端中止：等待上游期间客户端关闭会结束这次交换（access log 里记 499），除非 `proxy_ignore_client_abort on`
- 反代响应上的字节范围，按 nginx 允许的范围：`proxy_force_ranges`、可缓存与已缓存的响应（从缓存出 multipart）、`max_ranges`
- `proxy_redirect`，含隐式默认值
- `proxy_hide_header` / `proxy_pass_header`
- `X-Accel-Redirect`、`X-Accel-Limit-Rate` 与 `proxy_ignore_headers`
- 每次尝试的 `$upstream_*` 变量、`$proxy_host`、`$proxy_port`
- `proxy_cache_path` zone 上的 `proxy_cache`：`proxy_cache_key`、`proxy_cache_valid`、`proxy_cache_methods`、`proxy_cache_min_uses`、`proxy_cache_bypass`、`proxy_no_cache`、`proxy_cache_convert_head`、`proxy_cache_revalidate`、`proxy_cache_use_stale`、`proxy_cache_background_update`、`proxy_cache_lock`（`_timeout`、`_age`）、`Vary` 以及 `$upstream_cache_status`

### TLS

TLS 终止使用 [rustls](https://github.com/rustls/rustls)。

目前支持：

- TLS 1.2 与 TLS 1.3
- `ssl_certificate`
- `ssl_certificate_key`，加密的用 `ssl_password_file`（按 nginx 的方式逐行尝试）
- RSA 与 ECDSA 证书
- 每个 server 多张证书
- SNI，以及 `ssl_reject_handshake`
- 客户端证书：`ssl_verify_client on|optional|optional_no_ca`、`ssl_client_certificate`、`ssl_trusted_certificate`、`ssl_verify_depth`、`ssl_crl`，按 server 配置，按 OpenSSL 规则校验（AWS-LC 的 X.509 代码）；被拒绝的请求得到 nginx 的 400 页面（495 / 496，可被 `error_page` 接管），Host 指向另一个启用校验的 server 时返回 421；`$ssl_client_verify` 与证书字段（`$ssl_client_cert`、`_raw_cert`、`_escaped_cert`、`_s_dn`、`_i_dn` 及其 `_legacy` 形式、`_serial`、`_fingerprint`、`_v_start`、`_v_end`、`_v_remain`），打印方式与 OpenSSL 相同
- OCSP stapling：`ssl_stapling`、`ssl_stapling_file`、`ssl_stapling_responder`、`ssl_stapling_verify`；响应在后台从 responder 获取（`http://`，启动时解析）、校验，并按 nginx 的方式刷新，所有 worker 只取一次
- 客户端证书的 OCSP 检查：`ssl_ocsp on|leaf`、`ssl_ocsp_responder`、`ssl_ocsp_cache`；状态在第一个请求之前读取，不是 `good` 或读不到状态的证书以 495 拒绝（`$ssl_client_verify` 说明原因）
- `ssl_session_cache`（内存中，worker 间共享，重载后保留）、`ssl_session_tickets`、`ssl_session_ticket_key`（nginx 的 ticket 布局）、`ssl_session_timeout`
- TCP 与 QUIC 上的 TLS 1.3 0-RTT 早期数据（`ssl_early_data on|off`、`$ssl_early_data`），带单次使用的 session ticket 防重放，跨 worker 共享并在重载后保留
- nginx 风格的 `$ssl_*` 变量

ALPN 在 server 启用了 `http2 on`（或 `listen … http2`）时提供 `h2`，否则提供 HTTP/1.1。

### 配置与请求处理

ruxen 实现了逐步扩大的 nginx 兼容配置面。[`docs/directives.md`](docs/directives.md) 列出 nginx core、events 与 http 模块的每条指令及 ruxen 的处理方式；主要的那些：

- `include`，支持通配（`include conf.d/*.conf;`：匹配项排序，无匹配也可以，与 nginx 的 glob 一致）
- `return`，含 `return URL;`（302）
- `add_header` 与 `add_trailer`，在 http、server 与 location 级别，支持 `add_header_inherit` / `add_trailer_inherit`（`merge` 让本级的头叠加在继承的头之上）
- `types {}`（`include mime.types`）与 `default_type`，按 nginx 的方式设置 Content-Type：没有 `types` 时只有 .html、.gif 与 .jpg 有类型
- `charset` 与 `charset_types`（charset 加到 Content-Type，不做转换）
- `expires`
- `error_page` 与 `recursive_error_pages`
- `post_action`
- `set`
- `if`
- `rewrite`
- `map`（含 `hostnames`）
- `split_clients`
- `auth_basic`
- `auth_basic_user_file`
- `auth_request`、`auth_request_set`（用子请求做鉴权，例如 oauth2-proxy 或 Authelia）
- `allow` / `deny`、`satisfy` 与 `limit_except`
- realip：`set_real_ip_from`、`real_ip_header`（含 `proxy_protocol`）、`real_ip_recursive`
- `user`：以 root 启动时，ruxen 在绑定后切换到它（见[安装](#安装)）
- `log_format`
- `access_log` 与 `error_log`，含 `syslog:` 目标；含变量的 access_log 路径可用 `open_log_file_cache`

许多常见的 nginx 变量也可用，包括请求、响应、上游、TLS、cookie、头与 rewrite 变量。

### nginx 命令行兼容

目前实现的 nginx 风格命令行面：

```text
-c
-p
-e
-g
-t
-T
-q
-V
-s stop | quit | reopen | reload
```

外加一个 nginx 没有的选项：`--compat`，即[检查你的 nginx 配置](#检查你的-nginx-配置)里描述的配置检查。

`-V` 以 `ruxen version: ruxen/<version>` 开头，其后是 nginx 格式的 `configure arguments` 列表，只列出 ruxen 真正实现的模块：nginx-tests 的测试框架靠它决定跑哪些测试。`-v` 只打印第一行，同 nginx 的 `-v`。

响应会表明自己的身份：`Server: ruxen/<version>`（`server_tokens off` 时就是 `ruxen`），内建错误页脚注也是同一个名字。`scripts/run_nginx_tests.sh` 会设置 `RUXEN_NGINX_IDENTITY=1`，让它改说 `nginx/1.30.6`，因为上游测试断言的是 nginx 的头；它还会把 `nginx version: nginx/1.30.6` 放到 `-V` 的第一行，测试框架同样需要这个。

ruxen 也支持 pid 文件、经 `SIGQUIT` 的优雅停止（等在途请求完成）、经 `SIGTERM` 或 `SIGINT` 的快速停止（不等待；两种情况下 pid 文件都会删除）、经 `SIGUSR1` 重新打开日志，以及经 `SIGHUP` 的配置重载。`-s stop|quit|reopen|reload` 按 nginx 的方式，向配置里 `pid` 文件中的 PID 发送 `SIGTERM`/`SIGQUIT`/`SIGUSR1`/`SIGHUP`。重载会在同一批监听 socket 上以新配置（含证书）启动新 worker，交接期间连接不会被拒绝或重置；旧 worker 处理完手上的请求后退出，若设置了 `worker_shutdown_timeout` 则受其约束；加载失败的配置会记日志，正在运行的配置保持不动。切换到 `user` 之后，重载会以该用户读配置（含证书与私钥），因此 ruxen 会在启动时对每个以 root 读过、该用户却读不了的文件给出警告（见 [`docs/migrating.md`](docs/migrating.md#user-and-ports-below-1024)：续期后属主为 `0600 root` 的 certbot 私钥会让重载失败；systemd 下用 `LoadCredential=`）；新的 1024 以下端口用 `CAP_NET_BIND_SERVICE` 绑定，这是切换后进程唯一保留的 capability。

## 兼容性理念

ruxen **不是** nginx 的逐行 Rust 移植。

原则是：

> 先弄清 nginx 为什么这么做，再用在 Rust 里讲得通的方式实现那个行为。

例如，nginx 用内存池、基于指针的配置结构和函数指针数组，因为它们在 C 里是自然的解法。

在 Rust 已提供更安全或更简单替代方案的地方，ruxen 不复刻这些机制。

目标是行为与架构上该一致的地方一致——而不是源码相似。

更多细节见 [`DESIGN.md`](DESIGN.md)。

## 测试

运行 Rust 单元与集成测试：

```bash
cargo test --release
```

HTTPS 集成测试使用系统 `curl`，并在运行时生成临时证书。

### 模糊测试

`fuzz/` 存放 [cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz) 目标，针对读取不可信字节的解析器：

- `request`：HTTP 请求解析器，且输入分两段到达时也必须给出一致结果；
- `chunked`：分块请求体解码器；
- `host`：`Host` 校验；
- `uri`：路径规范化；
- `proxy_protocol`：PROXY protocol v1/v2；
- `upstream_head` 与 `upstream_chunked`：上游响应头与被转发的分块 body，就像损坏或恶意的上游会发的那样；
- `dns_response`：域名服务器对 resolver 的响应；
- `config`：配置解析器；
- `h2_frames` 与 `h2_request`：HTTP/2 客户端字节、ruxen 从中统计的头块大小，以及 `h2` crate 接受的每个请求作为 HTTP/1.1 解析器随后接收的头部；
- `range`、`gzip_negotiation`、`http_date`、`basic_auth`、`realip`、`rewrite`：`Range`、`Accept-Encoding` 与 `User-Agent`、日期、`Authorization: Basic`、`X-Forwarded-For`，以及 rewrite 渲染，多数对照 nginx 代码的模型。

它们需要 nightly 工具链：

```bash
cargo install cargo-fuzz
cargo +nightly fuzz run request fuzz/corpus/request fuzz/seeds/request
```

CI 在每个 pull request 上跑每个目标 30 秒。长跑发生在私有机器上，这样崩溃可以先走 `SECURITY.md` 再公开：`scripts/fuzz_long.sh OUT` 用 `OUT` 里积累的语料跑每个目标，并把每个目标的墙钟时间与执行次数记到 `OUT/fuzz-hours.tsv`；`scripts/fuzz_long.sh --report OUT/fuzz-hours.tsv <since>` 汇总它们用于发行说明。若崩溃可能是漏洞，请按 `SECURITY.md` 描述的方式报告，不要开公开 issue。

### nginx-tests

ruxen 也能跑上游的 nginx Perl 测试集。

在仓库根目录：

```bash
scripts/run_nginx_tests.sh
```

只跑选定的组：

```bash
scripts/run_nginx_tests.sh --no-build 'http_*.t' 'proxy_*.t'
```

默认脚本期望在以下位置有 `nginx-tests` 检出：

```text
../nginx-tests
```

可以用下面的方式指定其他位置：

```bash
scripts/run_nginx_tests.sh --tests-dir /path/to/nginx-tests
```

通过、失败与跳过的测试记录在 [`NGINX_TEST_PROGRESS.md`](NGINX_TEST_PROGRESS.md)。

## 性能

性能被视为设计的一部分，而不是最后的优化环节。

基准套件对 nginx 与 ruxen 运行等价场景，并为每个工作负载保存 nginx 基线与 ruxen 历史。

基准方法与各场景见 [`bench/README.md`](bench/README.md)。

性能契约是：在相同硬件上、每个 bench 场景都至少达到 **nginx 当前稳定版（1.30）吞吐的 95%**，且零错误；少数仍低于该线的场景有对应 issue。热路径改动在合并前以 ABBA 对测对比上一个构建，发行版不得让 headline 场景退化。

各项设计决策的性能考量见 [`DESIGN.md`](DESIGN.md)。

## 限制

尚未实现（`--compat` 会指出配置中用到的那些）：

- gRPC 上游（`grpc_pass`）
- FastCGI、uwsgi、SCGI 与 memcached 上游，stream 与 mail 模块，SSI，`sub_filter`，`geo`，`mirror`，charset 转换（`source_charset`、`charset_map`），以及第三方模块
- 持久化的 TLS 会话缓存（会话能跨重载，不能跨重启）
- nginx 的二进制升级（`SIGUSR2`）

ruxen 目前无法强制的访问限制——例如变量不是 `$document_root` 的 `disable_symlinks … from=`——会在加载配置时被拒绝，而不是被忽略。`ssl_ciphers` 按 OpenSSL 的方式在 rustls 拥有的 TLS 1.2 套件上求值（全是 ECDHE 配 AES-GCM 或 ChaCha20-Poly1305；列表里提到的弱套件在这里并不存在），`ssl_prefer_server_ciphers` 决定以谁的顺序为准。接受但会警告：`ssl_ecdh_curve`（使用 rustls 的现代群）。

迁移站点之前，先跑 `ruxen --compat -c /etc/nginx/nginx.conf`：它列出 ruxen 拒绝的、以及明知与 nginx 不同的地方，[`docs/migrating.md`](docs/migrating.md) 说明每一项该怎么办。其他任何与 nginx 不一致的行为都是 bug，请报告。

## 参与贡献

兼容性报告是最有用的贡献：每一份 ruxen 拒绝或与 nginx 行为不同的配置，都指明了下一步该做什么。

合适的参与方式包括：

- 找出 nginx 与 ruxen 行为不同的配置；
- 把兼容性问题缩减成一个小的可复现例子；
- 在不同的硬件上跑基准套件；
- 调查失败的 upstream `nginx-tests` 用例；
- 改进文档；
- 实现缺失的 nginx 行为。

如果你发现了有意思的问题，就开一个 issue——即使你不打算自己实现它。

环境搭建（测试、nginx-tests、基准）与改动评审流程见 [`CONTRIBUTING.md`](CONTRIBUTING.md)。

## 许可证

以 [Apache License, Version 2.0](LICENSE) 授权。[`NOTICE`](NOTICE) 列出了来自 nginx 的素材（`mime.types` 等）及其 2-clause BSD 许可；发行 tarball 与镜像都包含这两个文件。
