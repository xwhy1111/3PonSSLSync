<div align="center">
  <img src="web/public/logo.png" alt="3PonSSLSync" width="92" height="92" style="border-radius: 16px;" />
  <h1>3PonSSLSync</h1>
  <p><strong>去中心化 Mesh SSL 证书同步工具 · 纯 HTTP 通道抗量子双重加密</strong></p>
  <p>
    <a href="LICENSE"><img src="https://img.shields.io/badge/License-GPLv3-009881.svg" alt="License: GPL-3.0" /></a>
    <img src="https://img.shields.io/badge/Rust-2021-15221F.svg?logo=rust" alt="Rust" />
    <img src="https://img.shields.io/badge/Vue-3.5-009881.svg?logo=vuedotjs" alt="Vue 3" />
    <img src="https://img.shields.io/badge/PQC-ML--KEM--768%20%2B%20ML--DSA--65-007B69.svg" alt="Post-Quantum" />
    <img src="https://img.shields.io/badge/Target-Ubuntu%201Panel%20v2%20%7C%20Synology%20DSM%207-465853.svg" alt="Targets" />
  </p>
</div>

---

## 背景与定位

在家庭宽带 NAS（Synology DSM 7）或内网 Linux 服务器无法开放公网 `80 / 443` 端口、难以直接向 CA 签发/续期证书的场景下，通常由公网云主机统一完成域名的证书续签，再分发至内网各节点。

然而，当子机本地 SSL 证书已经过期时，依赖 HTTPS 握手的传统同步工具往往会因 TLS 证书失效而断链。**3PonSSLSync** 采用**纯 HTTP 传输 + 应用层抗量子混合加解密与双重签名**，在弱 SSL / 证书过期环境下依然能够端到端安全同步私钥与完整证书链，并自动完成服务热重载。

---

## 核心特性

- **单一二进制同构部署**：后端 100% Rust 编写（零 OpenSSL 依赖、内嵌 bundled SQLite 与编译后的 Vue 3 桌面控制台，静态 musl 产物约 `5.5 MB`）。所有服务器运行同一套程序，母机与子机仅由节点角色设定。
- **抗量子双重加密与双重签名（Pure Rust）**：
  - **混合密钥封装**：`ML-KEM-768`（NIST FIPS 203）+ `X25519` → `HKDF-SHA256` → `AES-256-GCM`（AAD 绑定版本、共享组 ID、收发节点 ID、时间戳与 Nonce）；
  - **双重数字签名**：`ML-DSA-65`（NIST FIPS 204）+ `Ed25519` 双重签名，接收端**双签同时验证通过**后才执行解密；
  - **防重放保护**：±120s 时间窗校验 + 内存 Nonce 去重缓存。
- **去中心化 Mesh 与共享组**：
  - 任意节点可创建共享组（自动生成独立抗量子组密钥对）与 VLESS 风格通用连接 `3ponsslsync://<group_id>@<host>:<port>?token=...#<name>`，其他节点粘贴即可完成抗量子握手入组；
  - **单组单证书 & 变动秒级推送**：每个共享组严格绑定 1 个证书；母机每 2 秒低开销监听 1Panel v2 数据库变动，证书续签后立即主动向共享组全员推送。
- **子机安全匹配与零误重启红线**：
  - **严禁自动新建证书**：子机仅同步本地 1Panel v2 或 DSM 7 中**已预先配置好对应域名**的证书槽位，未找到匹配证书时跳过并提示；
  - **双层无变动拦截**：在同步引擎与适配器底层双重比对证书 SHA-256 指纹与私钥原文，无变动时直接返回 `up_to_date`，**绝不写盘、绝不重载 Nginx / OpenResty / DSM**，避免服务中断；
  - **原子写入与失败回滚**：覆写前自动快照至 `data/backups/`，执行 `nginx -t` / 服务重载失败时自动回滚数据库与物理文件。
- **桌面级控制台与安全控制**：
  - 融合 Apple HIG、IBM Carbon、Alipay Design、WeUI 与芬兰绿（`#009881`）主题配色，L1→L2→L3 分层工作台；
  - 支持 **用户名 + Argon2id 密码 + 可选 TOTP（RFC 6238 二维码绑定）** 鉴权，并支持在「设置 → 网络与同步」配置 **监听域名（Host 白名单）** 屏蔽非法 IP/域名访问。

---

## 系统架构

```mermaid
flowchart LR
    subgraph Master["Ubuntu 母机 (1Panel v2)"]
        M1["1Panel v2 适配器\nagent.db / websites 实时监听"]
        M2["Mesh & 共享组引擎\n1 组 ↔ 1 证书 · 变动秒级推送"]
        M1 --> M2
    end

    subgraph Channel["纯 HTTP 通道 + PQEnvelope v1"]
        PQ["密钥封装: ML-KEM-768 + X25519 + HKDF-SHA256\n载荷加密: AES-256-GCM (AAD 绑定信封头)\n双签认证: ML-DSA-65 + Ed25519 + 防重放 Nonce"]
    end

    subgraph ClientUB["Ubuntu 子机 (1Panel v2)"]
        U1["本地私钥解封装 & 双签校验"]
        U2["匹配已有 website_ssls → 备份\n原子写库/文件 → OpenResty reload"]
        U1 --> U2
    end

    subgraph ClientDSM["Synology DSM 7 子机 (SPK / Root)"]
        D1["本地私钥解封装 & 双签校验"]
        D2["匹配已有 _archive/INFO 槽位 → 备份\n0400 原子替换 → synow3tool & nginx reload"]
        D1 --> D2
    end

    M2 <--> PQ
    PQ <--> U1
    PQ <--> D1
    U1 <-. "去中心化 Mesh Gossip 互发现" .-> D1
```

---

## 密码学协议一览

| 安全目标 | 算法组合 | 标准 / Rust Crate |
|---|---|---|
| 抗量子密钥封装 | `ML-KEM-768` + `X25519` | NIST FIPS 203 (`fips203`) + `x25519-dalek` |
| 会话密钥派生 | `HKDF-SHA256`（绑定双方公钥与信封上下文） | RFC 5869 (`hkdf`, `sha2`) |
| 认证加密 | `AES-256-GCM`（96-bit 随机 Nonce + 规范化 AAD） | NIST SP 800-38D (`aes-gcm`) |
| 抗量子双重签名 | `ML-DSA-65` + `Ed25519`（双签必须同时通过） | NIST FIPS 204 (`fips204`) + `ed25519-dalek` |
| 控制台口令存储 | `Argon2id` 随机盐哈希 | RFC 9106 (`argon2`) |
| 可选双因素认证 | `TOTP` 6 位 30 秒动态码 + 矢量 SVG 二维码 | RFC 6238 (`hmac`, `sha1`, `qrcode`) |

### 共享组连接格式

```text
3ponsslsync://<group_id>@<host>:<port>?token=<base64url_pq_payload>#<group_name>
```

---

## 目录结构

### 运行时单目录收口

部署后所有配置与数据均收口在一个目录内，备份或迁移只需打包该目录，日志交由 `systemd journald` 托管：

```text
/opt/3pon-sslsync/               # Synology DSM 7 为 /var/packages/3PonSSLSync/target/
├── 3pon-sslsync                 # 单一静态可执行文件（已内嵌前端）
├── config.toml                  # 唯一配置文件（监听端口、域名白名单、角色、适配器路径）
└── data/
    ├── store.db                 # SQLite 状态库（账号、抗量子密钥对、共享组、Peer、同步日志）
    └── backups/                 # 子机覆写证书前的自动快照（失败自动回滚）
```

### 源码仓库结构

```text
3PonSSLSync/
├── Cargo.toml                   # 单 Rust 工程配置
├── LICENSE                      # GPL-3.0 开源协议
├── src/
│   ├── main.rs                  # 入口与服务启动
│   ├── config.rs                # config.toml 与 CLI 参数（默认端口 8048）
│   ├── store.rs                 # SQLite 持久化层
│   ├── auth.rs                  # Argon2id 密码、RFC 6238 TOTP 与登录限流
│   ├── crypto.rs                # ML-KEM-768/X25519/AES-GCM + ML-DSA-65/Ed25519 + X.509
│   ├── adapter.rs               # 1Panel v2 / Synology DSM 7 / Mock 证书适配器
│   ├── mesh.rs                  # 共享组、3ponsslsync:// 协议、实时监听与 Mesh 同步引擎
│   └── server.rs                # Axum HTTP 服务、Host 域名白名单中间件与内嵌 SPA
├── tests/
│   └── mesh_e2e.rs              # 多节点抗量子 Mesh 同步、防误重载与域名拦截端到端测试
├── web/                         # Vue 3 + TypeScript + Vite 桌面端控制台
└── deploy/
    ├── ubuntu/                  # systemd 服务单元与一键安装脚本
    └── dsm7/                    # Synology DSM 7 SPK 打包脚本、图标与 Root 授权脚本
```

---

## 快速构建与测试

### 前置依赖
- Rust `>= 1.85`
- Node.js `>= 20`

### 本地编译与全量测试

```bash
# 1. 构建 Vue 3 前端（输出至 web/dist，编译后端时自动内嵌）
cd web && npm ci && npm run build && cd ..

# 2. 运行全部单元测试与多节点端到端集成测试
cargo test

# 3. 编译 Release 单二进制
cargo build --release
```

### 构建全静态 Linux `x86_64` 二进制（兼容 Ubuntu & Synology DSM 7）

推荐使用 Docker `rust:alpine` 构建零动态库依赖的静态 `musl` 二进制：

```bash
docker run --rm -v "$PWD":/work -w /work \
  -e RUSTFLAGS="-C target-feature=+crt-static" \
  rust:alpine sh -c "apk add --no-cache musl-dev gcc && cargo build --release --target x86_64-unknown-linux-musl"
```

---

## 生产部署指南

### 1. Ubuntu（1Panel v2 母机 / 子机）

```bash
sudo ./deploy/ubuntu/install.sh ./target/x86_64-unknown-linux-musl/release/3pon-sslsync
```

默认监听 `0.0.0.0:8048`，打开 `http://<server-ip>:8048` 初始化管理员账号并选择角色（母机 / 子机）。

### 2. Synology DSM 7（如 DS920+ `x86_64`）

```bash
# 生成符合 DSM 7 规范的 .spk 安装包（默认端口 8049，可在 config.toml 修改）
./deploy/dsm7/build-spk.sh \
  ./target/x86_64-unknown-linux-musl/release/3pon-sslsync \
  "x86_64" \
  "0.1.0-0001"
```

1. 在 DSM 套件中心选择「手动安装」上传 `dist/3PonSSLSync-*.spk`；
2. 由于 DSM 7 套件中心限制第三方 `.spk` 直接声明 `run-as: root`，安装完成后在 **控制面板 → 任务计划** 中以 **`root`** 用户执行一次内置授权脚本即可获得读写 `/usr/syno/etc/certificate/_archive/` 与重载服务的权限：
   ```sh
   /var/packages/3PonSSLSync/target/grant-root.sh
   ```
3. 访问 `http://<nas-ip>:8049` 初始化并粘贴母机的 `3ponsslsync://` 连接加入共享组。

---

## 配置与使用流程

1. **母机建组**：登录母机控制台 →「共享组」→「新建共享组」→ 在「关联证书」标签选择 1Panel v2 中的目标证书并点击「保存关联并推送」。
2. **复制连接**：在共享组顶栏点击「复制共享组连接」，获得通用 `3ponsslsync://...` 连接。
3. **子机入组**：确保子机（1Panel v2 或 DSM 7 控制面板）已预先创建对应域名的证书条目 → 登录子机「共享组」→「加入共享组」粘贴连接。
4. **安全加固（可选）**：
   - 在「设置 → 网络与同步 → 监听域名」填入允许访问的域名，禁止直接 IP 或非法域名访问；
   - 在「设置 → 安全与 OTP」按需开启 TOTP 动态口令。

---

## 开源协议

本项目基于 [GNU General Public License v3.0 (GPL-3.0)](LICENSE) 开源。任何修改与衍生作品在分发时均须遵循相同的 GPL-3.0 协议并公开对应源代码。
