# Chrome 2027 停信查的是中间 CA 而非叶子密钥：74 站实测与 GTS Root R4 迁 R1 离线排查实录

Google Chrome 2027 年 3 月 15 日的 ECDSA P-256 停信针对的是**根 CA 和中间 CA 密钥**，不是网站的叶子证书；紧接着 2026 年 12 月 5 日，Anthropic 与 OpenAI 联合声明在前沿模型测试中发现经典密码学数学弱点，并将各自内部后量子（PQC）迁移目标提前至 **2027 年上半年（H1）**。12 月 6 日我们用 OpenSSL 3.6.5 实测了 80 个海内外公开域名（74 个可达），发现 12 条链（16.2%）仍带有 ECDSA P-256 中间 CA，其中 11 条集中在 Google Trust Services 的 `WE1`/`WE2`（归属 `GTS Root R4` 体系）。

## 先把 12 月 2–6 日的事实边界对齐，不做恐慌式操作

先核对三条已经公开确认的事实边界（2026-12-06 核验）：

1. Anthropic 与 OpenAI 在 12 月 5 日联合声明中明确表示：当前对公众不存在迫在眉睫的破解威胁，NIST 已标准化的后量子算法（ML-KEM、ML-DSA）未受影响；此前 Mozilla 也明确本轮 256 位椭圆曲线轮换源于经典密码分析进展，OpenAI 研究人员公开否认了 `P = BQP` 传闻。
2. 传统扫描器仍把所有 RSA 和 ECC 一刀切标红，但 2026 年 12 月的真实处置优先级发生了明确倒挂：

| 密码学资产类型 | 2026 年 12 月处置分级 | 实操动作 |
|---|---|---|
| ECDSA P-256 根 / 中间 CA（如 GTS `WE1`/`WE2`、Sectigo `E36`） | 最高红线（2027-03-15 Chrome 断信） | 解除 `GTS Root R4` 固定配置，自建 ACME 切至 `GTS Root R1`（RSA-3072）或 Let's Encrypt P-384 |
| P-256 叶子证书、Ed25519、X25519、Cv25519 | 第一优先级（256 位 ECC 轮换） | 先做双密钥过渡迁移（`ECDSA NISTP384` / `mldsa87-p384`），验证后再下线旧密钥 |
| ECDSA P-384 / P-521、RSA-3072 / 4096（如 `GTS Root R1`） | CNSA 1.0 过渡缓冲 | 允许作为平稳过渡方案，等待 2027 年 2 月 Let's Encrypt ML-DSA 证书 |
| ML-KEM、ML-DSA、`X25519MLKEM768`、`mldsa87-p384` | 后量子就绪 | 核验 X.509 OID 与服务端运行库（OpenSSL 3.5+ / Go 1.24+） |

## 74 站实测数据与最大现场排坑点：`GTS Root R4` 迁 `GTS Root R1`

2026 年 12 月 6 日我们从单一出口用 OpenSSL 3.6.5 抽样探测了 80 个公开站点（排除 6 个超时后共 74 个可达样本）：
- **混合后量子密钥协商（`X25519MLKEM768`）**：54 个海外可达站点中已有 **48 个（88.9%）** 开启；20 个国内主流云厂与 AI 平台中仅 **2 个（10.0%）** 协商出 `X25519MLKEM768`。
- **P-256 中间 CA 集中爆发点**：12 条命中 Chrome 2027 停信红线的链里，有 **11 条**来自 Google Trust Services 的 `WE1` / `WE2`（ECDSA P-256 中间 CA）并挂在 `GTS Root R4` 下，另 1 条是 `github.com` 使用的 Sectigo `DV E36`。

很多运维脚本只读 `cert.pem` 叶子证书，这会直接漏掉中间 CA 风险。而且这里藏着一个极容易踩的细节：`GTS Root R4` 本身是 ECDSA P-384，但 Google Trust Services 已在 2026 年 12 月暂停 ECDSA P-256 中间证书签发、劝退 `GTS Root R4` 链路，并将默认签发切回 RSA-4096 根证书 **`GTS Root R1`**（对应 `WR1`/`WR2`）。如果站点走的是 Cloudflare Universal SSL 或 GCP 托管证书，边缘平台会在截止日前自动轮换；**真正容易翻车的是自建 Certbot / acme.sh / Kubernetes cert-manager 里手写了 `--preferred-chain "GTS Root R4"` 或在客户端钉死了中间证书的团队**。

本机用 6 行 OpenSSL 即可离线拉出完整证书链核查：

```bash
openssl s_client -showcerts \
  -connect yourdomain.com:443 \
  -groups X25519MLKEM768 </dev/null 2>/dev/null \
  | awk '/BEGIN CERT/{i++} {print > ("chain_" i ".pem")}'

for f in chain_*.pem; do
  echo "=== $f ==="
  openssl x509 -in "$f" -noout -subject -issuer -text \
    | grep -E "Subject:|Issuer:|Public Key Algorithm:|ASN1 OID:|CA:"
done
```

自建 Google Trust Services ACME 切回 `GTS Root R1` 的标准命令（以 `acme.sh` 为例）：

```bash
acme.sh --issue -d yourdomain.com --server google \
  --keylength 3072 --preferred-chain "GTS Root R1"
```

## 另一个常见翻车点：OpenSSH 切 P-384 切勿直接删旧密钥

OpenSSH 于 12 月 5 日将 `ssh-keygen` 默认算法切换为 `ECDSA NISTP384` 并合入复合后量子 `mldsa87-p384`。大量老旧跳板机和内网 Git 服务短期内还不认 `mldsa87-p384`，最稳妥的方式是先生成 `~/.ssh/id_ecdsa_p384`、把新公钥追加到目标机 `authorized_keys`，在 `~/.ssh/config` 中显式指定 `IdentityFile` 与 `IdentitiesOnly yes`，实测登录和 `git push` 全通后再下线旧 `id_ed25519`。

## 把这套排查收进纯离线工具：LichenPQC v1.2.0 的四个工程取舍

因为内网证书链、Nginx/Caddy/K8s cert-manager 配置与 `~/.ssh` 不能上传给在线扫描服务，我们基于单一开源 Rust 核心做了 **LichenPQC v1.2.0**（LichenAgent 出品，55/55 单元测试全绿）：
1. **免安装零联网 Wasm 浏览器工作台**：Wasm 模块压缩后仅 `177.3 KiB`，通过 Base64 `initSync()` 严格运行在 `connect-src 'none'` 下，零 `fetch`、零 `XMLHttpRequest`、零 `WebSocket`。
2. **`GTS Root R4 -> R1` 专项识别**：同时覆盖 X.509 整链（`LPQC-GTS-R4-CHAIN`）与 ACME/K8s 硬编码配置（`LPQC-CFG-GTS-R4-PIN`），并直接输出可复制的迁移命令。
3. **单文件跨平台 CLI 与 GitHub Action**：`801 KB`（macOS arm64）/ `1.0 MB`（Linux x64）/ `885 KB`（Windows x64），直接导出 CycloneDX 1.7 CBOM 与 GitHub SARIF 2.1.0，命中 P-256 CA 时以退出码 `2` 拦截 CI。
4. **国密 SM2 / SM3 / SM4 / TLCP 只读盘点**：支持识别国密 SM2 OID `1.2.156.10197.1.301` 与 Tongsuo/GmSSL TLCP 双证配置，纳入内部 CBOM 台账且不会误报 Chrome WebPKI 断信。

最后明确三条边界，避免误用：
1. 只上传单张叶子证书无法判定 Chrome 2027 合规，必须提供 `fullchain.pem` 或 `openssl s_client -showcerts` 完整链输出。
2. KeyGuard 会在检测到 PEM / OpenSSH / PGP 私钥时拦截并用 Rust `zeroize` 清零内存，但任何浏览器页面或扩展都无法物理擦除操作系统剪贴板历史与 V8 堆内存；高敏生产主机务必使用断网本机 CLI。
3. 74 站实测为单节点时间点快照，国密与国际规则均为只读静态盘点，不替代等保/密评机构出具的法定 GB/T 39786 报告。
