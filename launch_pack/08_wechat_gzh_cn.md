# Chrome 2027 停信查的是中间 CA 不是叶子密钥：74 站实测与 GTS Root R4 迁 R1 离线手记

2026 年 12 月 3 日，Google Chrome 明确从 **2027 年 3 月 15 日**起停止信任包含 ECDSA P-256 根或中间 CA 密钥的 TLS 证书链；12 月 5 日，OpenSSH 将 `ssh-keygen` 默认密钥切换为 `ECDSA NISTP384` 并合入复合后量子 `mldsa87-p384`；同一天，Anthropic 与 OpenAI 发布联合声明，确认在未公开前沿模型测试中发现了经典密码学的底层数学弱点，并将各自内部后量子（PQC）迁移时间表提前至 **2027 年上半年（H1）**。

12 月 6 日，我们用 OpenSSL 3.6.5 和自研纯离线工具实测了 80 个海内外公开域名（74 个可达）。这篇手记把最容易踩的两个工程盲区和直接可用的离线排查命令整理出来。

## 一、先划清事实边界，避免恐慌式重构

核对 12 月 2–6 日的一手公告（2026-12-06 核验）：
- Anthropic 与 OpenAI 在 12 月 5 日联合声明中强调：当前对公众没有迫在眉睫的破解威胁，NIST 已标准化的后量子算法（ML-KEM、ML-DSA）未受影响；此前 Mozilla 也说明本轮 256 位椭圆曲线轮换源自经典密码分析进展，OpenAI 研究人员公开否认了 `P = BQP` 传闻。
- 旧版安全扫描器仍把所有 RSA 和 ECC 一刀切标红，但 2026 年 12 月的处置优先级已经明确倒挂：
  1. **最紧急红线（2027-03-15 死线）**：TLS 证书链中的 ECDSA P-256 Root / Intermediate CA 密钥（注意是 CA 密钥，不是站点叶子证书密钥）。
  2. **第一优先级轮换**：P-256 叶子证书、Ed25519、X25519、Cv25519 等 256 位椭圆曲线密钥。
  3. **CNSA 1.0 平稳过渡缓冲**：ECDSA P-384 / P-521 与 RSA-3072 / 4096（例如 `GTS Root R1`），用于平稳承接到 2027 年 2 月 Let's Encrypt ML-DSA 证书与更广泛的客户端支持。

## 二、74 站实测数据与最大现场盲区：`GTS Root R4` 迁 `GTS Root R1`

12 月 6 日我们实测 80 个公开站点（排除 6 个超时，共 74 个可达样本，完整榜单与原始 JSON 已挂在官网 `/pqc/benchmark/`）：
- **后量子混合密钥交换（`X25519MLKEM768`）**：54 个海外可达站点中已有 **48 个（88.9%）** 生效；20 个国内主流云厂与 AI 平台中仅 **2 个（10.0%）** 协商出 `X25519MLKEM768`（阿里云、DeepSeek）。
- **中间 CA 集中命中点**：共有 **12 条链（16.2%）** 携带 ECDSA P-256 中间 CA——其中 **11 条**来自 Google Trust Services 的 `WE1` / `WE2`（挂在 `GTS Root R4` 下），另 1 条是 `github.com` 的 Sectigo `DV E36`。

很多运维脚本只读服务器上的单张 `cert.pem` 叶子证书，会直接漏掉中间 CA 风险。更隐蔽的坑在于 `GTS Root R4`：`GTS Root R4` 本身是 ECDSA P-384，但 Google Trust Services 已在 2026 年 12 月暂停 ECDSA P-256 中间证书（`WE1`/`WE2`）签发、劝退 `GTS Root R4` 链路，并将默认签发切回 RSA-4096 根证书 **`GTS Root R1`**（对应 `WR1`/`WR2`）。走 Cloudflare Universal SSL 或 GCP 托管证书的域名会由边缘平台自动轮换，**但凡在自建 Certbot / acme.sh / Kubernetes cert-manager 里写死了 `--preferred-chain "GTS Root R4"` 或在客户端钉死了中间证书的业务，续期和访问都会在截止日前后出故障**。

本机用 6 行标准 OpenSSL 即可离线拉出完整证书链核对：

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

自建 Google Trust Services ACME 切回 `GTS Root R1` 的标准命令：

```bash
certbot certonly --server https://dv.acme-v02.api.pki.goog/directory \
  --key-type rsa --rsa-key-size 3072 --preferred-chain "GTS Root R1" -d yourdomain.com
```

## 三、OpenSSH 切 P-384 的无损双密钥做法

OpenSSH 12 月 5 日虽然同时改了默认算法（`ECDSA NISTP384`）并合入 `mldsa87-p384`，但大量旧堡垒机和内网 Git 服务短期内还不认 `mldsa87-p384`。稳妥流程是先生成 `~/.ssh/id_ecdsa_p384`，保留旧 `id_ed25519`，把新公钥追加到目标机 `authorized_keys`，在 `~/.ssh/config` 指定 `IdentityFile` 与 `IdentitiesOnly yes`，实测 SSH 与 `git push` 全通后再撤掉旧密钥。

## 四、把排查收敛进纯离线工具：LichenPQC v1.2.0

因为内网证书链、Nginx/Caddy/K8s cert-manager 配置与 `~/.ssh` 不可能上传到在线扫描站，我们用单一开源 Rust 内核做了 **LichenPQC v1.2.0**（LichenAgent 出品，55/55 单元测试通过）：
- **免安装零联网 Wasm 网页工作台**：Wasm 压缩后仅 `177.3 KiB`，采用 Base64 内联 `initSync()` 严格跑在 `connect-src 'none'` 下，零 `fetch`、零 `XMLHttpRequest`、零 `WebSocket`。
- **`GTS Root R4 -> R1` 专项识别**：同时扫描整条 X.509 证书链（`LPQC-GTS-R4-CHAIN`）与 ACME/K8s 固定配置（`LPQC-CFG-GTS-R4-PIN`），并给出 `GTS Root R1` 迁移命令。
- **跨平台单文件 CLI 与 GitHub Action**：直接导出 CycloneDX 1.7 CBOM 与 GitHub SARIF 2.1.0，命中 Chrome 2027 P-256 CA 时以退出码 `2` 拦截流水线。
- **国密 SM2 / SM3 / SM4 / TLCP 只读盘点**：内置识别 SM2 OID `1.2.156.10197.1.301` 与 Tongsuo/GmSSL TLCP 配置，归入内部 CBOM 且不误报国际 WebPKI 断信。

## 五、把局限写在前面

1. **单张叶子证书无法判定 Chrome 2027 合规**：未提供完整证书链时，工具会主动告警并打印 `openssl s_client -showcerts` 命令，绝不给出假绿灯。
2. **浏览器端存在物理内存边界**：KeyGuard 会在检测到 PEM / OpenSSH / PGP 私钥时拦截并用 Rust `zeroize` 清零内存，但任何浏览器页面或扩展都无法物理清除系统剪贴板历史与 V8 堆内存；涉及高敏生产主机请直接使用断网本机 CLI。
3. **静态盘点与单点采样边界**：74 站榜单为单一网络出口的时间点快照；国密与国际规则均为只读静态盘点，不替代等保/密评机构出具的法定 GB/T 39786 报告。

如果你的团队最近也在排 2027 年 3 月前的证书链和 OpenSSH 迁移，欢迎留言交流你们遇到的老设备或 ACME 兼容坑。
