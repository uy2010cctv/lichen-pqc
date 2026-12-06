# Chrome 2027 年 3 月 15 日停信 ECDSA P-256 CA 与 OpenSSH 切默认 P-384：离线排查与无损迁移实录

Google Chrome 将于 2027 年 3 月 15 日停止信任包含 ECDSA P-256 根或中间 CA 密钥的 TLS 证书链，OpenSSH 也已于 2026 年 12 月 5 日将 `ssh-keygen` 默认密钥切换为 `ECDSA NISTP384` 并合入复合后量子密钥 `mldsa87-p384`。距离证书链断信窗口只剩 100 天，运维团队现在最该做的不是买昂贵的云端扫描服务，而是用纯离线方式把 TLS 整条证书链、本机 `~/.ssh` / PGP 密钥和反代配置摸清底数。

## 先分清事实边界，不做恐慌式迁移

2026 年 12 月 2 日至 5 日连续几条通告叠加，社区里混进了大量失真传言。先对齐三条实证边界（2026-12-05 核验）：

1. Mozilla 密码学工程师明确指出，本次针对 256 位椭圆曲线（P-256、Ed25519、X25519 等）的加速轮换源于经典密码分析进展，并非实用量子计算机已经攻破公钥密码。
2. NIST 确认 ML-KEM 与 ML-DSA 标准仍然安全，OpenAI 研究人员也已公开辟谣 12 月 4 日流传的 `P = BQP` 传闻。
3. 传统安全扫描器仍把所有 RSA 和 ECC 一刀切标红，但 2026 年 12 月实盘规则出现了明确的优先级倒挂：

| 密码学资产类型 | 2026 年 12 月处置分级 | 实操动作 |
|---|---|---|
| ECDSA P-256 根 / 中间 CA 证书 | 最高红线（2027-03-15 Chrome 断信） | 切换 Certbot / acme.sh / Caddy 签发链路至 P-384 或 RSA-3072+ |
| P-256 叶子证书、Ed25519、X25519、Cv25519 | 第一优先级（256 位 ECC 轮换） | 先做双密钥过渡迁移，验证无误再下线旧密钥 |
| ECDSA P-384 / P-521、RSA-3072 / 4096 | CNSA 1.0 过渡缓冲 | 允许作为当前稳定过渡方案，等待 2027 年 2 月 Let's Encrypt ML-DSA 证书 |
| ML-KEM、ML-DSA、`X25519MLKEM768`、`mldsa87-p384` | 后量子就绪 | 核验 X.509 OID 与服务端运行库（OpenSSL 3.5+ / Go 1.24+） |

## 坑点一：只查叶子证书，会给 Chrome 2027 断信开出假绿灯

很多脚本只读服务器上的单张 `cert.pem`，这是最容易踩的坑。Chrome 2027 年 3 月 15 日的限制针对的是证书链上的 **Root CA 和 Intermediate CA** 是否使用 ECDSA P-256 密钥。

用本机 OpenSSL 就可以离线拉出完整证书链逐张核对：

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

2026 年 12 月 5 日实测我们自己的生产域名，输出非常清晰：TLS 1.3 混合密钥交换已协商到 `X25519MLKEM768`，中间证书为 Let's Encrypt `YR2`（RSA-2048），根证书为 ISRG `Root YR`（RSA-4096），不在 P-256 CA 断信范围内。如果看到中间 CA 出现 `ASN1 OID: prime256v1` 且带 `CA:TRUE`，就需要立刻调整 ACME 客户端的密钥参数或链偏好。

## 坑点二：直接删掉 Ed25519 换 OpenSSH 新密钥，极易把自己锁在堡垒机外

OpenSSH 12 月 5 日虽然同时合入了复合后量子 `mldsa87-p384` 并把默认算法改为 `ECDSA NISTP384`，但大量旧版 Linux 堡垒机和内部 Git 服务短期内还不认 `mldsa87-p384`。

稳妥做法是分两步无损切换：
1. 生成新密钥：`ssh-keygen -t ecdsa -b 384 -f ~/.ssh/id_ecdsa_p384`
2. 先保留旧 `id_ed25519`，把新公钥追加到目标服务器的 `~/.ssh/authorized_keys` 与代码托管平台，在 `~/.ssh/config` 中按主机显式指定 `IdentityFile ~/.ssh/id_ecdsa_p384` 与 `IdentitiesOnly yes`，实测 `ssh -T` 和 `git push` 全部通过后，再回收旧 256 位密钥。

## 把这套规则收敛进纯离线工具：LichenPQC 的工程取舍

因为生产环境证书链、内网 Nginx/Caddy/K8s cert-manager 配置和 `~/.ssh` 结构绝对不能上传到外部云端扫描器，我用单一 Rust 内核写了纯离线工具 **LichenPQC**（LichenAgent 出品），把上述排查收进单文件二进制与零联网 Wasm：

- **体积与零外发实测（2026-12-06）**：macOS arm64 单文件 `785 KB`、Linux x64 `1.0 MB`、Windows x64 `885 KB`；浏览器端 Wasm 模块原始 `493.1 KiB`、gzip 压缩后 `172.1 KiB`，采用 Base64 内联 `initSync()` 严格跑在 `connect-src 'none'` 下，代码里零 `fetch`、零 `XMLHttpRequest`、零 `WebSocket`。
- **CI 门禁与标准导出**：48/48 Rust 单元测试（含 OpenSSL 真实构造的 P-256 CA 链退出码 `2` 与 `mldsa87-p384` 退出码 `0` 集成测试），支持直接导出 CycloneDX 1.7 CBOM 与 GitHub SARIF 2.1.0。

最后交代两个明确的工程局限，避免误用：
1. **浏览器端内存边界**：虽然内置了 KeyGuard 在检测到 PEM / OpenSSH / PGP 私钥时直接拦截并用 Rust `zeroize` 清零内存，但任何浏览器扩展或网页都无法物理擦除操作系统剪贴板历史和 V8 引擎堆字符串；高敏生产主机务必直接使用断网本机 CLI。
2. **静态盘点不等于合规背书**：工具输出的是确定性密码学盘点与迁移命令清单，不构成法律或等保/行业审计认证结论。

对中小团队而言，先用上面的 6 行 OpenSSL 脚本或离线 CLI 把对外 443 端口和核心跳板机过一遍，100 天时间完全够从容收口。
