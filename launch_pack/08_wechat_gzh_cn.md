# 距离 Chrome 停信 ECDSA P-256 CA 只剩 100 天：一份零联网离线排查与 OpenSSH 无损迁移手记

2026 年 12 月 3 日，Google Chrome 正式给出截止时间：从 **2027 年 3 月 15 日**起，停止信任证书链中包含 ECDSA P-256 根或中间 CA 密钥的 TLS 证书。紧接着在 12 月 5 日，OpenSSH 上游把 `ssh-keygen` 默认密钥切换为 `ECDSA NISTP384`，并合入了复合后量子密钥 `mldsa87-p384`。

留给网站运维和研发团队的过渡窗口只有 100 天。先把噪音过滤掉，再给出一套不需要把内网配置和证书上传到第三方云端的纯离线实操路径。

## 一、先把 12 月 2–5 日的事实边界对齐

这几天圈子里流传了不少“量子计算机一夜攻破所有加密”的标题，实际核对一手公告（2026-12-05 核验）会发现情况冷静得多：

- Mozilla 密码学团队明确说明，本轮 256 位椭圆曲线（P-256、Ed25519、X25519 等）加速轮换源自**经典密码分析进展**，而不是实用量子计算机已经破译公钥体系。
- NIST 重申 ML-KEM 与 ML-DSA 依然安全，OpenAI 研究人员也已公开辟谣 12 月 4 日流传的 `P = BQP` 传闻。
- 真正容易把团队带偏的，是旧版扫描器仍把所有 RSA 和 ECC 一刀切标红。按 2026 年 12 月最新口径，优先级已经发生了明显倒挂：
  1. **最紧急红线（2027-03-15 死线）**：TLS 证书链中的 ECDSA P-256 Root / Intermediate CA 密钥。
  2. **第一优先级轮换**：P-256 叶子证书、Ed25519、X25519、Cv25519 等 256 位椭圆曲线密钥。
  3. **现阶段允许的过渡缓冲（CNSA 1.0）**：ECDSA P-384 / P-521 与 RSA-3072 / 4096，可用于平稳过渡到 2027 年 2 月 Let's Encrypt 的 ML-DSA 证书与更广泛的客户端支持。

## 二、两个现场最容易踩的实操坑

### 坑 1：只检查服务器上的单张叶子证书
很多团队拿脚本读一遍 `cert.pem` 看到是 RSA 就放行了，却忽略了 Chrome 2027 年 3 月 15 日停信的重点在**根 CA 和中间 CA**。只要整条 `fullchain.pem` 里有一环中间 CA 是 `prime256v1` 且 `CA:TRUE`，到期后浏览器就会拦截。

本机用标准 OpenSSL 就能离线拉出完整证书链逐张排查：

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

2026 年 12 月 5 日实测我们自己的主站 `lichenagent.com`：TLS 1.3 混合密钥协商已命中 `X25519MLKEM768`，中间证书为 Let's Encrypt `YR2`（RSA-2048），根证书为 ISRG `Root YR`（RSA-4096），顺利避开 P-256 CA 断信红线。

### 坑 2：直接删除 Ed25519 切换 OpenSSH 密钥，导致锁死堡垒机
OpenSSH 虽然合入了 `mldsa87-p384` 并改默认 `ECDSA NISTP384`，但老版本跳板机、CI Runner 和内网 Git 服务并不会一夜之间全部升级。

更稳妥的做法是走**双密钥并行窗口**：
1. 先生成 `ssh-keygen -t ecdsa -b 384 -f ~/.ssh/id_ecdsa_p384`；
2. 保留旧的 `id_ed25519`，把新公钥追加到目标主机的 `authorized_keys`；
3. 在 `~/.ssh/config` 中对目标主机显式配置 `IdentityFile ~/.ssh/id_ecdsa_p384` 与 `IdentitiesOnly yes`，实测 SSH 登录和 `git push` 全部正常后再撤掉旧公钥。

## 三、为什么我们把这套检查收敛进了纯离线工具 LichenPQC

在给多台服务器和 Nginx / Caddy / Certbot / Kubernetes cert-manager 做盘点时，手工跑脚本很容易漏项，而把内网配置贴进在线 SaaS 扫描器又不可接受。所以我们基于同一套开源 Rust 核心做了 **LichenPQC**（LichenAgent 出品）：

- **实测产物规格（v1.0.0）**：macOS arm64 单文件 `785 KB`、Linux x64 `1.0 MB`、Windows x64 `885 KB`（全部附 `SHA256SUMS.txt`）；零联网 Wasm 网页与三端扩展采用 Base64 内联 `initSync()`，gzip 后 `172.1 KiB`，严格遵守 `connect-src 'none'`，代码内零 `fetch`、零 `XMLHttpRequest`、零 `WebSocket`。
- **自动化门禁与标准产出**：48/48 Rust 单元测试（含 OpenSSL 真实生成 P-256 CA 链退出码 `2` 与 `mldsa87-p384` 退出码 `0` 集成测试），支持直接导出 CycloneDX 1.7 CBOM 与 GitHub SARIF 2.1.0。

## 四、把局限写在前面

作为一线工程工具，有三处边界必须提前说清：
1. **单张叶子证书无法判定 Chrome 2027 合规**：未提供完整证书链时，LichenPQC 会主动告警并给出 `openssl s_client -showcerts` 命令，不会给出虚假绿灯。
2. **浏览器端存在物理内存边界**：KeyGuard 会在检测到 PEM / OpenSSH / PGP 私钥时拦截并用 Rust `zeroize` 清零内存，但任何浏览器扩展都无法物理擦除操作系统剪贴板历史与 V8 堆内存；涉及高敏生产主机，请直接使用断网本机 CLI。
3. **工具产出不替代正式合规认证**：静态盘点与迁移命令用于协助研发和运维排查，不构成法律或等保/行业审计签字背书。

如果你的团队最近也在梳理 2027 年 3 月前的证书链和 SSH 密钥清单，欢迎在评论区聊聊你们遇到的老系统兼容问题。
