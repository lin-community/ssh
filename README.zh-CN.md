# ssh

[English](README.md) | 简体中文

纯 Lin 实现的 RFC 4251–4254 SSH-2 客户端库，默认优先支持 RFC 10042 **`mlkem768x25519-sha256` 混合后量子密钥交换**（基于 `lin-community/pqc`）与 `curve25519-sha256` 回退、双 AEAD 加密传输（`aes256-gcm@openssh.com` 与 `chacha20-poly1305@openssh.com`）、默认 **Fail-Closed** `known_hosts` 主机指纹校验、多路复用 `session` 通道（`Exec` / `ExecWithEnv`）、SFTP v3（`ReadFile`、`WriteFile`、`ReadDir`、`Stat`、`Mkdir`、`Remove`）、OpenSSH `~/.ssh/config` 解析、线程安全 `MuxPool` 与 SHA-256 原子写盘，以及 RFC 4254 §7.2 `direct-tcpip` 端口转发编解码与 SSRF 防护。要求 Lin `>=0.22.0`。

纯 Lin 零 FFI（唯一依赖：`lin-community/pqc ^0.2.5`）。Sans-IO 传输层、线协议编解码、KEX、AEAD、`known_hosts`、通道与 SFTP v3 核心全量零警告支持 `native`、`x86_64-linux`、`wasm32-wasi` 与 `js-none`；TCP 网络客户端通过 `@file:When(BuildTarget.HAS_NET)` 隔离。

## 安全设计

- **强制 Fail-Closed `known_hosts`**：默认严禁盲目信任（无盲目 TOFU）。未知主机返回 `SshErrorKind.HostKeyUnknown`，主机公钥变更（MITM）立即返回 `SshErrorKind.HostKeyMismatch`。
- **仅支持现代 AEAD 加密套件**：支持 `aes256-gcm@openssh.com`（复用 `std.crypto.AesGcm` 硬件加速）与 `chacha20-poly1305@openssh.com`（4 路 `core.simd.U32x4` 纯常数时间 ARX + 26-bit limb Poly1305，零秘密索引查表）。认证标签在解密前严格经 `std.crypto.ConstantTimeEq` 校验。
- **零分配传输与 SFTP 编解码**：提供可复用缓冲的 `SshTransport.EncodePacketWithScratch` / `DecodePacketInto`（自动易失清零 scratch 缓冲）、单遍 SFTP v3 编码以及零分配 `EncodeSftpWriteInto` / `TryDecodeSftpFrameSpan`（`SftpFrameSpan`）。
- **密钥交换与主机验签**：RFC 10042 `mlkem768x25519-sha256` 混合后量子 KEX（默认优先，严格遵循 OpenSSH `kexmlkem768x25519.c` 的 `string(K)` 编码与 FIPS 203 隐式拒绝）+ `curve25519-sha256` 回退 + `ssh-ed25519`，显式拦截 Ed25519 小阶点公钥与全零/低阶 X25519 共享密钥。
- **敏感内存清零**：临时标量、混合解封装私钥、共享密钥、派生密钥缓冲、认证报文与 AEAD 密钥表在关闭或作用域结束时显式调用 `std.crypto.Zeroize()` / `.Zeroize()` 清零。
- **有界防炸弹解码**：全部线协议解析采用无溢出减法边界与硬上限（`MAX_SSH_PACKET_BYTES = 256 KiB`、`MAX_SFTP_PACKET_BYTES = 256 KiB`）。

## `0.3.2` 新增特性

- **S 级安全与故障注入回归测试套件（`src/ssh_s_fault_test.lin`）**：新增永久负向与对抗回归测试，覆盖畸形二进制封包（超限长度、非法填充长度、截断/超长帧、strict-KEX `NEWKEYS` 前违规报文）、`aes256-gcm@openssh.com` 与 `chacha20-poly1305@openssh.com` MAC 标签篡改拒绝与序号零污染恢复、序号失步与 32 位回绕、认证失败/Ed25519 小阶点公钥/篡改签名与 PQ-KEX 密文拦截、通道限制（未知通道 ID、异常 EOF/关闭、`direct-tcpip` 端口溢出、SSRF 拦截、`MuxPool` 上限）以及畸形 SFTP 帧/句柄/路径边界。全量通过 `Lin 0.22.0` 默认、`--opt speed`、`--race` 与 `--ubsan` 验证。

## `0.3.0` 新增特性

- **RFC 10042 混合后量子 KEX（`src/kex_pq.lin`）**：接入 `lin-community/pqc ^0.2.5`，完整实现兼容 OpenSSH 的 `mlkem768x25519-sha256`（`C_INIT` 1216 B、`S_REPLY` 1120 B、`K = SHA-256(ML-KEM-768 ss || X25519 ss)`、交换哈希与 KDF 严格采用 SSH `string(K)`）。`SshClient.Connect` 默认 PQ 优先并自动回退 `curve25519-sha256`；传入 `preferredKexAlgs: [ssh.KEX_ALG_MLKEM768_X25519]` 可强制仅允许后量子 KEX。`BuildDefaultKexInit` 保持古典-only 兼容旧调用方。
- **服务端混合 KEX 辅助 API**：新增 `BuildServerKexInit` 与 `CompleteServerHybridKex`，供纯 Lin SSH 服务端直接接入。
- **模块拆分瘦身（`<= 600L`）**：完成 `aead.lin`（拆为 `chacha20.lin` + `poly1305.lin` + `aead.lin`）与 `client.lin`（拆为 `client.lin` + `sftp_client.lin`）拆分，清空 CI 行数棘轮白名单中全部非测试源码项。

## `0.2.0` 新增特性

- **OpenSSH 配置解析（`src/ssh_config.lin`）**：纯 Lin 实现 `ParseSshConfig` / `LoadSshConfig` / `SshConfig.ResolveHost`，解析 `SshHostEntry`（`hostName`、`user`、`port`、`identityFiles`、`identityAgent`、`proxyJump`、`strictHostKeyChecking`、`userKnownHostsFile`、`connectTimeoutSec`），支持 `*`/`?` 通配符、`!pattern` 取反、`=` 与空白键值分隔、注释与引号、`IdentityFile` 的 `~` 展开，严格遵循 OpenSSH 首次匹配优先（first-match-wins）语义。
- **多路复用会话池与校验原子写盘（`src/mux_pool.lin`）**：线程安全 `MuxPool` 槽位跟踪（`AcquireSlot`、`ReleaseSlot`、`EvictHost`、`ActiveCount`、`IdleCount`、`CloseAll`）、有界输出截断 `CapOutputBytes` / `CapExecOutput`、常数时间 `VerifyTransferSha256`、Fail-Closed 原子写盘 `AtomicWriteVerifiedFile`（临时文件 + 回读 SHA-256 校验 + 原子重命名），以及 `ExecResultFromSftp` / `FormatReceiptJson`。
- **RFC 4254 §7.2 端口转发与 SSRF 防护（`src/port_forward.lin`）**：提供 `DirectTcpipSpec`、`EncodeDirectTcpipOpen` / `DecodeDirectTcpipOpen` 线协议编解码，以及 Fail-Closed 的 `ValidateForwardTarget(host, port, allowLoopbackOnly)`，拦截端口 `0`、控制字符、混淆数字 IP、云元数据地址（`169.254.0.0/16`、`100.100.100.200`、`fd00:ec2::254`、`fe80::/10`、`metadata.google.internal`）及回环模式下的非回环目标。

## 快速开始

```lin
import ssh

fun Example(knownHostsText: String, clientEd25519Seed: Array[U8, 32]) -> Unit ! ssh.SshError {
	let kh = try ssh.KnownHosts.Parse(knownHostsText)
	var client = try ssh.SshClient.Connect(ssh.SshClientConfig{
		host: "127.0.0.1"
		port: 22u16
		username: "ops"
		auth: .Ed25519(clientEd25519Seed)
		knownHosts: kh
	})
	defer {
		client.Close()
	}

	let res = try client.Exec("uname -a")
	Println(res.StdoutString())

	var sftp = try client.OpenSftp()
	try sftp.WriteFile(var client, "/srv/demo.txt", "hello ssh".Bytes())
	let data = try sftp.ReadFile(var client, "/srv/demo.txt", 1048576)
	Println(String.FromBytes(data.AsSlice()))
	sftp.Close(var client)
	.Ok(.())
}
```

## 性能基准（Benchmarks）

在 `aarch64-macos`（`Lin 0.22.0`，`ssh 0.3.2`）下使用 `lin bench --opt speed --samples 5 --time 200ms .` 实测：

| 基准项 | 中位数（`0.3.2`） | 吞吐 | B/op | 分配次数 |
| --- | ---: | ---: | ---: | ---: |
| `BenchAes256GcmPacket1KB` | `10.3 us` | `95.2 MB/s` | `4.9 KB` | `8` |
| `BenchAes256GcmPacketInto1KB`（零分配） | `5.8 us` | `169.8 MB/s` | `0 B` | `0` |
| `BenchAes256GcmPacket16KB` | `85.3 us` | `183.2 MB/s` | `64.3 KB` | `8` |
| `BenchAes256GcmPacketInto16KB`（零分配） | `66.0 us` | `236.9 MB/s` | `0 B` | `0` |
| `BenchChaCha20Poly1305Packet1KB` | `19.3 us` | `50.6 MB/s` | `4.9 KB` | `8` |
| `BenchChaCha20Poly1305PacketInto1KB`（零分配） | `17.2 us` | `56.8 MB/s` | `0 B` | `0` |
| `BenchChaCha20Poly1305Packet16KB` | `210.2 us` | `74.3 MB/s` | `64.3 KB` | `8` |
| `BenchChaCha20Poly1305PacketInto16KB`（零分配） | `138.7 us` | `112.6 MB/s` | `0 B` | `0` |
| `BenchWireKexInitRoundTrip` | `5.7 us` | `-` | `2.0 KB` | `32` |
| `BenchSftpWriteFrame4KB` | `3.9 us` | `989.8 MB/s` | `8.1 KB` | `4` |
| `BenchSftpWriteFrameInto4KB`（零分配） | `512.0 ns` | `7.45 GB/s` | `0 B` | `0` |

## 许可证

Apache-2.0，详见 [LICENSE](LICENSE)。
