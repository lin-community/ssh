# ssh

[English](README.md) | 简体中文

纯 Lin 实现的 RFC 4251–4254 SSH-2 客户端库，内置 `curve25519-sha256` 密钥交换、双 AEAD 加密传输（`aes256-gcm@openssh.com` 与 `chacha20-poly1305@openssh.com`）、默认 **Fail-Closed** `known_hosts` 主机指纹校验、多路复用 `session` 通道（`Exec` / `ExecWithEnv`）以及 SFTP v3（`ReadFile`、`WriteFile`、`ReadDir`、`Stat`、`Mkdir`、`Remove`）。要求 Lin `>=0.22.0`。

零外部依赖。Sans-IO 传输层、线协议编解码、KEX、AEAD、`known_hosts`、通道与 SFTP v3 核心全量零警告支持 `native`、`x86_64-linux`、`wasm32-wasi` 与 `js-none`；TCP 网络客户端通过 `@file:When(BuildTarget.HAS_NET)` 隔离。

## 安全设计

- **强制 Fail-Closed `known_hosts`**：默认严禁盲目信任（无盲目 TOFU）。未知主机返回 `SshErrorKind.HostKeyUnknown`，主机公钥变更（MITM）立即返回 `SshErrorKind.HostKeyMismatch`。
- **仅支持现代 AEAD 加密套件**：支持 `aes256-gcm@openssh.com`（复用 `std.crypto.AesGcm` 硬件加速）与 `chacha20-poly1305@openssh.com`（纯常数时间 ARX + 26-bit limb Poly1305，零秘密索引查表）。认证标签在解密前严格经 `std.crypto.ConstantTimeEq` 校验。
- **密钥交换与主机验签**：`curve25519-sha256` + `ssh-ed25519`，显式拦截 Ed25519 小阶点公钥与全零/低阶 X25519 共享密钥。
- **敏感内存清零**：临时标量、共享密钥、派生密钥缓冲、认证报文与 AEAD 密钥表在关闭或作用域结束时显式调用 `std.crypto.Zeroize()` / `.Zeroize()` 清零。
- **有界防炸弹解码**：全部线协议解析采用无溢出减法边界与硬上限（`MAX_SSH_PACKET_BYTES = 256 KiB`、`MAX_SFTP_PACKET_BYTES = 256 KiB`）。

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
	try sftp.WriteFile(var client, "/tmp/demo.txt", "hello ssh".Bytes())
	let data = try sftp.ReadFile(var client, "/tmp/demo.txt", 1048576)
	Println(String.FromBytes(data.AsSlice()))
	sftp.Close(var client)
	.Ok(.())
}
```

## 许可证

Apache-2.0，详见 [LICENSE](LICENSE)。
