# ssh

English | [简体中文](README.zh-CN.md)

Pure-Lin RFC 4251–4254 SSH-2 client library with `curve25519-sha256` key exchange, AEAD transport (`aes256-gcm@openssh.com` and `chacha20-poly1305@openssh.com`), mandatory Fail-Closed `known_hosts` host-key verification, multiplexed `session` channels (`Exec` / `ExecWithEnv`), and SFTP v3 (`ReadFile`, `WriteFile`, `ReadDir`, `Stat`, `Mkdir`, `Remove`). Requires Lin `>=0.22.0`.

Zero external dependencies. The Sans-IO transport, wire codec, KEX, AEAD, `known_hosts`, channel, and SFTP v3 core compile cleanly across `native`, `x86_64-linux`, `wasm32-wasi`, and `js-none`; TCP client I/O is gated with `@file:When(BuildTarget.HAS_NET)`.

## Security Model

- **Mandatory Fail-Closed `known_hosts`**: Connections to unknown hosts return `SshErrorKind.HostKeyUnknown` and changed/mismatched host keys return `SshErrorKind.HostKeyMismatch`. Blind Trust-On-First-Use (TOFU) is intentionally absent.
- **Modern AEAD-only transport**: Negotiates `aes256-gcm@openssh.com` (RFC 5647 / OpenSSH via `std.crypto.AesGcm`) or `chacha20-poly1305@openssh.com` (OpenSSH `PROTOCOL.chacha20poly1305`, pure constant-time ARX + 26-bit limb Poly1305 with zero secret-indexed lookup tables). Authentication tags are verified in constant time strictly before decryption.
- **Key Exchange & Host Keys**: `curve25519-sha256` (RFC 8731) + `ssh-ed25519` (RFC 8709), rejecting small-order Ed25519 host keys and low-order/all-zero X25519 shared secrets.
- **Memory Hygiene**: Ephemeral scalars, shared secrets, derived key buffers, auth request buffers, and AEAD cipher states are explicitly zeroized via `std.crypto.Zeroize()` / `.Zeroize()`.
- **Bounded Decoding**: All wire readers enforce overflow-safe subtraction bounds and hard packet/string ceilings (`MAX_SSH_PACKET_BYTES = 256 KiB`, `MAX_SFTP_PACKET_BYTES = 256 KiB`).

## Quickstart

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

## License

Apache-2.0. See [LICENSE](LICENSE).
