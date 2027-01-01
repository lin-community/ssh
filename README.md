# ssh

English | [简体中文](README.zh-CN.md)

Pure-Lin RFC 4251–4254 SSH-2 client library with RFC 10042 `mlkem768x25519-sha256` hybrid post-quantum key exchange (default PQ-first via `lin-community/pqc`), `curve25519-sha256` fallback, AEAD transport (`aes256-gcm@openssh.com` and `chacha20-poly1305@openssh.com`), mandatory Fail-Closed `known_hosts` host-key verification, multiplexed `session` channels (`Exec` / `ExecWithEnv`), SFTP v3 (`ReadFile`, `WriteFile`, `ReadDir`, `Stat`, `Mkdir`, `Remove`), OpenSSH `~/.ssh/config` resolution, thread-safe `MuxPool` + SHA-256 atomic file writes, and RFC 4254 §7.2 `direct-tcpip` port-forwarding codecs with an SSRF guard. Requires Lin `>=0.22.0`.

Pure Lin (single dependency: `lin-community/pqc ^0.2.5`, zero FFI). The Sans-IO transport, wire codec, KEX, AEAD, `known_hosts`, channel, and SFTP v3 core compile cleanly across `native`, `x86_64-linux`, `wasm32-wasi`, and `js-none`; TCP client I/O is gated with `@file:When(BuildTarget.HAS_NET)`.

## Security Model

- **Mandatory Fail-Closed `known_hosts`**: Connections to unknown hosts return `SshErrorKind.HostKeyUnknown` and changed/mismatched host keys return `SshErrorKind.HostKeyMismatch`. Blind Trust-On-First-Use (TOFU) is intentionally absent.
- **Modern AEAD-only transport**: Negotiates `aes256-gcm@openssh.com` (RFC 5647 / OpenSSH via `std.crypto.AesGcm`) or `chacha20-poly1305@openssh.com` (OpenSSH `PROTOCOL.chacha20poly1305`, 4-way `core.simd.U32x4` constant-time ARX + 26-bit limb Poly1305 with zero secret-indexed lookup tables). Authentication tags are verified in constant time strictly before decryption.
- **Zero-Allocation Transport & SFTP Codecs**: Reusable-buffer `SshTransport.EncodePacketWithScratch` / `DecodePacketInto` (with automatic volatile scratch zeroization), single-buffer SFTP v3 encoders, and zero-alloc `EncodeSftpWriteInto` / `TryDecodeSftpFrameSpan` (`SftpFrameSpan`).
- **Key Exchange & Host Keys**: RFC 10042 `mlkem768x25519-sha256` hybrid PQ KEX (preferred by default, `string(K)` encoding per OpenSSH `kexmlkem768x25519.c`, FIPS 203 implicit rejection) + `curve25519-sha256` (RFC 8731) fallback + `ssh-ed25519` (RFC 8709), rejecting small-order Ed25519 host keys and low-order/all-zero X25519 shared secrets.
- **Memory Hygiene**: Ephemeral scalars, hybrid decapsulation keys, shared secrets, derived key buffers, auth request buffers, and AEAD cipher states are explicitly zeroized via `std.crypto.Zeroize()` / `.Zeroize()`.
- **Bounded Decoding**: All wire readers enforce overflow-safe subtraction bounds and hard packet/string ceilings (`MAX_SSH_PACKET_BYTES = 256 KiB`, `MAX_SFTP_PACKET_BYTES = 256 KiB`).

## New in `0.3.0`

- **RFC 10042 Hybrid Post-Quantum KEX (`src/kex_pq.lin`)**: Integrates `lin-community/pqc ^0.2.5` for OpenSSH-compatible `mlkem768x25519-sha256` (`C_INIT` 1216 B, `S_REPLY` 1120 B, `K = SHA-256(ML-KEM-768 ss || X25519 ss)`, `string(K)` exchange hash and KDF encoding). `SshClient.Connect` prefers PQ by default with automatic `curve25519-sha256` fallback; pass `preferredKexAlgs: [ssh.KEX_ALG_MLKEM768_X25519]` to enforce PQ-only connections. `BuildDefaultKexInit` stays classical-only for backward compatibility.
- **Server-Side Hybrid Helper**: Adds `BuildServerKexInit` and `CompleteServerHybridKex` for PQ-capable pure-Lin SSH servers.
- **Module Decomposition (`<= 600L`)**: Split `aead.lin` (`chacha20.lin` + `poly1305.lin` + `aead.lin`) and `client.lin` (`client.lin` + `sftp_client.lin`), clearing all non-test source files from the CI line-limit allowlist.

## New in `0.2.0`

- **OpenSSH Config Parser (`src/ssh_config.lin`)**: Pure-Lin `ParseSshConfig` / `LoadSshConfig` / `SshConfig.ResolveHost` returning `SshHostEntry` (`hostName`, `user`, `port`, `identityFiles`, `identityAgent`, `proxyJump`, `strictHostKeyChecking`, `userKnownHostsFile`, `connectTimeoutSec`) with `*` / `?` wildcards, `!pattern` negation, `=` and whitespace separators, quoted values, `~` expansion via `$HOME`, and OpenSSH first-match-wins semantics.
- **Multiplexed Session Pool & Verified Transfers (`src/mux_pool.lin`)**: Thread-safe `MuxPool` slot tracker (`AcquireSlot`, `ReleaseSlot`, `EvictHost`, `ActiveCount`, `IdleCount`, `CloseAll`), bounded `CapOutputBytes` / `CapExecOutput`, constant-time `VerifyTransferSha256`, fail-closed `AtomicWriteVerifiedFile` (temp file + read-back SHA-256 verify + atomic rename), and `ExecResultFromSftp` / `FormatReceiptJson`.
- **RFC 4254 §7.2 Port Forwarding & SSRF Guard (`src/port_forward.lin`)**: `DirectTcpipSpec`, `EncodeDirectTcpipOpen` / `DecodeDirectTcpipOpen`, and fail-closed `ValidateForwardTarget(host, port, allowLoopbackOnly)` blocking port `0`, control characters, obfuscated numeric IPs, cloud metadata endpoints (`169.254.0.0/16`, `100.100.100.200`, `fd00:ec2::254`, `fe80::/10`, `metadata.google.internal`), and non-loopback targets in loopback-only mode.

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

## Benchmarks

Measured with `lin bench . --samples 5 --time 200ms` on Apple M6 (`aarch64-macos`, `Lin 0.22.0-rc.1`), comparing `0.1.1` baseline against `0.1.2` (4-way `core.simd.U32x4` constant-time OpenSSH ChaCha20, zero-pin big-endian `wire.lin`, single-pass SFTP framing, and zero-alloc `*Into` / span codecs):

| Benchmark | `0.1.1` Median | `0.1.2` Median | Throughput (`0.1.2`) | Allocs (`0.1.2`) | Speedup |
| --- | ---: | ---: | ---: | ---: | ---: |
| `BenchChaCha20Poly1305Packet1KB` | `45.4 us` | `16.2 us` | `60.3 MB/s` | `4.9 KB / 8` | `2.80×` |
| `BenchChaCha20Poly1305PacketInto1KB` (zero-alloc) | `45.4 us`* | `15.0 us` | `65.1 MB/s` | `0 B / 0` | `3.03×` |
| `BenchChaCha20Poly1305Packet16KB` | `581.9 us` | `123.5 us` | `126.5 MB/s` | `64.3 KB / 8` | `4.71×` |
| `BenchChaCha20Poly1305PacketInto16KB` (zero-alloc) | `581.9 us`* | `111.4 us` | `140.3 MB/s` | `0 B / 0` | `5.22×` |
| `BenchAes256GcmPacket1KB` | `6.1 us` | `6.2 us` | `158.6 MB/s` | `4.9 KB / 8` | `0.98×` |
| `BenchAes256GcmPacketInto1KB` (zero-alloc) | `6.1 us`* | `5.2 us` | `189.1 MB/s` | `0 B / 0` | `1.17×` |
| `BenchAes256GcmPacket16KB` | `61.2 us` | `63.4 us` | `246.6 MB/s` | `64.3 KB / 8` | `0.97×` |
| `BenchAes256GcmPacketInto16KB` (zero-alloc) | `61.2 us`* | `59.9 us` | `260.8 MB/s` | `0 B / 0` | `1.02×` |
| `BenchWireKexInitRoundTrip` | `5.5 us` | `5.1 us` | `-` | `2.0 KB / 32` | `1.08×` |
| `BenchSftpWriteFrame4KB` | `2.8 us` | `2.0 us` | `1.92 GB/s` | `8.1 KB / 4` | `1.40×` |
| `BenchSftpWriteFrameInto4KB` (zero-alloc) | `2.8 us`* | `364.8 ns` | `10.46 GB/s` | `0 B / 0` | `7.68×` |

*\*Compared against the `0.1.1` allocating round-trip baseline over the identical payload size.*

## License

Apache-2.0. See [LICENSE](LICENSE).
