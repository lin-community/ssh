(() => {
  "use strict";

  const THEME_KEY = "lin-doc-theme";
  const root = document.documentElement;
  const isZh = root.dataset.defaultLang === "zh" || root.lang.toLowerCase().startsWith("zh");

  const themeBtn = document.getElementById("themeBtn");
  if (themeBtn) {
    themeBtn.addEventListener("click", () => {
      const next = root.dataset.theme === "dark" ? "light" : "dark";
      root.dataset.theme = next;
      try { localStorage.setItem(THEME_KEY, next); } catch {}
    });
  }

  const menuBtn = document.getElementById("menuBtn");
  const mainNav = document.getElementById("mainNav");
  if (menuBtn && mainNav) {
    menuBtn.addEventListener("click", () => {
      const open = mainNav.classList.toggle("open");
      menuBtn.setAttribute("aria-expanded", String(open));
    });
    mainNav.addEventListener("click", e => {
      if (e.target.closest("a")) {
        mainNav.classList.remove("open");
        menuBtn.setAttribute("aria-expanded", "false");
      }
    });
  }

  function wireCopy(btn, getText) {
    if (!btn) return;
    btn.addEventListener("click", async () => {
      const text = typeof getText === "function" ? getText() : getText;
      try {
        await navigator.clipboard.writeText(text);
        const orig = btn.innerHTML;
        btn.dataset.copied = "1";
        const span = btn.querySelector("span");
        if (span) span.textContent = isZh ? "已复制" : "Copied";
        setTimeout(() => {
          btn.innerHTML = orig;
          delete btn.dataset.copied;
        }, 1400);
      } catch {}
    });
  }

  document.querySelectorAll("[data-copy]").forEach(btn => {
    wireCopy(btn, () => btn.dataset.copy || "");
  });
  document.querySelectorAll("[data-copy-target]").forEach(btn => {
    wireCopy(btn, () => {
      const el = document.getElementById(btn.dataset.copyTarget);
      return el ? el.textContent : "";
    });
  });

  // Interactive SSH-2 Handshake, AEAD Cipher & Subsystem Configurator
  const outEl = document.getElementById("sshConfigOut");
  const badgesEl = document.getElementById("sshPostureBadges");
  if (!outEl || !badgesEl) return;

  const PRESETS = {
    pqStrict: { kex: "pq-only", cipher: "aes256-gcm", sftp: true, mux: true, ssrf: true },
    balanced: { kex: "pq-first", cipher: "aes256-gcm", sftp: true, mux: false, ssrf: true },
    chacha:   { kex: "pq-first", cipher: "chacha20",   sftp: true, mux: true, ssrf: false },
    classical:{ kex: "x25519",   cipher: "aes256-gcm", sftp: false, mux: false, ssrf: false }
  };

  let state = { ...PRESETS.balanced };

  const kexSel = document.getElementById("optKex");
  const cipherSel = document.getElementById("optCipher");
  const sftpChk = document.getElementById("optSftp");
  const muxChk = document.getElementById("optMux");
  const ssrfChk = document.getElementById("optSsrf");
  const presetBtns = document.querySelectorAll("[data-ssh-preset]");

  function syncInputs() {
    if (kexSel) kexSel.value = state.kex;
    if (cipherSel) cipherSel.value = state.cipher;
    if (sftpChk) sftpChk.checked = state.sftp;
    if (muxChk) muxChk.checked = state.mux;
    if (ssrfChk) ssrfChk.checked = state.ssrf;
    presetBtns.forEach(b => {
      const p = PRESETS[b.dataset.sshPreset];
      const match = p && p.kex === state.kex && p.cipher === state.cipher &&
        p.sftp === state.sftp && p.mux === state.mux && p.ssrf === state.ssrf;
      b.classList.toggle("active", Boolean(match));
    });
  }

  function render() {
    syncInputs();
    const badges = [];
    if (state.kex === "pq-only") {
      badges.push(isZh ? "仅后量子 ML-KEM-768+X25519 (C_INIT 1216 B)" : "PQ-only ML-KEM-768+X25519 (C_INIT 1216 B)");
    } else if (state.kex === "pq-first") {
      badges.push(isZh ? "PQ 优先 + curve25519 回退" : "PQ-first + curve25519 fallback");
    } else {
      badges.push("curve25519-sha256 (RFC 8731)");
    }
    if (state.cipher === "aes256-gcm") {
      badges.push("aes256-gcm@openssh.com · 236.9 MB/s · 0 B/0a");
    } else {
      badges.push("chacha20-poly1305@openssh.com · 112.6 MB/s · 0 B/0a");
    }
    badges.push(isZh ? "Fail-Closed known_hosts (无盲目 TOFU)" : "Fail-Closed known_hosts (0 blind TOFU)");
    if (state.sftp) badges.push("SFTP v3 · 7.45 GB/s zero-alloc");
    if (state.mux) badges.push("MuxPool + AtomicWriteVerifiedFile");
    if (state.ssrf) badges.push(isZh ? "direct-tcpip SSRF 防护" : "direct-tcpip SSRF Guard");

    badgesEl.innerHTML = badges.map(b => `<span class="posture-badge">${b}</span>`).join("");

    const kexLine = state.kex === "pq-only"
      ? '\t\tpreferredKexAlgs: [ssh.KEX_ALG_MLKEM768_X25519]'
      : state.kex === "x25519"
        ? '\t\tpreferredKexAlgs: ["curve25519-sha256"]'
        : '\t\t// default: mlkem768x25519-sha256 PQ-first + curve25519-sha256 fallback';

    const cipherComment = state.cipher === "aes256-gcm"
      ? '\t// Transport AEAD: aes256-gcm@openssh.com (66.0 us / 236.9 MB/s 16 KiB zero-alloc)'
      : '\t// Transport AEAD: chacha20-poly1305@openssh.com (138.7 us / 112.6 MB/s 16 KiB zero-alloc)';

    const lines = [
      'import ssh',
      '',
      'fun RunSession(knownHostsText: String, seed: Array[U8, 32]) -> Unit ! ssh.SshError {',
      '\tlet kh = try ssh.KnownHosts.Parse(knownHostsText)',
      cipherComment,
      '\tvar client = try ssh.SshClient.Connect(ssh.SshClientConfig{',
      '\t\thost: "10.0.0.12"',
      '\t\tport: 22u16',
      '\t\tusername: "ops"',
      '\t\tauth: .Ed25519(seed)',
      '\t\tknownHosts: kh',
      kexLine,
      '\t})',
      '\tdefer { client.Close() }',
      '\tlet out = try client.Exec("uname -a")',
      '\tPrintln(out.StdoutString())'
    ];

    if (state.sftp) {
      lines.push(
        '\tvar sftp = try client.OpenSftp()',
        '\tlet data = try sftp.ReadFile(var client, "/etc/hostname", 262144)',
        '\tsftp.Close(var client)'
      );
      if (state.mux) {
        lines.push('\ttry ssh.AtomicWriteVerifiedFile("/var/cache/hostname.bak", data.AsSlice())');
      } else {
        lines.push('\t_ = data');
      }
    }
    if (state.mux && !state.sftp) {
      lines.push(
        '\tvar pool = ssh.MuxPool.New(8)',
        '\t_ = try pool.AcquireSlot("ops@10.0.0.12:22")',
        '\tpool.ReleaseSlot("ops@10.0.0.12:22")'
      );
    }
    if (state.ssrf) {
      lines.push(
        '\t// Fail-Closed RFC 4254 §7.2 SSRF guard (blocks metadata IPs & port 0)',
        '\ttry ssh.ValidateForwardTarget("127.0.0.1", 5432u16, true)'
      );
    }
    lines.push('\t.Ok(.())', '}');
    outEl.textContent = lines.join("\n");
  }

  presetBtns.forEach(btn => {
    btn.addEventListener("click", () => {
      const p = PRESETS[btn.dataset.sshPreset];
      if (!p) return;
      state = { ...p };
      render();
    });
  });
  if (kexSel) kexSel.addEventListener("change", () => { state.kex = kexSel.value; render(); });
  if (cipherSel) cipherSel.addEventListener("change", () => { state.cipher = cipherSel.value; render(); });
  if (sftpChk) sftpChk.addEventListener("change", () => { state.sftp = sftpChk.checked; render(); });
  if (muxChk) muxChk.addEventListener("change", () => { state.mux = muxChk.checked; render(); });
  if (ssrfChk) ssrfChk.addEventListener("change", () => { state.ssrf = ssrfChk.checked; render(); });

  render();
})();
