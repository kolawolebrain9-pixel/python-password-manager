(() => {
  const $ = (s) => document.querySelector(s);
  const $$ = (s) => Array.from(document.querySelectorAll(s));

  const state = {
    token: null,
    initialized: false,
    categories: [],
    filterMode: "all",
    category: "all",
    search: "",
    entries: [],
    revealedIds: new Set(),
    clipTimer: null,
    clipCountdown: 0,
    totpTimer: null,
    statusTimer: null,
  };

  function esc(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function toast(msg) {
    const el = $("#toast");
    el.textContent = msg;
    el.classList.remove("hidden");
    clearTimeout(el._t);
    el._t = setTimeout(() => el.classList.add("hidden"), 2600);
  }

  async function api(url, opts = {}) {
    const headers = { "Content-Type": "application/json", ...(opts.headers || {}) };
    if (state.token) headers["X-Vault-Token"] = state.token;
    const res = await fetch(url, { ...opts, headers });
    if (res.status === 401 && state.token) {
      forceLockUI("Session locked due to inactivity.");
      throw new Error("Vault locked");
    }
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
    return data;
  }

  // ── Clipboard Auto-Clear (20s) ──────────────────────────────────────────

  async function copySecret(text, label = "Secret") {
    try {
      await navigator.clipboard.writeText(text);
      toast(`${label} copied — clipboard auto-clears in 20s`);
      clearInterval(state.clipTimer);
      state.clipCountdown = 20;
      const badge = $("#clipboard-badge");
      badge.classList.remove("hidden");
      badge.textContent = `📋 Clearing clipboard in ${state.clipCountdown}s`;
      state.clipTimer = setInterval(async () => {
        state.clipCountdown -= 1;
        if (state.clipCountdown <= 0) {
          clearInterval(state.clipTimer);
          badge.classList.add("hidden");
          try {
            await navigator.clipboard.writeText("");
          } catch {
            // Focus may be away from tab
          }
        } else {
          badge.textContent = `📋 Clearing clipboard in ${state.clipCountdown}s`;
        }
      }, 1000);
    } catch {
      toast("Clipboard permission denied.");
    }
  }

  // ── Auth / Lock Flow ────────────────────────────────────────────────────

  function forceLockUI(msg = "") {
    state.token = null;
    state.entries = [];
    state.revealedIds.clear();
    clearInterval(state.totpTimer);
    clearInterval(state.statusTimer);
    $("#vault-shell").classList.add("hidden");
    $("#auth-screen").classList.remove("hidden");
    $("#master-pw").value = "";
    $("#master-pw-confirm").value = "";
    if (msg) {
      $("#auth-error").textContent = msg;
      $("#auth-error").classList.remove("hidden");
    }
    checkStatus();
  }

  async function checkStatus() {
    const st = await api("/api/status");
    state.initialized = st.initialized;
    state.categories = st.categories || [];
    if (!state.token) {
      $("#confirm-wrap").classList.toggle("hidden", st.initialized);
      $("#btn-auth-submit").textContent = st.initialized ? "🔓 Unlock Vault" : "🛡️ Create Encrypted Vault";
      $("#auth-subtitle").textContent = st.initialized
        ? "Enter your master password to decrypt your local vault."
        : "First-time setup: create a strong Master Password (min 8 chars).";
    } else if (!st.unlocked) {
      forceLockUI("Vault auto-locked after inactivity.");
    } else {
      const m = Math.floor(st.lock_in_seconds / 60);
      const s = st.lock_in_seconds % 60;
      $("#lock-countdown").textContent = `Auto-locks in ${m}:${String(s).padStart(2, "0")}`;
    }
  }

  function enterUnlockedUI() {
    $("#auth-error").classList.add("hidden");
    $("#auth-screen").classList.add("hidden");
    $("#vault-shell").classList.remove("hidden");
    renderCategoryNav();
    loadEntries();

    clearInterval(state.totpTimer);
    state.totpTimer = setInterval(() => {
      if (state.token && state.entries.some((e) => e.totp)) loadEntries();
    }, 10000);

    clearInterval(state.statusTimer);
    state.statusTimer = setInterval(checkStatus, 10000);
  }

  function renderCategoryNav() {
    $("#cat-nav").innerHTML = state.categories
      .map(
        (c) =>
          `<button class="nav-item ${state.category === c ? "active" : ""}" data-cat="${esc(c)}">${esc(c)}</button>`
      )
      .join("");
    $("#e-category").innerHTML = state.categories
      .map((c) => `<option value="${esc(c)}">${esc(c)}</option>`)
      .join("");
  }

  async function loadEntries() {
    const params = new URLSearchParams();
    if (state.search.trim()) params.set("search", state.search.trim());
    if (state.filterMode === "favorites") params.set("favorites", "1");
    if (state.category !== "all") params.set("category", state.category);

    const { entries } = await api(`/api/entries?${params.toString()}`);
    state.entries = entries;
    renderEntries();
  }

  function renderEntries() {
    const box = $("#entries-list");
    if (!state.entries.length) {
      box.innerHTML = `<div class="entry-card"><p class="muted">No entries match your view. Click "+ New Entry" to add one.</p></div>`;
      return;
    }

    box.innerHTML = state.entries
      .map((e) => {
        const revealed = state.revealedIds.has(e.id);
        const masked = e.password ? "•".repeat(Math.min(18, e.password.length)) : "(empty)";
        const gradeClass = `grade-${(e.strength?.label || "weak").toLowerCase()}`;
        return `
        <article class="entry-card">
          <div class="entry-top">
            <div>
              <div class="entry-title-row">
                <span class="entry-title">${e.favorite ? "⭐ " : ""}${esc(e.title)}</span>
                <span class="pill">${esc(e.category)}</span>
                <span class="pill ${gradeClass}">${esc(e.strength?.label || "")} (${e.strength?.entropy_bits || 0}b)</span>
              </div>
              <div class="entry-sub">
                ${e.username ? `<span>${esc(e.username)}</span>` : ""}
                ${e.url ? ` · <a href="${esc(e.url)}" target="_blank" rel="noopener">${esc(e.url)}</a>` : ""}
              </div>
            </div>
            <div class="inline-row">
              ${e.username ? `<button class="btn btn-ghost btn-sm" data-copy-user="${e.id}">Copy User</button>` : ""}
              <button class="btn btn-ghost btn-sm" data-edit="${e.id}">✏️</button>
              <button class="btn btn-ghost btn-sm" data-del="${e.id}">🗑️</button>
            </div>
          </div>

          <div class="secret-bar">
            <span class="secret-val mono">${esc(revealed ? e.password : masked)}</span>
            <button class="btn btn-ghost btn-sm" data-reveal="${e.id}">${revealed ? "🙈 Hide" : "👁️ Show"}</button>
            <button class="btn btn-primary btn-sm" data-copy-pw="${e.id}">📋 Copy</button>
            ${
              e.totp
                ? `<button class="totp-pill mono" data-copy-totp="${esc(e.totp.code)}" title="Click to copy 2FA code">2FA ${esc(e.totp.code)} (${e.totp.remaining}s)</button>`
                : ""
            }
          </div>

          ${e.notes ? `<p class="muted">${esc(e.notes)}</p>` : ""}
        </article>`;
      })
      .join("");
  }

  // ── Modals ──────────────────────────────────────────────────────────────

  function openEntryModal(entry = null) {
    $("#entry-id").value = entry ? entry.id : "";
    $("#entry-modal-title").textContent = entry ? "Edit Vault Entry" : "New Vault Entry";
    $("#e-title").value = entry ? entry.title : "";
    $("#e-category").value = entry ? entry.category : "Login";
    $("#e-user").value = entry ? entry.username : "";
    $("#e-url").value = entry ? entry.url : "";
    $("#e-pass").value = entry ? entry.password : "";
    $("#e-totp").value = entry ? entry.totp_secret : "";
    $("#e-notes").value = entry ? entry.notes : "";
    $("#e-fav").checked = Boolean(entry?.favorite);
    $("#entry-modal").classList.remove("hidden");
    $("#e-title").focus();
  }

  async function runGenerator(mode = "password") {
    const params = new URLSearchParams({ mode });
    if (mode === "password") {
      params.set("length", $("#gen-len").value);
      params.set("symbols", $("#gen-sym").checked ? "1" : "0");
      params.set("no_ambig", $("#gen-no-ambig").checked ? "1" : "0");
    }
    const res = await api(`/api/generate?${params.toString()}`);
    $("#gen-result").textContent = res.password;
    $("#gen-strength").textContent = `Strength: ${res.strength.label} (${res.strength.entropy_bits} bits of entropy)`;
  }

  async function openAudit() {
    const a = await api("/api/audit");
    $("#audit-body").innerHTML = `
      <div class="audit-grid">
        <div class="audit-kpi"><span class="muted">Security Score</span><strong>${a.overall_score}/100</strong></div>
        <div class="audit-kpi"><span class="muted">Weak</span><strong>${a.weak_count}</strong></div>
        <div class="audit-kpi"><span class="muted">Reused</span><strong>${a.reused_count}</strong></div>
        <div class="audit-kpi"><span class="muted">2FA Enabled</span><strong>${a.with_2fa_count}/${a.total_entries}</strong></div>
      </div>
      ${a.weak.length ? `<h4 style="margin-bottom:6px;">Weak Passwords</h4><p class="muted" style="margin-bottom:12px;">${a.weak.map((w) => `${esc(w.title)} (${w.entropy_bits}b)`).join(", ")}</p>` : ""}
      ${a.reused.length ? `<h4 style="margin-bottom:6px;">Reused Passwords</h4><p class="muted" style="margin-bottom:12px;">${a.reused.map((r) => `${esc(r.title)} (used ${r.reuse_count}×)`).join(", ")}</p>` : ""}
      ${a.stale.length ? `<h4 style="margin-bottom:6px;">Older than 180 Days</h4><p class="muted">${a.stale.map((s) => esc(s.title)).join(", ")}</p>` : ""}
      ${!a.weak.length && !a.reused.length && !a.stale.length ? `<p class="muted">All stored passwords look strong and unique!</p>` : ""}
    `;
    $("#audit-modal").classList.remove("hidden");
  }

  // ── Events ──────────────────────────────────────────────────────────────

  $("#auth-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const pw = $("#master-pw").value;
    $("#auth-error").classList.add("hidden");
    try {
      if (!state.initialized) {
        if (pw !== $("#master-pw-confirm").value) {
          throw new Error("Master passwords do not match.");
        }
        const res = await api("/api/init", {
          method: "POST",
          body: JSON.stringify({ master_password: pw }),
        });
        state.token = res.token;
        toast("Encrypted vault created!");
      } else {
        const res = await api("/api/unlock", {
          method: "POST",
          body: JSON.stringify({ master_password: pw }),
        });
        state.token = res.token;
      }
      enterUnlockedUI();
    } catch (err) {
      $("#auth-error").textContent = err.message;
      $("#auth-error").classList.remove("hidden");
    }
  });

  $("#btn-lock").addEventListener("click", async () => {
    await fetch("/api/lock", { method: "POST" }).catch(() => {});
    forceLockUI("Vault locked.");
  });

  $("#btn-new-entry").addEventListener("click", () => openEntryModal());
  $("#btn-close-entry").addEventListener("click", () => $("#entry-modal").classList.add("hidden"));
  $("#btn-cancel-entry").addEventListener("click", () => $("#entry-modal").classList.add("hidden"));
  $("#entry-modal .modal-backdrop").addEventListener("click", () => $("#entry-modal").classList.add("hidden"));

  $("#btn-inline-gen").addEventListener("click", async () => {
    const res = await api("/api/generate?mode=password&length=22&symbols=1");
    $("#e-pass").value = res.password;
  });

  $("#entry-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const id = $("#entry-id").value;
    const payload = {
      title: $("#e-title").value.trim(),
      category: $("#e-category").value,
      username: $("#e-user").value.trim(),
      url: $("#e-url").value.trim(),
      password: $("#e-pass").value,
      totp_secret: $("#e-totp").value.trim(),
      notes: $("#e-notes").value.trim(),
      favorite: $("#e-fav").checked,
    };
    try {
      if (id) {
        await api(`/api/entries/${id}`, { method: "PUT", body: JSON.stringify(payload) });
        toast("Entry updated & re-encrypted");
      } else {
        await api("/api/entries", { method: "POST", body: JSON.stringify(payload) });
        toast("Entry saved to encrypted vault");
      }
      $("#entry-modal").classList.add("hidden");
      loadEntries();
    } catch (err) {
      toast(err.message);
    }
  });

  $("#entries-list").addEventListener("click", async (e) => {
    const rev = e.target.closest("[data-reveal]");
    if (rev) {
      const id = rev.dataset.reveal;
      if (state.revealedIds.has(id)) state.revealedIds.delete(id);
      else state.revealedIds.add(id);
      renderEntries();
      return;
    }
    const cpw = e.target.closest("[data-copy-pw]");
    if (cpw) {
      const item = state.entries.find((x) => x.id === cpw.dataset.copyPw);
      if (item) copySecret(item.password, "Password");
      return;
    }
    const cusr = e.target.closest("[data-copy-user]");
    if (cusr) {
      const item = state.entries.find((x) => x.id === cusr.dataset.copyUser);
      if (item) copySecret(item.username, "Username");
      return;
    }
    const ctotp = e.target.closest("[data-copy-totp]");
    if (ctotp) {
      copySecret(ctotp.dataset.copyTotp, "2FA Code");
      return;
    }
    const ed = e.target.closest("[data-edit]");
    if (ed) {
      const item = state.entries.find((x) => x.id === ed.dataset.edit);
      if (item) openEntryModal(item);
      return;
    }
    const del = e.target.closest("[data-del]");
    if (del) {
      if (!confirm("Permanently delete this entry from the vault?")) return;
      await api(`/api/entries/${del.dataset.del}`, { method: "DELETE" });
      toast("Entry deleted");
      loadEntries();
    }
  });

  $$(".nav-item[data-filter]").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.filterMode = btn.dataset.filter;
      state.category = "all";
      $$(".nav-item").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      loadEntries();
    });
  });

  $("#cat-nav").addEventListener("click", (e) => {
    const btn = e.target.closest("[data-cat]");
    if (!btn) return;
    state.filterMode = "all";
    state.category = btn.dataset.cat;
    $$(".nav-item").forEach((b) => b.classList.remove("active"));
    btn.classList.add("active");
    loadEntries();
  });

  let searchTimer;
  $("#search-input").addEventListener("input", (e) => {
    clearTimeout(searchTimer);
    searchTimer = setTimeout(() => {
      state.search = e.target.value;
      loadEntries();
    }, 150);
  });

  $("#btn-open-gen").addEventListener("click", () => {
    $("#gen-modal").classList.remove("hidden");
    runGenerator("password");
  });
  $("#btn-close-gen").addEventListener("click", () => $("#gen-modal").classList.add("hidden"));
  $("#gen-modal .modal-backdrop").addEventListener("click", () => $("#gen-modal").classList.add("hidden"));
  $("#gen-len").addEventListener("input", (e) => {
    $("#gen-len-val").textContent = e.target.value;
    runGenerator("password");
  });
  $("#btn-gen-pw").addEventListener("click", () => runGenerator("password"));
  $("#btn-gen-phrase").addEventListener("click", () => runGenerator("passphrase"));
  $("#btn-gen-copy").addEventListener("click", () => copySecret($("#gen-result").textContent, "Generated password"));

  $("#btn-open-audit").addEventListener("click", openAudit);
  $("#btn-close-audit").addEventListener("click", () => $("#audit-modal").classList.add("hidden"));
  $("#audit-modal .modal-backdrop").addEventListener("click", () => $("#audit-modal").classList.add("hidden"));

  $("#btn-open-security").addEventListener("click", () => $("#sec-modal").classList.remove("hidden"));
  $("#btn-close-sec").addEventListener("click", () => $("#sec-modal").classList.add("hidden"));
  $("#sec-modal .modal-backdrop").addEventListener("click", () => $("#sec-modal").classList.add("hidden"));

  $("#btn-download-backup").addEventListener("click", async () => {
    const res = await fetch("/api/backup", { headers: { "X-Vault-Token": state.token } });
    const blob = await res.blob();
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = `keyfort-backup-${new Date().toISOString().slice(0, 10)}.kf`;
    a.click();
    toast("Encrypted backup downloaded");
  });

  $("#input-restore").addEventListener("change", (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const pw = prompt("Enter the Master Password for that backup file:");
    if (!pw) {
      e.target.value = "";
      return;
    }
    const reader = new FileReader();
    reader.onload = async () => {
      try {
        const res = await api("/api/restore", {
          method: "POST",
          body: JSON.stringify({ vault_base64: reader.result, master_password: pw }),
        });
        toast(`Merged ${res.imported} encrypted entry(s)`);
        loadEntries();
      } catch (err) {
        toast(`Restore failed: ${err.message}`);
      } finally {
        e.target.value = "";
      }
    };
    reader.readAsDataURL(file);
  });

  $("#change-master-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      await api("/api/change-master", {
        method: "POST",
        body: JSON.stringify({
          current_password: $("#cm-current").value,
          new_password: $("#cm-new").value,
        }),
      });
      $("#change-master-form").reset();
      toast("Master password updated & vault re-encrypted!");
    } catch (err) {
      toast(err.message);
    }
  });

  const savedTheme = localStorage.getItem("kf_theme") || "dark";
  document.documentElement.setAttribute("data-theme", savedTheme);
  $("#btn-theme").textContent = savedTheme === "dark" ? "☀️" : "🌙";
  $("#btn-theme").addEventListener("click", () => {
    const next = document.documentElement.getAttribute("data-theme") === "dark" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", next);
    localStorage.setItem("kf_theme", next);
    $("#btn-theme").textContent = next === "dark" ? "☀️" : "🌙";
  });

  checkStatus();
})();
