(() => {
  const state = {
    token: sessionStorage.getItem("keyfort-token") || "",
    status: null,
    entries: [],
    selectedId: null,
    revealed: false,
    activeView: "vault",
    activeCategory: "All",
    favoritesOnly: false,
    editingId: null,
    genMode: "password",
    lockTimer: null,
    totpTimer: null,
    clipTimer: null,
  };

  const els = {
    gateView: document.getElementById("gate-view"),
    workspaceView: document.getElementById("workspace-view"),
    gateSubtitle: document.getElementById("gate-subtitle"),
    gateCipherSpec: document.getElementById("gate-cipher-spec"),
    gateError: document.getElementById("gate-error"),
    gateErrorText: document.getElementById("gate-error-text"),
    gateForm: document.getElementById("gate-form"),
    gatePassword: document.getElementById("gate-password"),
    gateConfirmGroup: document.getElementById("gate-confirm-group"),
    gateConfirmPassword: document.getElementById("gate-confirm-password"),
    gateSubmitBtn: document.getElementById("gate-submit-btn"),
    gateThemeToggle: document.getElementById("gate-theme-toggle"),
    themeToggle: document.getElementById("theme-toggle"),
    lockCountdown: document.getElementById("lock-countdown"),
    lockVaultBtn: document.getElementById("lock-vault-btn"),
    categoryList: document.getElementById("category-list"),
    clipboardBanner: document.getElementById("clipboard-banner"),
    clipboardTimer: document.getElementById("clipboard-timer"),
    clearClipboardNowBtn: document.getElementById("clear-clipboard-now-btn"),
    workspaceError: document.getElementById("workspace-error"),
    workspaceErrorText: document.getElementById("workspace-error-text"),
    viewVault: document.getElementById("view-vault"),
    viewAudit: document.getElementById("view-audit"),
    viewGenerator: document.getElementById("view-generator"),
    viewImport: document.getElementById("view-import"),
    searchInput: document.getElementById("search-input"),
    newEntryBtn: document.getElementById("new-entry-btn"),
    entriesList: document.getElementById("entries-list"),
    entriesEmpty: document.getElementById("entries-empty"),
    inspectorEmpty: document.getElementById("inspector-empty"),
    inspectorCard: document.getElementById("inspector-card"),
    inspMonogram: document.getElementById("insp-monogram"),
    inspCategory: document.getElementById("insp-category"),
    inspFavBadge: document.getElementById("insp-fav-badge"),
    inspTitle: document.getElementById("insp-title"),
    inspEditBtn: document.getElementById("insp-edit-btn"),
    inspDeleteBtn: document.getElementById("insp-delete-btn"),
    inspUsername: document.getElementById("insp-username"),
    copyUsernameBtn: document.getElementById("copy-username-btn"),
    inspPassword: document.getElementById("insp-password"),
    revealPasswordBtn: document.getElementById("reveal-password-btn"),
    copyPasswordBtn: document.getElementById("copy-password-btn"),
    inspStrengthFill: document.getElementById("insp-strength-fill"),
    inspStrengthLabel: document.getElementById("insp-strength-label"),
    inspTotpBox: document.getElementById("insp-totp-box"),
    inspTotpCode: document.getElementById("insp-totp-code"),
    inspTotpRem: document.getElementById("insp-totp-rem"),
    inspTotpBar: document.getElementById("insp-totp-bar"),
    copyTotpBtn: document.getElementById("copy-totp-btn"),
    inspUrl: document.getElementById("insp-url"),
    hibpResultText: document.getElementById("hibp-result-text"),
    hibpCheckBtn: document.getElementById("hibp-check-btn"),
    inspNotesBox: document.getElementById("insp-notes-box"),
    inspNotes: document.getElementById("insp-notes"),
    auditScore: document.getElementById("audit-score"),
    auditWeak: document.getElementById("audit-weak"),
    auditReused: document.getElementById("audit-reused"),
    auditNo2fa: document.getElementById("audit-no2fa"),
    auditFindings: document.getElementById("audit-findings"),
    refreshAuditBtn: document.getElementById("refresh-audit-btn"),
    genOutput: document.getElementById("gen-output"),
    genStrengthBadge: document.getElementById("gen-strength-badge"),
    genCopyBtn: document.getElementById("gen-copy-btn"),
    genUseBtn: document.getElementById("gen-use-btn"),
    genLength: document.getElementById("gen-length"),
    genLenVal: document.getElementById("gen-len-val"),
    genUpper: document.getElementById("gen-upper"),
    genLower: document.getElementById("gen-lower"),
    genDigits: document.getElementById("gen-digits"),
    genSymbols: document.getElementById("gen-symbols"),
    genNoAmbiguous: document.getElementById("gen-no-ambiguous"),
    genWords: document.getElementById("gen-words"),
    genWordsVal: document.getElementById("gen-words-val"),
    genCap: document.getElementById("gen-cap"),
    genNum: document.getElementById("gen-num"),
    genPasswordOpts: document.getElementById("gen-password-opts"),
    genPhraseOpts: document.getElementById("gen-phrase-opts"),
    genRegenerateBtn: document.getElementById("gen-regenerate-btn"),
    csvFileInput: document.getElementById("csv-file-input"),
    csvPasteArea: document.getElementById("csv-paste-area"),
    importCsvBtn: document.getElementById("import-csv-btn"),
    exportBackupBtn: document.getElementById("export-backup-btn"),
    rotatePwForm: document.getElementById("rotate-pw-form"),
    rotCurrent: document.getElementById("rot-current"),
    rotNew: document.getElementById("rot-new"),
    entryModal: document.getElementById("entry-modal"),
    entryModalTitle: document.getElementById("entry-modal-title"),
    entryForm: document.getElementById("entry-form"),
    formTitle: document.getElementById("form-title"),
    formCategory: document.getElementById("form-category"),
    formUsername: document.getElementById("form-username"),
    formPassword: document.getElementById("form-password"),
    formGenBtn: document.getElementById("form-gen-btn"),
    formUrl: document.getElementById("form-url"),
    formTotp: document.getElementById("form-totp"),
    formNotes: document.getElementById("form-notes"),
    formFavorite: document.getElementById("form-favorite"),
    closeEntryModalBtn: document.getElementById("close-entry-modal-btn"),
    cancelEntryModalBtn: document.getElementById("cancel-entry-modal-btn"),
    deleteModal: document.getElementById("delete-modal"),
    deleteModalCopy: document.getElementById("delete-modal-copy"),
    cancelDeleteBtn: document.getElementById("cancel-delete-btn"),
    confirmDeleteBtn: document.getElementById("confirm-delete-btn"),
    toastContainer: document.getElementById("toast-container"),
  };

  function showToast(msg) {
    const el = document.createElement("div");
    el.className = "toast";
    el.textContent = msg;
    els.toastContainer.appendChild(el);
    window.setTimeout(() => el.remove(), 2600);
  }

  function applyTheme(theme) {
    document.documentElement.setAttribute("data-theme", theme);
    localStorage.setItem("keyfort-theme", theme);
  }
  applyTheme(localStorage.getItem("keyfort-theme") || "spruce");

  [els.themeToggle, els.gateThemeToggle].forEach((btn) => {
    btn.addEventListener("click", () => {
      const curr = document.documentElement.getAttribute("data-theme") || "spruce";
      applyTheme(curr === "spruce" ? "light" : "spruce");
    });
  });

  async function apiFetch(url, options = {}) {
    const headers = { ...(options.headers || {}) };
    if (!(options.body instanceof FormData)) {
      headers["Content-Type"] = "application/json";
    }
    if (state.token) {
      headers["X-Vault-Token"] = state.token;
    }
    const res = await fetch(url, { ...options, headers });
    if (res.status === 401 && url !== "/api/unlock" && url !== "/api/init") {
      lockLocally();
      throw new Error("Session locked or expired.");
    }
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      throw new Error(data.detail || data.error || `Request failed (${res.status})`);
    }
    return data;
  }

  function lockLocally() {
    state.token = "";
    sessionStorage.removeItem("keyfort-token");
    state.entries = [];
    state.selectedId = null;
    stopTimers();
    bootstrap();
  }

  function stopTimers() {
    if (state.lockTimer) clearInterval(state.lockTimer);
    if (state.totpTimer) clearInterval(state.totpTimer);
    state.lockTimer = null;
    state.totpTimer = null;
  }

  function startTimers() {
    stopTimers();
    state.lockTimer = window.setInterval(async () => {
      if (!state.status) return;
      state.status.lock_in_seconds = Math.max(0, state.status.lock_in_seconds - 1);
      const mins = String(Math.floor(state.status.lock_in_seconds / 60)).padStart(2, "0");
      const secs = String(state.status.lock_in_seconds % 60).padStart(2, "0");
      els.lockCountdown.textContent = `${mins}:${secs}`;
      if (state.status.lock_in_seconds <= 0) {
        lockLocally();
      }
    }, 1000);

    state.totpTimer = window.setInterval(() => {
      const entry = state.entries.find((e) => e.id === state.selectedId);
      if (!entry || !entry.totp) return;
      const nowSec = Math.floor(Date.now() / 1000);
      const rem = 30 - (nowSec % 30);
      els.inspTotpRem.textContent = `${rem}s`;
      els.inspTotpBar.style.width = `${(rem / 30) * 100}%`;
      if (rem === 30) loadEntries();
    }, 1000);
  }

  function showGate(status) {
    state.status = status;
    els.gateView.hidden = false;
    els.workspaceView.hidden = true;
    els.gateError.hidden = true;
    els.gateCipherSpec.textContent = `${status.cipher_spec || "Argon2id (64 MiB) + AES-256-GCM"} · Localhost Only`;
    if (status.initialized) {
      els.gateSubtitle.textContent = "Enter your master password to decrypt the local vault.";
      els.gateConfirmGroup.hidden = true;
      els.gateSubmitBtn.textContent = "Unlock Vault";
    } else {
      els.gateSubtitle.textContent = "Initialize a new encrypted vault on this machine.";
      els.gateConfirmGroup.hidden = false;
      els.gateSubmitBtn.textContent = "Create Encrypted Vault";
    }
  }

  async function showWorkspace() {
    els.gateView.hidden = true;
    els.workspaceView.hidden = false;
    els.workspaceError.hidden = true;
    await loadEntries();
    startTimers();
    runGenerator();
  }

  async function bootstrap() {
    const status = await apiFetch("/api/status");
    state.status = status;
    if (status.unlocked && state.token) {
      try {
        await showWorkspace();
        return;
      } catch {
        // Fall back to gate
      }
    }
    showGate(status);
  }

  // Gate form submit
  els.gateForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    els.gateError.hidden = true;
    const pw = els.gatePassword.value;
    if (!pw) {
      els.gateErrorText.textContent = "Master password is required.";
      els.gateError.hidden = false;
      return;
    }
    if (!state.status.initialized) {
      if (pw.length < 8) {
        els.gateErrorText.textContent = "Master password must be at least 8 characters.";
        els.gateError.hidden = false;
        return;
      }
      if (pw !== els.gateConfirmPassword.value) {
        els.gateErrorText.textContent = "Master passwords do not match.";
        els.gateError.hidden = false;
        return;
      }
    }
    try {
      const endpoint = state.status.initialized ? "/api/unlock" : "/api/init";
      const data = await apiFetch(endpoint, {
        method: "POST",
        body: JSON.stringify({ master_password: pw }),
      });
      state.token = data.token;
      state.status = data.status;
      sessionStorage.setItem("keyfort-token", state.token);
      els.gateForm.reset();
      await showWorkspace();
    } catch (err) {
      els.gateErrorText.textContent = err.message;
      els.gateError.hidden = false;
    }
  });

  els.lockVaultBtn.addEventListener("click", async () => {
    await fetch("/api/lock", { method: "POST" }).catch(() => {});
    lockLocally();
  });

  // View navigation
  function switchView(view) {
    state.activeView = view;
    document.querySelectorAll(".nav-item").forEach((n) => {
      n.classList.toggle("is-active", n.dataset.view === view);
    });
    els.viewVault.hidden = view !== "vault";
    els.viewAudit.hidden = view !== "audit";
    els.viewGenerator.hidden = view !== "generator";
    els.viewImport.hidden = view !== "import";
    if (view === "audit") loadAudit();
    if (view === "generator") runGenerator();
  }

  document.querySelectorAll(".nav-item").forEach((btn) => {
    btn.addEventListener("click", () => switchView(btn.dataset.view));
  });

  // Entries loading & rendering
  async function loadEntries() {
    const params = new URLSearchParams();
    if (els.searchInput.value.trim()) params.set("q", els.searchInput.value.trim());
    if (state.favoritesOnly) params.set("favorites", "true");
    if (state.activeCategory !== "All") params.set("category", state.activeCategory);

    const data = await apiFetch(`/api/entries?${params.toString()}`);
    state.entries = data.entries || [];
    state.status = data.status || state.status;
    renderCategorySidebar();
    renderEntriesDirectory();
    if (state.selectedId && !state.entries.some((e) => e.id === state.selectedId)) {
      state.selectedId = state.entries[0] ? state.entries[0].id : null;
    } else if (!state.selectedId && state.entries[0]) {
      state.selectedId = state.entries[0].id;
    }
    renderInspector();
  }

  function renderCategorySidebar() {
    const cats = ["All", "Favorites", "Login", "Developer", "Finance", "Work", "Social", "Secure Note"];
    els.categoryList.innerHTML = "";
    cats.forEach((cat) => {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "cat-btn";
      const isFav = cat === "Favorites";
      const active = isFav ? state.favoritesOnly : !state.favoritesOnly && state.activeCategory === cat;
      if (active) btn.classList.add("is-active");
      btn.textContent = cat;
      btn.addEventListener("click", () => {
        if (isFav) {
          state.favoritesOnly = true;
          state.activeCategory = "All";
        } else {
          state.favoritesOnly = false;
          state.activeCategory = cat;
        }
        switchView("vault");
        loadEntries();
      });
      els.categoryList.appendChild(btn);
    });
  }

  function monogramFor(title) {
    const parts = String(title || "KF").trim().split(/\s+/);
    if (parts.length >= 2) return (parts[0][0] + parts[1][0]).toUpperCase();
    return String(title || "KF").slice(0, 2).toUpperCase();
  }

  function renderEntriesDirectory() {
    els.entriesList.innerHTML = "";
    els.entriesEmpty.hidden = state.entries.length > 0;
    state.entries.forEach((entry) => {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "entry-item";
      if (entry.id === state.selectedId) btn.classList.add("is-selected");
      btn.innerHTML = `
        <div class="entry-left">
          <div class="monogram">${escapeHtml(monogramFor(entry.title))}</div>
          <div style="min-width:0;">
            <div class="entry-name">${escapeHtml(entry.title)}</div>
            <div class="entry-user">${escapeHtml(entry.username || entry.category)}</div>
          </div>
        </div>
        <div class="entry-badges">
          ${entry.totp ? '<span class="badge badge-brass">2FA</span>' : ""}
        </div>
      `;
      btn.addEventListener("click", () => {
        state.selectedId = entry.id;
        state.revealed = false;
        renderEntriesDirectory();
        renderInspector();
      });
      els.entriesList.appendChild(btn);
    });
  }

  function renderInspector() {
    const entry = state.entries.find((e) => e.id === state.selectedId);
    if (!entry) {
      els.inspectorEmpty.hidden = false;
      els.inspectorCard.hidden = true;
      return;
    }
    els.inspectorEmpty.hidden = true;
    els.inspectorCard.hidden = false;

    els.inspMonogram.textContent = monogramFor(entry.title);
    els.inspCategory.textContent = entry.category || "Login";
    els.inspFavBadge.hidden = !entry.favorite;
    els.inspTitle.textContent = entry.title;
    els.inspUsername.textContent = entry.username || "—";
    els.inspPassword.textContent = state.revealed
      ? entry.password || "(empty)"
      : "•".repeat(Math.max(10, Math.min(18, (entry.password || "").length)));
    els.revealPasswordBtn.textContent = state.revealed ? "Hide" : "Reveal";

    const st = entry.strength || { score: 0, label: "Empty", entropy_bits: 0 };
    const pct = Math.min(100, Math.max(8, (st.score || 0) * 20));
    els.inspStrengthFill.style.width = `${pct}%`;
    els.inspStrengthLabel.textContent = `${st.label} (${st.entropy_bits} bits)`;

    if (entry.totp) {
      els.inspTotpBox.hidden = false;
      const code = entry.totp.code;
      els.inspTotpCode.textContent = `${code.slice(0, 3)} ${code.slice(3)}`;
      els.inspTotpRem.textContent = `${entry.totp.remaining}s`;
      els.inspTotpBar.style.width = `${(entry.totp.remaining / 30) * 100}%`;
    } else {
      els.inspTotpBox.hidden = true;
    }

    if (entry.url) {
      els.inspUrl.textContent = entry.url;
      els.inspUrl.href = entry.url;
    } else {
      els.inspUrl.textContent = "—";
      els.inspUrl.removeAttribute("href");
    }

    els.hibpResultText.textContent = "Sends only 5-char SHA-1 prefix locally.";
    if (entry.notes) {
      els.inspNotesBox.hidden = false;
      els.inspNotes.textContent = entry.notes;
    } else {
      els.inspNotesBox.hidden = true;
    }
  }

  function escapeHtml(text) {
    return String(text)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  // Sensitive Clipboard with 20s Auto-Clear
  async function copySensitive(value, label) {
    if (!value) return;
    try {
      await navigator.clipboard.writeText(value);
    } catch {
      // Ignore permission restriction in headless contexts
    }
    showToast(`Copied ${label}`);
    if (state.clipTimer) clearInterval(state.clipTimer);
    let secs = 20;
    els.clipboardTimer.textContent = `${secs}s`;
    els.clipboardBanner.hidden = false;
    state.clipTimer = window.setInterval(() => {
      secs -= 1;
      els.clipboardTimer.textContent = `${secs}s`;
      if (secs <= 0) clearClipboardNow();
    }, 1000);
  }

  async function clearClipboardNow() {
    if (state.clipTimer) {
      clearInterval(state.clipTimer);
      state.clipTimer = null;
    }
    try {
      await navigator.clipboard.writeText("");
    } catch {
      // Ignore
    }
    els.clipboardBanner.hidden = true;
  }

  els.clearClipboardNowBtn.addEventListener("click", clearClipboardNow);

  els.copyUsernameBtn.addEventListener("click", () => {
    const entry = state.entries.find((e) => e.id === state.selectedId);
    if (entry) copySensitive(entry.username, "username");
  });

  els.copyPasswordBtn.addEventListener("click", () => {
    const entry = state.entries.find((e) => e.id === state.selectedId);
    if (entry) copySensitive(entry.password, "password");
  });

  els.copyTotpBtn.addEventListener("click", () => {
    const entry = state.entries.find((e) => e.id === state.selectedId);
    if (entry && entry.totp) copySensitive(entry.totp.code, "2FA code");
  });

  els.revealPasswordBtn.addEventListener("click", () => {
    state.revealed = !state.revealed;
    renderInspector();
  });

  els.hibpCheckBtn.addEventListener("click", async () => {
    const entry = state.entries.find((e) => e.id === state.selectedId);
    if (!entry) return;
    els.hibpCheckBtn.disabled = true;
    try {
      const res = await apiFetch("/api/breach-check", {
        method: "POST",
        body: JSON.stringify({ entry_id: entry.id }),
      });
      if (!res.checked) {
        els.hibpResultText.textContent = res.error || "Offline (could not reach HIBP).";
      } else if (res.breached) {
        els.hibpResultText.textContent = `Exposed ${res.pwned_count} time(s) in known breaches. Rotate immediately.`;
      } else {
        els.hibpResultText.textContent = `0 matches found (prefix ${res.prefix} checked).`;
      }
    } catch (err) {
      els.hibpResultText.textContent = err.message;
    } finally {
      els.hibpCheckBtn.disabled = false;
    }
  });

  els.searchInput.addEventListener("input", () => loadEntries());

  // Create / Edit Modal
  function openEntryModal(entry = null, prefillPassword = "") {
    state.editingId = entry ? entry.id : null;
    els.entryModalTitle.textContent = entry ? `Edit ${entry.title}` : "New Vault Entry";
    els.formTitle.value = entry ? entry.title : "";
    els.formCategory.value = entry ? entry.category || "Login" : "Login";
    els.formUsername.value = entry ? entry.username || "" : "";
    els.formPassword.value = entry ? entry.password || "" : prefillPassword;
    els.formUrl.value = entry ? entry.url || "" : "";
    els.formTotp.value = entry ? entry.totp_secret || "" : "";
    els.formNotes.value = entry ? entry.notes || "" : "";
    els.formFavorite.checked = Boolean(entry && entry.favorite);
    els.entryModal.hidden = false;
  }

  els.newEntryBtn.addEventListener("click", () => openEntryModal());
  els.inspEditBtn.addEventListener("click", () => {
    const entry = state.entries.find((e) => e.id === state.selectedId);
    if (entry) openEntryModal(entry);
  });

  [els.closeEntryModalBtn, els.cancelEntryModalBtn].forEach((b) => {
    b.addEventListener("click", () => {
      els.entryModal.hidden = true;
    });
  });

  els.formGenBtn.addEventListener("click", async () => {
    const data = await apiFetch("/api/generate", {
      method: "POST",
      body: JSON.stringify({ mode: "password", length: 22 }),
    });
    els.formPassword.value = data.password;
  });

  els.entryForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    const payload = {
      title: els.formTitle.value.trim(),
      category: els.formCategory.value,
      username: els.formUsername.value.trim(),
      password: els.formPassword.value,
      url: els.formUrl.value.trim(),
      totp_secret: els.formTotp.value.trim(),
      notes: els.formNotes.value.trim(),
      favorite: els.formFavorite.checked,
    };
    try {
      if (state.editingId) {
        const updated = await apiFetch(`/api/entries/${state.editingId}`, {
          method: "PATCH",
          body: JSON.stringify(payload),
        });
        state.selectedId = updated.id;
        showToast("Entry updated.");
      } else {
        const created = await apiFetch("/api/entries", {
          method: "POST",
          body: JSON.stringify(payload),
        });
        state.selectedId = created.id;
        showToast("Entry saved.");
      }
      els.entryModal.hidden = true;
      await loadEntries();
    } catch (err) {
      els.workspaceErrorText.textContent = err.message;
      els.workspaceError.hidden = false;
    }
  });

  // Delete modal
  els.inspDeleteBtn.addEventListener("click", () => {
    const entry = state.entries.find((e) => e.id === state.selectedId);
    if (!entry) return;
    els.deleteModalCopy.textContent = `Permanently delete "${entry.title}" from the encrypted vault?`;
    els.deleteModal.hidden = false;
  });
  els.cancelDeleteBtn.addEventListener("click", () => {
    els.deleteModal.hidden = true;
  });
  els.confirmDeleteBtn.addEventListener("click", async () => {
    if (!state.selectedId) return;
    await apiFetch(`/api/entries/${state.selectedId}`, { method: "DELETE" });
    els.deleteModal.hidden = true;
    state.selectedId = null;
    showToast("Entry deleted.");
    await loadEntries();
  });

  // Security Audit
  async function loadAudit() {
    const report = await apiFetch("/api/audit");
    els.auditScore.textContent = `${report.overall_score ?? report.score ?? 100}/100`;
    els.auditWeak.textContent = String((report.weak || []).length);
    els.auditReused.textContent = String((report.reused || []).length);
    els.auditNo2fa.textContent = String((report.no_2fa || []).length);

    const sections = [
      { title: "Weak Passwords", items: report.weak || [] },
      { title: "Reused Passwords", items: report.reused || [] },
      { title: "Stale (>180 Days)", items: report.stale || [] },
      { title: "Missing 2FA", items: report.no_2fa || [] },
    ];
    els.auditFindings.innerHTML = "";
    sections.forEach((sec) => {
      const card = document.createElement("div");
      card.className = "panel";
      card.innerHTML = `<h3>${sec.title} (${sec.items.length})</h3>`;
      if (sec.items.length === 0) {
        card.innerHTML += '<p class="muted-small">No issues detected.</p>';
      } else {
        sec.items.forEach((it) => {
          const row = document.createElement("div");
          row.className = "audit-item";
          row.innerHTML = `<span>${escapeHtml(it.title)}</span><span class="muted-small">${escapeHtml(it.reason || it.label || "")}</span>`;
          row.addEventListener("click", () => {
            state.selectedId = it.id;
            switchView("vault");
            renderEntriesDirectory();
            renderInspector();
          });
          card.appendChild(row);
        });
      }
      els.auditFindings.appendChild(card);
    });
  }
  els.refreshAuditBtn.addEventListener("click", loadAudit);

  // Generator
  async function runGenerator() {
    const payload =
      state.genMode === "passphrase"
        ? {
            mode: "passphrase",
            words: Number(els.genWords.value),
            capitalize: els.genCap.checked,
            include_number: els.genNum.checked,
          }
        : {
            mode: "password",
            length: Number(els.genLength.value),
            use_upper: els.genUpper.checked,
            use_lower: els.genLower.checked,
            use_digits: els.genDigits.checked,
            use_symbols: els.genSymbols.checked,
            exclude_ambiguous: els.genNoAmbiguous.checked,
          };
    const data = await apiFetch("/api/generate", {
      method: "POST",
      body: JSON.stringify(payload),
    });
    els.genOutput.textContent = data.password;
    els.genStrengthBadge.textContent = `${data.strength.label} · ${data.strength.entropy_bits} bits`;
  }

  document.querySelectorAll("[data-gen-mode]").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll("[data-gen-mode]").forEach((b) => b.classList.remove("is-active"));
      btn.classList.add("is-active");
      state.genMode = btn.dataset.genMode;
      els.genPasswordOpts.hidden = state.genMode !== "password";
      els.genPhraseOpts.hidden = state.genMode !== "passphrase";
      runGenerator();
    });
  });

  els.genLength.addEventListener("input", () => {
    els.genLenVal.textContent = els.genLength.value;
    runGenerator();
  });
  els.genWords.addEventListener("input", () => {
    els.genWordsVal.textContent = els.genWords.value;
    runGenerator();
  });
  [els.genUpper, els.genLower, els.genDigits, els.genSymbols, els.genNoAmbiguous, els.genCap, els.genNum].forEach(
    (chk) => chk.addEventListener("change", runGenerator)
  );
  els.genRegenerateBtn.addEventListener("click", runGenerator);
  els.genCopyBtn.addEventListener("click", () => copySensitive(els.genOutput.textContent, "generated secret"));
  els.genUseBtn.addEventListener("click", () => {
    switchView("vault");
    openEntryModal(null, els.genOutput.textContent || "");
  });

  // CSV Import & Backup
  els.csvFileInput.addEventListener("change", async () => {
    const file = els.csvFileInput.files && els.csvFileInput.files[0];
    if (!file) return;
    const fd = new FormData();
    fd.append("file", file);
    try {
      const res = await apiFetch("/api/import/csv-file", { method: "POST", body: fd });
      showToast(`Imported ${res.imported} ${res.format} entries.`);
      switchView("vault");
      await loadEntries();
    } catch (err) {
      els.workspaceErrorText.textContent = err.message;
      els.workspaceError.hidden = false;
    }
  });

  els.importCsvBtn.addEventListener("click", async () => {
    const csvText = els.csvPasteArea.value.trim();
    if (!csvText) return;
    els.workspaceError.hidden = true;
    try {
      const res = await apiFetch("/api/import/csv", {
        method: "POST",
        body: JSON.stringify({ csv_text: csvText }),
      });
      els.csvPasteArea.value = "";
      showToast(`Imported ${res.imported} ${res.format} entries.`);
      await loadEntries();
    } catch (err) {
      els.workspaceErrorText.textContent = err.message;
      els.workspaceError.hidden = false;
    }
  });

  els.exportBackupBtn.addEventListener("click", async () => {
    const res = await fetch("/api/backup/export", {
      headers: { "X-Vault-Token": state.token },
    });
    if (!res.ok) return;
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "keyfort-backup.kf";
    a.click();
    URL.revokeObjectURL(url);
  });

  els.rotatePwForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    els.workspaceError.hidden = true;
    try {
      await apiFetch("/api/master-password", {
        method: "POST",
        body: JSON.stringify({
          current_password: els.rotCurrent.value,
          new_password: els.rotNew.value,
        }),
      });
      els.rotatePwForm.reset();
      showToast("Master password rotated and vault re-sealed.");
    } catch (err) {
      els.workspaceErrorText.textContent = err.message;
      els.workspaceError.hidden = false;
    }
  });

  bootstrap();
})();
