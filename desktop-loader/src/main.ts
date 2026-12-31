import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { getCurrentWebview } from "@tauri-apps/api/webview";
import { open } from "@tauri-apps/plugin-dialog";

interface UsbmuxdHealth {
  reachable: boolean;
  daemon_endpoint: string;
  device_count: number;
  guidance: string;
}

interface DiagnosticsPayload {
  os: string;
  usbmuxd: UsbmuxdHealth;
  default_source_url: string;
}

interface ConnectedDevice {
  udid: string;
  device_id: number;
  connection_type: string;
  device_name: string;
  product_type: string;
  ios_version: string;
  paired: boolean;
  developer_mode_enabled: boolean | null;
}

interface TrustedPhoneNumber {
  id: number;
  number_with_dial_code: string;
  push_mode: string;
  last_two_digits: string;
}

interface AuthResult {
  status: "Authenticated" | "TwoFactorRequired";
  apple_id: string;
  adsid: string | null;
  two_factor_method: string | null;
  active_anisette_node: string;
  available_apps: string[];
  trusted_phone_numbers: TrustedPhoneNumber[];
}

interface SavedAccountInfo {
  apple_id: string;
  has_valid_session: boolean;
  has_saved_password: boolean;
  has_cached_cert: boolean;
  selected_team_id: string | null;
  is_active: boolean;
  cert_serial: string | null;
  cert_team_id: string | null;
  cert_expiry_epoch: number | null;
  allow_cert_rotation: boolean;
}

interface CertStatus {
  apple_id: string;
  team_id: string;
  cached_serial: string | null;
  cached_team_id: string | null;
  cached_expiry_epoch: number | null;
  live_certs: DevelopmentCertificateInfo[];
  verdict: "ready" | "mint" | "foreign" | "replace" | "stale" | "offline" | string;
  allow_cert_rotation: boolean;
  message: string;
}

interface ImportedP12Summary {
  serial: string;
  team_id: string;
  expiry_epoch: number;
}

interface DeveloperTeam {
  team_id: string;
  name: string;
  team_type: string;
  status: string;
  is_free_personal: boolean;
  selected: boolean;
}

interface AnisetteNodeStatus {
  id: string;
  name: string;
  url: string;
  platform: string;
  healthy: boolean;
  last_latency_ms: number | null;
  last_error: string | null;
}

interface IpaMetadata {
  app_name: string;
  bundle_id: string;
  version: string;
  build_version: string;
  executable_name: string;
  minimum_os_version: string;
}

interface DevelopmentCertificateInfo {
  serial_number: string;
  name: string;
  machine_name: string;
  expiration_date: string;
  status_code: number;
  is_zerostore: boolean;
}

interface AppIdRecord {
  app_id_id: string;
  identifier: string;
  name: string;
}

interface SigningIdentityExportPayload {
  bundle_path: string;
  p12_path: string | null;
  p12_password: string | null;
}

interface ImportedSessionSummary {
  apple_id: string;
  has_adi_pb: boolean;
  has_cached_cert: boolean;
  has_session_tokens: boolean;
  selected_team_id: string | null;
  mobiledevicepairing_bytes: number[] | null;
  rppairing_bytes: number[] | null;
}

interface LanRelayStatus {
  running: boolean;
  bind_addr: string;
  lan_url: string;
  apple_id: string | null;
  udid: string | null;
}

interface ProgressEvent {
  percent: number;
  stage: string;
}

let activeAppleId: string | null = null;
let hasValidSession = false;
let desktopSessionLocked = true;
let antiLockTimer: number | null = null;
let antiLockUntilMs = 0;
let selectedTeamId: string | null = null;
let selectedUdid: string | null = null;
let currentIpaPath: string | null = null;
let queuedTweaks: string[] = [];
let twoFactorUseSms = false;

const el = <T extends HTMLElement>(id: string): T =>
  document.getElementById(id) as T;

function notify(message: string, isError = false) {
  const toast = el("toast-bar");
  toast.textContent = message;
  toast.className = `toast${isError ? " err" : ""}`;
  setFooter(message, isError ? 0 : undefined);
}

function handleSessionExpiredIfNeeded(message: string) {
  const lower = message.toLowerCase();
  if (lower.includes("(1100)") || lower.includes("session has expired")) {
    hasValidSession = false;
    syncAuthDisplay(activeAppleId, false);
    void loadSavedAccounts();
  }
}

function setFooter(text: string, percent?: number) {
  el("footer-status").textContent = text;
  if (typeof percent === "number") {
    el("global-progress-fill").style.width = `${Math.max(0, Math.min(100, percent))}%`;
  }
}

function syncAuthModalLock() {
  const locked = hasValidSession && desktopSessionLocked;
  const emailInput = el<HTMLInputElement>("auth-email");
  const pwInput = el<HTMLInputElement>("auth-password");
  const togglePwBtn = el<HTMLButtonElement>("btn-toggle-auth-password");
  const signInBtn = el<HTMLButtonElement>("btn-auth-signin");
  const unlockBtn = el<HTMLButtonElement>("btn-auth-unlock");
  const repairBtn = el<HTMLButtonElement>("btn-auth-repair");

  emailInput.disabled = locked;
  pwInput.disabled = locked;
  togglePwBtn.disabled = locked;
  if (locked) {
    pwInput.type = "password";
    togglePwBtn.textContent = "Show";
  }
  repairBtn.disabled = locked;
  unlockBtn.classList.toggle("hidden", !locked);
  signInBtn.classList.toggle("hidden", locked);

  if (locked) {
    setInlineAlert("auth-error", "Session Locked — no re-login needed while active. Click 'Unlock Re-Login' only if you want to switch or re-authenticate.", true);
  }
  updateAntiLockButtonState();
}

function updateAntiLockButtonState() {
  const signInBtn = el<HTMLButtonElement>("btn-auth-signin");
  const remaining = Math.max(0, Math.ceil((antiLockUntilMs - Date.now()) / 1000));
  if (remaining > 0) {
    const mins = Math.floor(remaining / 60);
    const secs = String(remaining % 60).padStart(2, "0");
    signInBtn.disabled = true;
    signInBtn.textContent = `Anti-Lock Wait (${mins}:${secs})`;
    if (antiLockTimer === null) {
      antiLockTimer = window.setInterval(updateAntiLockButtonState, 1000);
    }
  } else {
    if (antiLockTimer !== null) {
      window.clearInterval(antiLockTimer);
      antiLockTimer = null;
    }
    signInBtn.disabled = false;
    if (signInBtn.textContent?.startsWith("Anti-Lock Wait")) {
      signInBtn.textContent = "Sign In";
    }
  }
}

function applyAntiLockFromMessage(msg: string) {
  const match = msg.match(/\((\d+)s\)/);
  if (match) {
    const secs = Number(match[1]);
    if (Number.isFinite(secs) && secs > 0) {
      antiLockUntilMs = Date.now() + secs * 1000;
      updateAntiLockButtonState();
    }
  }
}

function openModal(id: string) {
  const modal = el(id);
  modal.querySelectorAll<HTMLElement>(".inline-alert").forEach((box) => {
    box.textContent = "";
    box.className = "inline-alert hidden";
  });
  modal.classList.remove("hidden");
  if (id === "modal-auth") {
    syncAuthModalLock();
  }
}

function closeModal(id: string) {
  el(id).classList.add("hidden");
}

document.querySelectorAll<HTMLElement>("[data-close]").forEach((btn) => {
  btn.addEventListener("click", () => closeModal(btn.dataset.close!));
});

function switchTab(tab: "install" | "account") {
  el("view-install").classList.toggle("hidden", tab !== "install");
  el("view-account").classList.toggle("hidden", tab !== "account");
  el("nav-install").classList.toggle("active", tab === "install");
  el("nav-account").classList.toggle("active", tab === "account");
  if (tab === "account") {
    refreshDevices();
    refreshPortalDrawer();
  }
}

el("nav-install").addEventListener("click", () => switchTab("install"));
el("nav-account").addEventListener("click", () => switchTab("account"));

// USB & Device Discovery
async function refreshDevices() {
  try {
    const diag = await invoke<DiagnosticsPayload>("get_diagnostics");
    const srcInput = el<HTMLInputElement>("setting-source-url");
    if (!srcInput.value) srcInput.value = diag.default_source_url;
    el("diag-summary").textContent = diag.usbmuxd.guidance;

    const pill = el("pill-device");
    const pillText = el("pill-device-text");
    const inlineName = el("install-device-name");
    const inlineBadge = el("install-device-badge");

    if (!diag.usbmuxd.reachable) {
      pill.className = "status-pill pill-warn sidebar-device-pill";
      pillText.textContent = "USB Driver Offline";
      inlineName.textContent = "Start Apple Mobile Device Service";
      inlineBadge.textContent = "Offline";
      inlineBadge.className = "mini-pill pill-warn";
      el<HTMLSelectElement>("device-select").innerHTML = "";
      el("dev-mode-badge").textContent = "Start Apple Mobile Device Service / usbmuxd";
      return;
    }

    const devices = await invoke<ConnectedDevice[]>("list_devices");
    const sel = el<HTMLSelectElement>("device-select");
    sel.innerHTML = "";

    if (devices.length === 0) {
      selectedUdid = null;
      pill.className = "status-pill pill-warn sidebar-device-pill";
      pillText.textContent = "No iPhone";
      inlineName.textContent = "Plug in iPhone via USB & tap Trust";
      inlineBadge.textContent = "Waiting";
      inlineBadge.className = "mini-pill pill-warn";
      el("dev-mode-badge").textContent = "Connect iPhone & Tap Trust";
      return;
    }

    for (const d of devices) {
      const opt = document.createElement("option");
      opt.value = d.udid;
      opt.textContent = `${d.device_name} (iOS ${d.ios_version} • ${d.connection_type})`;
      sel.appendChild(opt);
    }

    const current = devices.find((d) => d.udid === selectedUdid) ?? devices[0];
    selectedUdid = current.udid;
    sel.value = current.udid;
    pill.className = "status-pill pill-ok sidebar-device-pill";
    pillText.textContent = `${current.device_name} • Ready`;
    inlineName.textContent = `${current.device_name} (iOS ${current.ios_version})`;
    inlineBadge.textContent = "Connected";
    inlineBadge.className = "mini-pill pill-ok";
    el("dev-mode-badge").textContent =
      current.developer_mode_enabled === true
        ? "Developer Mode ON"
        : current.developer_mode_enabled === false
          ? "Developer Mode OFF"
          : "Developer Mode: Check iPhone";
  } catch (err) {
    const msg = String(err);
    handleSessionExpiredIfNeeded(msg);
    notify(msg, true);
  }
}

el<HTMLSelectElement>("device-select").addEventListener("change", (e) => {
  selectedUdid = (e.target as HTMLSelectElement).value || null;
  refreshDevices();
});

function syncAuthDisplay(email: string | null, signedIn: boolean) {
  const pill = el("pill-auth");
  const pillText = el("pill-auth-text");
  const inlineEmail = el("install-auth-email");
  const inlineBtn = el("btn-inline-auth");
  const accountCopy = el("account-status-copy");

  if (email && signedIn) {
    el<HTMLInputElement>("auth-email").value = email;
    pill.className = "status-pill pill-ok";
    pillText.textContent = "Ready";
    inlineEmail.textContent = email;
    inlineBtn.textContent = "Switch";
    accountCopy.textContent = `Signed in as ${email}`;
  } else if (email) {
    el<HTMLInputElement>("auth-email").value = email;
    pill.className = "status-pill pill-warn";
    pillText.textContent = "Sign In Needed";
    inlineEmail.textContent = email;
    inlineBtn.textContent = "Sign In";
    accountCopy.textContent = `${email} requires re-authentication`;
  } else {
    pill.className = "status-pill pill-accent-soft";
    pillText.textContent = "Sign In";
    inlineEmail.textContent = "Not signed in yet";
    inlineBtn.textContent = "Sign In";
    accountCopy.textContent = "Sign in to load your developer teams.";
  }
}

// Auth, Keychain Credentials & Teams
function escapeHtml(text: string): string {
  return text
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

async function loadSavedAccounts() {
  const listEl = document.getElementById("saved-accounts-list");
  if (!listEl) return;
  try {
    const accounts = await invoke<SavedAccountInfo[]>("list_saved_accounts");
    listEl.innerHTML = "";
    if (!accounts.length) {
      listEl.innerHTML = `<div class="muted" style="font-size:12px;">No saved accounts yet.</div>`;
      return;
    }
    for (const acc of accounts) {
      const row = document.createElement("div");
      row.className = "list-row";
      const badges = [
        acc.is_active ? "Active" : "",
        acc.has_valid_session ? "Session" : "Needs Sign-In",
        acc.has_cached_cert ? "Cert" : "",
        acc.has_saved_password ? "PW Saved" : "",
      ]
        .filter(Boolean)
        .join(" • ");
      const expiry = acc.cert_expiry_epoch
        ? new Date(acc.cert_expiry_epoch * 1000).toISOString().slice(0, 10)
        : "";
      const certLine = acc.has_cached_cert
        ? `Cert ${acc.cert_serial ?? "?"}${acc.cert_team_id ? ` • Team ${acc.cert_team_id}` : ""}${expiry ? ` • Exp ${expiry}` : ""} • ${acc.allow_cert_rotation ? "Rotation UNLOCKED" : "Cert lock ON"}`
        : "No certificate yet — minted on first install";
      row.innerHTML = `
        <div style="min-width:0;flex:1;">
          <strong style="display:block;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${escapeHtml(acc.apple_id)}</strong>
          <small class="muted">${escapeHtml(badges)}</small>
          <small class="muted mono" style="display:block;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${escapeHtml(certLine)}</small>
        </div>
        <div class="row-gap" style="flex-shrink:0;">
          <button class="btn-glass-sm" data-switch="${escapeHtml(acc.apple_id)}">${acc.is_active ? "Use" : "Switch"}</button>
          <button class="btn-ghost-sm" data-remove="${escapeHtml(acc.apple_id)}">Remove</button>
        </div>
      `;
      row.querySelector("[data-switch]")?.addEventListener("click", async () => {
        try {
          const switched = await invoke<SavedAccountInfo>("switch_account", { appleId: acc.apple_id });
          activeAppleId = switched.apple_id;
          // Drop the previous account's team immediately — loadTeams() will
          // re-pick this account's own team (prevents 3170 cross-account leak).
          selectedTeamId = switched.selected_team_id ?? null;
          hasValidSession = switched.has_valid_session;
          syncAuthDisplay(switched.apple_id, switched.has_valid_session);
          el<HTMLInputElement>("auth-email").value = switched.apple_id;
          const savedPw = await invoke<string | null>("get_saved_password", { appleId: acc.apple_id });
          el<HTMLInputElement>("auth-password").value = savedPw ?? "";
          if (switched.has_valid_session) {
            await loadTeams();
            await refreshPortalDrawer();
            notify(`Switched to ${switched.apple_id}`);
          } else {
            openModal("modal-auth");
            notify(savedPw ? `Loaded saved credentials for ${switched.apple_id}` : `Enter password for ${switched.apple_id}`);
          }
          await loadSavedAccounts();
        } catch (err) {
          notify(String(err), true);
        }
      });
      row.querySelector("[data-remove]")?.addEventListener("click", async () => {
        try {
          await invoke("remove_saved_account", { appleId: acc.apple_id });
          await refreshAuthAndCluster();
          notify(`Removed ${acc.apple_id}`);
        } catch (err) {
          notify(String(err), true);
        }
      });
      listEl.appendChild(row);
    }
  } catch (err) {
    listEl.innerHTML = `<div class="muted" style="font-size:12px;">${escapeHtml(String(err))}</div>`;
  }
}

async function refreshAuthAndCluster() {
  try {
    const auth = await invoke<{ active_apple_id: string | null; has_valid_session: boolean }>("get_auth_state");
    activeAppleId = auth.active_apple_id;
    hasValidSession = auth.has_valid_session;
    syncAuthDisplay(auth.active_apple_id, auth.has_valid_session);
    if (auth.active_apple_id && auth.has_valid_session) {
      await loadTeams();
    }
    await loadSavedAccounts();

    const nodes = await invoke<AnisetteNodeStatus[]>("refresh_anisette_health");
    const healthyCount = nodes.filter((n) => n.healthy).length;
    const clusterPill = el("adi-cluster-pill");
    clusterPill.textContent =
      healthyCount > 0
        ? `Anisette Cluster: ${healthyCount}/${nodes.length} Healthy`
        : "Anisette Cluster: Offline";
    clusterPill.className = `mini-pill ${healthyCount > 0 ? "pill-ok" : "pill-warn"}`;

    const list = el("anisette-health-list");
    list.innerHTML = "";
    for (const n of nodes) {
      const row = document.createElement("div");
      row.className = "clean-row";
      row.innerHTML = `<span>${n.name} (${n.platform.toUpperCase()})</span><span class="mono muted">${n.last_latency_ms ? `${n.last_latency_ms} ms` : "down"}</span>`;
      list.appendChild(row);
    }
  } catch (err) {
    const msg = String(err);
    handleSessionExpiredIfNeeded(msg);
    notify(msg, true);
  }
}

async function loadTeams() {
  if (!activeAppleId) return;
  try {
    const teams = await invoke<DeveloperTeam[]>("list_teams", { appleId: activeAppleId });
    const sel = el<HTMLSelectElement>("team-select");
    sel.innerHTML = teams
      .map(
        (t) =>
          `<option value="${escapeHtml(t.team_id)}">${escapeHtml(t.name)} (${t.is_free_personal ? "Personal Team • Free" : escapeHtml(t.team_type)})</option>`,
      )
      .join("");
    // Per-account team: never carry the previous account's team ID over.
    // A stale ID (e.g. your own team while signed in as a friend) makes
    // Apple return 3170 "Unable to find a team… to which you belong".
    const belongs = selectedTeamId && teams.some((t) => t.team_id === selectedTeamId);
    if (!belongs) {
      const picked = teams.find((t) => t.selected) ?? teams[0];
      selectedTeamId = picked ? picked.team_id : null;
    }
    if (selectedTeamId) sel.value = selectedTeamId;
    el("team-picker-wrap").classList.toggle("hidden", teams.length === 0);
  } catch (err) {
    const msg = String(err);
    handleSessionExpiredIfNeeded(msg);
    notify(msg, true);
  }
}

el<HTMLSelectElement>("team-select").addEventListener("change", async (e) => {
  const newId = (e.target as HTMLSelectElement).value;
  if (!activeAppleId || !newId) return;
  try {
    await invoke("select_team", { appleId: activeAppleId, teamId: newId });
    selectedTeamId = newId;
    notify(`Team switched to ${newId}`);
  } catch (err) {
    const msg = String(err);
    handleSessionExpiredIfNeeded(msg);
    notify(msg, true);
  }
});

// Single 6-digit 2FA input & inline feedback helpers
function setInlineAlert(id: string, message: string | null, isOk = false) {
  const box = el(id);
  if (!message) {
    box.textContent = "";
    box.className = "inline-alert hidden";
    return;
  }
  box.textContent = message;
  box.className = `inline-alert${isOk ? " ok" : ""}`;
}

const tfaCodeInput = el<HTMLInputElement>("tfa-code-input");
tfaCodeInput.addEventListener("input", () => {
  tfaCodeInput.value = tfaCodeInput.value.replace(/\D/g, "").slice(0, 6);
});
tfaCodeInput.addEventListener("keydown", (ev) => {
  if (ev.key === "Enter") {
    el<HTMLButtonElement>("btn-verify-2fa").click();
  }
});

el<HTMLInputElement>("auth-password").addEventListener("keydown", (ev) => {
  if (ev.key === "Enter") {
    el<HTMLButtonElement>("btn-auth-signin").click();
  }
});

el("btn-toggle-auth-password").addEventListener("click", () => {
  const pwInput = el<HTMLInputElement>("auth-password");
  const btn = el<HTMLButtonElement>("btn-toggle-auth-password");
  const showing = pwInput.type === "text";
  pwInput.type = showing ? "password" : "text";
  btn.textContent = showing ? "Show" : "Hide";
  btn.setAttribute("aria-label", showing ? "Show password" : "Hide password");
});

function setSmsMode(sms: boolean, expandPanel = sms) {
  twoFactorUseSms = sms;
  el("sms-phone-row").classList.toggle("hidden", !expandPanel);
  el("tfa-subtitle").textContent = sms
    ? "Enter the 6-digit SMS code sent to your trusted phone."
    : "Enter the 6-digit code shown on your Apple device.";
}

el("btn-resend-trusted").addEventListener("click", async () => {
  const btn = el<HTMLButtonElement>("btn-resend-trusted");
  btn.disabled = true;
  btn.textContent = "Sending...";
  try {
    await invoke("request_trusted_device_2fa");
    setSmsMode(false, false);
    setInlineAlert("tfa-error", "Push notification sent to your Apple device. Enter the 6 digits above.", true);
    tfaCodeInput.focus();
  } catch (err) {
    setInlineAlert("tfa-error", String(err));
  } finally {
    btn.disabled = false;
    btn.textContent = "Resend to Apple device";
  }
});

el("btn-toggle-sms-panel").addEventListener("click", () => {
  const panel = el("sms-phone-row");
  const opening = panel.classList.contains("hidden");
  panel.classList.toggle("hidden", !opening);
  if (!opening) {
    setSmsMode(false, false);
  }
});

function show2faModal(res: AuthResult) {
  const sel = el<HTMLSelectElement>("tfa-phone-select");
  sel.innerHTML = "";
  if (res.trusted_phone_numbers.length === 0) {
    const opt = document.createElement("option");
    opt.value = "1";
    opt.textContent = "Default Trusted Phone (#1)";
    sel.appendChild(opt);
  } else {
    for (const p of res.trusted_phone_numbers) {
      const opt = document.createElement("option");
      opt.value = String(p.id);
      opt.textContent = `${p.number_with_dial_code}`;
      sel.appendChild(opt);
    }
  }
  setInlineAlert("tfa-error", null);
  setSmsMode(res.two_factor_method === "sms");
  tfaCodeInput.value = "";
  openModal("modal-2fa");
  tfaCodeInput.focus();
}

el("btn-auth-signin").addEventListener("click", async () => {
  const appleId = el<HTMLInputElement>("auth-email").value.trim();
  const password = el<HTMLInputElement>("auth-password").value;
  if (!appleId || !password) {
    return setInlineAlert("auth-error", "Enter your Apple ID email and password.");
  }

  const btn = el<HTMLButtonElement>("btn-auth-signin");
  btn.disabled = true;
  btn.textContent = "Signing In...";
  setInlineAlert("auth-error", null);
  setFooter("Authenticating Apple ID...", 25);
  try {
    const savePassword = el<HTMLInputElement>("toggle-save-creds").checked;
    const res = await invoke<AuthResult>("sign_in", { appleId, password, savePassword });
    activeAppleId = res.apple_id;
    // New/different account: forget the previous account's team selection.
    selectedTeamId = null;
    if (res.status === "TwoFactorRequired") {
      hasValidSession = false;
      closeModal("modal-auth");
      show2faModal(res);
      setFooter("Enter 6-digit Apple 2FA verification code", 50);
    } else {
      hasValidSession = res.available_apps.includes("com.apple.gs.xcode.auth");
      if (hasValidSession) desktopSessionLocked = true;
      syncAuthDisplay(res.apple_id, hasValidSession);
      closeModal("modal-auth");
      await loadTeams();
      await loadSavedAccounts();
      notify(`Signed in via ${res.active_anisette_node} • 365-Day Cert Ready`);
      setFooter("Ready • Signed In & Guided Install Active", 100);
    }
  } catch (err) {
    const msg = String(err);
    applyAntiLockFromMessage(msg);
    setInlineAlert("auth-error", msg);
    notify(msg, true);
  } finally {
    btn.disabled = false;
    btn.textContent = "Sign In";
    updateAntiLockButtonState();
  }
});

el("btn-auth-unlock").addEventListener("click", () => {
  desktopSessionLocked = false;
  setInlineAlert("auth-error", null);
  syncAuthModalLock();
});

el("btn-send-sms").addEventListener("click", async () => {
  const phoneId = Number(el<HTMLSelectElement>("tfa-phone-select").value || "1");
  const btn = el<HTMLButtonElement>("btn-send-sms");
  btn.disabled = true;
  btn.textContent = "Sending...";
  try {
    await invoke("request_sms_2fa", { phoneId });
    setSmsMode(true, true);
    setInlineAlert("tfa-error", "SMS verification code sent. Enter the 6 digits above.", true);
    tfaCodeInput.focus();
  } catch (err) {
    setInlineAlert("tfa-error", String(err));
  } finally {
    btn.disabled = false;
    btn.textContent = "Send SMS";
  }
});

el("btn-verify-2fa").addEventListener("click", async () => {
  const code = tfaCodeInput.value.trim();
  if (code.length !== 6) {
    return setInlineAlert("tfa-error", "Enter all 6 verification digits.");
  }
  const phoneId = Number(el<HTMLSelectElement>("tfa-phone-select").value || "1");
  const btn = el<HTMLButtonElement>("btn-verify-2fa");
  btn.disabled = true;
  btn.textContent = "Verifying & Signing In...";
  setInlineAlert("tfa-error", null);
  try {
    const res = await invoke<AuthResult>("submit_2fa", {
      code,
      isSms: twoFactorUseSms,
      phoneId,
    });
    activeAppleId = res.apple_id;
    hasValidSession = res.available_apps.includes("com.apple.gs.xcode.auth");
    closeModal("modal-2fa");
    syncAuthDisplay(res.apple_id, hasValidSession);
    await loadTeams();
    await loadSavedAccounts();
    notify(`2FA Verified • Credentials & Cert saved in Keychain`);
    setFooter("Ready • Signed In & Guided Install Active", 100);
  } catch (err) {
    const msg = String(err);
    if (msg.includes("2FA code was accepted")) {
      closeModal("modal-2fa");
      tfaCodeInput.value = "";
    }
    setInlineAlert("tfa-error", msg);
    notify(msg, true);
  } finally {
    btn.disabled = false;
    btn.textContent = "Verify & Continue";
  }
});

el("btn-reset-anisette").addEventListener("click", async () => {
  const emailVal = el<HTMLInputElement>("auth-email").value.trim() || activeAppleId;
  const btn = el<HTMLButtonElement>("btn-reset-anisette");
  btn.disabled = true;
  btn.textContent = "Resetting...";
  try {
    const newId = await invoke<string>("reset_anisette_state", { appleId: emailVal || null });
    antiLockUntilMs = 0;
    updateAntiLockButtonState();
    const msg = newId
      ? `Fresh Anisette Device ID (${newId.slice(0, 8)}...) created. 365-day cert preserved — ready to Sign In.`
      : "Anisette node health reset — ready to Sign In.";
    setInlineAlert("auth-error", msg, true);
    notify(msg);
  } catch (err) {
    const msg = String(err);
    setInlineAlert("auth-error", msg);
    notify(msg, true);
  } finally {
    btn.disabled = false;
    btn.textContent = "Reset Anisette";
  }
});

el("btn-auth-repair").addEventListener("click", async () => {
  if (!activeAppleId) return notify("Sign in with an Apple ID first.", true);
  try {
    const ok = await invoke<boolean>("repair_session", { appleId: activeAppleId });
    hasValidSession = false;
    desktopSessionLocked = false;
    syncAuthDisplay(activeAppleId, false);
    syncAuthModalLock();
    notify(`Login reset cleanly (device identity preserved: ${ok}). Enter password & Sign In again.`);
  } catch (err) {
    const msg = String(err);
    handleSessionExpiredIfNeeded(msg);
    notify(msg, true);
  }
});

// One-Click Install ZeroStore
el("btn-install-zerostore").addEventListener("click", async () => {
  if (!activeAppleId || !hasValidSession) {
    openModal("modal-auth");
    return notify("Enter your Apple ID password and click Sign In first.", true);
  }
  if (!selectedUdid) {
    switchTab("account");
    return notify("Connect your iPhone via USB and tap Trust.", true);
  }

  setFooter("Bootstrapping ZeroStore onto iPhone...", 10);
  try {
    const res = await invoke<{ signed_bundle_id: string }>("bootstrap_zerostore", {
      appleId: activeAppleId,
      teamId: selectedTeamId,
      udid: selectedUdid,
      localIpaPath: el<HTMLInputElement>("setting-local-ipa").value.trim() || null,
      customBundleId: null,
      sourceUrl: el<HTMLInputElement>("setting-source-url").value.trim() || null,
    });
    notify(`ZeroStore (${res.signed_bundle_id}) installed, paired & logged in!`);
    setFooter("ZeroStore Ready on iPhone • Pairing & Session Synced", 100);
  } catch (err) {
    const msg = String(err);
    handleSessionExpiredIfNeeded(msg);
    notify(msg, true);
  }
});

// Drop Zone & Tweak Injection
function renderTweaks() {
  const chips = el("tweak-chips");
  chips.innerHTML = "";
  for (const t of queuedTweaks) {
    const name = t.split(/[/\\]/).pop() || t;
    const chip = document.createElement("span");
    chip.className = "chip";
    chip.innerHTML = `${name} <button title="Remove">&times;</button>`;
    chip.querySelector("button")?.addEventListener("click", () => {
      queuedTweaks = queuedTweaks.filter((p) => p !== t);
      renderTweaks();
    });
    chips.appendChild(chip);
  }
}

async function handleSelectedIpa(path: string) {
  try {
    const meta = await invoke<IpaMetadata>("inspect_ipa", { ipaPath: path });
    currentIpaPath = path;
    el("loaded-app-name").textContent = meta.app_name;
    el("loaded-app-version").textContent = `v${meta.version}`;
    el("loaded-original-id").textContent = meta.bundle_id;
    el("drop-empty").classList.add("hidden");
    el("drop-loaded").classList.remove("hidden");
    renderTweaks();
  } catch (err) {
    const msg = String(err);
    handleSessionExpiredIfNeeded(msg);
    notify(msg, true);
  }
}

el("btn-browse-file").addEventListener("click", async () => {
  const chosen = await open({
    multiple: true,
    filters: [{ name: "iOS Apps & Tweaks", extensions: ["ipa", "dylib", "deb"] }],
  });
  const paths = Array.isArray(chosen) ? chosen : typeof chosen === "string" ? [chosen] : [];
  for (const p of paths) {
    const lower = p.toLowerCase();
    if (lower.endsWith(".ipa")) {
      await handleSelectedIpa(p);
    } else if (lower.endsWith(".dylib") || lower.endsWith(".deb")) {
      if (!queuedTweaks.includes(p)) queuedTweaks.push(p);
      renderTweaks();
    }
  }
});

el("btn-add-tweak").addEventListener("click", async () => {
  const chosen = await open({
    multiple: true,
    filters: [{ name: "Tweaks", extensions: ["dylib", "deb"] }],
  });
  if (Array.isArray(chosen)) {
    queuedTweaks = Array.from(new Set([...queuedTweaks, ...chosen]));
    renderTweaks();
  }
});

el("btn-clear-ipa").addEventListener("click", () => {
  currentIpaPath = null;
  queuedTweaks = [];
  el<HTMLInputElement>("input-bundle-id").value = "";
  el<HTMLInputElement>("input-display-name").value = "";
  el("drop-loaded").classList.add("hidden");
  el("drop-empty").classList.remove("hidden");
});

el("btn-sign-install").addEventListener("click", async () => {
  if (!activeAppleId || !hasValidSession) {
    openModal("modal-auth");
    return notify("Enter your Apple ID password and click Sign In first.", true);
  }
  if (!selectedUdid) {
    switchTab("account");
    return notify("Connect your iPhone via USB first.", true);
  }
  if (!currentIpaPath) return;

  try {
    const meta = await invoke<IpaMetadata>("sideload_ipa", {
      appleId: activeAppleId,
      teamId: selectedTeamId,
      udid: selectedUdid,
      ipaPath: currentIpaPath,
      customBundleId: el<HTMLInputElement>("input-bundle-id").value.trim() || null,
      customDisplayName: el<HTMLInputElement>("input-display-name").value.trim() || null,
      tweakPaths: queuedTweaks,
    });
    notify(`Installed ${meta.app_name} (${meta.bundle_id})!`);
    setFooter("Ready • 365-Day Cert Active", 100);
  } catch (err) {
    const msg = String(err);
    handleSessionExpiredIfNeeded(msg);
    notify(msg, true);
  }
});

// Certs, App IDs & Private Wi-Fi Relay
async function refreshPortalDrawer() {
  if (!activeAppleId || !selectedTeamId) {
    el("certs-list").innerHTML = `<p class="muted">Sign in with Apple ID to manage certificates.</p>`;
    el("appids-list").innerHTML = `<p class="muted">Sign in with Apple ID to view App IDs.</p>`;
    return;
  }
  try {
    const [certs, appIds] = await Promise.all([
      invoke<DevelopmentCertificateInfo[]>("list_certificates", {
        appleId: activeAppleId,
        teamId: selectedTeamId,
      }),
      invoke<AppIdRecord[]>("list_app_ids", {
        appleId: activeAppleId,
        teamId: selectedTeamId,
      }),
    ]);

    const certsEl = el("certs-list");
    certsEl.innerHTML = certs.length === 0 ? `<p class="muted">No active development certificates.</p>` : "";
    for (const c of certs) {
      const row = document.createElement("div");
      row.className = "clean-row";
      row.innerHTML = `<div><strong>${c.name}</strong><div class="mono muted">${c.machine_name} • ${c.serial_number}</div></div><button class="btn-danger-xs">Revoke</button>`;
      row.querySelector("button")?.addEventListener("click", async () => {
        try {
          await invoke("revoke_certificate", {
            appleId: activeAppleId,
            teamId: selectedTeamId,
            serialNumber: c.serial_number,
          });
          await refreshPortalDrawer();
          notify(`Revoked ${c.serial_number}`);
        } catch (err) {
          notify(String(err), true);
        }
      });
      certsEl.appendChild(row);
    }

    el("appid-count").textContent = `${appIds.length} of 10`;
    const appsEl = el("appids-list");
    appsEl.innerHTML = appIds.length === 0 ? `<p class="muted">No registered App IDs.</p>` : "";
    for (const a of appIds) {
      const row = document.createElement("div");
      row.className = "clean-row";
      row.innerHTML = `<div><strong>${a.name}</strong><div class="mono muted">${a.identifier}</div></div><button class="btn-danger-xs">Delete</button>`;
      row.querySelector("button")?.addEventListener("click", async () => {
        try {
          await invoke("delete_app_id", {
            appleId: activeAppleId,
            teamId: selectedTeamId,
            appIdId: a.app_id_id,
          });
          await refreshPortalDrawer();
          notify(`Deleted ${a.identifier}`);
        } catch (err) {
          notify(String(err), true);
        }
      });
      appsEl.appendChild(row);
    }
  } catch (err) {
    const msg = String(err);
    handleSessionExpiredIfNeeded(msg);
    notify(msg, true);
  }
}

function updateRelayUI(status: LanRelayStatus) {
  el<HTMLInputElement>("toggle-relay").checked = status.running;
  const badge = el("relay-badge");
  if (status.running) {
    badge.textContent = "Active";
    badge.className = "mini-pill pill-ok";
    el("relay-url-display").textContent = status.lan_url;
  } else {
    badge.textContent = "Stopped";
    badge.className = "mini-pill";
    el("relay-url-display").textContent = "Start Wi-Fi Relay to serve /v3/get_headers & /pairing";
  }
}

el<HTMLInputElement>("toggle-relay").addEventListener("change", async (e) => {
  const checked = (e.target as HTMLInputElement).checked;
  try {
    const status = checked
      ? await invoke<LanRelayStatus>("start_lan_relay", {
          appleId: activeAppleId,
          udid: selectedUdid,
        })
      : await invoke<LanRelayStatus>("stop_lan_relay");
    updateRelayUI(status);
    notify(status.running ? `Wi-Fi Relay active at ${status.lan_url}` : "Wi-Fi Relay stopped.");
  } catch (err) {
    (e.target as HTMLInputElement).checked = !checked;
    notify(String(err), true);
  }
});

// Navigation, Quick Step Actions & Account Controls
el("pill-device").addEventListener("click", () => switchTab("account"));
el("pill-auth").addEventListener("click", () => openModal("modal-auth"));
el("btn-inline-auth").addEventListener("click", () => openModal("modal-auth"));
el("btn-account-signin").addEventListener("click", () => openModal("modal-auth"));
el("btn-quick-refresh-usb").addEventListener("click", refreshDevices);
el("btn-settings").addEventListener("click", () => openModal("modal-settings"));
el("btn-save-settings").addEventListener("click", () => closeModal("modal-settings"));
el("btn-refresh-usb").addEventListener("click", refreshDevices);
el("btn-refresh-portal").addEventListener("click", refreshPortalDrawer);
async function refreshCertStatusPanel() {
  const copy = el("cert-status-copy");
  const verdictEl = el("cert-status-verdict");
  const toggle = el<HTMLInputElement>("toggle-cert-rotation");
  if (!activeAppleId || !selectedTeamId) {
    copy.textContent = "Sign in and pick a team to check this account's certificate.";
    verdictEl.textContent = "";
    return;
  }
  try {
    const status = await invoke<CertStatus>("get_cert_status", {
      appleId: activeAppleId,
      teamId: selectedTeamId,
    });
    toggle.checked = status.allow_cert_rotation;
    copy.textContent = status.message;
    verdictEl.textContent = `Verdict: ${status.verdict} • Team ${status.team_id}${status.cached_serial ? ` • Cached ${status.cached_serial}` : ""}`;
  } catch (err) {
    copy.textContent = String(err);
  }
}
el("btn-refresh-cert-status").addEventListener("click", refreshCertStatusPanel);
el<HTMLInputElement>("toggle-cert-rotation").addEventListener("change", async (e) => {
  if (!activeAppleId) return;
  const allow = (e.target as HTMLInputElement).checked;
  try {
    await invoke("set_cert_lock", { appleId: activeAppleId, allowRotation: allow });
    notify(
      allow
        ? `Cert rotation UNLOCKED for ${activeAppleId} — next mint may revoke a foreign cert.`
        : `Cert lock ON for ${activeAppleId} — foreign certs will never be revoked.`,
    );
    await loadSavedAccounts();
    await refreshCertStatusPanel();
  } catch (err) {
    (e.target as HTMLInputElement).checked = !allow;
    notify(String(err), true);
  }
});
el("btn-import-p12").addEventListener("click", async () => {
  if (!activeAppleId) return notify("Sign in with your Apple ID first.", true);
  const chosen = await open({
    multiple: false,
    filters: [{ name: "PKCS#12 Certificate", extensions: ["p12", "pfx"] }],
  });
  if (typeof chosen !== "string") return;
  const password = prompt(`Password for this .p12 (leave empty if none)?`) ?? "";
  try {
    const summary = await invoke<ImportedP12Summary>("import_signing_p12", {
      appleId: activeAppleId,
      p12Path: chosen,
      password,
      teamId: selectedTeamId || null,
    });
    notify(`Imported cert ${summary.serial} (team ${summary.team_id}) for ${activeAppleId}`);
    await loadSavedAccounts();
    await refreshCertStatusPanel();
    await refreshPortalDrawer();
  } catch (err) {
    notify(String(err), true);
  }
});
el("btn-export-identity").addEventListener("click", async () => {
  if (!activeAppleId) return notify("Sign in with your Apple ID first.", true);
  try {
    const res = await invoke<SigningIdentityExportPayload>("export_signing_identity", {
      appleId: activeAppleId,
    });
    el("identity-status-copy").textContent = res.p12_path
      ? `Exported ${res.p12_path} (password: ${res.p12_password})`
      : `Exported ${res.bundle_path} (no cached certificate yet)`;
    notify(res.p12_path ? `Saved .p12 to ${res.p12_path}` : `Saved session bundle to ${res.bundle_path}`);
  } catch (err) {
    const msg = String(err);
    handleSessionExpiredIfNeeded(msg);
    notify(msg, true);
  }
});
el("btn-import-identity").addEventListener("click", async () => {
  const chosen = await open({
    multiple: false,
    filters: [{ name: "ZeroLoader Session", extensions: ["zsbundle", "json"] }],
  });
  if (typeof chosen !== "string") return;
  try {
    const summary = await invoke<ImportedSessionSummary>("import_signing_identity", { path: chosen });
    el("identity-status-copy").textContent = `Imported ${summary.apple_id} — cert: ${summary.has_cached_cert ? "yes" : "no"}, tokens: ${summary.has_session_tokens ? "yes" : "no"}`;
    notify(`Imported session for ${summary.apple_id}`);
    await refreshAuthAndCluster();
    await refreshPortalDrawer();
  } catch (err) {
    const msg = String(err);
    handleSessionExpiredIfNeeded(msg);
    notify(msg, true);
  }
});
el("btn-reveal-devmode").addEventListener("click", async () => {
  if (!selectedUdid) return notify("No USB iPhone selected.", true);
  try {
    await invoke("reveal_developer_mode", { udid: selectedUdid });
    notify("Developer Mode option revealed in iPhone Settings -> Privacy & Security.");
  } catch (err) {
    const msg = String(err);
    handleSessionExpiredIfNeeded(msg);
    notify(msg, true);
  }
});
el("btn-pick-local-zerostore").addEventListener("click", async () => {
  const chosen = await open({ filters: [{ name: "ZeroStore IPA", extensions: ["ipa"] }] });
  if (typeof chosen === "string") {
    el<HTMLInputElement>("setting-local-ipa").value = chosen;
  }
});

async function boot() {
  await listen<ProgressEvent>("bootstrap-progress", (ev) => {
    setFooter(`${ev.payload.stage} (${ev.payload.percent}%)`, ev.payload.percent);
  });
  await listen<ProgressEvent>("sideload-progress", (ev) => {
    setFooter(`${ev.payload.stage} (${ev.payload.percent}%)`, ev.payload.percent);
  });

  await getCurrentWebview().onDragDropEvent(async (ev) => {
    const dz = el("drop-zone");
    if (ev.payload.type === "over") {
      dz.classList.add("drag-over");
    } else if (ev.payload.type === "leave") {
      dz.classList.remove("drag-over");
    } else if (ev.payload.type === "drop") {
      dz.classList.remove("drag-over");
      for (const p of ev.payload.paths) {
        const lower = p.toLowerCase();
        if (lower.endsWith(".ipa")) {
          await handleSelectedIpa(p);
        } else if (lower.endsWith(".dylib") || lower.endsWith(".deb")) {
          if (!queuedTweaks.includes(p)) queuedTweaks.push(p);
          renderTweaks();
        }
      }
    }
  });

  await Promise.all([
    refreshDevices(),
    refreshAuthAndCluster(),
    invoke<LanRelayStatus>("get_lan_relay_status").then(updateRelayUI).catch(() => {}),
  ]);
}

boot();
