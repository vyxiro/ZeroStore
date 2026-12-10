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
let selectedTeamId: string | null = null;
let selectedUdid: string | null = null;
let queuedTweaks: string[] = [];

const el = <T extends HTMLElement>(id: string): T =>
  document.getElementById(id) as T;

function showBanner(msg: string, isError = false) {
  const b = el("global-banner");
  b.textContent = msg;
  b.className = `banner ${isError ? "err" : "ok"}`;
}

function selectedDeviceUdid(): string | null {
  const sel = el<HTMLSelectElement>("device-select").value;
  return sel || selectedUdid;
}

// Navigation tabs
document.querySelectorAll<HTMLButtonElement>(".nav-btn").forEach((btn) => {
  btn.addEventListener("click", () => {
    const tab = btn.dataset.tab!;
    document.querySelectorAll(".nav-btn").forEach((b) => b.classList.remove("active"));
    document.querySelectorAll(".tab-panel").forEach((p) => p.classList.remove("active"));
    btn.classList.add("active");
    el(`tab-${tab}`).classList.add("active");
  });
});

async function refreshDiagnosticsAndDevices() {
  try {
    const diag = await invoke<DiagnosticsPayload>("get_diagnostics");
    el("diag-host").textContent = `${diag.os} • ${diag.usbmuxd.daemon_endpoint}`;
    el("diag-guidance").textContent = diag.usbmuxd.guidance;
    const urlInput = el<HTMLInputElement>("bootstrap-source-url");
    if (!urlInput.value) urlInput.value = diag.default_source_url;

    const pill = el("pill-usbmuxd");
    pill.textContent = diag.usbmuxd.reachable
      ? `OK (${diag.usbmuxd.device_count})`
      : "Offline";
    pill.className = `pill ${diag.usbmuxd.reachable ? "pill-ok" : "pill-err"}`;

    if (!diag.usbmuxd.reachable) {
      el("devices-list").innerHTML = `<p class="muted">Start usbmuxd / Apple Mobile Device Service to detect devices.</p>`;
      return;
    }

    const devices = await invoke<ConnectedDevice[]>("list_devices");
    const select = el<HTMLSelectElement>("device-select");
    select.innerHTML = "";
    const container = el("devices-list");
    container.innerHTML = "";

    if (devices.length === 0) {
      container.innerHTML = `<p class="muted">No iOS devices connected yet. Plug in via USB and tap Trust.</p>`;
      el("pill-device").textContent = "None";
      el("pill-device").className = "pill pill-muted";
      return;
    }

    for (const dev of devices) {
      const opt = document.createElement("option");
      opt.value = dev.udid;
      opt.textContent = `${dev.device_name} (iOS ${dev.ios_version} • ${dev.connection_type})`;
      select.appendChild(opt);

      const devModeText =
        dev.developer_mode_enabled === true
          ? "Developer Mode: ON"
          : dev.developer_mode_enabled === false
            ? "Developer Mode: OFF"
            : "Developer Mode: Check Settings";

      const card = document.createElement("div");
      card.className = "item-card";
      card.innerHTML = `
        <div>
          <strong>${dev.device_name}</strong> <span class="pill ${dev.paired ? "pill-ok" : "pill-warn"}">${dev.paired ? "Paired" : "Tap Trust"}</span>
          <div class="mono muted">${dev.product_type} • iOS ${dev.ios_version} • ${dev.connection_type}</div>
          <div class="mono muted">UDID: ${dev.udid} • ${devModeText}</div>
        </div>
        <button class="btn btn-secondary" data-reveal="${dev.udid}">Reveal Dev Mode</button>
      `;
      card.querySelector<HTMLButtonElement>("[data-reveal]")?.addEventListener("click", async () => {
        try {
          await invoke("reveal_developer_mode", { udid: dev.udid });
          showBanner(`Developer Mode toggle revealed on ${dev.device_name} (Settings -> Privacy & Security).`);
        } catch (err) {
          showBanner(String(err), true);
        }
      });
      container.appendChild(card);
    }

    selectedUdid = devices[0].udid;
    select.value = selectedUdid;
    el("pill-device").textContent = devices[0].device_name;
    el("pill-device").className = "pill pill-ok";
  } catch (err) {
    showBanner(String(err), true);
  }
}

el<HTMLSelectElement>("device-select").addEventListener("change", (e) => {
  selectedUdid = (e.target as HTMLSelectElement).value;
});

async function refreshAuthAndAnisette() {
  try {
    const auth = await invoke<{ active_apple_id: string | null; has_valid_session: boolean }>("get_auth_state");
    activeAppleId = auth.active_apple_id;
    const pill = el("pill-auth");
    if (auth.active_apple_id) {
      el<HTMLInputElement>("auth-email").value = auth.active_apple_id;
      pill.textContent = auth.has_valid_session ? auth.active_apple_id : "Session Expired";
      pill.className = `pill ${auth.has_valid_session ? "pill-ok" : "pill-warn"}`;
      if (auth.has_valid_session) {
        await loadDeveloperTeams();
      }
    }
    const nodes = await invoke<AnisetteNodeStatus[]>("refresh_anisette_health");
    const list = el("anisette-list");
    list.innerHTML = "";
    for (const n of nodes) {
      const div = document.createElement("div");
      div.className = "item-card";
      div.innerHTML = `
        <div>
          <strong>${n.name}</strong> <span class="pill ${n.healthy ? "pill-ok" : "pill-warn"}">${n.platform.toUpperCase()}</span>
          <div class="mono muted">${n.url}</div>
          ${n.last_error ? `<div class="mono" style="color:#ff7b72">${n.last_error}</div>` : ""}
        </div>
        <span class="mono muted">${n.last_latency_ms ? `${n.last_latency_ms} ms` : "down"}</span>
      `;
      list.appendChild(div);
    }
  } catch (err) {
    showBanner(String(err), true);
  }
}

async function loadDeveloperTeams() {
  if (!activeAppleId) return;
  try {
    const teams = await invoke<DeveloperTeam[]>("list_teams", { appleId: activeAppleId });
    const list = el("teams-list");
    list.innerHTML = "";
    for (const t of teams) {
      if (t.selected || !selectedTeamId) {
        selectedTeamId = t.team_id;
      }
      const card = document.createElement("div");
      card.className = "item-card";
      card.innerHTML = `
        <div>
          <strong>${t.name}</strong>
          <span class="pill ${t.is_free_personal ? "pill-ok" : "pill-muted"}">${t.is_free_personal ? "Personal Free" : t.team_type}</span>
          <span class="pill pill-muted">${t.status}</span>
          <div class="mono muted">Team ID: ${t.team_id}</div>
        </div>
        <button class="btn ${t.selected ? "btn-primary" : "btn-secondary"}">${t.selected ? "Selected" : "Use Team"}</button>
      `;
      card.querySelector("button")?.addEventListener("click", async () => {
        try {
          await invoke("select_team", { appleId: activeAppleId, teamId: t.team_id });
          selectedTeamId = t.team_id;
          showBanner(`Selected team ${t.name} (${t.team_id}).`);
          await loadDeveloperTeams();
        } catch (err) {
          showBanner(String(err), true);
        }
      });
      list.appendChild(card);
    }
  } catch (err) {
    showBanner(String(err), true);
  }
}

function openTwoFactorModal(res: AuthResult) {
  el("tfa-method-label").textContent = `Method: ${res.two_factor_method ?? "trustedDeviceSecondaryAuth"}`;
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
      opt.textContent = `${p.number_with_dial_code} (${p.push_mode})`;
      sel.appendChild(opt);
    }
  }
  el<HTMLInputElement>("tfa-is-sms").checked = res.two_factor_method === "sms";
  el<HTMLInputElement>("tfa-code").value = "";
  el("modal-2fa").classList.remove("hidden");
}

el("btn-refresh-devices").addEventListener("click", refreshDiagnosticsAndDevices);
el("btn-check-anisette").addEventListener("click", refreshAuthAndAnisette);
el("btn-load-teams").addEventListener("click", loadDeveloperTeams);

el("btn-signin").addEventListener("click", async () => {
  const appleId = el<HTMLInputElement>("auth-email").value.trim();
  const password = el<HTMLInputElement>("auth-password").value;
  if (!appleId || !password) return showBanner("Enter Apple ID and password.", true);

  try {
    const res = await invoke<AuthResult>("sign_in", { appleId, password });
    activeAppleId = res.apple_id;
    if (res.status === "TwoFactorRequired") {
      openTwoFactorModal(res);
      showBanner("Two-factor verification required.");
    } else {
      el("pill-auth").textContent = res.apple_id;
      el("pill-auth").className = "pill pill-ok";
      showBanner(`Signed in as ${res.apple_id} via ${res.active_anisette_node}.`);
      await loadDeveloperTeams();
    }
  } catch (err) {
    showBanner(String(err), true);
  }
});

el("btn-send-sms").addEventListener("click", async () => {
  const phoneId = Number(el<HTMLSelectElement>("tfa-phone-select").value || "1");
  try {
    await invoke("request_sms_2fa", { phoneId });
    el<HTMLInputElement>("tfa-is-sms").checked = true;
    showBanner("SMS verification code requested.");
  } catch (err) {
    showBanner(String(err), true);
  }
});

el("btn-submit-2fa").addEventListener("click", async () => {
  const code = el<HTMLInputElement>("tfa-code").value.trim();
  const isSms = el<HTMLInputElement>("tfa-is-sms").checked;
  const phoneId = Number(el<HTMLSelectElement>("tfa-phone-select").value || "1");
  try {
    const res = await invoke<AuthResult>("submit_2fa", { code, isSms, phoneId });
    el("modal-2fa").classList.add("hidden");
    activeAppleId = res.apple_id;
    el("pill-auth").textContent = res.apple_id;
    el("pill-auth").className = "pill pill-ok";
    showBanner(`2FA verified for ${res.apple_id}.`);
    await loadDeveloperTeams();
  } catch (err) {
    showBanner(String(err), true);
  }
});

el("btn-cancel-2fa").addEventListener("click", () => {
  el("modal-2fa").classList.add("hidden");
});

el("btn-repair-session").addEventListener("click", async () => {
  if (!activeAppleId) return showBanner("No active Apple ID to repair.", true);
  try {
    const adiOk = await invoke<boolean>("repair_session", { appleId: activeAppleId });
    el("pill-auth").textContent = "Repaired (Re-login)";
    el("pill-auth").className = "pill pill-warn";
    showBanner(`Session repaired cleanly (adi.pb & 365-day cert preserved: ${adiOk}).`);
  } catch (err) {
    showBanner(String(err), true);
  }
});

// Bootstrap ZeroStore
el("btn-pick-bootstrap-ipa").addEventListener("click", async () => {
  const chosen = await open({ filters: [{ name: "iOS App Archive", extensions: ["ipa"] }] });
  if (typeof chosen === "string") {
    el<HTMLInputElement>("bootstrap-local-ipa").value = chosen;
  }
});

el("btn-run-bootstrap").addEventListener("click", async () => {
  const udid = selectedDeviceUdid();
  if (!activeAppleId) return showBanner("Sign in to Apple Account first.", true);
  if (!udid) return showBanner("Connect an iOS device over USB first.", true);

  el("bootstrap-progress-wrap").classList.remove("hidden");
  el("bootstrap-result").classList.add("hidden");
  try {
    const result = await invoke("bootstrap_zerostore", {
      appleId: activeAppleId,
      teamId: selectedTeamId,
      udid,
      localIpaPath: el<HTMLInputElement>("bootstrap-local-ipa").value.trim() || null,
      customBundleId: el<HTMLInputElement>("bootstrap-bundle-id").value.trim() || null,
      sourceUrl: el<HTMLInputElement>("bootstrap-source-url").value.trim() || null,
    });
    el("bootstrap-result").textContent = JSON.stringify(result, null, 2);
    el("bootstrap-result").classList.remove("hidden");
    showBanner("ZeroStore bootstrapped and provisioned on iPhone!");
  } catch (err) {
    showBanner(String(err), true);
  }
});

// IPA Sideloader & Drag-and-Drop
function renderTweaks() {
  const wrap = el("tweaks-list");
  wrap.innerHTML = "";
  for (const path of queuedTweaks) {
    const chip = document.createElement("span");
    chip.className = "chip mono";
    chip.textContent = path.split(/[/\\]/).pop() || path;
    wrap.appendChild(chip);
  }
}

async function selectIpaPath(path: string) {
  el<HTMLInputElement>("sideload-ipa-path").value = path;
  try {
    const meta = await invoke<IpaMetadata>("inspect_ipa", { ipaPath: path });
    el("sideload-ipa-meta").textContent = `${meta.app_name} v${meta.version} (${meta.bundle_id})`;
  } catch (err) {
    showBanner(String(err), true);
  }
}

el("btn-pick-ipa").addEventListener("click", async () => {
  const chosen = await open({ filters: [{ name: "iOS App", extensions: ["ipa"] }] });
  if (typeof chosen === "string") await selectIpaPath(chosen);
});

el("btn-pick-tweaks").addEventListener("click", async () => {
  const chosen = await open({
    multiple: true,
    filters: [{ name: "Tweaks", extensions: ["dylib", "deb"] }],
  });
  if (Array.isArray(chosen)) {
    queuedTweaks = Array.from(new Set([...queuedTweaks, ...chosen]));
    renderTweaks();
  }
});

el("btn-clear-tweaks").addEventListener("click", () => {
  queuedTweaks = [];
  renderTweaks();
});

el("btn-sideload-install").addEventListener("click", async () => {
  const ipaPath = el<HTMLInputElement>("sideload-ipa-path").value.trim();
  const udid = selectedDeviceUdid();
  if (!activeAppleId) return showBanner("Sign in to Apple Account first.", true);
  if (!udid) return showBanner("Connect an iOS device first.", true);
  if (!ipaPath) return showBanner("Drop or choose an .ipa file first.", true);

  el("sideload-progress-wrap").classList.remove("hidden");
  try {
    const meta = await invoke<IpaMetadata>("sideload_ipa", {
      appleId: activeAppleId,
      teamId: selectedTeamId,
      udid,
      ipaPath,
      customBundleId: el<HTMLInputElement>("sideload-bundle-id").value.trim() || null,
      customDisplayName: el<HTMLInputElement>("sideload-display-name").value.trim() || null,
      tweakPaths: queuedTweaks,
    });
    showBanner(`Installed ${meta.app_name} (${meta.bundle_id})!`);
  } catch (err) {
    showBanner(String(err), true);
  }
});

// Portal Certs & App IDs + LAN Relay
async function refreshPortalManager() {
  if (!activeAppleId || !selectedTeamId) {
    return showBanner("Sign in and select a Developer Team first.", true);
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
    certsEl.innerHTML = "";
    for (const c of certs) {
      const div = document.createElement("div");
      div.className = "item-card";
      div.innerHTML = `
        <div>
          <strong>${c.name}</strong> ${c.is_zerostore ? '<span class="pill pill-ok">ZeroStore</span>' : ""}
          <div class="mono muted">${c.machine_name} • SN: ${c.serial_number}</div>
        </div>
        <button class="btn btn-danger">Revoke</button>
      `;
      div.querySelector("button")?.addEventListener("click", async () => {
        try {
          await invoke("revoke_certificate", {
            appleId: activeAppleId,
            teamId: selectedTeamId,
            serialNumber: c.serial_number,
          });
          showBanner(`Revoked certificate ${c.serial_number}.`);
          await refreshPortalManager();
        } catch (err) {
          showBanner(String(err), true);
        }
      });
      certsEl.appendChild(div);
    }

    const appsEl = el("appids-list");
    appsEl.innerHTML = "";
    for (const a of appIds) {
      const div = document.createElement("div");
      div.className = "item-card";
      div.innerHTML = `
        <div>
          <strong>${a.name}</strong>
          <div class="mono muted">${a.identifier} (${a.app_id_id})</div>
        </div>
        <button class="btn btn-danger">Delete</button>
      `;
      div.querySelector("button")?.addEventListener("click", async () => {
        try {
          await invoke("delete_app_id", {
            appleId: activeAppleId,
            teamId: selectedTeamId,
            appIdId: a.app_id_id,
          });
          showBanner(`Deleted App ID ${a.identifier}.`);
          await refreshPortalManager();
        } catch (err) {
          showBanner(String(err), true);
        }
      });
      appsEl.appendChild(div);
    }
  } catch (err) {
    showBanner(String(err), true);
  }
}

el("btn-refresh-portal").addEventListener("click", refreshPortalManager);

function applyRelayUI(status: LanRelayStatus) {
  const pill = el("pill-relay");
  if (status.running) {
    pill.textContent = "0.0.0.0:6969";
    pill.className = "pill pill-ok";
    el("relay-url-text").textContent = `Active at ${status.lan_url} (/v3/get_headers, /pairing, /session-bundle)`;
    el("btn-start-relay").classList.add("hidden");
    el("btn-stop-relay").classList.remove("hidden");
  } else {
    pill.textContent = "Stopped";
    pill.className = "pill pill-muted";
    el("relay-url-text").textContent = "Relay stopped. Start to serve /v3/get_headers, /pairing, and /session-bundle over Wi-Fi.";
    el("btn-start-relay").classList.remove("hidden");
    el("btn-stop-relay").classList.add("hidden");
  }
}

el("btn-start-relay").addEventListener("click", async () => {
  try {
    const status = await invoke<LanRelayStatus>("start_lan_relay", {
      appleId: activeAppleId,
      udid: selectedDeviceUdid(),
    });
    applyRelayUI(status);
    showBanner(`LAN Anisette & Pairing Relay started at ${status.lan_url}`);
  } catch (err) {
    showBanner(String(err), true);
  }
});

el("btn-stop-relay").addEventListener("click", async () => {
  try {
    const status = await invoke<LanRelayStatus>("stop_lan_relay");
    applyRelayUI(status);
    showBanner("LAN relay stopped.");
  } catch (err) {
    showBanner(String(err), true);
  }
});

async function setupListenersAndBoot() {
  await listen<ProgressEvent>("bootstrap-progress", (ev) => {
    el("bootstrap-progress-fill").style.width = `${ev.payload.percent}%`;
    el("bootstrap-progress-label").textContent = `${ev.payload.percent}% — ${ev.payload.stage}`;
  });
  await listen<ProgressEvent>("sideload-progress", (ev) => {
    el("sideload-progress-fill").style.width = `${ev.payload.percent}%`;
    el("sideload-progress-label").textContent = `${ev.payload.percent}% — ${ev.payload.stage}`;
  });

  await getCurrentWebview().onDragDropEvent(async (event) => {
    const dz = el("drop-zone");
    if (event.payload.type === "over") {
      dz.classList.add("drag-over");
    } else if (event.payload.type === "leave") {
      dz.classList.remove("drag-over");
    } else if (event.payload.type === "drop") {
      dz.classList.remove("drag-over");
      for (const path of event.payload.paths) {
        const lower = path.toLowerCase();
        if (lower.endsWith(".ipa")) {
          await selectIpaPath(path);
        } else if (lower.endsWith(".dylib") || lower.endsWith(".deb")) {
          if (!queuedTweaks.includes(path)) queuedTweaks.push(path);
          renderTweaks();
        }
      }
    }
  });

  await Promise.all([
    refreshDiagnosticsAndDevices(),
    refreshAuthAndAnisette(),
    invoke<LanRelayStatus>("get_lan_relay_status").then(applyRelayUI).catch(() => {}),
  ]);
}

setupListenersAndBoot();
