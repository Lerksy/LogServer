"use strict";

const el = (id) => document.getElementById(id);
const state = { devices: [], selectedId: null, toastTimer: null };
const defaultTemplate = "{icon} {name} is {status}\nIP: {address}\nTime: {time}";

async function api(path, options = {}) {
  const response = await fetch(path, options);
  const body = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(body.error?.message || `Request failed (${response.status})`);
  return body;
}

function toast(message, error = false) {
  clearTimeout(state.toastTimer);
  el("toast").textContent = message;
  el("toast").classList.toggle("error", error);
  el("toast").hidden = false;
  state.toastTimer = setTimeout(() => { el("toast").hidden = true; }, 5000);
}

function render() {
  el("deviceCount").textContent = `${state.devices.length} device${state.devices.length === 1 ? "" : "s"}`;
  el("noDevices").hidden = state.devices.length > 0;
  el("deviceList").replaceChildren(...state.devices.map((device) => {
    const card = document.createElement("button");
    card.type = "button";
    card.className = `rule-card${device.id === state.selectedId ? " active" : ""}`;
    const head = document.createElement("div");
    head.className = "rule-card-head";
    const name = document.createElement("strong");
    name.textContent = device.name;
    const status = document.createElement("span");
    status.className = `device-state ${device.enabled ? device.status : ""}`;
    status.textContent = device.enabled ? device.status : "Paused";
    const meta = document.createElement("small");
    meta.textContent = `${device.address} · Every ${device.interval_seconds}s${device.latency_ms != null ? ` · ${device.latency_ms.toFixed(2)} ms` : ""}`;
    head.append(name, status);
    card.append(head, meta);
    if (device.last_probe_error || device.last_error) {
      const error = document.createElement("small");
      error.className = "device-state offline";
      error.textContent = device.last_probe_error ? "Probe error" : "Notification error";
      error.title = device.last_probe_error || device.last_error;
      card.append(error);
    }
    card.addEventListener("click", () => editDevice(device));
    return card;
  }));
  // Refresh runtime values without replacing the form or losing unsaved edits.
  const selected = state.devices.find((device) => device.id === state.selectedId);
  el("runtime").hidden = !selected;
  if (selected) {
    const date = (value) => value ? new Date(value).toLocaleString() : "—";
    el("runtime").textContent = [
      `State: ${selected.enabled ? selected.status : "paused"} · Since: ${date(selected.status_since)}`,
      `Last probe: ${date(selected.last_checked_at)} · Successes: ${selected.success_streak} · Failures: ${selected.failure_streak}`,
      `Notifications delivered: ${selected.sent_count} · Last delivered: ${date(selected.last_sent_at)}`,
      selected.last_probe_error ? `Probe error: ${selected.last_probe_error}` : "",
      selected.last_error ? `Notification error: ${selected.last_error}` : "",
    ].filter(Boolean).join("\n");
    el("runtime").classList.toggle("error", Boolean(selected.last_error || selected.last_probe_error));
  }
}

function newDevice() {
  state.selectedId = null;
  el("deviceForm").reset();
  el("template").value = defaultTemplate;
  el("editorMode").textContent = "New device";
  el("editorTitle").textContent = "Add a device";
  el("deleteDevice").hidden = true;
  render();
}

function editDevice(device) {
  state.selectedId = device.id;
  for (const [id, field] of Object.entries({deviceName: "name", address: "address", interval: "interval_seconds",
    timeout: "timeout_seconds", failures: "failure_threshold", successes: "success_threshold", template: "template"})) {
    el(id).value = device[field];
  }
  el("enabled").checked = device.enabled;
  el("notifyOnline").checked = device.notify_online;
  el("notifyOffline").checked = device.notify_offline;
  el("additionalChatIds").value = device.additional_chat_ids.join("\n");
  el("editorMode").textContent = `Device #${device.id}`;
  el("editorTitle").textContent = device.name;
  el("deleteDevice").hidden = false;
  render();
}

async function refresh() {
  try {
    const data = await api("/api/admin/devices");
    state.devices = data.items;
    render();
    el("refreshStatus").textContent = `Updated ${new Date().toLocaleTimeString()} · Refreshes every 5s`;
  } catch (error) {
    el("refreshStatus").textContent = `Refresh failed: ${error.message}`;
  }
}

el("deviceForm").addEventListener("submit", async (event) => {
  event.preventDefault();
  const button = event.submitter || el("deviceForm").querySelector('[type="submit"]');
  if (button.disabled) return;
  button.disabled = true;
  const payload = {
    name: el("deviceName").value, address: el("address").value, enabled: el("enabled").checked,
    interval_seconds: Number(el("interval").value), timeout_seconds: Number(el("timeout").value),
    failure_threshold: Number(el("failures").value), success_threshold: Number(el("successes").value),
    notify_online: el("notifyOnline").checked, notify_offline: el("notifyOffline").checked,
    additional_chat_ids: el("additionalChatIds").value.split(/[\n,]+/).map((id) => id.trim()).filter(Boolean),
    template: el("template").value,
  };
  try {
    const id = state.selectedId;
    const device = await api(id ? `/api/admin/devices/${id}` : "/api/admin/devices", {
      method: id ? "PUT" : "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify(payload),
    });
    state.selectedId = device.id;
    await refresh();
    editDevice(device);
    toast("Device saved");
  } catch (error) { toast(error.message, true); }
  finally { button.disabled = false; }
});

el("newDevice").addEventListener("click", newDevice);
el("resetDevice").addEventListener("click", () => {
  const selected = state.devices.find((device) => device.id === state.selectedId);
  selected ? editDevice(selected) : newDevice();
});
el("deleteDevice").addEventListener("click", async () => {
  if (!state.selectedId || !confirm("Stop monitoring and delete this device?")) return;
  try {
    await api(`/api/admin/devices/${state.selectedId}`, {method: "DELETE"});
    newDevice();
    await refresh();
    toast("Device removed");
  } catch (error) { toast(error.message, true); }
});
document.addEventListener("keydown", (event) => {
  if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "s") {
    event.preventDefault();
    el("deviceForm").requestSubmit();
  }
});

async function loadTelegram() {
  try {
    const settings = await api("/api/admin/telegram");
    el("telegramStatus").textContent = settings.bot_token_configured && settings.chat_id
      ? "Telegram configured ↗" : "Configure Telegram ↗";
  } catch { el("telegramStatus").textContent = "Telegram settings ↗"; }
}
newDevice();
loadTelegram();
(async function poll() {
  await refresh();
  setTimeout(poll, 5000);
})();
