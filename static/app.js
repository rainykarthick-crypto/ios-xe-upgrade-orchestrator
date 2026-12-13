/* Switch Upgrade Console - front end */

const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));

const TITLES = {
  overview: ["Overview", "Fleet status at a glance"],
  fleet: ["Fleet", "Inventory and read-only discovery"],
  upgrade: ["Upgrade", "Start and monitor an upgrade run"],
  transfers: ["Transfers", "TFTP, FTP and SCP servers, active copies"],
  models: ["Models", "Model to firmware catalogue"],
  configs: ["Configs", "Backups, comparison and guarded restore"],
  compliance: ["Compliance", "Version and lifecycle posture"],
  map: ["Map", "Topology from LLDP and CDP"],
  logs: ["Logs", "Everything this console has done"],
  settings: ["Settings", "Workspace, credentials and diagnostics"],
};

const state = {
  route: "overview",
  lastSeq: 0,
  events: [],
  method: "scp",
  models: [],
  locations: [],
  selected: new Set(),   // chosen locations survive a checklist re-render
  counters: { busy: 0, pull: 0, scp: 0 },
  pendingDevice: null,   // set by the Fleet "Upgrade" button
  pendingWave: null,     // set by the map plan "Select" button
  consoleKey: null,      // live console follows this device
  liveRows: [],          // last /api/state rows, for re-render on pick
  pickedDevices: new Map(),  // key -> {hostname, ip, location}; survives re-render
  fleetTimer: null,
  liveSig: "",
  diagSig: "",
};

function devKey(host, ip) { return String(host) + "|" + String(ip); }

/* ------------------------------------------------------------------ */
/*  plumbing                                                           */
/* ------------------------------------------------------------------ */
function authToken() {
  try { return sessionStorage.getItem("upcode_token") || ""; } catch (e) { return ""; }
}

async function api(path, opts = {}) {
  const init = {
    method: opts.method || (opts.body ? "POST" : "GET"),
    headers: { "Content-Type": "application/json" },
  };
  const token = authToken();
  if (token) init.headers["X-Auth-Token"] = token;
  if (opts.body !== undefined) init.body = JSON.stringify(opts.body);
  const res = await fetch(path, init);
  if (res.status === 401) {
    let supplied = null;
    try { supplied = window.prompt("API token required"); } catch (e) { supplied = null; }
    if (supplied) {
      try { sessionStorage.setItem("upcode_token", supplied); } catch (e) { /* ignore */ }
      return api(path, opts);
    }
    throw new Error("auth token required");
  }
  let data = {};
  try { data = await res.json(); } catch (e) { data = {}; }
  if (!res.ok) throw new Error(data.error || ("HTTP " + res.status));
  return data;
}

function toast(message, kind = "ok") {
  const box = $("#toasts");
  const el = document.createElement("div");
  el.className = "toast " + kind;
  el.textContent = message;
  box.appendChild(el);
  setTimeout(() => {
    el.style.opacity = "0";
    el.style.transform = "translateX(12px)";
    el.style.transition = "all .25s";
    setTimeout(() => el.remove(), 260);
  }, kind === "bad" ? 6000 : 3200);
}

function esc(text) {
  return String(text == null ? "" : text)
    .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function bytes(n) {
  n = Number(n) || 0;
  if (n > 1073741824) return (n / 1073741824).toFixed(1) + " GB";
  if (n > 1048576) return (n / 1048576).toFixed(1) + " MB";
  if (n > 1024) return (n / 1024).toFixed(0) + " KB";
  return n + " B";
}

function clockText(sec) {
  sec = Math.max(0, Math.floor(sec || 0));
  const m = Math.floor(sec / 60);
  const s = sec % 60;
  return (m < 10 ? "0" + m : m) + ":" + (s < 10 ? "0" + s : s);
}

/* ------------------------------------------------------------------ */
/*  router                                                             */
/* ------------------------------------------------------------------ */
function route() {
  const name = (location.hash.replace(/^#\/?/, "") || "overview");
  const page = TITLES[name] ? name : "overview";
  state.route = page;
  $$(".page").forEach(p => p.classList.toggle("active", p.dataset.page === page));
  $$("#nav a").forEach(a => a.classList.toggle("active", a.dataset.route === page));
  $("#page-title").textContent = TITLES[page][0];
  $("#page-sub").textContent = TITLES[page][1];
  loadRoute(page);
}

function loadRoute(page) {
  // locations must be loaded before the fleet table reads the select value
  if (page === "overview") { refreshSummary(); renderActivity(); }
  if (page === "fleet") { loadLocations().then(loadFleet); }
  if (page === "upgrade") {
    if (!state.methodTouched) {
      api("/api/settings").then(s => setMethod(s.method || "scp")).catch(() => {});
    }
    loadLocations().then(async () => {
      refreshUpgrade();
      loadRolloutPlan();
      if (state.pendingDevice) {
        const target = state.pendingDevice;
        state.pendingDevice = null;
        const picker = $("#dev-location");
        if ([...picker.options].some(opt => opt.value === target.location)) {
          picker.value = target.location;
        }
        await loadDevicePicker();
        const box = [...document.querySelectorAll("#dev-list input.dev-pick")]
          .find(input => input.dataset.host === target.hostname);
        if (box) {
          state.pickedDevices.set(devKey(target.hostname, target.ip), target);
          syncPickerChecks();
        } else {
          $("#add-host").value = target.hostname;
          $("#add-ip").value = target.ip;
          addAdhocDevice();
        }
      }
      if (state.pendingWave) {
        const wave = state.pendingWave;
        state.pendingWave = null;
        const picker = $("#dev-location");
        if ([...picker.options].some(opt => opt.value === wave.location)) {
          picker.value = wave.location;
        }
        await loadDevicePicker();
        wave.devices.forEach(dev => {
          state.pickedDevices.set(devKey(dev.hostname, dev.ip),
            { hostname: dev.hostname, ip: dev.ip, location: wave.location });
        });
        syncPickerChecks();
        toast(`Wave loaded: ${wave.devices.length} switch(es)`, "ok");
      }
    });
  }
  if (page === "transfers") {
    loadAgents();
    loadKitLocations();
    refreshTftp();
    refreshScp();
    refreshFtp();
    refreshAgents();
  }
  if (page === "models") { loadModels(); }
  if (page === "configs") { loadConfigs(); }
  if (page === "compliance") { loadCompliance(); }
  if (page === "map") { loadLocations(); }
  if (page === "logs") { renderLogs(); }
  if (page === "settings") { loadSettings(); }
}

/* ------------------------------------------------------------------ */
/*  summary / overview                                                 */
/* ------------------------------------------------------------------ */
async function refreshSummary() {
  try {
    const d = await api("/api/summary");
    $("#kpi-devices").textContent = d.devices || 0;
    $("#kpi-done").textContent = d.done || 0;
    $("#kpi-active").textContent = d.active || 0;
    $("#kpi-failed").textContent = d.failed || 0;
    $("#kpi-queued").textContent = d.queued || 0;

    const run = d.run || {};
    const pill = $("#run-pill");
    pill.className = "pill";
    if (run.active) { pill.classList.add("pill-run"); pill.textContent = "running"; }
    else if (run.error) { pill.classList.add("pill-bad"); pill.textContent = "failed"; }
    else if (run.finished) { pill.classList.add("pill-ok"); pill.textContent = "complete"; }
    else { pill.classList.add("pill-idle"); pill.textContent = "idle"; }

    if (state.route === "overview") {
      $("#run-id").textContent = run.id ? "run " + run.id : "no run yet";
      $("#run-mode").textContent = run.mode || "—";
      $("#run-phase").textContent = run.phase || "—";
      const elapsed = run.active ? (Date.now() / 1000 - run.started)
                                 : (run.finished && run.started ? run.finished - run.started : 0);
      $("#run-elapsed").textContent = elapsed ? clockText(elapsed) : "—";
      const total = d.devices || 0;
      const pct = total ? Math.round(((d.done + d.failed) / total) * 100) : 0;
      $("#run-bar").style.width = pct + "%";

      const t = d.tftp || {};
      $("#ov-tftp-pill").className = "pill " + (t.running ? "pill-ok" : "pill-idle");
      $("#ov-tftp-pill").textContent = t.running ? "listening" : "stopped";
      $("#ov-tftp-addr").textContent = (t.host || "0.0.0.0") + ":" + (t.port || 69);
      $("#ov-tftp-done").textContent = (t.completed || 0) + " file(s)";
      $("#ov-tftp-active").textContent = (t.active || []).length;
    }
    state.runActive = !!run.active;
    setConn(true);
  } catch (err) {
    setConn(false);
  }
}

function setConn(ok) {
  const dot = $("#conn-dot");
  dot.className = "dot " + (ok ? "on" : "off");
  $("#conn-text").textContent = ok ? "connected" : "offline";
}

async function refreshOverviewFirmware() {
  try {
    const d = await api("/api/models");
    $("#ov-fw-count").textContent = Object.keys(d.firmware || {}).length + " image(s)";
  } catch (e) { /* ignore */ }
}

function renderActivity() {
  const list = $("#activity-list");
  const rows = state.events.slice(-8).reverse();
  if (!rows.length) { list.innerHTML = '<li class="empty">No activity yet.</li>'; return; }
  list.innerHTML = rows.map(e =>
    `<li><span class="t">${esc(e.ts)}</span><span class="log-lv lv-${esc(e.level)}">${esc(e.level)}</span><span>${esc(e.message)}</span></li>`
  ).join("");
}

/* ------------------------------------------------------------------ */
/*  logs                                                               */
/* ------------------------------------------------------------------ */
async function pullLogs() {
  try {
    const d = await api("/api/logs?since=" + state.lastSeq);
    if (d.events && d.events.length) {
      state.events = state.events.concat(d.events).slice(-600);
      state.lastSeq = d.last;
      if (state.route === "logs") renderLogs(true);
      if (state.route === "overview") renderActivity();
    }
  } catch (e) { /* connection toast handled elsewhere */ }
}

function renderLogs(autoScroll) {
  const filter = $("#log-filter").value;
  const rows = state.events.filter(e => filter === "ALL" || e.level === filter);
  const box = $("#log-list");
  if (!rows.length) { box.innerHTML = '<div class="empty">No events yet.</div>'; return; }
  box.innerHTML = rows.slice(-400).map(e =>
    `<div class="log-row"><span class="log-ts">${esc(e.ts)}</span>` +
    `<span class="log-lv lv-${esc(e.level)}">${esc(e.level)}</span>` +
    `<span class="log-msg">${esc(e.message)}</span></div>`
  ).join("");
  if (autoScroll) box.scrollTop = box.scrollHeight;
}

/* ------------------------------------------------------------------ */
/*  fleet                                                              */
/* ------------------------------------------------------------------ */
async function loadLocations() {
  try {
    const d = await api("/api/locations");
    state.locations = d.locations || [];
    $("#fleet-dir").textContent = d.dir || "";

    const sel = $("#fleet-location");
    const current = sel.value;
    sel.innerHTML = state.locations.length
      ? state.locations.map(l => `<option value="${esc(l.name)}">${esc(l.name)} (${l.count})</option>`).join("")
      : '<option value="">no location files</option>';
    if (current && state.locations.some(l => l.name === current)) sel.value = current;

    const box = $("#upgrade-locations");
    const names = new Set(state.locations.map(l => l.name));
    state.selected = new Set(Array.from(state.selected).filter(n => names.has(n)));
    box.innerHTML = state.locations.length
      ? state.locations.map(l =>
          `<label><input type="checkbox" value="${esc(l.name)}" ${state.selected.has(l.name) ? "checked" : ""}> ${esc(l.name)}</label>`
        ).join("")
      : '<span class="empty">No inventory files in the base directory.</span>';

    const rsel = $("#rollout-location");
    const rcurrent = rsel.value;
    rsel.innerHTML = state.locations.length
      ? state.locations.map(l => `<option value="${esc(l.name)}">${esc(l.name)} (${l.count})</option>`).join("")
      : '<option value="">no location files</option>';
    if (rcurrent && state.locations.some(l => l.name === rcurrent)) rsel.value = rcurrent;

    const msel = $("#map-location");
    const mcurrent = msel.value;
    msel.innerHTML = state.locations.length
      ? state.locations.map(l => `<option value="${esc(l.name)}">${esc(l.name)} (${l.count})</option>`).join("")
      : '<option value="">no location files</option>';
    if (mcurrent && state.locations.some(l => l.name === mcurrent)) msel.value = mcurrent;

    const dsel = $("#dev-location");
    const dcurrent = dsel.value;
    dsel.innerHTML = state.locations.length
      ? state.locations.map(l => `<option value="${esc(l.name)}">${esc(l.name)} (${l.count})</option>`).join("")
      : '<option value="">no location files</option>';
    if (dcurrent && state.locations.some(l => l.name === dcurrent)) dsel.value = dcurrent;
  } catch (err) {
    toast("Locations: " + err.message, "bad");
  }
}

async function loadFleet() {
  const name = $("#fleet-location").value;
  if (!name) return;
  try {
    const d = await api("/api/locations/" + encodeURIComponent(name));
    renderFleet(d.devices, null);
  } catch (err) {
    toast("Fleet: " + err.message, "bad");
  }
}

function renderFleet(devices, scanned) {
  const body = $("#fleet-body");
  if (!devices || !devices.length) {
    body.innerHTML = '<tr class="empty"><td colspan="7">No devices in this location file.</td></tr>';
    return;
  }
  body.innerHTML = devices.map(dev => {
    const s = scanned ? (scanned[dev.hostname] || {}) : {};
    let status = '<span class="tag">not scanned</span>';
    if (s.error) status = `<span class="tag tag-bad">${esc(s.error)}</span>`;
    else if (s.version) status = s.on_target
      ? '<span class="tag tag-ok">on target</span>'
      : '<span class="tag">upgrade needed</span>';
    return `<tr>
      <td>${esc(dev.hostname)}</td>
      <td class="mono">${esc(dev.ip)}</td>
      <td>${esc(s.model || "—")}</td>
      <td class="mono">${esc(s.version || "—")}</td>
      <td class="mono">${esc(s.target || "—")}</td>
      <td>${status}</td>
      <td class="actions">
        <button class="btn btn-ghost btn-xs" data-upgrade="${esc(dev.hostname)}" data-ip="${esc(dev.ip)}">Upgrade</button>
        <button class="btn btn-ghost btn-xs" data-tools="${esc(dev.hostname)}" data-ip="${esc(dev.ip)}">Tools</button>
      </td>
    </tr>`;
  }).join("");
  filterFleetRows();
}

async function scanFleet() {
  const name = $("#fleet-location").value;
  if (!name) { toast("Select a location first", "warn"); return; }
  const btn = $("#fleet-scan");
  btn.disabled = true;
  btn.textContent = "Scanning…";
  try {
    const d = await api("/api/scan", { body: { locations: [name] } });
    const map = {};
    (d.devices || []).forEach(row => { map[row.hostname] = row; });
    const base = await api("/api/locations/" + encodeURIComponent(name));
    renderFleet(base.devices, map);
    toast("Scanned " + (d.devices || []).length + " device(s)", "ok");
  } catch (err) {
    toast("Scan failed: " + err.message, "bad");
  } finally {
    btn.disabled = false;
    btn.textContent = "Scan devices";
  }
}

/* ------------------------------------------------------------------ */
/*  upgrade                                                            */
/* ------------------------------------------------------------------ */
function setMethod(method) {
  const name = String(method || "scp").toLowerCase();
  $$("#method-seg button").forEach(btn => btn.classList.toggle("active", btn.dataset.method === name));
  state.method = name;
  $("#method-hint").textContent = name === "tftp"
    ? "The switch pulls the image from the built-in TFTP server."
    : name === "ftp"
      ? "The switch pulls the image from the built-in FTP server (passive mode)."
      : name === "auto"
        ? "Classic IOS pulls over FTP (no SSH crypto); IOS-XE uses SCP push. " +
          "Falls back to the other path if one fails."
        : "The console copies the image to the switch over SSH.";
}

function currentMethod() {
  const active = $("#method-seg button.active");
  return active ? active.dataset.method : (state.method || "scp");
}

function selectedLocations() {
  // state is authoritative, but a freshly rendered checkbox must never be lost
  const chosen = new Set(Array.from(state.selected));
  $$("#upgrade-locations input:checked").forEach(input => chosen.add(input.value));
  return Array.from(chosen);
}

function pickedDevices() {
  return Array.from(state.pickedDevices.values());
}

function syncPickerChecks() {
  $$("#dev-list input.dev-pick").forEach(box => {
    box.checked = state.pickedDevices.has(devKey(box.dataset.host, box.dataset.ip));
  });
  updateDevCount();
}

function updateDevCount() {
  const count = pickedDevices().length;
  $("#dev-count").textContent = count ? `${count} device(s) selected` : "none selected";
}

async function loadDevicePicker() {
  const location = $("#dev-location").value;
  const box = $("#dev-list");
  if (!location) {
    box.innerHTML = '<span class="empty">No location files in the base directory.</span>';
    updateDevCount();
    return;
  }
  box.innerHTML = '<span class="empty">Loading…</span>';
  try {
    const d = await api("/api/locations/" + encodeURIComponent(location));
    const devices = d.devices || [];
    if (!devices.length) {
      box.innerHTML = '<span class="empty">No devices in this location.</span>';
      updateDevCount();
      return;
    }
    box.innerHTML = devices.map(dev =>
      `<label><input type="checkbox" class="dev-pick" data-host="${esc(dev.hostname)}" ` +
      `data-ip="${esc(dev.ip)}" data-loc="${esc(location)}"` +
      `${state.pickedDevices.has(devKey(dev.hostname, dev.ip)) ? " checked" : ""}> ` +
      `${esc(dev.hostname)} ` +
      `<span class="muted mono">${esc(dev.ip)}</span></label>`).join("");
    syncPickerChecks();
    filterDevPicker();
  } catch (err) {
    box.innerHTML = `<span class="empty">${esc(err.message)}</span>`;
  }
}

function filterFleetRows() {
  const query = ($("#fleet-search").value || "").trim().toLowerCase();
  $$("#fleet-body tr").forEach(row => {
    if (row.classList.contains("empty")) return;
    row.style.display = (!query || row.innerText.toLowerCase().includes(query)) ? "" : "none";
  });
}

function filterDevPicker() {
  const query = ($("#dev-search").value || "").trim().toLowerCase();
  $$("#dev-list label").forEach(label => {
    label.style.display = (!query || label.innerText.toLowerCase().includes(query)) ? "" : "none";
  });
}

async function saveAddToLocation() {
  const location = $("#dev-location").value;
  const host = $("#add-host").value.trim();
  const ip = $("#add-ip").value.trim();
  if (!location || !host || !ip) {
    toast("Choose a location, then enter hostname and IP", "warn");
    return;
  }
  try {
    const d = await api("/api/locations/" + encodeURIComponent(location) + "/devices",
                        { body: { hostname: host, ip } });
    if (!d.added) {
      toast(d.reason || "device not added", "warn");
      return;
    }
    toast(host + " saved to " + location, "ok");
    $("#add-host").value = "";
    $("#add-ip").value = "";
    await loadLocations();
    await loadDevicePicker();
  } catch (err) {
    toast("Add failed: " + err.message, "bad");
  }
}

function addAdhocDevice() {
  const host = $("#add-host").value.trim();
  const ip = $("#add-ip").value.trim();
  if (!host || !/^\d{1,3}(\.\d{1,3}){3}$/.test(ip)) {
    toast("Enter a hostname and a valid IPv4 address", "warn");
    return;
  }
  const area = $("#upgrade-hosts");
  area.value = (area.value.trim() ? area.value.trim() + "\n" : "") + host + "=" + ip;
  $("#add-host").value = "";
  $("#add-ip").value = "";
  toast("Added " + host, "ok");
}

async function refreshUpgrade() {
  try {
    const d = await api("/api/state");
    const sig = (d.rows || []).map(r =>
      [r.key, r.phase, r.detail, r.pct, r.label, r.ip,
       (r.diagnosis || {}).cause, Math.floor((r.elapsed || 0) / 5),
       (r.log || []).slice(-1)[0]].join("~")).join("|");
    if (sig !== state.liveSig) {
      state.liveSig = sig;
      renderDevices(d.rows || []);
    }
    renderDiagnostics();
    const agents = d.agents || {};
    const agentLine = $("#live-agents");
    if (agentLine) {
      agentLine.textContent =
        `transfer ${agents.active_transfers || 0}/${agents.transfer_slots || 0}` +
        ` · install ${agents.active_installs || 0}/${agents.install_workers || 0}`;
    }
    const run = d.run || {};
    const total = (d.rows || []).length;
    $("#live-count").textContent = total + " device(s)";
    const done = (d.rows || []).filter(r => r.phase === "DONE").length;
    const failed = (d.rows || []).filter(r => r.phase === "FAILED").length;
    $("#live-bar").style.width = total ? Math.round(((done + failed) / total) * 100) + "%" : "0%";
    const stopText = run.stop_at
      ? " · stops " + new Date(run.stop_at * 1000).toLocaleTimeString(
          [], { hour: "2-digit", minute: "2-digit" })
      : "";
    $("#run-note").textContent = run.active
      ? "running " + (run.id || "") + (run.awake ? " · Windows sleep blocked" : "") + stopText
      : (run.finished ? "last run " + (run.id || "") + " finished" : "");
    const target = await api("/api/health");
    $("#upgrade-target").textContent =
      "IOS-XE " + target.iosxe_target + " · classic IOS " + target.classic_target;
  } catch (err) {
    $("#run-note").textContent = err.message;
  }
}

function renderDevices(rows) {
  state.liveRows = rows;
  const grid = $("#device-grid");
  const pick = $("#console-pick");
  if (!rows.length) {
    grid.innerHTML = '<div class="empty">No devices in a run yet.</div>';
    if (pick) pick.innerHTML = "";
    $("#device-console").textContent = "waiting for devices…";
    return;
  }

  const idle = ["DONE", "FAILED", "SKIPPED", "QUEUE"];
  if (!state.consoleKey || !rows.some(r => r.key === state.consoleKey)) {
    const busy = rows.find(r => !idle.includes((r.phase || "").toUpperCase()));
    state.consoleKey = (busy || rows[rows.length - 1]).key;
  }

  grid.innerHTML = rows.map(r => {
    const phase = (r.phase || "QUEUE").toUpperCase();
    const cls = phase === "DONE" ? "done" : phase === "FAILED" ? "failed"
      : (phase === "QUEUE" || phase === "SKIPPED" ? "" : "running");
    const pcls = phase === "DONE" ? "phase-done" : phase === "FAILED" ? "phase-failed"
      : (phase === "QUEUE" ? "" : "phase-active");
    const pct = r.pct != null ? Math.max(0, Math.min(100, r.pct))
      : (phase === "DONE" ? 100 : 0);
    const label = r.label || r.hostname;
    const ip = r.ip && r.ip !== label ? r.ip : "";
    const ver = r.start_version && r.target_version
      ? r.start_version + " → " + r.target_version : "";
    const meta = [ip, ver].filter(Boolean).join(" · ");
    const canRetry = phase === "FAILED";
    const canCancel = ["PRE-CHECK", "TRANSFER", "MD5", "INSTALL", "REBOOT", "VERIFY"]
      .includes(phase);
    const actions = (canRetry
      ? `<div class="device-actions"><button class="card-btn" data-act="retry" ` +
        `data-key="${esc(r.key)}">Retry</button></div>` : "") +
      (canCancel
      ? `<div class="device-actions"><button class="card-btn" data-act="cancel" ` +
        `data-key="${esc(r.key)}">Cancel</button></div>` : "");
    const diag = r.diagnosis || {};
    const detail = diag.cause ? diag.cause : (r.detail || "");
    const detailTitle = [r.error || r.detail, diag.action]
      .filter(Boolean).join(" — ");
    return `<div class="device-card ${cls}${r.key === state.consoleKey ? " picked" : ""}" ` +
      `data-key="${esc(r.key)}" tabindex="0" role="button">` +
      `<div class="device-top"><span class="device-host" title="${esc(label)}">${esc(label)}</span>` +
      `<span class="phase ${pcls}">${esc(phase)}</span></div>` +
      `<div class="device-detail" title="${esc(detailTitle)}">${esc(detail)}</div>` +
      `<div class="device-meta"><span class="mono" title="${esc(meta)}">${esc(meta || "—")}</span>` +
      `<span>${clockText(r.elapsed || 0)}</span></div>` + actions +
      `<div class="device-bar"><i style="width:${pct}%"></i></div></div>`;
  }).join("");

  if (pick) {
    pick.innerHTML = rows.map(r =>
      `<button class="chip${r.key === state.consoleKey ? " active" : ""}" ` +
      `data-key="${esc(r.key)}">${esc(r.label || r.hostname)}</button>`).join("");
  }

  const row = rows.find(r => r.key === state.consoleKey);
  const box = $("#device-console");
  const lines = (row && row.log) || [];
  box.textContent = lines.length ? lines.join("\n")
    : (row ? "waiting for output from " + (row.label || row.hostname) + "…" : "no device selected");
  box.scrollTop = box.scrollHeight;
}

function pickConsole(key) {
  state.consoleKey = key;
  renderDevices(state.liveRows || []);
}

async function startRun() {
  const picked = pickedDevices();
  const tickedLocations = selectedLocations();
  const locations = picked.length ? [] : tickedLocations;
  const hosts = picked.length ? [] :
    $("#upgrade-hosts").value.split(/[\n,]+/).map(s => s.trim()).filter(Boolean);
  if (!picked.length && !locations.length && !hosts.length) {
    toast("Pick specific devices, a location, or add a host", "warn");
    return;
  }
  if (picked.length && tickedLocations.length) {
    toast("Upgrading the " + picked.length + " selected device(s); the ticked " +
          "location(s) are ignored", "warn");
  }
  const approval = await askApproval();
  if (approval === null) {
    toast("Run cancelled: approval required", "warn");
    return;
  }

  const btn = $("#run-start");
  btn.disabled = true;
  try {
    const d = await api("/api/run", { body: {
      locations, hosts, devices: picked,
      method: currentMethod(),
      release: $("#run-release") ? $("#run-release").value : "",
      dry_run: $("#opt-dry").checked,
      verify_hash: $("#opt-hash").checked,
      ticket: $("#run-ticket").value.trim(),
      approval,
    }});
    toast("Run " + d.run_id + " started (" + d.devices + " devices)", "ok");
    state.consoleKey = null;
    refreshUpgrade();
  } catch (err) {
    toast("Cannot start: " + err.message, "bad");
  } finally {
    btn.disabled = false;
  }
}

async function stopRun() {
  try {
    await api("/api/stop", { body: {} });
    toast("Stop requested", "warn");
  } catch (err) {
    toast("Stop failed: " + err.message, "bad");
  }
}

/* ------------------------------------------------------------------ */
/*  transfers (TFTP)                                                   */
/* ------------------------------------------------------------------ */
async function refreshTftp() {
  try {
    const t = await api("/api/tftp");
    $("#tftp-pill").className = "pill " + (t.running ? "pill-ok" : "pill-idle");
    $("#tftp-pill").textContent = t.running ? "listening" : "stopped";
    $("#tftp-root").textContent = t.root || "—";
    $("#tftp-completed").textContent = t.completed || 0;
    $("#tftp-failed").textContent = t.failed || 0;
    $("#tftp-bytes").textContent = bytes(t.bytes_sent);
    $("#tftp-error").textContent = t.error || "";
    $("#tip-port").textContent = t.port || 69;
    // only mirror the port back while it is bound, otherwise the poll would
    // overwrite whatever the operator is typing into the field
    if (t.running && t.port) $("#tftp-port").value = t.port;

    const body = $("#tftp-active");
    const active = t.active || [];
    if (!active.length) {
      body.innerHTML = '<tr class="empty"><td colspan="4">No transfer in progress.</td></tr>';
    } else {
      body.innerHTML = active.map(a => {
        const pct = a.total ? Math.round((a.bytes / a.total) * 100) : 0;
        return `<tr><td class="mono">${esc(a.file)}</td><td class="mono">${esc(a.client)}</td>
          <td>${pct}%</td><td>${esc(a.state)}</td></tr>`;
      }).join("");
    }
  } catch (err) {
    toast("TFTP: " + err.message, "bad");
  }
}

async function tftpStart() {
  try {
    await api("/api/tftp/start", { body: {
      host: $("#tftp-host").value.trim() || "0.0.0.0",
      port: Number($("#tftp-port").value) || 69,
    }});
    toast("TFTP server started", "ok");
    refreshTftp();
  } catch (err) {
    toast("TFTP start failed: " + err.message, "bad");
  }
}

async function tftpStop() {
  try {
    await api("/api/tftp/stop", { body: {} });
    toast("TFTP server stopped", "warn");
    refreshTftp();
  } catch (err) {
    toast("TFTP stop failed: " + err.message, "bad");
  }
}

/* ------------------------------------------------------------------ */
/*  models                                                             */
/* ------------------------------------------------------------------ */
async function loadModels() {
  try {
    const d = await api("/api/models");
    state.models = d.models || [];
    $("#models-fw-dir").textContent = "firmware: " + Object.keys(d.firmware || {}).length + " file(s)";
    const body = $("#models-body");
    $("#models-count").textContent = state.models.length + " model(s)";
    body.innerHTML = state.models.map(m => `<tr>
      <td><b>${esc(m.prefix)}</b></td>
      <td><span class="tag">${esc(m.family)}</span></td>
      <td class="mono">${esc(m.version)}</td>
      <td class="mono">${esc(m.image)}</td>
      <td>${m.image_present ? '<span class="tag tag-ok">yes</span>' : '<span class="tag tag-bad">missing</span>'}</td>
      <td>${m.custom ? '<span class="tag tag-custom">custom</span>' : '<span class="tag">built-in</span>'}</td>
      <td>${m.custom ? `<button class="btn btn-ghost" data-del="${esc(m.prefix)}">Delete</button>` : ""}</td>
    </tr>`).join("");
    loadFirmware();
  } catch (err) {
    toast("Models: " + err.message, "bad");
  }
}

async function loadFirmware() {
  try {
    const d = await api("/api/firmware");
    $("#fw-dir-label").textContent = d.dir || "";
    const usedBy = {};
    state.models.forEach(m => { (usedBy[m.image] = usedBy[m.image] || []).push(m.prefix); });
    const body = $("#fw-body");
    if (!d.files || !d.files.length) {
      body.innerHTML = '<tr class="empty"><td colspan="5">No images uploaded yet.</td></tr>';
      return;
    }
    body.innerHTML = d.files.map(f => `<tr>
      <td class="mono">${esc(f.name)}</td>
      <td>${esc(f.size_text)}</td>
      <td>${esc(f.modified)}</td>
      <td>${usedBy[f.name] ? esc(usedBy[f.name].join(", ")) : '<span class="muted">unused</span>'}</td>
      <td><button class="btn btn-ghost" data-fwdel="${esc(f.name)}">Delete</button></td>
    </tr>`).join("");
  } catch (err) {
    toast("Firmware: " + err.message, "bad");
  }
}

function uploadFirmware() {
  const file = $("#fw-file").files[0];
  if (!file) { toast("Choose a .bin image first", "warn"); return; }
  if (!/\.bin$/i.test(file.name)) { toast("Only .bin images are accepted", "bad"); return; }
  const btn = $("#fw-upload");
  const wrap = $("#fw-progress-wrap");
  const bar = $("#fw-progress");
  btn.disabled = true;
  wrap.style.display = "block";
  bar.style.width = "0%";
  $("#fw-status").textContent = "uploading " + file.name + " (" + bytes(file.size) + ")";
  const xhr = new XMLHttpRequest();
  xhr.open("POST", "/api/firmware/upload?name=" + encodeURIComponent(file.name));
  xhr.setRequestHeader("Content-Type", "application/octet-stream");
  xhr.upload.onprogress = ev => {
    if (ev.lengthComputable) bar.style.width = Math.round((ev.loaded / ev.total) * 100) + "%";
  };
  xhr.onload = () => {
    let d = {};
    try { d = JSON.parse(xhr.responseText); } catch (e) { d = {}; }
    btn.disabled = false;
    wrap.style.display = "none";
    if (xhr.status === 200 && d.ok) {
      $("#fw-status").textContent = "uploaded " + d.name + " (" + d.size_text + ") - md5 " + d.md5;
      $("#fw-file").value = "";
      toast("Image " + d.name + " uploaded", "ok");
      loadModels();
      loadReleases();
    } else {
      $("#fw-status").textContent = "";
      toast("Upload failed: " + (d.error || xhr.status), "bad");
    }
  };
  xhr.onerror = () => {
    btn.disabled = false;
    wrap.style.display = "none";
    toast("Upload failed", "bad");
  };
  xhr.send(file);
}

async function deleteFirmware(name) {
  if (!confirm("Delete " + name + " from the firmware folder?")) return;
  try {
    await api("/api/firmware/" + encodeURIComponent(name), { method: "DELETE" });
    toast(name + " deleted", "warn");
    loadModels();
  } catch (err) {
    toast("Delete failed: " + err.message, "bad");
  }
}

async function saveModel() {
  try {
    await api("/api/models", { body: {
      prefix: $("#model-prefix").value.trim(),
      version: $("#model-version").value.trim(),
      image: $("#model-image").value.trim(),
      family: $("#model-family").value === "auto" ? "" : $("#model-family").value,
    }});
    toast("Model saved", "ok");
    $("#model-prefix").value = "";
    $("#model-version").value = "";
    $("#model-image").value = "";
    loadModels();
  } catch (err) {
    toast("Save failed: " + err.message, "bad");
  }
}

async function deleteModel(prefix) {
  if (!confirm("Remove " + prefix + " from the catalogue?")) return;
  try {
    await api("/api/models/" + encodeURIComponent(prefix), { method: "DELETE" });
    toast(prefix + " removed", "warn");
    loadModels();
  } catch (err) {
    toast("Delete failed: " + err.message, "bad");
  }
}

/* ------------------------------------------------------------------ */
/*  settings                                                           */
/* ------------------------------------------------------------------ */
async function loadSettings() {
  try {
    const [s, h] = await Promise.all([api("/api/settings"), api("/api/health")]);
    $("#set-base").value = s.base || "";
    $("#set-method").value = s.method || "scp";
    $("#set-port").value = s.tftp_port || 69;
    $("#set-hash").checked = !!s.verify_hash;
    $("#set-one-shot").checked = s.one_shot !== false;

    $("#set-approval").checked = !!s.require_approval;
    $("#set-approval-pass").value = "";
    $("#set-approval-pass").placeholder = s.approval_password_set
      ? "password is set - leave blank to keep" : "set once, held in memory";
    $("#set-window").checked = !!s.window_enabled;
    $("#set-window-stop").value = s.window_stop || "05:00";

    $("#cm-require").checked = !!s.require_ticket;
    $("#cm-ticket").value = s.change_ticket || "";
    $("#cm-webhook").value = s.webhook_url || "";
    $("#cm-redact").checked = s.webhook_redact !== false;
    $("#sec-token").value = "";
    $("#sec-token").placeholder = s.auth_token_set
      ? "token is set - leave blank to keep"
      : "leave blank for localhost only";
    $("#scp-port").value = s.scp_port || 2022;
    $("#scp-user").value = s.scp_user || "collector";
    $("#set-ftp-port").value = s.ftp_port || 21;
    $("#set-ftp-user").value = s.ftp_user || "collector";
    $("#set-ftp-pass").value = "";
    $("#set-ftp-pass").placeholder = s.ftp_password_set
      ? "password is set - leave blank to keep"
      : "required before FTP can start";
    $("#set-slots").value = s.transfer_slots || 5;
    $("#set-workers").value = s.install_workers || 10;
    $("#set-large").value = s.large_slots || 3;
    $("#set-staged").checked = s.staged_rollout !== false;

    $("#set-fw").textContent = (s.base || "") + "\\firmware";
    $("#set-loc").textContent = (s.base || "") + "\\locations";

    $("#diag-app").textContent = h.app + " (orchestrator " + h.orchestrator + ")";
    $("#diag-orch").textContent = "IOS-XE " + h.iosxe_target + " · classic " + h.classic_target;
    $("#diag-py").textContent = h.python;
    $("#diag-pscp").textContent = h.pscp ? "found" : "missing (SCP push unavailable)";
  } catch (err) {
    toast("Settings: " + err.message, "bad");
  }
}

async function saveSettings() {
  const body = {
    base: $("#set-base").value.trim(),
    method: $("#set-method").value,
    tftp_port: Number($("#set-port").value) || 69,
    ftp_port: Number($("#set-ftp-port").value) || 21,
    ftp_user: $("#set-ftp-user").value.trim() || "collector",
    verify_hash: $("#set-hash").checked,
    transfer_slots: Number($("#set-slots").value) || 5,
    install_workers: Number($("#set-workers").value) || 10,
    large_slots: Number($("#set-large").value) || 3,
    staged_rollout: $("#set-staged").checked,
    one_shot: $("#set-one-shot").checked,
  };
  const ftpPass = $("#set-ftp-pass").value;
  if (ftpPass) body.ftp_password = ftpPass;
  try {
    await api("/api/settings", { body });
    toast("Settings saved", "ok");
    loadSettings();
    loadLocations();
  } catch (err) {
    toast("Save failed: " + err.message, "bad");
  }
}

async function saveChangeControl() {
  const body = {
    require_approval: $("#set-approval").checked,
    window_enabled: $("#set-window").checked,
    window_stop: $("#set-window-stop").value.trim() || "05:00",
  };
  const approval = $("#set-approval-pass").value;
  if (approval) body.approval_password = approval;
  try {
    await api("/api/settings", { body });
    toast("Change control saved", "ok");
    loadSettings();
  } catch (err) {
    toast("Save failed: " + err.message, "bad");
  }
}

async function askApproval() {
  try {
    const settings = await api("/api/settings");
    if (!settings.require_approval) return "";
  } catch (err) {
    return "";
  }
  const value = window.prompt("Approval password for this run:");
  return value === null ? null : value;
}

async function deviceRetry(key) {
  const row = (state.liveRows || []).find(r => r.key === key);
  if (!row) return;
  const device = { hostname: row.hostname || row.label, ip: row.ip,
                   location: row.location || "" };
  const approval = await askApproval();
  if (approval === null) { toast("Retry cancelled: approval required", "warn"); return; }
  try {
    await api("/api/device/retry",
              { body: approval ? { device, approval } : { device } });
    toast(`Retry started for ${row.label || key}`, "ok");
    refreshUpgrade();
  } catch (err) { toast("Retry: " + err.message, "bad"); }
}

async function deviceCancel(key) {
  try {
    await api("/api/device/cancel", { body: { key } });
    toast("Cancel requested — the device stops at its next step", "warn");
    refreshUpgrade();
  } catch (err) { toast("Cancel: " + err.message, "bad"); }
}

async function resumeRun() {
  const approval = await askApproval();
  if (approval === null) { toast("Resume cancelled: approval required", "warn"); return; }
  try {
    const d = await api("/api/run/resume", { body: { approval } });
    toast(`Resumed ${d.devices} device(s) from run ${d.resumed_run}`, "ok");
    state.consoleKey = null;
    refreshUpgrade();
  } catch (err) { toast("Resume: " + err.message, "bad"); }
}

async function rollbackWave() {
  if (!confirm("Roll every finished classic switch of the last run back to its " +
               "previous image? IOS-XE switches are reported for manual rollback.")) return;
  const btn = $("#run-rollback");
  btn.disabled = true;
  try {
    const d = await api("/api/run/rollback", { body: {} });
    const rows = (d.results || []).map(r =>
      `<tr><td>${esc(r.hostname)}</td>` +
      `<td>${r.ok ? '<span class="tag tag-ok">ok</span>'
                 : (r.skipped ? '<span class="tag">manual</span>'
                              : '<span class="tag tag-bad">failed</span>')}</td>` +
      `<td class="mono">${esc(r.message)}</td></tr>`).join("");
    openModal("Wave rollback",
      `<div class="hint">Run ${esc(d.run_id || "")}</div>` +
      `<div class="table-wrap"><table class="table"><thead><tr>` +
      `<th>Host</th><th>Result</th><th>Detail</th></tr></thead><tbody>${rows}</tbody></table></div>`);
  } catch (err) { toast("Rollback: " + err.message, "bad"); }
  finally { btn.disabled = false; }
}

async function excelReport() {
  try {
    const d = await api("/api/report/excel", { body: {} });
    const a = document.createElement("a");
    a.href = "/api/reports/file?name=" + encodeURIComponent(d.name);
    a.download = d.name;
    document.body.appendChild(a);
    a.click();
    a.remove();
    toast(`Workbook: ${d.sheets} sheet(s), ${d.devices} device(s)`, "ok");
  } catch (err) { toast("Excel: " + err.message, "bad"); }
}

async function speedProbe() {
  const picked = pickedDevices();
  const ticked = selectedLocations();
  const body = picked.length ? { devices: picked } : { locations: ticked };
  if (!picked.length && !ticked.length) {
    toast("Pick a location or devices first", "warn");
    return;
  }
  const btn = $("#preflight-probe");
  btn.disabled = true;
  btn.textContent = "Probing…";
  try {
    const d = await api("/api/preflight/probe", { body });
    const rows = (d.devices || []).map(r =>
      `<tr><td>${esc(r.hostname)}</td><td class="mono">${esc(r.ip)}</td>` +
      `<td>${esc(r.model || "—")}</td>` +
      `<td>${r.mbps != null ? r.mbps.toFixed(2) + " MB/s" : "—"}</td>` +
      `<td>${r.eta_sec ? Math.ceil(r.eta_sec / 60) + " min" : "—"}</td>` +
      `<td class="${r.error ? "warn-text" : "muted"}">${esc(r.error || "ok")}</td></tr>`).join("");
    openModal("Speed probe — 1 MB per switch",
      `<div class="hint">Measured by pushing 1 MB over SCP and deleting it. ` +
      `ETA is that rate applied to the switch's own image size.</div>` +
      `<div class="table-wrap"><table class="table"><thead><tr>` +
      `<th>Host</th><th>IP</th><th>Model</th><th>Rate</th><th>ETA</th><th>Status</th>` +
      `</tr></thead><tbody>${rows}</tbody></table></div>`);
  } catch (err) { toast("Probe: " + err.message, "bad"); }
  finally { btn.disabled = false; btn.textContent = "Speed probe"; }
}

async function renderDiagnostics() {
  const card = $("#diag-card");
  if (!card) return;
  try {
    const d = await api("/api/diagnostics");
    const rows = d.devices || [];
    const sig = JSON.stringify(rows);
    if (sig === state.diagSig) return;
    state.diagSig = sig;
    if (!rows.length) {
      card.style.display = "none";
      return;
    }
    card.style.display = "";
    const counts = Object.entries(d.counts || {})
      .map(([code, count]) => `${code} ${count}`).join(" · ");
    $("#diag-summary").textContent = `${rows.length} device(s) · ${counts}`;
    $("#diag-body").innerHTML = rows.map(r =>
      `<tr><td>${esc(r.hostname || r.key)} ` +
      `<span class="muted mono">${esc(r.ip || "")}</span></td>` +
      `<td><span class="tag ${r.status === "FAILED" ? "tag-bad" : ""}">` +
      `${esc(r.status)}</span></td>` +
      `<td class="mono diag-err">${esc(r.error || "")}</td>` +
      `<td class="warn-text">${esc(r.cause || "")}</td>` +
      `<td>${esc(r.action || "")}</td></tr>`).join("");
  } catch (err) {
    card.style.display = "none";
  }
}

async function runAudit() {
  const picked = pickedDevices();
  const ticked = selectedLocations();
  const body = picked.length ? { devices: picked } : { locations: ticked };
  if (!picked.length && !ticked.length) {
    toast("Pick a location or devices first", "warn");
    return;
  }
  const btn = $("#audit-run");
  btn.disabled = true;
  btn.textContent = "Auditing…";
  try {
    const d = await api("/api/audit", { body });
    const s = d.summary || {};
    const chips = [
      `${s.total} device(s)`,
      `${s.needs_upgrade} need upgrade`,
      `${s.on_target} on target`,
      `${s.errors} error(s)`,
      `${s.missing_image} image missing`,
      `${s.low_space} low space`,
    ].concat(s.duplicates ? [`${s.duplicates} duplicate`] : []);
    const rows = (d.rows || []).map(r => {
      const diag = r.diagnosis || {};
      const state = r.error ? `<span class="tag tag-bad">${esc(diag.cause || "error")}</span>`
        : (r.on_target ? '<span class="tag tag-ok">ready · on target</span>'
                       : '<span class="tag tag-ok">ready</span>');
      const space = r.space_ok === false ? '<span class="tag tag-bad">low</span>'
        : (r.space_ok ? '<span class="tag tag-ok">ok</span>' : "—");
      return `<tr><td>${esc(r.hostname)} <span class="muted mono">${esc(r.ip)}</span>` +
        (r.duplicate ? ' <span class="tag tag-bad">duplicate</span>' : "") + `</td>` +
        `<td>${esc(r.model || "—")}</td><td class="mono">${esc(r.version || "—")}</td>` +
        `<td class="mono">${esc(r.target || "—")}</td>` +
        `<td>${r.image_present ? "yes" : "no"}</td>` +
        `<td>${space}</td><td>${state}</td>` +
        `<td class="muted">${esc(diag.action || r.error || "")}</td></tr>`;
    }).join("");
    openModal("Site audit — read-only",
      `<div class="chip-row">${chips.map(c => `<span class="chip static">${esc(c)}</span>`).join("")}</div>` +
      `<div class="hint">Nothing was changed on the switches. Audited ${esc(s.at || "")}.</div>` +
      `<div class="table-wrap"><table class="table"><thead><tr>` +
      `<th>Device</th><th>Model</th><th>Version</th><th>Target</th>` +
      `<th>Image</th><th>Space</th><th>Result</th><th>Note</th>` +
      `</tr></thead><tbody>${rows}</tbody></table></div>`,
      `<button class="btn btn-primary" id="audit-excel">Export Excel</button>`);
    document.getElementById("audit-excel").addEventListener("click", auditExcel);
  } catch (err) {
    toast("Audit: " + err.message, "bad");
  } finally {
    btn.disabled = false;
    btn.textContent = "Site audit";
  }
}

async function auditExcel() {
  try {
    const d = await api("/api/audit/excel", { body: {} });
    const a = document.createElement("a");
    a.href = "/api/reports/file?name=" + encodeURIComponent(d.name);
    a.download = d.name;
    document.body.appendChild(a);
    a.click();
    a.remove();
    toast(`Audit workbook: ${d.devices} device(s)`, "ok");
  } catch (err) { toast("Excel: " + err.message, "bad"); }
}

async function loadKitLocations() {
  try {
    const d = await api("/api/locations");
    const sel = $("#kit-location");
    const current = sel.value;
    sel.innerHTML = (d.locations || []).map(item =>
      `<option value="${esc(item.name)}">${esc(item.name)}</option>`).join("")
      || '<option value="">no locations</option>';
    if (current) sel.value = current;
  } catch (err) { /* ignore */ }
}

async function exportKit() {
  const folder = $("#kit-folder").value.trim();
  if (!folder) { toast("Enter a destination folder", "warn"); return; }
  const btn = $("#kit-export");
  btn.disabled = true;
  try {
    const d = await api("/api/kit/export", {
      body: { folder, location: $("#kit-location").value },
    });
    $("#kit-body").innerHTML = (d.files || []).map(f =>
      `<tr><td class="mono">${esc(f.name)}</td>` +
      `<td>${f.size ? mb(f.size) : "—"}</td>` +
      `<td>${f.skipped ? "already there" : "copied"}</td></tr>`).join("")
      || '<tr class="empty"><td colspan="3">Nothing to copy.</td></tr>';
    $("#kit-status").textContent = `exported to ${d.folder}`;
    toast(`Site kit: ${d.files.length} file(s)`, "ok");
  } catch (err) { toast("Export: " + err.message, "bad"); }
  finally { btn.disabled = false; }
}

async function saveCredentials() {
  try {
    const body = { user: $("#cred-user").value.trim() };
    const pass = $("#cred-pass").value;
    const enable = $("#cred-enable").value;
    if (pass) body.password = pass;
    if (enable) body.enable = enable;
    await api("/api/settings", { body });
    toast("Credentials held in memory", "ok");
    $("#cred-pass").value = "";
    $("#cred-enable").value = "";
  } catch (err) {
    toast("Save failed: " + err.message, "bad");
  }
}

async function saveChangeSettings() {
  try {
    await api("/api/settings", { body: {
      require_ticket: $("#cm-require").checked,
      change_ticket: $("#cm-ticket").value.trim(),
      webhook_url: $("#cm-webhook").value.trim(),
      webhook_redact: $("#cm-redact").checked,
    }});
    toast("Change settings saved", "ok");
    loadSettings();
  } catch (err) { toast("Save failed: " + err.message, "bad"); }
}

async function saveToken() {
  const value = $("#sec-token").value.trim();
  if (!value && !confirm("Clear the API token? The console will accept unauthenticated API calls.")) {
    return;
  }
  try {
    await api("/api/settings", { body: { auth_token: value } });
    try {
      if (value) sessionStorage.setItem("upcode_token", value);
      else sessionStorage.removeItem("upcode_token");
    } catch (e) { /* ignore */ }
    toast(value ? "API token set" : "API token cleared", value ? "ok" : "warn");
    $("#sec-token").value = "";
    loadSettings();
  } catch (err) { toast("Save failed: " + err.message, "bad"); }
}

async function runSelfTest() {
  const btn = $("#diag-test");
  btn.disabled = true;
  $("#diag-result").textContent = "running…";
  try {
    const d = await api("/api/validate", { body: {} });
    $("#diag-result").textContent = d.passed + "/" + d.total + " passed" +
      (d.skipped ? " · " + d.skipped + " skipped" : "");
    $("#diag-output").textContent = (d.output || []).join("\n");
    toast("Self-tests: " + d.passed + "/" + d.total, d.ok ? "ok" : "bad");
  } catch (err) {
    $("#diag-result").textContent = "failed";
    toast("Self-test failed: " + err.message, "bad");
  } finally {
    btn.disabled = false;
  }
}

/* ------------------------------------------------------------------ */
/*  modal, configs, compliance, SCP, preflight, import, console        */
/* ------------------------------------------------------------------ */
function openModal(title, body, foot) {
  $("#modal-title").textContent = title;
  $("#modal-body").innerHTML = body;
  $("#modal-foot").innerHTML = foot || "";
  $("#modal-mask").classList.add("open");
}

function closeModal() {
  $("#modal-mask").classList.remove("open");
}

function ipFor(host) {
  const hit = (state.devices || []).find(d => d.hostname === host);
  if (hit && hit.ip) return hit.ip;
  let supplied = null;
  try { supplied = window.prompt("IP address for " + host); } catch (e) { supplied = null; }
  return supplied ? supplied.trim() : "";
}

function renderDiff(lines) {
  if (!lines || !lines.length) return '<div class="pf-ok">No differences.</div>';
  const html = lines.map(line => {
    const cls = line.startsWith("+++") || line.startsWith("---") ? ""
      : line.startsWith("@@") ? "hunk"
      : line.startsWith("+") ? "add"
      : line.startsWith("-") ? "del" : "";
    return cls ? `<span class="${cls}">${esc(line)}</span>` : esc(line);
  }).join("\n");
  return `<pre class="diff">${html}</pre>`;
}

async function loadConfigs() {
  try {
    await loadCompliance(true);
    const d = await api("/api/backups");
    $("#cfg-dir").textContent = d.dir || "";
    const body = $("#cfg-body");
    if (!d.files || !d.files.length) {
      body.innerHTML = '<tr class="empty"><td colspan="8">No backups yet.</td></tr>';
      return;
    }
    body.innerHTML = d.files.map(f => `<tr>
      <td>${esc(f.location || "-")}</td>
      <td class="mono">${esc(f.ip || "-")}</td>
      <td>${esc(f.host)}</td>
      <td class="mono">${esc(f.name)}</td>
      <td><span class="tag">${esc(f.phase || "-")}</span></td>
      <td>${esc(f.size_text)}</td>
      <td>${esc(f.modified)}</td>
      <td class="actions">
        <button class="btn btn-ghost btn-xs" data-act="view" data-name="${esc(f.path)}">View</button>
        <button class="btn btn-ghost btn-xs" data-act="diff" data-name="${esc(f.path)}" data-host="${esc(f.host)}" data-ip="${esc(f.ip)}">Diff</button>
        <button class="btn btn-ghost btn-xs" data-act="restore" data-name="${esc(f.path)}" data-host="${esc(f.host)}" data-ip="${esc(f.ip)}">Restore</button>
      </td></tr>`).join("");
  } catch (err) {
    toast("Configs: " + err.message, "bad");
  }
}

async function cfgView(name) {
  try {
    const d = await api("/api/backups/file?name=" + encodeURIComponent(name));
    openModal(name, `<pre class="diff">${esc(d.text)}</pre>`);
  } catch (err) { toast("Open failed: " + err.message, "bad"); }
}

async function cfgDiff(name, host, ipHint) {
  const ip = ipHint || ipFor(host);
  if (!ip) return;
  openModal("Diff - " + host, '<div class="hint">contacting the device...</div>');
  try {
    const d = await api("/api/config/diff", { body: { hostname: host, ip, backup: name } });
    $("#modal-body").innerHTML =
      `<div class="hint">${d.changed} changed line(s) - backup vs running</div>` + renderDiff(d.lines);
  } catch (err) {
    $("#modal-body").innerHTML = `<div class="pf-bad">${esc(err.message)}</div>`;
  }
}

async function cfgRestore(name, host, ipHint) {
  const ip = ipHint || ipFor(host);
  if (!ip) return;
  openModal("Restore - " + host, '<div class="hint">comparing...</div>');
  try {
    const d = await api("/api/config/restore", { body: { hostname: host, ip, backup: name } });
    if (!d.count) {
      $("#modal-body").innerHTML = '<div class="pf-ok">Nothing missing - the running config already contains the backup.</div>';
      return;
    }
    $("#modal-body").innerHTML =
      `<div class="pf-warn">${d.count} backup line(s) are missing from the running config. Nothing is removed, only added.</div>` +
      `<pre class="diff">${esc((d.missing || []).join("\n"))}</pre>`;
    $("#modal-foot").innerHTML = `<button class="btn btn-danger" id="restore-go">Apply ${d.count} line(s)</button>`;
    $("#restore-go").addEventListener("click", async () => {
      if (!confirm("Apply " + d.count + " configuration line(s) to " + host + "?")) return;
      try {
        const r = await api("/api/config/restore",
          { body: { hostname: host, ip, backup: name, confirm: true } });
        toast("Restored " + (r.applied || 0) + " line(s) on " + host, "ok");
        closeModal();
      } catch (err) { toast("Restore failed: " + err.message, "bad"); }
    });
  } catch (err) {
    $("#modal-body").innerHTML = `<div class="pf-bad">${esc(err.message)}</div>`;
  }
}

async function loadCompliance(silent) {
  try {
    const d = await api("/api/compliance");
    state.devices = d.devices || [];
    const models = d.models || [];
    const scanned = d.scanned || 0;
    const ok = models.reduce((n, m) => n + (m.on_target || 0), 0);
    $("#cmp-scanned").textContent = scanned;
    $("#cmp-ok").textContent = ok;
    $("#cmp-todo").textContent = Math.max(0, scanned - ok);
    $("#cmp-eol").textContent = (d.catalogue || []).filter(c => c.eol).length;
    $("#cmp-note").textContent = scanned ? "" : "scan a location first";
    $("#cmp-body").innerHTML = models.length ? models.map(m => `<tr>
      <td>${esc(m.model)}</td><td>${m.devices}</td><td>${m.on_target}</td><td>${m.pct}%</td>
      <td class="mono">${esc(m.target || "-")}</td>
      <td>${m.eol ? `<span class="tag tag-bad">${esc(m.eol)}</span>` : '<span class="tag tag-ok">supported</span>'}</td>
    </tr>`).join("") : '<tr class="empty"><td colspan="6">Scan a location to populate compliance.</td></tr>';
    $("#cmp-cat").innerHTML = (d.catalogue || []).map(c => `<tr>
      <td><b>${esc(c.prefix)}</b></td><td><span class="tag">${esc(c.family)}</span></td>
      <td class="mono">${esc(c.target)}</td>
      <td>${c.eol ? `<span class="tag tag-bad">${esc(c.eol)}</span>` : '<span class="tag tag-ok">supported</span>'}</td>
    </tr>`).join("");
  } catch (err) {
    if (!silent) toast("Compliance: " + err.message, "bad");
  }
}

async function refreshScp() {
  try {
    const d = await api("/api/scp");
    const s = d.server || {};
    $("#scp-pill").className = "pill " + (s.running ? "pill-ok" : "pill-idle");
    $("#scp-pill").textContent = s.running ? "listening" : "stopped";
    $("#scp-completed").textContent = s.completed || 0;
    $("#scp-bytes").textContent = bytes(s.bytes_received);
    $("#scp-error").textContent = s.error || "";
    state.counters.scp = s.completed || 0;
    renderAgentHint();
    if (s.running && s.port) $("#scp-port").value = s.port;
    const files = d.files || [];
    $("#scp-files").innerHTML = files.length ? files.map(f => `<tr>
      <td class="mono">${esc(f.name)}</td><td>${esc(f.size_text)}</td><td>${esc(f.modified)}</td>
    </tr>`).join("") : '<tr class="empty"><td colspan="3">Nothing received yet.</td></tr>';
  } catch (err) { /* transfers page is fine without it */ }
}

async function scpStart() {
  const password = $("#scp-pass").value;
  try {
    await api("/api/scp/start", { body: {
      host: $("#scp-host").value.trim() || "0.0.0.0",
      port: Number($("#scp-port").value) || 2022,
      user: $("#scp-user").value.trim() || "collector",
      password,
    }});
    toast("SCP collector started", "ok");
    $("#scp-pass").value = "";
    refreshScp();
  } catch (err) { toast("Collector: " + err.message, "bad"); }
}

async function scpStop() {
  try {
    await api("/api/scp/stop", { body: {} });
    toast("SCP collector stopped", "warn");
    refreshScp();
  } catch (err) { toast("Collector: " + err.message, "bad"); }
}

async function refreshFtp() {
  try {
    const d = await api("/api/ftp");
    $("#ftp-pill").className = "pill " + (d.running ? "pill-ok" : "pill-idle");
    $("#ftp-pill").textContent = d.running ? "listening" : "stopped";
    $("#ftp-completed").textContent = d.completed || 0;
    $("#ftp-bytes").textContent = bytes(d.bytes_sent);
    $("#ftp-error").textContent = d.error || "";
    if (d.running && d.port) $("#ftp-port").value = d.port;
    if (d.running && d.user) $("#ftp-user").value = d.user;
  } catch (err) { /* transfers page is fine without it */ }
}

async function ftpStart() {
  try {
    await api("/api/ftp/start", { body: {
      host: $("#ftp-host").value.trim() || "0.0.0.0",
      port: Number($("#ftp-port").value) || 21,
      user: $("#ftp-user").value.trim() || "collector",
      password: $("#ftp-pass").value,
    }});
    toast("FTP server started", "ok");
    $("#ftp-pass").value = "";
    refreshFtp();
  } catch (err) { toast("FTP: " + err.message, "bad"); }
}

async function ftpStop() {
  try {
    await api("/api/ftp/stop", { body: {} });
    toast("FTP server stopped", "warn");
    refreshFtp();
  } catch (err) { toast("FTP: " + err.message, "bad"); }
}

function renderAgentHint() {
  const c = state.counters || { busy: 0, pull: 0, scp: 0 };
  $("#ag-hint").textContent =
    `${c.busy} busy · ${c.pull} pull sessions · ${c.scp} SCP files`;
}

async function loadAgents() {
  try {
    const s = await api("/api/settings");
    $("#ag-input-slots").value = s.transfer_slots || 5;
    $("#ag-input-workers").value = s.install_workers || 10;
    $("#ag-input-large").value = s.large_slots || 3;
    $("#ag-input-reboot").value = s.reboot_slots != null ? s.reboot_slots : 0;
    $("#ag-input-staged").checked = s.staged_rollout !== false;
  } catch (err) { /* ignore */ }
}

async function saveAgents() {
  try {
    await api("/api/settings", { body: {
      transfer_slots: Number($("#ag-input-slots").value) || 5,
      install_workers: Number($("#ag-input-workers").value) || 10,
      large_slots: Number($("#ag-input-large").value) || 3,
      reboot_slots: Math.max(0, Number($("#ag-input-reboot").value) || 0),
      staged_rollout: $("#ag-input-staged").checked,
    }});
    toast("Transfer agents saved", "ok");
    loadAgents();
    refreshAgents();
  } catch (err) { toast("Save failed: " + err.message, "bad"); }
}

async function refreshAgents() {
  try {
    const d = await api("/api/summary");
    const a = d.agents || {};
    state.counters.busy = a.active_transfers || 0;
    state.counters.pull = (a.tftp_active || 0) + (a.ftp_active || 0);
    renderAgentHint();
  } catch (err) { /* ignore */ }
}

function tierLabel(tier) {
  return tier === 2 ? "Core" : tier === 1 ? "Distribution" : "Access";
}

function renderRollout(rows) {
  const body = $("#rollout-body");
  if (!rows || !rows.length) {
    body.innerHTML = '<tr class="empty"><td colspan="4">No devices in this location.</td></tr>';
    $("#rollout-summary").textContent = "";
    return;
  }
  body.innerHTML = rows.map(row => `<tr data-host="${esc(row.hostname)}">
    <td>${row.tier === 0 ? 1 : row.tier === 1 ? 2 : 3}</td>
    <td>${esc(row.hostname)} ${row.overridden ? '<span class="tag tag-custom">manual</span>' : ""}</td>
    <td class="mono">${esc(row.ip)}</td>
    <td><select class="tier-select" data-host="${esc(row.hostname)}">
      ${[0, 1, 2].map(t => `<option value="${t}" ${row.tier === t ? "selected" : ""}>${tierLabel(t)}</option>`).join("")}
    </select></td>
  </tr>`).join("");
  const counts = { 0: 0, 1: 0, 2: 0 };
  rows.forEach(row => { counts[row.tier] = (counts[row.tier] || 0) + 1; });
  $("#rollout-summary").textContent =
    `${counts[0]} access · ${counts[1]} distribution · ${counts[2]} core`;
}

async function loadRolloutPlan() {
  const location = $("#rollout-location").value;
  if (!location) return;
  try {
    const d = await api("/api/rollout?location=" + encodeURIComponent(location));
    renderRollout(d.devices || []);
  } catch (err) { toast("Rollout: " + err.message, "bad"); }
}

async function saveRolloutPlan() {
  const location = $("#rollout-location").value;
  if (!location) { toast("Pick a location first", "warn"); return; }
  const assignments = {};
  $$("#rollout-body select.tier-select").forEach(sel => {
    assignments[sel.dataset.host] = Number(sel.value);
  });
  try {
    const d = await api("/api/rollout", { body: { location, assignments } });
    renderRollout(d.devices || []);
    toast("Rollout plan saved for " + location, "ok");
  } catch (err) { toast("Save failed: " + err.message, "bad"); }
}

async function suggestTopology() {
  const location = $("#rollout-location").value;
  if (!location) { toast("Pick a location first", "warn"); return; }
  const btn = $("#rollout-suggest");
  btn.disabled = true;
  btn.textContent = "Reading LLDP…";
  try {
    const d = await api("/api/topology", { body: { locations: [location] } });
    const rows = (d.devices || []).map(row => ({ ...row, overridden: false }));
    renderRollout(rows);
    toast("Suggested from LLDP/CDP - review, then Save plan", "ok");
  } catch (err) {
    toast("LLDP read failed: " + err.message, "bad");
  } finally {
    btn.disabled = false;
    btn.textContent = "Suggest from LLDP";
  }
}

async function runPreflight() {
  const box = $("#preflight-result");
  box.innerHTML = '<div class="hint">checking...</div>';
  try {
    const d = await api("/api/preflight", { body: {
      locations: selectedLocations(),
      hosts: $("#upgrade-hosts").value.split(/[\n,]+/).map(s => s.trim()).filter(Boolean),
    }});
    const rows = [];
    (d.devices || []).forEach(x => {
      const problems = x.problems || [];
      rows.push(`<div class="pf-row"><span class="${problems.length ? "pf-bad" : "pf-ok"}">${problems.length ? "BLOCK" : "OK"}</span>` +
        `<b>${esc(x.hostname)}</b><span class="muted">${esc(x.model || "unscanned")}</span>` +
        `<span>${esc(problems.join("; "))}</span></div>`);
    });
    (d.models || []).forEach(m => {
      if ((m.problems || []).length) {
        rows.push(`<div class="pf-row"><span class="pf-bad">MODEL</span><b>${esc(m.prefix)}</b>` +
          `<span>${esc(m.problems.join("; "))}</span></div>`);
      }
    });
    box.innerHTML = rows.join("") || '<div class="pf-ok">No problems found.</div>';
  } catch (err) {
    box.innerHTML = `<div class="pf-bad">${esc(err.message)}</div>`;
  }
}

function pickInventory() {
  $("#fleet-file").click();
}

function uploadInventory(file) {
  const xhr = new XMLHttpRequest();
  xhr.open("POST", "/api/inventory/inspect?name=" + encodeURIComponent(file.name));
  xhr.setRequestHeader("Content-Type", "application/octet-stream");
  if (authToken()) xhr.setRequestHeader("X-Auth-Token", authToken());
  xhr.onload = () => {
    let d = {};
    try { d = JSON.parse(xhr.responseText || "{}"); } catch (e) { d = {}; }
    if (xhr.status !== 200 || !d.ok) {
      toast("Import failed (HTTP " + xhr.status + "): " +
            (d.error || xhr.statusText || "no detail"), "bad");
      return;
    }
    showImportPreview(d);
  };
  xhr.onerror = () => toast("Import failed - the console did not answer; is it still running?", "bad");
  xhr.send(file);
}

function showImportPreview(d) {
  const locations = d.locations || [];
  if (!locations.length) {
    openModal("Import",
      '<div class="pf-bad">No device table found in this workbook.</div>' +
      '<div class="hint">A sheet needs a header row with a device-name column ' +
      '(&quot;Hostname&quot;, &quot;Device Name&quot;, &quot;Host&quot;, &quot;Switch Name&quot;) ' +
      'and an IP column (&quot;IP Address&quot;, &quot;IP&quot;, &quot;Management IP&quot;).</div>');
    return;
  }
  const rows = locations.map(l => `<div class="pf-row"><b>${esc(l.name)}</b>` +
    `<span class="muted">${l.devices.length} device(s)</span>` +
    `<span class="mono">${esc(l.devices.slice(0, 4).map(x => x.hostname).join(", "))}${l.devices.length > 4 ? " ..." : ""}</span></div>`).join("");
  openModal("Import preview",
    `<div class="hint">${d.total} device(s) in ${locations.length} location(s); ${d.skipped} row(s) skipped.</div>` + rows,
    `<button class="btn btn-primary" id="import-apply">Write ${locations.length} location file(s)</button>`);
  $("#import-apply").addEventListener("click", async () => {
    try {
      const r = await api("/api/inventory/apply", { body: { locations } });
      toast("Wrote " + (r.written || []).length + " location file(s)", "ok");
      closeModal();
      loadLocations();
    } catch (err) { toast("Import failed: " + err.message, "bad"); }
  });
}

async function showDeviceLog(host) {
  openModal("Console - " + host, '<div class="hint">loading...</div>');
  try {
    const d = await api("/api/devices/" + encodeURIComponent(host) + "/log?lines=300");
    $("#modal-body").innerHTML = `<pre class="diff">${esc((d.lines || []).join("\n"))}</pre>`;
  } catch (err) {
    $("#modal-body").innerHTML = `<div class="pf-bad">${esc(err.message)}</div>`;
  }
}

/* ------------------------------------------------------------------ */
/*  topology map                                                       */
/* ------------------------------------------------------------------ */
const MAP = { data: null, box: null, content: null, drag: null,
              showPorts: false, showEndpoints: false };
const SVG_NS = "http://www.w3.org/2000/svg";

function svgEl(name, attrs, text) {
  const el = document.createElementNS(SVG_NS, name);
  Object.entries(attrs || {}).forEach(([key, value]) => el.setAttribute(key, value));
  if (text != null) el.textContent = text;
  return el;
}

function cut(text, n) {
  const value = String(text == null ? "" : text);
  return value.length > n ? value.slice(0, n - 1) + "…" : value;
}

function layoutMap(data) {
  // layered tree: core on top, each layer wrapped into rows so a big site still fits
  const nodeW = 200, nodeH = 62, gapX = 26, gapY = 20, bandGap = 92, margin = 40;
  const nodes = (data.nodes || []).filter(node => MAP.showEndpoints || !node.endpoint);
  const adj = {}, kids = {};
  nodes.forEach(node => { adj[node.id] = []; kids[node.id] = []; });
  (data.links || []).forEach(link => {
    if (adj[link.a] && adj[link.b] && link.a !== link.b) {
      if (!adj[link.a].includes(link.b)) adj[link.a].push(link.b);
      if (!adj[link.b].includes(link.a)) adj[link.b].push(link.a);
    }
  });
  nodes.forEach(node => adj[node.id].sort((a, b) => a.localeCompare(b)));

  const depthOf = {}, parentOf = {}, seen = new Set();
  const roots = ((data.plan && data.plan.roots) || []).filter(id => adj[id]);
  if (!roots.length) nodes.filter(node => node.hop === 0).forEach(node => roots.push(node.id));
  if (!roots.length && nodes.length) roots.push(nodes[0].id);
  const queue = roots.map(id => [id, 0, ""]);
  while (queue.length) {
    const [id, depth, parent] = queue.shift();
    if (seen.has(id)) continue;
    seen.add(id);
    depthOf[id] = depth;
    parentOf[id] = parent;
    if (parent) kids[parent].push(id);
    adj[id].forEach(next => { if (!seen.has(next)) queue.push([next, depth + 1, id]); });
  }
  let maxDepth = 0;
  nodes.forEach(node => { if (seen.has(node.id)) maxDepth = Math.max(maxDepth, depthOf[node.id]); });
  const orphanDepth = maxDepth + 1;
  nodes.forEach(node => {
    if (!seen.has(node.id)) { depthOf[node.id] = orphanDepth; parentOf[node.id] = ""; }
  });
  if (nodes.some(node => depthOf[node.id] === orphanDepth)) maxDepth = orphanDepth;

  const bands = [];
  nodes.forEach(node => {
    const depth = depthOf[node.id];
    if (!bands[depth]) bands[depth] = [];
    bands[depth].push(node.id);
  });
  for (let depth = 0; depth <= maxDepth; depth++) {
    if (!bands[depth]) bands[depth] = [];
    if (depth > 0) {
      const ordered = [];
      bands[depth - 1].forEach(parent => kids[parent].forEach(child => {
        if (depthOf[child] === depth) ordered.push(child);
      }));
      bands[depth].forEach(id => { if (!ordered.includes(id)) ordered.push(id); });
      bands[depth] = ordered;
    }
  }

  const xOf = {}, rowOf = {}, rowsOf = [], widthOf = [];
  for (let depth = maxDepth; depth >= 0; depth--) {
    const ids = bands[depth];
    if (!ids.length) { rowsOf[depth] = 0; widthOf[depth] = 0; continue; }
    const hasKids = ids.some(id => kids[id].length);
    if (!hasKids) {
      // keep each parent's children together: one block per parent, wrapping into columns
      const blocks = [];
      ids.forEach(id => {
        const parent = parentOf[id] || "";
        if (!blocks.length || blocks[blocks.length - 1].parent !== parent) {
          blocks.push({ parent, ids: [] });
        }
        blocks[blocks.length - 1].ids.push(id);
      });
      const maxRows = 4;
      if (blocks.length <= 8) {
        let cursorX = 0;
        blocks.forEach(block => {
          const cols = Math.ceil(block.ids.length / maxRows);
          block.ids.forEach((id, index) => {
            xOf[id] = cursorX + Math.floor(index / maxRows) * (nodeW + gapX);
            rowOf[id] = index % maxRows;
          });
          cursorX += cols * (nodeW + gapX) - gapX + gapX * 2;
        });
        rowsOf[depth] = Math.min(maxRows, Math.max(...blocks.map(block => block.ids.length)));
      } else {
        const cols = Math.max(1, Math.min(9, Math.ceil(Math.sqrt(ids.length * 1.5))));
        rowsOf[depth] = Math.ceil(ids.length / cols);
        ids.forEach((id, index) => {
          xOf[id] = (index % cols) * (nodeW + gapX);
          rowOf[id] = Math.floor(index / cols);
        });
      }
    } else {
      rowsOf[depth] = 1;
      const preferred = {};
      ids.forEach(id => {
        if (!kids[id].length) return;
        const first = kids[id][0], last = kids[id][kids[id].length - 1];
        preferred[id] = (xOf[first] + xOf[last]) / 2 + nodeW / 2;
      });
      const known = ids.filter(id => preferred[id] != null);
      const fallback = known.length
        ? known.reduce((sum, id) => sum + preferred[id], 0) / known.length
        : nodeW / 2;
      const ordered = ids.slice().sort((a, b) =>
        (preferred[a] == null ? fallback : preferred[a])
        - (preferred[b] == null ? fallback : preferred[b]) || a.localeCompare(b));
      let right = -Infinity;
      ordered.forEach(id => {
        let left = (preferred[id] == null ? fallback : preferred[id]) - nodeW / 2;
        if (left < right + gapX) left = right + gapX;
        xOf[id] = left;
        rowOf[id] = 0;
        right = left + nodeW;
      });
    }
    const xs = ids.map(id => xOf[id]);
    widthOf[depth] = Math.max(...xs) + nodeW - Math.min(...xs);
  }

  const widest = Math.max(...widthOf, 0);
  const width = widest + margin * 2;
  bands.forEach((ids, depth) => {
    if (!ids.length) return;
    const xs = ids.map(id => xOf[id]);
    const shift = margin + (widest - widthOf[depth]) / 2 - Math.min(...xs);
    ids.forEach(id => { xOf[id] += shift; });
  });

  const pos = {}, yOf = {}, layers = [];
  let cursorY = margin;
  bands.forEach((ids, depth) => {
    if (!ids.length) return;
    const rows = Math.max(1, rowsOf[depth] || 1);
    layers.push({ depth, y: cursorY,
                  label: depth === 0 ? "CORE" : depth === 1 ? "DISTRIBUTION" : "ACCESS" });
    ids.forEach(id => {
      yOf[id] = cursorY + (rowOf[id] || 0) * (nodeH + gapY);
      pos[id] = { x: xOf[id], y: yOf[id], depth };
    });
    cursorY += (rows - 1) * (nodeH + gapY) + nodeH + bandGap;
  });

  return { pos, width, height: Math.max(260, cursorY - bandGap + margin),
           nodeW, nodeH, depthOf, parentOf, layers };
}

function applyMapBox() {
  const svg = $("#map-svg");
  if (!svg || !MAP.box) return;
  svg.setAttribute("viewBox", `${MAP.box.x} ${MAP.box.y} ${MAP.box.w} ${MAP.box.h}`);
  svg.setAttribute("preserveAspectRatio", "xMidYMid meet");
  // port tags are unreadable at overview scale; show them once zoomed in
  const scale = svg.clientWidth ? svg.clientWidth / MAP.box.w : 0;
  svg.classList.toggle("zoom-detail", scale >= 0.7);
  svg.classList.toggle("show-ports", MAP.showPorts);
}

const MAP_ROLE_NAME = { 2: "CORE", 1: "DIST", 0: "ACCESS" };
const MAP_ROLE_COLOR = { 2: "#338ced", 1: "#e76624", 0: "#00a888" };

function mapRole(node) {
  if (node.hop === 0) return 2;
  if (node.hop === 1) return 1;
  return 0;
}

function nodeSub(node) {
  return [node.ip, node.model].filter(Boolean).join(" · ");
}

function renderMap() {
  const svg = $("#map-svg");
  const data = MAP.data;
  if (!data) return;
  const layout = layoutMap(data);
  MAP.content = layout;
  MAP.box = { x: 0, y: 0, w: layout.width, h: layout.height };
  applyMapBox();
  svg.innerHTML = "";

  const linkLayer = svgEl("g");
  const nodeLayer = svgEl("g");
  svg.appendChild(linkLayer);
  svg.appendChild(nodeLayer);

  (layout.layers || []).forEach(layer => {
    linkLayer.appendChild(svgEl("text", {
      x: 6, y: layer.y - 9, class: "layer-label",
    }, layer.label));
  });

  const byId = {};
  data.nodes.forEach(node => { byId[node.id] = node; });
  const origin = node => {
    const point = layout.pos[node.id];
    return point ? { x: point.x, y: point.y } : null;
  };

  (data.links || []).forEach(link => {
    const left = byId[link.a], right = byId[link.b];
    if (!left || !right) return;
    const pa = origin(left), pb = origin(right);
    if (!pa || !pb) return;
    const top = pa.depth <= pb.depth ? pa : pb;
    const bottom = pa.depth <= pb.depth ? pb : pa;
    const x1 = top.x + layout.nodeW / 2, y1 = top.y + layout.nodeH;
    const x2 = bottom.x + layout.nodeW / 2, y2 = bottom.y;
    const bend = Math.max(26, Math.min(64, (y2 - y1) / 2));
    const path = svgEl("path", {
      d: `M${x1},${y1} C${x1},${y1 + bend} ${x2},${y2 - bend} ${x2},${y2}`,
      class: "map-link via-" + (link.via || "lldp") + (link.unknown ? " unknown" : ""),
      "data-a": link.a, "data-b": link.b,
    });
    path.appendChild(svgEl("title", {},
      `${left.label || link.a} ${link.a_port || "?"} ↔ ` +
      `${right.label || link.b} ${link.b_port || "?"}`));
    linkLayer.appendChild(path);
    const ports = [link.a_port, link.b_port].filter(Boolean).join(" ↔ ");
    if (ports) {
      const label = cut(ports, 26);
      const width = label.length * 6.5 + 14;
      const lx = (x1 + x2) / 2, ly = (y1 + y2) / 2;
      const tag = svgEl("g", { class: "link-tag" });
      tag.appendChild(svgEl("rect", {
        x: lx - width / 2, y: ly - 9.5, width: width, height: 19, rx: 5,
        class: "link-tag-bg",
      }));
      tag.appendChild(svgEl("text", {
        x: lx, y: ly + 3.5, "text-anchor": "middle", class: "link-label",
      }, label));
      linkLayer.appendChild(tag);
    }
  });

  Object.keys(layout.pos).forEach(id => {
    const point = layout.pos[id];
    const node = byId[id];
    if (!node) return;
    const role = node.unknown ? "unknown" : mapRole(node);
    const accent = node.unknown ? "#f0b429" : MAP_ROLE_COLOR[role];
    const group = svgEl("g", { class: "map-node" + (node.unknown ? " unknown" : ""),
                               "data-id": id, "data-ip": node.ip || "" });
    group.appendChild(svgEl("title", {},
      `${node.label || id}${node.ip ? " · " + node.ip : ""}\n${node.model || ""} ${node.version || ""}`.trim()));
    group.appendChild(svgEl("rect", {
      x: point.x, y: point.y, width: layout.nodeW, height: layout.nodeH,
      rx: 10, class: "node-rect",
    }));
    group.appendChild(svgEl("rect", {
      x: point.x, y: point.y + 8, width: 3.5, height: layout.nodeH - 16,
      rx: 2, fill: accent,
    }));
    group.appendChild(svgEl("text", {
      x: point.x + 14, y: point.y + 22, class: "node-title",
    }, cut(node.label || id, 24)));
    group.appendChild(svgEl("text", {
      x: point.x + 14, y: point.y + 39, class: "node-sub",
    }, cut(nodeSub(node) || "—", 30)));
    group.appendChild(svgEl("text", {
      x: point.x + 14, y: point.y + 55, class: "node-sub node-ver",
    }, cut(node.unknown ? "not in inventory" : (node.version || "version unknown"), 20)));
    group.appendChild(svgEl("text", {
      x: point.x + layout.nodeW - 12, y: point.y + 22, "text-anchor": "end",
      class: "node-role", fill: accent,
    }, node.unknown ? "UNKNOWN" : MAP_ROLE_NAME[role]));
    if (node.members > 1) {
      group.appendChild(svgEl("text", {
        x: point.x + layout.nodeW - 12, y: point.y + 39, "text-anchor": "end",
        class: "node-badge",
      }, `stack ×${node.members}`));
    }
    if (node.hop == null) {
      group.appendChild(svgEl("text", {
        x: point.x + layout.nodeW - 12, y: point.y + 55, "text-anchor": "end",
        class: "node-badge bad",
      }, "NO LINK"));
    } else {
      const edges = (data.edges || []).filter(item => item.source === id && !item.target_managed).length;
      if (edges) {
        group.appendChild(svgEl("text", {
          x: point.x + layout.nodeW - 12, y: point.y + 55, "text-anchor": "end",
          class: "node-badge",
        }, `+${edges} edge`));
      }
    }
    nodeLayer.appendChild(group);
  });
  applyMapSearch();
}

function applyMapSearch() {
  const query = ($("#map-search").value || "").trim().toLowerCase();
  const lit = new Set();
  $$("#map-svg .map-node").forEach(group => {
    const hit = !query || group.dataset.id.toLowerCase().includes(query)
      || (group.dataset.ip || "").includes(query);
    if (hit) lit.add(group.dataset.id);
    group.classList.toggle("dim", !!query && !hit);
    group.classList.toggle("hit", !!query && hit);
  });
  $$("#map-svg .map-link").forEach(link => {
    const on = !query || lit.has(link.dataset.a) || lit.has(link.dataset.b);
    link.classList.toggle("dim", !!query && !on);
  });
}

function showMapDetail(id) {
  const node = (MAP.data.nodes || []).find(item => item.id === id);
  if (!node) return;
  $("#map-detail-card").style.display = "block";
  $("#map-detail-title").textContent = node.label || node.id;
  const rows = [
    ["IP", node.ip || "—"],
    ["Model", node.model || "—"],
    ["Version", node.version || "—"],
    ["Layer", MAP_ROLE_NAME[mapRole(node)] || "—"],
    ["Hops from core", node.hop == null ? "not connected" : String(node.hop)],
    ["Managed links", String(node.link_count || 0)],
    ["Switches below", node.downstream ? String(node.downstream) : "none"],
    ["Redundant uplink", node.redundant_uplink ? "yes" : "no"],
    ["PoE", node.poe ? `${node.poe.used} W of ${node.poe.available} W` : "—"],
    ["MAC entries", node.macs != null ? String(node.macs) : "—"],
  ];
  if (node.error) rows.push(["Error", node.error]);
  const links = (node.neighbors || []).map(item =>
    `<tr><td class="mono">${esc(item.local_port || "—")}</td>` +
    `<td>${esc(item.remote || "—")}</td>` +
    `<td class="mono">${esc(item.remote_port || "—")}</td>` +
    `<td>${esc((item.via || "").toUpperCase())}</td></tr>`).join("");
  $("#map-detail-body").innerHTML =
    rows.map(([key, value]) =>
      `<div class="run-line"><span class="muted">${esc(key)}</span><span>${esc(value)}</span></div>`).join("") +
    (node.unknown
      ? '<div class="hint" style="margin-top:10px">This link ends on a switch that is not in the inventory.</div>' +
        '<div class="btn-row" style="margin-top:8px">' +
        '<button class="btn btn-primary btn-xs" id="map-add-unknown">Add to inventory</button></div>'
      : "") +
    (links
      ? `<div class="table-wrap" style="margin-top:12px"><table class="table">` +
        `<thead><tr><th>Local port</th><th>Neighbour</th><th>Remote port</th><th>Source</th></tr></thead>` +
        `<tbody>${links}</tbody></table></div>`
      : "");
  const addBtn = document.getElementById("map-add-unknown");
  if (addBtn) addBtn.addEventListener("click", () => addUnknownNode(node));
}

async function addUnknownNode(node) {
  const select = $("#map-location");
  const locationName = select ? select.value : "";
  if (!locationName || locationName.startsWith("_")) {
    toast("Pick a real location first", "warn");
    return;
  }
  const hostname = window.prompt("Hostname for this switch:", node.hostname || node.ip || "");
  if (!hostname) return;
  const ip = window.prompt("Management IP:", node.ip || "");
  if (!ip) return;
  try {
    await api("/api/inventory/add", { body: { location: locationName,
                                              hostname, ip } });
    toast(`${hostname} added to ${locationName} — collecting again`, "ok");
    collectMap();
  } catch (err) {
    toast("Add: " + err.message, "bad");
  }
}

async function collectMap() {
  const location = $("#map-location").value;
  if (!location) { toast("Pick a location first", "warn"); return; }
  const btn = $("#map-collect");
  btn.disabled = true;
  btn.textContent = "Collecting…";
  try {
    const data = await api("/api/map", { body: { locations: [location] } });
    MAP.data = data;
    $("#map-empty").style.display = "none";
    updateMapStatus();
    renderMap();
    renderPlan();
    toast("Map collected", "ok");
  } catch (err) {
    toast("Map failed: " + err.message, "bad");
  } finally {
    btn.disabled = false;
    btn.textContent = "Collect map";
  }
}

function resetMapView() {
  if (!MAP.content) return;
  MAP.box = { x: 0, y: 0, w: MAP.content.width, h: MAP.content.height };
  applyMapBox();
}

function mapZoomTo(scale) {
  if (!MAP.box || !MAP.content) return;
  const svg = $("#map-svg");
  const target = Math.max(MAP.content.width / 8,
                         Math.min(MAP.content.width, svg.clientWidth / scale));
  const keep = target / MAP.box.w;
  const cx = MAP.box.x + MAP.box.w / 2;
  const cy = MAP.box.y + MAP.box.h / 2;
  MAP.box = { x: cx - (cx - MAP.box.x) * keep, y: cy - (cy - MAP.box.y) * keep,
              w: target, h: MAP.box.h * keep };
  applyMapBox();
}

function mapZoom(factor) {
  if (!MAP.box || !MAP.content) return;
  const box = MAP.box;
  const cx = box.x + box.w / 2, cy = box.y + box.h / 2;
  const limit = MAP.content.width * 1.6;
  const nextW = Math.min(limit, Math.max(MAP.content.width / 8, box.w * factor));
  const scale = nextW / box.w;
  MAP.box = { x: cx - (cx - box.x) * scale, y: cy - (cy - box.y) * scale,
              w: nextW, h: box.h * scale };
  applyMapBox();
}

function updateMapStatus() {
  const data = MAP.data;
  if (!data) return;
  const sources = data.sources || {};
  const endpoints = (data.nodes || []).filter(node => node.endpoint).length;
  const shown = (data.nodes || []).length - (MAP.showEndpoints ? 0 : endpoints);
  $("#map-status").textContent =
    `${shown} switch(es) · ${(data.links || []).length} links · ` +
    `${endpoints} endpoint(s)${MAP.showEndpoints ? "" : " hidden"} · ` +
    `LLDP ${sources.lldp || 0} / CDP ${sources.cdp || 0} / both ${sources.both || 0} · ` +
    (data.collected || "");
}

function renderPlan() {
  const plan = MAP.data && MAP.data.plan;
  const card = $("#map-plan-card");
  const body = $("#map-plan-body");
  if (!card || !body) return;
  if (!plan || !plan.waves.length) {
    card.style.display = "none";
    return;
  }
  card.style.display = "";
  const unreachable = plan.unreachable || [];
  $("#map-plan-summary").textContent =
    `${plan.order.length} switch(es) in ${plan.waves.length} wave(s) · ` +
    `${unreachable.length} without a managed link`;
  $("#map-plan-body").innerHTML = plan.waves.map(wave =>
    wave.devices.map((dev, index) =>
      `<tr>` +
      (index === 0
        ? `<td rowspan="${wave.devices.length}" class="wave-cell">` +
          `<b>Wave ${wave.wave}</b>` +
          `<div class="muted">${esc(wave.label)}</div>` +
          `<button class="btn btn-ghost btn-xs" data-wave="${wave.wave}">Select</button>` +
          `</td>`
        : "") +
      `<td>${esc(dev.label || dev.hostname)}</td>` +
      `<td class="mono">${esc(dev.ip || "—")}</td>` +
      `<td>${esc(dev.model || "—")}</td>` +
      `<td class="mono">${esc(dev.version || "—")}</td>` +
      `<td class="num">${dev.downstream}</td>` +
      `<td class="num">${dev.uplinks}</td>` +
      `<td class="${dev.downstream && !dev.redundant ? "warn-text" : "muted"}">` +
      `${esc(dev.note)}</td></tr>`).join("")).join("");
  const warn = $("#map-plan-warn");
  if (plan.warnings && plan.warnings.length) {
    warn.style.display = "";
    warn.innerHTML = plan.warnings.map(text =>
      `<div class="plan-warn">${esc(text)}</div>`).join("");
  } else {
    warn.style.display = "none";
  }
  $$("#map-plan-body [data-wave]").forEach(btn => {
    btn.addEventListener("click", () => useWave(Number(btn.dataset.wave)));
  });
}

function useWave(index) {
  const plan = MAP.data && MAP.data.plan;
  const wave = plan && plan.waves.find(item => item.wave === index);
  if (!wave) return;
  state.pendingWave = {
    location: $("#map-location").value,
    devices: wave.devices.map(dev => ({ hostname: dev.hostname, ip: dev.ip })),
  };
  location.hash = "#/upgrade";
}

async function runPlan() {
  const plan = MAP.data && MAP.data.plan;
  const select = $("#map-location");
  if (!plan || !plan.waves || !plan.waves.length) {
    toast("Collect a topology first", "warn");
    return;
  }
  const locationName = select ? select.value : "";
  if (!locationName) { toast("Pick a location first", "warn"); return; }
  const waves = plan.waves
    .map(wave => wave.devices.map(dev => dev.hostname))
    .filter(wave => wave.length);
  const approval = await askApproval();
  if (approval === null) { toast("Run cancelled: approval required", "warn"); return; }
  try {
    const body = { locations: [locationName], plan: waves };
    if (approval) body.approval = approval;
    const release = $("#run-release");
    if (release && release.value) body.release = release.value;
    const d = await api("/api/run", { body });
    toast(`Planned run started: ${d.devices} device(s) in ${waves.length} wave(s)`, "ok");
    location.hash = "#/upgrade";
  } catch (err) {
    toast("Run: " + err.message, "bad");
  }
}

async function loadReleases() {
  const select = $("#run-release");
  if (!select) return;
  try {
    const d = await api("/api/releases");
    const current = select.value;
    select.innerHTML = '<option value="">Catalogue default (per model)</option>' +
      (d.releases || []).map(rel => {
        const missing = rel.present === false ? " — image missing" : "";
        return `<option value="${esc(rel.version)}">${esc(rel.version)}${missing}</option>`;
      }).join("");
    if (current) select.value = current;
    const hint = $("#run-release-hint");
    if (hint) {
      hint.textContent = `${(d.releases || []).length} release(s) in the firmware folder, mapped by model family.`;
    }
  } catch (err) { /* the selector stays at the default */ }
}

function exportMapSvg() {
  if (!MAP.data || !MAP.content) { toast("Collect a map first", "warn"); return; }
  const clone = $("#map-svg").cloneNode(true);
  clone.setAttribute("xmlns", SVG_NS);
  clone.setAttribute("width", MAP.content.width);
  clone.setAttribute("height", MAP.content.height);
  clone.setAttribute("viewBox", `0 0 ${MAP.content.width} ${MAP.content.height}`);
  const style = svgEl("style", {});
  style.textContent =
    ".node-rect{fill:#121a2d;stroke:#2c3a56;stroke-width:1}" +
    ".node-title{fill:#e8edf7;font:600 12.5px sans-serif}" +
    ".node-sub{fill:#8b97b0;font:10.5px ui-monospace,monospace}" +
    ".node-ver{fill:#aab6cc}" +
    ".node-role{font:600 9px sans-serif;letter-spacing:.9px}" +
    ".node-badge{fill:#7f8ca6;font:9.5px ui-monospace,monospace}" +
    ".node-badge.bad{fill:#fbb315}" +
    ".map-link{fill:none;stroke:#3c4a66;stroke-width:1.5}" +
    ".map-link.via-cdp{stroke:#5b6f96;stroke-dasharray:5 4}" +
    ".map-link.via-both{stroke:#6f86ad}" +
    ".map-link:hover{stroke:#93a8cc;stroke-width:2.2}" +
    ".link-tag{opacity:0}" +
    ".link-tag-bg{fill:#0b1220;stroke:#26344e}" +
    ".link-label{fill:#b7c2d8;font:9.5px ui-monospace,monospace}" +
    ".map-link:hover+.link-tag,#map-svg.zoom-detail .link-tag,#map-svg.show-ports .link-tag{opacity:1}" +
    ".layer-label{fill:#5f6d88;font:600 9px sans-serif;letter-spacing:1.4px}" +
    "text{paint-order:stroke;stroke:#0b1220;stroke-width:3px;stroke-linejoin:round}";
  const background = svgEl("rect", {
    x: 0, y: 0, width: MAP.content.width, height: MAP.content.height, fill: "#0b1220",
  });
  clone.insertBefore(background, clone.firstChild);
  clone.insertBefore(style, clone.firstChild);
  const blob = new Blob([clone.outerHTML], { type: "image/svg+xml" });
  const anchor = document.createElement("a");
  anchor.href = URL.createObjectURL(blob);
  anchor.download = "topology.svg";
  anchor.click();
  URL.revokeObjectURL(anchor.href);
}

/* ------------------------------------------------------------------ */
/*  device tools (per switch)                                          */
/* ------------------------------------------------------------------ */
function toolDevice() {
  return state.tool
    ? { hostname: state.tool.hostname, ip: state.tool.ip, location: state.tool.location }
    : {};
}

function toolBody(html) { $("#tool-body").innerHTML = html; }

function mb(n) { return n == null ? "—" : (n / 1048576).toFixed(0) + " MB"; }

function openDeviceTools(host, ip, location) {
  state.tool = { hostname: host, ip, location };
  openModal("Device tools - " + host,
    '<div class="btn-row" style="margin-top:0">' +
    '<button class="btn btn-primary" id="tool-check">Check image, space and commands</button>' +
    '<button class="btn btn-ghost" id="tool-rollback">Rollback</button>' +
    '<button class="btn btn-ghost" id="tool-clean">Clean flash</button>' +
    '</div><div id="tool-body"><div class="hint">Choose an action.</div></div>');
  $("#tool-check").addEventListener("click", toolCheck);
  $("#tool-rollback").addEventListener("click", toolRollback);
  $("#tool-clean").addEventListener("click", toolClean);
}

async function toolCheck() {
  toolBody('<div class="hint">reading the switch…</div>');
  try {
    const d = await api("/api/preflight/live", { body: { devices: [toolDevice()] } });
    const row = (d.devices || [])[0] || {};
    const commands = (row.commands || []).map(step => esc(step)).join("\n");
    const spaceTag = row.space_ok === false
      ? '<span class="tag tag-bad">too little</span>'
      : (row.space_ok ? '<span class="tag tag-ok">ok</span>' : "");
    toolBody(
      `<div class="run-line"><span class="muted">Model</span><span>${esc(row.model || "—")}</span></div>` +
      `<div class="run-line"><span class="muted">Version</span><span class="mono">${esc(row.version || "—")}</span></div>` +
      `<div class="run-line"><span class="muted">Target</span><span class="mono">${esc(row.target || "—")}</span></div>` +
      `<div class="run-line"><span class="muted">Image</span><span class="mono">${esc(row.image || "—")}</span> ` +
        `${row.image_present ? '<span class="tag tag-ok">on disk</span>' : '<span class="tag tag-bad">missing</span>'}</div>` +
      `<div class="run-line"><span class="muted">Flash</span><span>${mb(row.free_bytes)} free · ${mb(row.needed_bytes)} needed</span> ${spaceTag}</div>` +
      `<div class="run-line"><span class="muted">Platform</span><span>${esc(row.platform || "—")} · ${row.members || 1} member(s)</span></div>` +
      ((row.problems || []).length
        ? `<div class="pf-bad" style="margin-top:8px">${esc(row.problems.join("; "))}</div>` : "") +
      `<div class="hint" style="margin-top:10px">Commands this run would send</div>` +
      `<pre class="diff">${commands || "—"}</pre>`);
  } catch (err) {
    toolBody(`<div class="pf-bad">${esc(err.message)}</div>`);
  }
}

async function toolRollback() {
  toolBody('<div class="hint">reading flash…</div>');
  try {
    const d = await api("/api/rollback/preview", { body: { devices: [toolDevice()] } });
    if (!(d.images || []).length) {
      toolBody('<div class="pf-bad">No .bin images on flash.</div>');
      return;
    }
    const options = d.images.map(image =>
      `<label class="check"><input type="radio" name="rb-image" value="${esc(image.name)}" ` +
      `${image.running ? "disabled" : ""} ${image.name === d.suggested ? "checked" : ""}> ` +
      `<span class="mono">${esc(image.name)}</span> ` +
      `<span class="muted">${(image.size / 1048576).toFixed(0)} MB${image.running ? " · running" : ""}</span></label>`).join("");
    toolBody(`<div class="hint">Running <span class="mono">${esc(d.running_image || "—")}</span> · ${esc(d.platform)}</div>` +
      options +
      '<p class="hint">Classic IOS reboots onto the chosen image; IOS-XE runs install rollback to committed and reloads.</p>');
    $("#modal-foot").innerHTML = '<button class="btn btn-danger" id="tool-rb-go">Roll back</button>';
    $("#tool-rb-go").addEventListener("click", async () => {
      const picked = document.querySelector('input[name="rb-image"]:checked');
      if (!picked) { toast("Choose an image", "warn"); return; }
      if (!confirm("Roll " + d.hostname + " back to " + picked.value + "? The switch will reload.")) return;
      try {
        const result = await api("/api/rollback",
          { body: { devices: [toolDevice()], image: picked.value, confirm: true } });
        toast("Rollback issued on " + d.hostname, "warn");
        toolBody(`<pre class="diff">${esc((result.outputs || []).map(item => item.command).join("\n"))}</pre>`);
      } catch (err) {
        toast("Rollback failed: " + err.message, "bad");
      }
    });
  } catch (err) {
    toolBody(`<div class="pf-bad">${esc(err.message)}</div>`);
  }
}

async function toolClean() {
  toolBody('<div class="hint">reading flash…</div>');
  try {
    const d = await api("/api/flash/preview", { body: { devices: [toolDevice()] } });
    if (!(d.images || []).length) {
      toolBody('<div class="pf-bad">No .bin images on flash.</div>');
      return;
    }
    const rows = d.images.map(image =>
      `<label class="check"><input type="checkbox" class="clean-pick" value="${esc(image.name)}" ` +
      `${image.removable ? "" : "disabled"}> <span class="mono">${esc(image.name)}</span> ` +
      `<span class="muted">${(image.size / 1048576).toFixed(0)} MB` +
      `${image.running ? " · running" : ""}${image.boot ? " · boot" : ""}</span></label>`).join("");
    toolBody('<div class="hint">The running and boot images cannot be removed.</div>' + rows);
    $("#modal-foot").innerHTML = '<button class="btn btn-danger" id="tool-clean-go">Delete selected</button>';
    $("#tool-clean-go").addEventListener("click", async () => {
      const names = $$("#tool-body input.clean-pick:checked").map(box => box.value);
      if (!names.length) { toast("Select images first", "warn"); return; }
      if (!confirm("Delete " + names.length + " image(s) from " + d.hostname + "?")) return;
      try {
        const result = await api("/api/flash/clean",
          { body: { devices: [toolDevice()], images: names, confirm: true } });
        toast("Deleted " + (result.deleted || []).length + " image(s)", "warn");
        toolClean();
      } catch (err) {
        toast("Clean failed: " + err.message, "bad");
      }
    });
  } catch (err) {
    toolBody(`<div class="pf-bad">${esc(err.message)}</div>`);
  }
}

/* ------------------------------------------------------------------ */
/*  wiring                                                             */
/* ------------------------------------------------------------------ */
function wire() {
  $("#nav").addEventListener("click", () => setTimeout(route, 0));

  $("#fleet-location").addEventListener("change", loadFleet);
  $("#fleet-scan").addEventListener("click", scanFleet);

  $("#fleet-search").addEventListener("input", filterFleetRows);
  $("#dev-search").addEventListener("input", filterDevPicker);
  $("#add-to-location").addEventListener("click", saveAddToLocation);

  $("#fleet-body").addEventListener("click", ev => {
    const tools = ev.target.closest("button[data-tools]");
    if (tools) {
      openDeviceTools(tools.dataset.tools, tools.dataset.ip,
                      $("#fleet-location").value || "");
      return;
    }
    const btn = ev.target.closest("button[data-upgrade]");
    if (!btn) return;
    state.pendingDevice = {
      hostname: btn.dataset.upgrade,
      ip: btn.dataset.ip,
      location: $("#fleet-location").value || "",
    };
    if (location.hash === "#/upgrade") route();
    else location.hash = "#/upgrade";
  });

  $("#dev-location").addEventListener("change", loadDevicePicker);
  $("#dev-load").addEventListener("click", loadDevicePicker);
  $("#dev-all").addEventListener("click", () => {
    $$("#dev-list input.dev-pick").forEach(box => {
      state.pickedDevices.set(devKey(box.dataset.host, box.dataset.ip), {
        hostname: box.dataset.host, ip: box.dataset.ip, location: box.dataset.loc,
      });
    });
    syncPickerChecks();
  });
  $("#dev-none").addEventListener("click", () => {
    state.pickedDevices.clear();
    syncPickerChecks();
  });
  $("#dev-list").addEventListener("change", ev => {
    const box = ev.target.closest("input.dev-pick");
    if (box) {
      const key = devKey(box.dataset.host, box.dataset.ip);
      if (box.checked) {
        state.pickedDevices.set(key, {
          hostname: box.dataset.host, ip: box.dataset.ip, location: box.dataset.loc,
        });
      } else {
        state.pickedDevices.delete(key);
      }
    }
    updateDevCount();
  });
  $("#add-device").addEventListener("click", addAdhocDevice);

  $("#upgrade-locations").addEventListener("change", ev => {
    const box = ev.target.closest('input[type="checkbox"]');
    if (!box) return;
    if (box.checked) state.selected.add(box.value);
    else state.selected.delete(box.value);
  });

  $("#method-seg").addEventListener("click", ev => {
    const btn = ev.target.closest("button[data-method]");
    if (!btn) return;
    state.methodTouched = true;
    setMethod(btn.dataset.method);
  });

  $("#run-start").addEventListener("click", startRun);
  $("#run-stop").addEventListener("click", stopRun);
  $("#overview-stop").addEventListener("click", stopRun);

  $("#tftp-start").addEventListener("click", tftpStart);
  $("#tftp-stop").addEventListener("click", tftpStop);

  $("#model-save").addEventListener("click", saveModel);
  $("#models-body").addEventListener("click", ev => {
    const btn = ev.target.closest("button[data-del]");
    if (btn) deleteModel(btn.dataset.del);
  });

  $("#fw-upload").addEventListener("click", uploadFirmware);
  $("#fw-body").addEventListener("click", ev => {
    const btn = ev.target.closest("button[data-fwdel]");
    if (btn) deleteFirmware(btn.dataset.fwdel);
  });

  $("#log-filter").addEventListener("change", () => renderLogs());
  $("#log-clear").addEventListener("click", () => {
    state.events = [];
    state.lastSeq = 0;
    renderLogs();
    toast("View cleared", "warn");
  });

  $("#set-save").addEventListener("click", saveSettings);
  $("#cred-save").addEventListener("click", saveCredentials);
  $("#diag-test").addEventListener("click", runSelfTest);

  $("#modal-close").addEventListener("click", closeModal);
  $("#modal-mask").addEventListener("click", ev => {
    if (ev.target === $("#modal-mask")) closeModal();
  });
  document.addEventListener("keydown", ev => {
    if (ev.key === "Escape") closeModal();
  });

  $("#cfg-refresh").addEventListener("click", loadConfigs);
  $("#cfg-body").addEventListener("click", ev => {
    const btn = ev.target.closest("button[data-act]");
    if (!btn) return;
    const name = btn.dataset.name;
    const host = btn.dataset.host;
    if (btn.dataset.act === "view") cfgView(name);
    if (btn.dataset.act === "diff") cfgDiff(name, host, btn.dataset.ip);
    if (btn.dataset.act === "restore") cfgRestore(name, host, btn.dataset.ip);
  });

  $("#fleet-import").addEventListener("click", pickInventory);
  $("#fleet-file").addEventListener("change", ev => {
    const file = ev.target.files[0];
    if (file) uploadInventory(file);
    ev.target.value = "";
  });

  $("#scp-start").addEventListener("click", scpStart);
  $("#scp-stop").addEventListener("click", scpStop);
  $("#ftp-start").addEventListener("click", ftpStart);
  $("#ftp-stop").addEventListener("click", ftpStop);
  $("#ag-save").addEventListener("click", saveAgents);

  $("#preflight-run").addEventListener("click", runPreflight);
  $("#preflight-probe").addEventListener("click", speedProbe);
  $("#audit-run").addEventListener("click", runAudit);
  $("#diag-refresh").addEventListener("click", renderDiagnostics);
  $("#run-resume").addEventListener("click", resumeRun);
  $("#run-rollback").addEventListener("click", rollbackWave);
  $("#run-excel").addEventListener("click", excelReport);
  $("#kit-export").addEventListener("click", exportKit);
  $("#set-control-save").addEventListener("click", saveChangeControl);

  $("#rollout-load").addEventListener("click", loadRolloutPlan);
  $("#rollout-save").addEventListener("click", saveRolloutPlan);
  $("#rollout-suggest").addEventListener("click", suggestTopology);
  $("#rollout-location").addEventListener("change", loadRolloutPlan);

  $("#device-grid").addEventListener("click", ev => {
    const action = ev.target.closest("[data-act]");
    if (action) {
      ev.stopPropagation();
      if (action.dataset.act === "retry") deviceRetry(action.dataset.key);
      if (action.dataset.act === "cancel") deviceCancel(action.dataset.key);
      return;
    }
    const card = ev.target.closest(".device-card[data-key]");
    if (card) pickConsole(card.dataset.key);
  });
  $("#device-grid").addEventListener("keydown", ev => {
    if (ev.key !== "Enter" && ev.key !== " ") return;
    const card = ev.target.closest(".device-card[data-key]");
    if (card) { ev.preventDefault(); pickConsole(card.dataset.key); }
  });
  $("#console-pick").addEventListener("click", ev => {
    const chip = ev.target.closest(".chip[data-key]");
    if (chip) pickConsole(chip.dataset.key);
  });
  $("#console-full").addEventListener("click", () => {
    if (state.consoleKey) showDeviceLog(state.consoleKey);
  });

  $("#cm-save").addEventListener("click", saveChangeSettings);
  $("#sec-save").addEventListener("click", saveToken);

  $("#map-collect").addEventListener("click", collectMap);
  $("#map-search").addEventListener("input", applyMapSearch);
  $("#map-export").addEventListener("click", exportMapSvg);
  $("#map-plan-run").addEventListener("click", runPlan);
  $("#map-reset").addEventListener("click", resetMapView);
  $("#map-zoom-in").addEventListener("click", () => mapZoom(0.8));
  $("#map-zoom-out").addEventListener("click", () => mapZoom(1.25));
  $("#map-ports").addEventListener("change", ev => {
    MAP.showPorts = ev.target.checked;
    if (!MAP.data) return;
    renderMap();
    if (MAP.showPorts) {
      const svg = $("#map-svg");
      const scale = svg.clientWidth ? svg.clientWidth / MAP.box.w : 1;
      if (scale < 0.7) mapZoomTo(0.85);
    }
  });
  $("#map-endpoints").addEventListener("change", ev => {
    MAP.showEndpoints = ev.target.checked;
    if (MAP.data) { renderMap(); updateMapStatus(); }
  });
  $("#map-svg").addEventListener("click", ev => {
    const group = ev.target.closest(".map-node");
    if (group) showMapDetail(group.dataset.id);
  });
  $("#map-detail-close").addEventListener("click", () => {
    $("#map-detail-card").style.display = "none";
  });

  const wrap = $("#map-wrap");
  wrap.addEventListener("wheel", ev => {
    if (!MAP.box || !MAP.content) return;
    ev.preventDefault();
    const rect = $("#map-svg").getBoundingClientRect();
    const box = MAP.box;
    const px = box.x + ((ev.clientX - rect.left) / Math.max(1, rect.width)) * box.w;
    const py = box.y + ((ev.clientY - rect.top) / Math.max(1, rect.height)) * box.h;
    const factor = ev.deltaY < 0 ? 0.88 : 1.14;
    const limit = MAP.content.width * 1.6;
    const nextW = Math.min(limit, Math.max(MAP.content.width / 8, box.w * factor));
    const scale = nextW / box.w;
    MAP.box = { x: px - (px - box.x) * scale, y: py - (py - box.y) * scale,
                w: nextW, h: box.h * scale };
    applyMapBox();
  }, { passive: false });
  wrap.addEventListener("pointerdown", ev => {
    if (!MAP.box) return;
    MAP.drag = { x: ev.clientX, y: ev.clientY, box: { ...MAP.box } };
    wrap.classList.add("dragging");
  });
  wrap.addEventListener("pointermove", ev => {
    if (!MAP.drag) return;
    const rect = $("#map-svg").getBoundingClientRect();
    const scale = MAP.box.w / Math.max(1, rect.width);
    MAP.box.x = MAP.drag.box.x - (ev.clientX - MAP.drag.x) * scale;
    MAP.box.y = MAP.drag.box.y - (ev.clientY - MAP.drag.y) * scale;
    applyMapBox();
  });
  const endDrag = () => { MAP.drag = null; wrap.classList.remove("dragging"); };
  wrap.addEventListener("pointerup", endDrag);
  wrap.addEventListener("pointerleave", endDrag);
}

/* ------------------------------------------------------------------ */
/*  boot                                                               */
/* ------------------------------------------------------------------ */
function tickClock() {
  const now = new Date();
  $("#clock").textContent = now.toLocaleTimeString([], { hour12: false });
}

async function poll() {
  await pullLogs();
  await refreshSummary();
  if (state.route === "upgrade") await refreshUpgrade();
  if (state.route === "transfers") {
    await refreshTftp();
    await refreshScp();
    await refreshFtp();
    await refreshAgents();
  }
}

window.addEventListener("hashchange", route);
document.addEventListener("DOMContentLoaded", () => {
  wire();
  api("/api/health").then(h => {
    $("#app-version").textContent = "v" + (h.orchestrator || "?");
  }).catch(() => {});
  route();
  tickClock();
  setInterval(tickClock, 1000);
  poll();
  setInterval(poll, 2000);
  refreshOverviewFirmware();
  loadReleases();
});
