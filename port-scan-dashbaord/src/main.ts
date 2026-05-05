import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";

// ============================================================
// Types
// ============================================================
interface GeoInfo {
  country: string;
  country_code: string;
  city: string;
  isp: string;
}

interface Alert {
  timestamp: string;
  src_ip: string;
  dst_ip: string;
  ports: number[];
  port_names: string[];
  packet_count: number;
  severity: "HIGH" | "MEDIUM" | "LOW";
  reason: string;
  geo?: GeoInfo;
  ml_confidence?: number;
}

interface LogLine {
  stream: "stdout" | "stderr" | "system";
  line: string;
}

// ============================================================
// DOM references
// ============================================================
const $ = <T extends HTMLElement>(id: string) =>
  document.getElementById(id) as T;

const startBtn = $<HTMLButtonElement>("start-btn");
const stopBtn = $<HTMLButtonElement>("stop-btn");
const interfaceEl = $<HTMLInputElement>("interface");
const pythonEl = $<HTMLInputElement>("python-path");
const scriptEl = $<HTMLInputElement>("script-path");
const passwordEl = $<HTMLInputElement>("password");
const statusDot = $<HTMLSpanElement>("status-dot");
const statusText = $<HTMLSpanElement>("status-text");
const alertsList = $<HTMLDivElement>("alerts-list");
const logOutput = $<HTMLPreElement>("log-output");
const statTotal = $<HTMLDivElement>("stat-total");
const statHigh = $<HTMLDivElement>("stat-high");
const statTop = $<HTMLDivElement>("stat-top");

// ============================================================
// State
// ============================================================
let totalAlerts = 0;
let highAlerts = 0;
const attackerCounts = new Map<string, number>();
const seenAlerts = new Set<string>();

// ============================================================
// Country code → emoji flag
// ============================================================
function flagEmoji(countryCode: string): string {
  if (!countryCode || countryCode.length !== 2 || countryCode === "--") {
    return "🏠"; // Local network
  }
  const codePoints = countryCode
    .toUpperCase()
    .split("")
    .map(c => 127397 + c.charCodeAt(0));
  return String.fromCodePoint(...codePoints);
}

// ============================================================
// UI helpers
// ============================================================
function setRunning(running: boolean) {
  startBtn.disabled = running;
  stopBtn.disabled = !running;
  if (running) {
    statusDot.classList.remove("off");
    statusText.textContent = "Running";
  } else {
    statusDot.classList.add("off");
    statusText.textContent = "Stopped";
  }
}

function appendLog(stream: string, line: string) {
  const time = new Date().toLocaleTimeString();
  logOutput.textContent += `[${time}] (${stream}) ${line}\n`;
  logOutput.scrollTop = logOutput.scrollHeight;
}

function fmtTime(iso: string) {
  return new Date(iso).toLocaleTimeString();
}

function alertFingerprint(a: Alert): string {
  return `${a.timestamp}|${a.src_ip}|${a.ports.join(",")}`;
}

function renderAlert(a: Alert): HTMLDivElement {
  const div = document.createElement("div");
  div.className = `alert ${a.severity.toLowerCase()}`;
  
  const portChips = a.ports
    .map((p, i) => `<span class="chip">${p} ${a.port_names[i]}</span>`)
    .join("");
  
  // Build geo display
  let geoHtml = "";
  if (a.geo) {
    const flag = flagEmoji(a.geo.country_code);
    const location = a.geo.city !== "Private" 
      ? `${a.geo.city}, ${a.geo.country}`
      : a.geo.country;
    geoHtml = `
      <div class="geo">
        <span class="flag">${flag}</span>
        <span class="location">${location}</span>
        <span class="isp">${a.geo.isp}</span>
      </div>
    `;
  }
  
  // Build ML confidence display
  let mlHtml = "";
  if (a.ml_confidence !== undefined && a.ml_confidence > 0) {
    const pct = (a.ml_confidence * 100).toFixed(0);
    mlHtml = `<span class="ml-badge">ML ${pct}%</span>`;
  }
  
  div.innerHTML = `
    <div class="badge ${a.severity.toLowerCase()}">${a.severity}</div>
    <div class="body">
      <div class="reason">${a.reason} ${mlHtml}</div>
      <div class="meta"><strong>${a.src_ip}</strong> → ${a.dst_ip} · ${a.packet_count} packets</div>
      ${geoHtml}
      <div class="ports">${portChips}</div>
    </div>
    <div class="time">${fmtTime(a.timestamp)}</div>
  `;
  return div;
}

function prependAlert(a: Alert) {
  const empty = alertsList.querySelector(".empty");
  if (empty) empty.remove();
  alertsList.prepend(renderAlert(a));
  while (alertsList.children.length > 100) {
    alertsList.lastChild?.remove();
  }
}

function updateStats(a: Alert) {
  totalAlerts++;
  statTotal.textContent = String(totalAlerts);
  if (a.severity === "HIGH") {
    highAlerts++;
    statHigh.textContent = String(highAlerts);
  }
  attackerCounts.set(a.src_ip, (attackerCounts.get(a.src_ip) ?? 0) + 1);
  let topIp = "";
  let topCount = 0;
  for (const [ip, count] of attackerCounts) {
    if (count > topCount) {
      topIp = ip;
      topCount = count;
    }
  }
  statTop.textContent = topIp ? `${topIp} (${topCount})` : "—";
}

// ============================================================
// Event listening
// ============================================================
listen<LogLine>("detector-log", (event) => {
  const { stream, line } = event.payload;

  if (stream === "stdout" && line.trim().startsWith("{")) {
    try {
      const alertObj: Alert = JSON.parse(line);

      const fp = alertFingerprint(alertObj);
      if (seenAlerts.has(fp)) {
        return;
      }
      seenAlerts.add(fp);
      if (seenAlerts.size > 500) {
        const first = seenAlerts.values().next().value;
        if (first) seenAlerts.delete(first);
      }

      prependAlert(alertObj);
      updateStats(alertObj);
      
      const geoStr = alertObj.geo 
        ? `${alertObj.geo.city}, ${alertObj.geo.country}` 
        : "Unknown";
      appendLog("alert", `${alertObj.severity} from ${alertObj.src_ip} (${geoStr})`);
      return;
    } catch {
      // Fall through to log
    }
  }
  appendLog(stream, line);
});

listen("detector-stopped", () => {
  setRunning(false);
  appendLog("system", "Detector stopped.");
});

// ============================================================
// Button handlers
// ============================================================
startBtn.addEventListener("click", async () => {
  if (!passwordEl.value) {
    alert("Mac password is required to capture packets (sudo).");
    return;
  }
  seenAlerts.clear();
  statusText.textContent = "Starting...";
  try {
    await invoke("start_detector", {
      interface: interfaceEl.value,
      scriptPath: scriptEl.value,
      pythonPath: pythonEl.value,
      password: passwordEl.value,
    });
    setRunning(true);
    appendLog("system", "Detector started.");
    passwordEl.value = "";
  } catch (e) {
    const msg = String(e);
    appendLog("system", `Failed to start: ${msg}`);
    if (msg.includes("already running")) {
      setRunning(true);
      appendLog("system", "Synced UI -- click Stop to end the running detector.");
    } else {
      setRunning(false);
    }
  }
});

stopBtn.addEventListener("click", async () => {
  setRunning(false);
  statusText.textContent = "Stopping...";
  try {
    await invoke("stop_detector");
    appendLog("system", "Stop requested.");
  } catch (e) {
    appendLog("system", `Stop: ${e}`);
  }
  statusText.textContent = "Stopped";
});

// ============================================================
// Initial state - sync with Rust on load
// ============================================================
(async () => {
  try {
    const running = await invoke<boolean>("is_running");
    setRunning(running);
    if (running) {
      appendLog("system", "Reconnected to running detector.");
    } else {
      appendLog("system", "Ready. Enter password and click Start.");
    }
  } catch {
    setRunning(false);
    appendLog("system", "Ready. Enter password and click Start.");
  }
})();