/* Render only measurements received from a Gateway tool. */
"use strict";
const $ = (id) => document.getElementById(id);
const icons = {
  sun: "M16 12a4 4 0 1 1-8 0 4 4 0 1 1 8 0 M12 2v2 M12 20v2 M2 12h2 M20 12h2 M5 5l1.5 1.5 M17.5 17.5 19 19 M5 19l1.5-1.5 M17.5 6.5 19 5",
  moon: "M20 14.5A8.7 8.7 0 0 1 9.5 4 8.8 8.8 0 1 0 20 14.5Z",
  key: "M14 3a5 5 0 1 1-4 8L4 17v3h3v-2h3l3-3 M16 7h.01",
  refresh: "M20 7v5h-5 M4 17v-5h5 M6 8a7 7 0 0 1 12-2l2 3 M4 15l2 3a7 7 0 0 0 12-2",
  car: "M3 15v-4l2-1 2-5h10l2 5 2 1v6H3z M5 10h14 M6 14h2 M16 14h2 M5 17v2 M19 17v2",
  pause: "M8 5h2v14H8z M15 5h2v14h-2z",
  speed: "M3 17a9 9 0 1 1 18 0 M12 14l5-6 M5 17h14 M6 12l1 1 M11 7v2",
  timer: "M10 2h4 M12 5v1 M18 7l2-2 M12 10v4l3 1 M20 14a8 8 0 1 1-16 0 8 8 0 1 1 16 0",
  junction: "M8 2v6H2 M16 2v6h6 M22 16h-6v6 M2 16h6v6 M12 3v2 M3 12h2 M19 12h2 M12 19v2",
  sliders: "M4 7h9 M17 7h3 M4 17h3 M11 17h9 M13 4v6h4V4z M7 14v6h4v-6z",
  bolt: "M13 2 5 14h6l-1 8 9-14h-7z",
  replay: "M4 4v6h6 M4 10a8 8 0 1 1 1 8",
  history: "M3 4v6h6 M3 10a9 9 0 1 1 1 7 M12 7v5l4 2"
};
for (const el of document.querySelectorAll("[data-icon]")) {
  const ns = "http://www.w3.org/2000/svg",
    svg = document.createElementNS(ns, "svg"),
    p = document.createElementNS(ns, "path");
  for (const [k, v] of Object.entries({
    viewBox: "0 0 24 24",
    class: "ico",
    fill: "none",
    stroke: "currentColor",
    "stroke-width": "1.7",
    "stroke-linecap": "round",
    "stroke-linejoin": "round",
    "aria-hidden": "true"
  }))
    svg.setAttribute(k, v);
  p.setAttribute("d", icons[el.dataset.icon]);
  svg.append(p);
  el.append(svg);
}
let session = {},
  traffic = {},
  light = {},
  seconds = 10,
  working = false,
  reading = false,
  generation = 0,
  lastRead = 0;
const labels = {
  get_traffic_status: "Đọc giao thông",
  get_traffic_light_status: "Đọc trạng thái đèn",
  extend_green_time: "Kéo dài pha xanh",
  "tools/list": "Danh sách Tool"
};
const tones = {
  ALLOW: "good",
  APPLIED: "good",
  BLOCK: "bad",
  REJECTED: "warn",
  PENDING: "warn",
  FAILED: "bad",
  UNKNOWN: "warn",
  ERROR: "bad"
};
const fmt = (value) =>
  typeof value === "number" && Number.isFinite(value)
    ? value.toLocaleString("vi-VN", { maximumFractionDigits: 1 })
    : "—";
function notify(text) {
  $("notice").textContent = text;
  clearTimeout(notify.timer);
  notify.timer = setTimeout(() => ($("notice").textContent = ""), 5000);
}
async function api(path, payload) {
  const options = { credentials: "same-origin", cache: "no-store", redirect: "error" };
  if (payload !== undefined) {
    options.method = "POST";
    options.headers = { "Content-Type": "application/json", "X-Web-CSRF": session.csrf || "login" };
    options.body = typeof payload === "string" ? payload : JSON.stringify(payload);
  }
  const response = await fetch("/api/" + path, options),
    data = await response.json();
  if (!response.ok) {
    if (response.status === 401 && path !== "login") reset({});
    throw new Error(
      data.detail ||
        [data.decision, data.layer, data.code].filter(Boolean).join(" · ") ||
        "Không nhận được phản hồi."
    );
  }
  return data;
}
function pill(id, text, tone = "") {
  const el = $(id);
  el.className = "pill " + tone;
  el.replaceChildren(document.createElement("i"), document.createTextNode(" " + text));
}
function showResult(result) {
  const parts = [result.decision, result.outcome, result.layer, result.code];
  if (typeof result.beforeRemainingSeconds === "number" && typeof result.afterRemainingSeconds === "number")
    parts.push(fmt(result.beforeRemainingSeconds) + " → " + fmt(result.afterRemainingSeconds) + " s");
  if (result.retryAfterSeconds) parts.push("Chờ " + result.retryAfterSeconds + " s");
  if (result.outcome === "REJECTED") parts.push("SUMO đã từ chối điều khiển");
  if (result.outcome === "UNKNOWN" || result.outcome === "PENDING")
    parts.push("Kiểm tra mã đối chiếu trước khi gửi lệnh mới");
  $("result").className = "result " + (tones[result.outcome] || tones[result.decision] || "");
  $("result").textContent = parts.filter((v) => v !== undefined && v !== null).join(" · ");
}
function historyRows(rows = []) {
  const body = $("rows");
  body.replaceChildren();
  $("empty").hidden = rows.length > 0;
  $("history-count").textContent = rows.length + " yêu cầu";
  for (const r of rows) {
    const tr = body.insertRow(),
      cells = [
        new Date(r.time).toLocaleTimeString("vi-VN"),
        (r.replay ? "Phát lại" : labels[r.tool] || r.tool) + (r.seconds ? " +" + r.seconds + " s" : ""),
        r.decision || "—",
        r.outcome || "—",
        [r.layer, r.code].filter(Boolean).join(" / ")
      ];
    for (const v of cells) {
      const td = tr.insertCell();
      td.textContent = v;
      if (tones[v]) td.className = tones[v];
    }
    const td = tr.insertCell(),
      ids = [r.requestId, r.commandId].filter(Boolean);
    if (!ids.length) {
      td.textContent = "—";
      continue;
    }
    const details = document.createElement("details"),
      summary = document.createElement("summary");
    summary.textContent = ids[0].slice(-8) + " ⌄";
    details.append(summary);
    for (const id of ids) {
      const s = document.createElement("small");
      s.textContent = id;
      details.append(s);
    }
    td.append(details);
  }
}
function reset(value) {
  generation++;
  session = value;
  traffic = {};
  light = {};
  lastRead = 0;
  $("auto").checked = false;
  $("profile").textContent = session.profile ? session.profile + " · Thoát" : "Kết nối phiên";
  pill("link-state", session.profile ? "Đã xác thực" : "Chưa kết nối", session.profile ? "good" : "");
  $("result").className = "result";
  $("result").textContent = "Chưa gửi lệnh trong phiên";
  historyRows(session.history);
  render();
  buttons();
}
function buttons() {
  $("replay").disabled = working || !session.replayReady;
  $("send").disabled = working;
  $("validate").disabled = working;
  $("refresh").disabled = reading;
  $("auto").disabled = !session.profile;
}
function askLogin() {
  $("login-error").textContent = "";
  $("token").value = "";
  $("login").showModal();
  $("token").focus();
}
$("close").onclick = () => $("login").close();
$("login").onclose = () => ($("token").value = "");
$("account").onclick = async () => {
  if (!session.profile) return askLogin();
  try {
    await api("logout", {});
    reset({});
  } catch (e) {
    notify(e.message);
  }
};
$("login-form").onsubmit = async (e) => {
  e.preventDefault();
  $("connect").disabled = true;
  const credential = $("token").value.trim();
  $("token").value = "";
  try {
    const value = await api("login", { token: credential });
    reset(value);
    $("login").close();
    await refresh();
  } catch (err) {
    $("login-error").textContent = err.message;
  } finally {
    $("connect").disabled = false;
  }
};
async function refresh() {
  if (!session.profile) return askLogin();
  if (reading) return;
  const gen = generation;
  reading = true;
  buttons();
  try {
    const data = await api("refresh", {});
    if (gen !== generation) return;
    traffic = data.traffic?.data || {};
    light = data.light?.data || {};
    lastRead = Date.now();
    const issue = [data.traffic, data.light]
      .filter(Boolean)
      .find((v) => v.decision !== "ALLOW" || v.outcome === "ERROR");
    if (issue) {
      pill("link-state", issue.decision === "UNKNOWN" ? "Mất kết nối" : "Lỗi truy vấn", "warn");
      $("auto").checked = false;
      notify([issue.decision, issue.layer, issue.code].filter(Boolean).join(" · "));
    } else pill("link-state", "Gateway đã kết nối", "good");
    historyRows(data.history);
    render();
  } catch (e) {
    if (gen === generation) {
      traffic = {};
      light = {};
      render();
      pill("link-state", "Lỗi kết nối", "warn");
      $("auto").checked = false;
    }
    notify(e.message);
  } finally {
    reading = false;
    buttons();
  }
}
$("refresh").onclick = refresh;
setInterval(() => {
  if (session.expires && Date.now() / 1000 >= session.expires) {
    reset({});
    notify("Phiên đã hết hạn.");
  } else if ($("auto").checked && !document.hidden && !working && !reading && Date.now() - lastRead >= 15000)
    refresh();
}, 1000);
for (const b of document.querySelectorAll("[data-seconds]"))
  b.onclick = () => {
    seconds = Number(b.dataset.seconds);
    for (const a of document.querySelectorAll("[data-seconds]")) {
      a.classList.toggle("selected", a === b);
      a.setAttribute("aria-pressed", String(a === b));
    }
  };
async function control(payload) {
  if (!session.profile) return askLogin();
  if (working) return;
  const gen = generation;
  working = true;
  buttons();
  $("result").className = "result";
  $("result").textContent = "Đang chờ Gateway…";
  try {
    const data = await api("control", payload);
    if (generation !== gen) return;
    session.replayReady = data.replayReady;
    showResult(data.result);
    historyRows(data.history);
    if (data.result.layer === "Kết nối") {
      pill("link-state", "Mất kết nối", "warn");
      $("auto").checked = false;
    } else pill("link-state", "Gateway đã kết nối", "good");
    if (data.result.outcome === "APPLIED") await refresh();
  } catch (e) {
    if (generation === gen) {
      session.replayReady = false;
      showResult({ decision: "UNKNOWN", layer: "Kết nối" });
    }
    notify(e.message);
  } finally {
    working = false;
    buttons();
  }
}
$("send").onclick = () => control({ mode: "new", extra_seconds: seconds });
$("replay").onclick = () => control({ mode: "replay" });
$("validate").onclick = () => {
  const raw = $("raw").value.trim();
  if (!raw) return control({ mode: "new" });
  try {
    JSON.parse(raw);
  } catch {
    notify('Hãy nhập giá trị JSON, ví dụ "10" hoặc null.');
    return;
  }
  // Preserve the original JSON number: JSON.stringify would turn 10.0 into the integer 10.
  control('{"mode":"new","extra_seconds":' + raw + "}");
};
const directions = [
  ["Bắc", 1, 0, -1],
  ["Đông", 5, 1, 0],
  ["Nam", 9, 0, 1],
  ["Tây", 13, -1, 0]
];
const signalNames = { g: "xanh", y: "vàng", r: "đỏ", "?": "—" };
const mapPalettes = {
  dark: {
    ground: "#142126", grid: "#1c2b30", park: "#20332f", block: "#213037", outline: "#30413f",
    tree: "#345347", roof: "#293a40", curb: "#526168", road: "#29343c", divider: "#afa276",
    arrow: "#a6b4b9", crossing: "#a7b4b7", stop: "#ccd1ca", box: "#55656a",
    housing: "#0e191f", label: "#172329", ink: "#c2d0d2",
    signals: { g: "#6fe3b1", y: "#ffd078", r: "#ff797c", "?": "#819098" }
  },
  light: {
    ground: "#f2f5f4", grid: "#dce2e2", park: "#e0ebe2", block: "#e4e8eb", outline: "#bac4c6",
    tree: "#a3baa9", roof: "#c5cdd2", curb: "#43525b", road: "#63727b", divider: "#ffedb6",
    arrow: "#ffffff", crossing: "#ffffff", stop: "#ffffff", box: "#e3eaed",
    housing: "#ffffff", label: "#ffffff", ink: "#18252d",
    signals: { g: "#086044", y: "#7a5000", r: "#992c30", "?": "#45545c" }
  }
};
function signal(i) {
  const v = light.trafficLightState?.[i]?.toLowerCase();
  return Object.hasOwn(signalNames, v) ? v : "?";
}
function render() {
  for (const [id, v] of Object.entries({
    vehicles: traffic.vehicleCount,
    stopped: traffic.haltingVehicles,
    speed: traffic.averageSpeedKmH,
    remaining: light.phaseRemainingSeconds
  }))
    $(id).textContent = fmt(v);
  const t = light.simulationSecond,
    active = light.simulationLikelyActive;
  pill(
    "sim-state",
    active === true ? "Đang mô phỏng" : active === false ? "Dữ liệu lưu gần nhất" : "Chưa có dữ liệu",
    active === true ? "good" : active === false ? "warn" : ""
  );
  $("map-time").textContent =
    "t = " + fmt(t) + " s" + (lastRead ? " · " + new Date(lastRead).toLocaleTimeString("vi-VN") : "");
  $("directions").textContent = light.trafficLightState
    ? directions.map(([n, i]) => n + " " + signalNames[signal(i)]).join(" · ")
    : "Chờ trạng thái đèn";
  drawMap();
}
function drawMap() {
  const c = $("map"),
    w = c.clientWidth,
    h = c.clientHeight;
  if (!w || !h) return;
  const isLight = document.documentElement.dataset.theme === "light";
  const palette = isLight ? mapPalettes.light : mapPalettes.dark;
  const scale = window.devicePixelRatio || 1;
  c.width = Math.round(w * scale);
  c.height = Math.round(h * scale);
  const g = c.getContext("2d");
  g.scale(scale, scale);
  const x = w * 0.5,
    y = h * 0.5,
    road = Math.min(38, h * 0.15);
  function rect(a, b, width, height, color) {
    g.fillStyle = color;
    g.fillRect(a, b, width, height);
  }
  function line(a, b, d, e, color, size = 1, dash = []) {
    g.strokeStyle = color;
    g.lineWidth = size;
    g.setLineDash(dash);
    g.beginPath();
    g.moveTo(a, b);
    g.lineTo(d, e);
    g.stroke();
    g.setLineDash([]);
  }
  rect(0, 0, w, h, palette.ground);
  for (let xx = x % 25; xx < w; xx += 25) line(xx, 0, xx, h, palette.grid);
  for (let yy = y % 25; yy < h; yy += 25) line(0, yy, w, yy, palette.grid);
  g.save();
  g.translate(x, y);
  // Fixed cartographic background; dots at the four stop lines come from J1 straight-link indices.
  for (const sx of [-1, 1])
    for (const sy of [-1, 1]) {
      g.save();
      g.scale(sx, sy);
      const margin = road + 13;
      for (let col = 0; col < Math.ceil(w / 150); col++)
        for (let row = 0; row < Math.ceil(h / 110); row++) {
          const xx = margin + col * 75,
            yy = margin + row * 50;
          g.fillStyle = (col + row) % 3 === 0 ? palette.park : palette.block;
          g.strokeStyle = palette.outline;
          g.beginPath();
          g.roundRect(xx, yy, 64, 38, 5);
          g.fill();
          g.stroke();
          if ((col + row) % 3 === 0) {
            for (let i = 0; i < 3; i++) {
              g.beginPath();
              g.arc(xx + 12 + 16 * i, yy + 16 + (i % 2) * 7, 5, 0, 2 * Math.PI);
              g.fillStyle = palette.tree;
              g.fill();
            }
          } else {
            rect(xx + 6, yy + 6, 32, 22, palette.roof);
            rect(xx + 41, yy + 6, 15, 14, palette.roof);
          }
        }
      g.restore();
    }
  rect(-w, -road - 4, w * 2, 2 * road + 8, palette.curb);
  rect(-road - 4, -h, 2 * road + 8, h * 2, palette.curb);
  rect(-w, -road, w * 2, 2 * road, palette.road);
  rect(-road, -h, 2 * road, h * 2, palette.road);
  for (let d = 0; d < 4; d++) {
    g.save();
    g.rotate((d * Math.PI) / 2);
    const edge = d % 2 ? -w / 2 : -h / 2;
    line(-2, edge, -2, -road - 21, palette.divider, 1.3);
    line(2, edge, 2, -road - 21, palette.divider, 1.3);
    for (const direction of [-1, 1]) {
      const lane = -direction * road * 0.5, center = -road - 33;
      const tip = center + direction * 5;
      line(lane, center - direction * 5, lane, tip, palette.arrow, 1.5);
      line(lane - 4, center, lane, tip, palette.arrow, 1.5);
      line(lane + 4, center, lane, tip, palette.arrow, 1.5);
    }
    for (let i = -road + 3; i < road - 2; i += 7) rect(i, -road - 10, 3.8, 9, palette.crossing);
    line(-road + 2, -road - 14, -4, -road - 14, palette.stop, 2);
    g.restore();
  }
  g.strokeStyle = palette.box;
  g.setLineDash([3, 5]);
  g.strokeRect(-road + 3, -road + 3, 2 * road - 6, 2 * road - 6);
  g.setLineDash([]);
  for (const [label, i, dx, dy] of directions) {
    const lx = dx * (road + 17) + dy * (road + 5),
      ly = dy * (road + 17) - dx * (road + 5),
      state = signal(i),
      color = palette.signals[state];
    g.fillStyle = palette.housing;
    g.strokeStyle = color;
    g.lineWidth = 1.5;
    g.beginPath();
    g.arc(lx, ly, 7.5, 0, 2 * Math.PI);
    g.fill();
    g.stroke();
    g.fillStyle = color;
    g.beginPath();
    g.arc(lx, ly, 3.7, 0, 2 * Math.PI);
    g.fill();
    g.font = "600 11px Segoe UI, sans-serif";
    g.textAlign = "center";
    g.textBaseline = "middle";
    const caption = isLight ? label + " · " + signalNames[state] : label;
    const halfWidth = isLight ? Math.ceil(g.measureText(caption).width / 2) + 6 : 19;
    const tx = dx * (w * 0.5 - halfWidth - 9),
      ty = dy * (h * 0.5 - 17);
    rect(tx - halfWidth, ty - 8, halfWidth * 2, 16, palette.label);
    g.fillStyle = palette.ink;
    g.fillText(caption, tx, ty);
  }
  g.restore();
}
const themeKey = "junction.theme";
function applyTheme(value) {
  const theme = value === "light" ? "light" : "dark";
  document.documentElement.dataset.theme = theme;
  const hint = theme === "light" ? "Chuyển sang giao diện tối" : "Chuyển sang giao diện sáng";
  $("theme-toggle").title = hint;
  $("theme-toggle").setAttribute("aria-label", hint);
  document.querySelector('meta[name="theme-color"]').content = theme === "light" ? "#ffffff" : "#0d1419";
  drawMap();
}
let savedTheme;
try {
  savedTheme = localStorage.getItem(themeKey);
} catch {
  // The dashboard also works when the browser disables storage.
}
applyTheme(savedTheme);
$("theme-toggle").onclick = () => {
  const next = document.documentElement.dataset.theme === "light" ? "dark" : "light";
  applyTheme(next);
  try {
    localStorage.setItem(themeKey, next);
  } catch {
    // The selected theme still applies to the current document.
  }
};
new ResizeObserver(drawMap).observe($("map"));
api("session")
  .then((s) => {
    reset(s);
    if (s.profile) refresh();
  })
  .catch(() => {
    reset({});
    pill("link-state", "Web chưa sẵn sàng", "warn");
  });
