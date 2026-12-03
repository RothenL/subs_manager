/* SBM 订阅节点管理器 - 前端逻辑（原生 JS，无依赖） */
"use strict";

const $ = (sel) => document.querySelector(sel);
const $$ = (sel) => document.querySelectorAll(sel);
const esc = (s) => String(s ?? "").replace(/[&<>"']/g,
  (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

const NODE_LIMIT = 200;
const state = {
  subs: [], regions: [], exports: [], settings: null, defaultRules: [],
  nodes: [], offset: 0, hasMore: false,
  selected: new Set(), expSubSel: new Set(), testing: false, probing: false,
};

/* ---------------- 基础 ---------------- */
async function api(method, path, body) {
  try {
    const opt = { method, headers: {}, credentials: "same-origin" };
    if (body !== undefined) {
      opt.headers["Content-Type"] = "application/json";
      opt.body = JSON.stringify(body);
    }
    const resp = await fetch(path, opt);
    // 会话失效：跳转登录页
    if (resp.status === 401) {
      location.href = "/login";
      return null;
    }
    const j = await resp.json();
    if (!j.ok) {
      toast(j.error || `HTTP ${resp.status}`, "err");
      return null;
    }
    return j.data;
  } catch (e) {
    toast("请求失败: " + e.message, "err");
    return null;
  }
}

function toast(msg, type = "ok") {
  const el = document.createElement("div");
  el.className = `toast-item ${type}`;
  el.textContent = msg;
  $("#toast").appendChild(el);
  setTimeout(() => el.remove(), 2600);
}

function fmtRules(list) {
  return (list || []).join("\n");
}

/* ---------------- 概览 ---------------- */
async function loadOverview() {
  const d = await api("GET", "/api/overview");
  if (!d) return;
  const html = `
    <span class="stat">SUBSCRIPTIONS<b>${d.subs}</b></span>
    <span class="stat">NODES<b>${d.nodes}</b></span>
    <span class="stat ok">ONLINE<b>${d.alive}</b></span>
    <span class="stat bad">OFFLINE<b>${d.dead}</b></span>
    <span class="stat warn">UNTESTED<b>${d.unknown}</b></span>
    <span class="stat">REGIONS<b>${d.regions}</b></span>`;
  $("#stats").innerHTML = html;
  $$("#stats .stat b").forEach((b) => animateNumber(b, parseInt(b.textContent, 10) || 0));
}

/* ---------------- 订阅 ---------------- */
async function loadSubs() {
  const d = await api("GET", "/api/subs");
  if (!d) return;
  state.subs = d;
  renderSubs();
  renderSubOptions();
}

function renderSubs() {
  const tbody = $("#subs-tbody");
  $("#subs-empty").style.display = state.subs.length ? "none" : "";
  tbody.innerHTML = state.subs.map((s) => {
    const kind = s.kind === "manual" ? "手动" : "远程";
    const interval = s.interval_min > 0 ? `每 ${s.interval_min} 分钟` : "手动";
    const statusCls = s.last_status.startsWith("ok") ? "ok" : (s.last_status ? "err" : "muted");
    return `<tr>
      <td>${s.id}</td>
      <td>${esc(s.name)}</td>
      <td><span class="badge proto">${kind}</span></td>
      <td>${interval}</td>
      <td><b>${s.node_count}</b></td>
      <td>${esc(s.last_update || "—")}</td>
      <td class="grow" title="${esc(s.last_status)}"><span style="color:${statusCls === "ok" ? "var(--ok)" : statusCls === "err" ? "var(--bad)" : "var(--muted)"}">${esc(s.last_status || "未更新")}</span></td>
      <td class="actions">
        ${s.kind !== "manual" ? `<button class="small" onclick="refreshSub(${s.id})">更新</button>` : ""}
        <button class="small" onclick="editSub(${s.id})">编辑</button>
        <button class="small danger" onclick="delSub(${s.id}, '${esc(s.name)}')">删除</button>
      </td>
    </tr>`;
  }).join("");
}

function renderSubOptions() {
  const cur1 = $("#f-sub").value, cur2 = state.expSubSel;
  $("#f-sub").innerHTML = `<option value="">全部订阅</option>` +
    state.subs.map((s) => `<option value="${s.id}" ${String(s.id) === cur1 ? "selected" : ""}>${esc(s.name)}</option>`).join("");
  const chips = state.subs.map((s) =>
    `<span class="chip ${cur2.has(s.id) ? "on" : ""}" onclick="toggleExpSub(${s.id})">${esc(s.name)}</span>`).join("");
  $("#exp-subs").innerHTML = chips || `<span class="lbl">（无订阅 = 全部节点）</span>`;
}

window.toggleExpSub = (id) => {
  state.expSubSel.has(id) ? state.expSubSel.delete(id) : state.expSubSel.add(id);
  renderSubOptions();
};

async function addSub() {
  const url = $("#sub-url").value.trim();
  const name = $("#sub-name").value.trim();
  const interval = parseInt($("#sub-interval").value, 10) || 0;
  if (!url) return toast("请填写订阅链接", "err");
  const d = await api("POST", "/api/subs", { name, url, interval_min: interval });
  if (d) {
    toast("已添加，正在后台拉取…");
    $("#sub-url").value = ""; $("#sub-name").value = "";
    loadSubs(); loadOverview();
  }
}

window.refreshSub = async (id) => {
  toast("正在拉取订阅…");
  const d = await api("POST", `/api/subs/${id}/refresh`);
  loadSubs(); loadNodes(true); loadOverview();
  if (d) toast(d.message || "更新完成", d.ok ? "ok" : "err");
};

window.editSub = async (id) => {
  const sub = state.subs.find((s) => s.id === id);
  if (!sub) return;
  const name = prompt("订阅名称：", sub.name);
  if (name === null) return;
  const url = sub.kind === "manual" ? null : prompt("订阅 URL：", sub.url);
  if (url === null) return;
  const interval = sub.kind === "manual" ? null : prompt("自动更新间隔（分钟，0 = 手动）：", String(sub.interval_min));
  if (interval === null) return;
  const enabled = confirm("启用该订阅？（确定 = 启用，取消 = 停用）");
  const body = { name, enabled };
  if (url !== null) body.url = url;
  if (interval !== null) body.interval_min = parseInt(interval, 10) || 0;
  const d = await api("PATCH", `/api/subs/${id}`, body);
  if (d) { toast("已保存"); loadSubs(); }
};

window.delSub = async (id, name) => {
  if (!confirm(`删除订阅「${name}」及其全部节点？`)) return;
  const d = await api("DELETE", `/api/subs/${id}`);
  if (d !== null) { toast("已删除"); loadSubs(); loadNodes(true); loadOverview(); loadExports(); }
};

async function importNodes() {
  const content = $("#import-content").value.trim();
  if (!content) return toast("请粘贴节点内容", "err");
  const name = $("#import-name").value.trim() || "手动导入";
  const d = await api("POST", "/api/subs/import", { content, name });
  if (d) {
    toast(`导入成功：新增 ${d.added} 个节点`);
    $("#import-content").value = ""; $("#import-name").value = "";
    loadSubs(); loadNodes(true); loadOverview();
  }
}

/* ---------------- 节点 ---------------- */
async function loadNodes(reset = true) {
  if (reset) { state.offset = 0; state.nodes = []; }
  const p = new URLSearchParams();
  const subId = $("#f-sub").value, region = $("#f-region").value,
    alive = $("#f-alive").value, hidden = $("#f-hidden").value,
    order = $("#f-order").value, q = $("#f-q").value.trim(),
    lineType = $("#f-line").value, riskLevel = $("#f-risk").value,
    probed = $("#f-probed").value;
  if (subId) p.set("sub_id", subId);
  if (region) p.set("region", region);
  if (alive) p.set("alive", alive);
  if (hidden) p.set("hidden", hidden);
  if (lineType) p.set("line_type", lineType);
  if (riskLevel) p.set("risk_level", riskLevel);
  if (probed) p.set("probed", probed);
  if (q) p.set("q", q);
  p.set("order", order);
  p.set("limit", NODE_LIMIT);
  p.set("offset", state.offset);
  const d = await api("GET", "/api/nodes?" + p.toString());
  if (!d) return;
  state.nodes = reset ? d : state.nodes.concat(d);
  state.hasMore = d.length === NODE_LIMIT;
  renderNodes();
}

function latencyBadge(n) {
  if (n.alive !== 1) return '<span class="badge unknown">—</span>';
  const cls = n.latency < 200 ? "latency-ok" : n.latency < 800 ? "latency-mid" : "latency-bad";
  return `<span class="badge ${cls}">${n.latency}ms</span>`;
}

function aliveBadge(n) {
  if (n.alive === 1) return '<span class="badge alive">● 存活</span>';
  if (n.alive === -1) return '<span class="badge dead">○ 失效</span>';
  return '<span class="badge unknown">◌ 未测试</span>';
}

const LINE_LABELS = {
  residential: "家宽", mobile: "移动网络", hosting: "机房", proxy: "代理/VPN", unknown: "",
};

function lineBadge(n) {
  if (!n.line_type) return '<span class="badge unknown">—</span>';
  const label = LINE_LABELS[n.line_type] || n.line_type;
  const cls = n.line_type === "residential" ? "line-res"
    : n.line_type === "mobile" ? "line-mob"
      : n.line_type === "hosting" ? "line-host" : "line-proxy";
  return `<span class="badge ${cls}">${label}</span>`;
}

function riskBadge(n) {
  if (n.risk_score === undefined || n.risk_score === null || n.risk_score < 0) {
    return '<span class="badge unknown">—</span>';
  }
  const lvl = n.risk_level === "high" ? "risk-high"
    : n.risk_level === "medium" ? "risk-mid" : "risk-low";
  const flags = [];
  if (n.is_vpn) flags.push("VPN");
  if (n.is_tor) flags.push("Tor");
  if (n.is_anycast) flags.push("Anycast");
  const tip = `风险分数（越高越易被风控）${flags.length ? " · " + flags.join("/") : ""}`;
  return `<span class="badge ${lvl}" title="${tip}">${n.risk_score}</span>`;
}

function nativeBadge(n) {
  if (!n.native) return '<span class="badge unknown">—</span>';
  const isNative = n.native === "native";
  const reg = n.ip_reg_cc ? `(注册地 ${n.ip_reg_cc})` : "";
  return isNative
    ? `<span class="badge native-ip" title="使用地与注册地一致 ${reg}">原生</span>`
    : `<span class="badge broadcast-ip" title="使用地与注册地不一致 ${reg}">广播</span>`;
}

function renderNodes() {
  const tbody = $("#nodes-tbody");
  $("#nodes-empty").style.display = state.nodes.length ? "none" : "";
  $("#btn-more").style.display = state.hasMore ? "" : "none";
  tbody.innerHTML = state.nodes.map((n) => {
    const checked = state.selected.has(n.id) ? "checked" : "";
    const addr = n.hidden ? `<s>${esc(n.host)}:${n.port}</s>` : `${esc(n.host)}:${n.port}`;
    const ipCell = n.ip
      ? `<span title="${esc(n.ip_isp || "")} ${esc(n.ip_city || "")}">${esc(n.ip)}</span>`
      : (n.ip_error ? `<span class="lbl" title="${esc(n.ip_error)}">${esc(n.ip_error)}</span>` : "—");
    return `<tr data-id="${n.id}" ${n.hidden ? 'style="opacity:.5"' : ""}>
      <td><input type="checkbox" class="row-sel" ${checked} onchange="toggleSel(${n.id}, this.checked)"></td>
      <td><div class="name-cell">${n.flag || "🌐"} ${esc(n.name)}</div></td>
      <td><span class="badge proto">${n.protocol}</span></td>
      <td title="${esc(n.host)}:${n.port}">${addr}</td>
      <td>${ipCell}</td>
      <td>${n.region ? `${n.flag} ${esc(n.region)}` : "—"}</td>
      <td>${nativeBadge(n)}</td>
      <td>${lineBadge(n)}</td>
      <td>${riskBadge(n)}</td>
      <td>${latencyBadge(n)}</td>
      <td>${aliveBadge(n)}</td>
      <td>${esc(n.sub_name || "")}</td>
      <td>${esc(n.last_test || "—")}</td>
      <td class="actions">
        <button class="small" onclick="renameNode(${n.id})">改名</button>
        <button class="small" onclick="hideNode(${n.id}, ${n.hidden ? 0 : 1})">${n.hidden ? "显示" : "隐藏"}</button>
        <button class="small danger" onclick="delNode(${n.id})">删除</button>
      </td>
    </tr>`;
  }).join("");
}

window.toggleSel = (id, on) => { on ? state.selected.add(id) : state.selected.delete(id); };

$("#sel-all").addEventListener("change", (e) => {
  const on = e.target.checked;
  state.nodes.forEach((n) => on ? state.selected.add(n.id) : state.selected.delete(n.id));
  $$(".row-sel").forEach((c) => { c.checked = on; });
});

window.renameNode = async (id) => {
  const n = state.nodes.find((x) => x.id === id);
  const name = prompt("节点名称：", n ? n.name : "");
  if (name === null || !name.trim()) return;
  const d = await api("PATCH", `/api/nodes/${id}`, { name: name.trim() });
  if (d) { toast("已改名"); loadNodes(false); loadOverview(); }
};

window.hideNode = async (id, hidden) => {
  const d = await api("PATCH", `/api/nodes/${id}`, { hidden: !!hidden });
  if (d) { loadNodes(false); }
};

window.delNode = async (id) => {
  if (!confirm("删除该节点？")) return;
  const d = await api("DELETE", `/api/nodes/${id}`);
  if (d !== null) { state.selected.delete(id); loadNodes(false); loadOverview(); }
};

function selectedIds() { return [...state.selected]; }

async function batch(action, confirmMsg) {
  const ids = selectedIds();
  if (!ids.length) return toast("请先勾选节点", "err");
  if (confirmMsg && !confirm(confirmMsg)) return;
  const d = await api("POST", "/api/nodes/batch", { ids, action });
  if (d) {
    toast("操作完成");
    state.selected.clear(); $("#sel-all").checked = false;
    loadNodes(true); loadOverview();
  }
}

/* ---------------- 测活 ---------------- */
async function startTest(body, label) {
  if (state.testing) return;
  const d = await api("POST", "/api/test", body);
  if (!d) return;
  state.testing = true;
  $("#test-progress").hidden = false;
  toast(`开始测试（共 ${d.total} 个节点）`);
  pollTest();
}

function pollTest() {
  const timer = setInterval(async () => {
    const d = await api("GET", "/api/test/status");
    if (!d) { clearInterval(timer); return; }
    const pct = d.total ? Math.round((d.done / d.total) * 100) : 100;
    $("#test-bar-fill").style.width = pct + "%";
    $("#test-bar-text").textContent =
      `ONLINE ${d.alive} · OFFLINE ${d.dead} · SKIP ${d.skipped} — ${d.done}/${d.total} · ${pct}%`;
    if (d.finished && !d.running) {
      clearInterval(timer);
      state.testing = false;
      setTimeout(() => { $("#test-progress").hidden = true; }, 1500);
      toast(`测试完成：存活 ${d.alive} / 失效 ${d.dead} / 跳过 ${d.skipped}`);
      loadNodes(true); loadOverview();
    }
  }, 600);
}

/* ---------------- IP 详细探测 ---------------- */
async function startProbe(body) {
  if (state.probing) return;
  const d = await api("POST", "/api/probe", body);
  if (!d) return;
  state.probing = true;
  $("#probe-progress").hidden = false;
  toast(`开始探测 IP 情报（共 ${d.total} 个节点）`);
  pollProbe();
}

function pollProbe() {
  const timer = setInterval(async () => {
    const d = await api("GET", "/api/probe/status");
    if (!d) { clearInterval(timer); state.probing = false; return; }
    const pct = d.total ? Math.round((d.done / d.total) * 100) : 100;
    $("#probe-bar-fill").style.width = pct + "%";
    $("#probe-bar-text").textContent =
      `成功 ${d.ok} · 失败 ${d.failed} · 缓存 ${d.cached || 0} — ${d.done}/${d.total} · ${pct}%`;
    if (d.finished && !d.running) {
      clearInterval(timer);
      state.probing = false;
      setTimeout(() => { $("#probe-progress").hidden = true; }, 1500);
      toast(d.error || `探测完成：成功 ${d.ok} / 失败 ${d.failed} / 缓存命中 ${d.cached || 0}`,
            d.error ? "err" : "ok");
      loadNodes(true); loadRegions();
    }
  }, 700);
}

/* ---------------- 导出 ---------------- */
async function loadExports() {
  const d = await api("GET", "/api/exports");
  if (!d) return;
  state.exports = d;
  renderExports();
}

function subLink(token) { return `${location.origin}/sub/${token}`; }

function renderExports() {
  const box = $("#exports-list");
  $("#exports-empty").style.display = state.exports.length ? "none" : "";
  box.innerHTML = state.exports.map((e) => {
    const subsTxt = e.include_subs && e.include_subs !== "[]"
      ? JSON.parse(e.include_subs).length + " 个订阅" : "全部订阅";
    const filters = [
      subsTxt,
      e.alive_only ? "仅存活" : "全部状态",
      e.name_filter ? `含“${esc(e.name_filter)}”` : "",
      e.regions && e.regions !== "[]" ? JSON.parse(e.regions).join("/") : "",
    ].filter(Boolean).join(" · ");
    return `<div class="export-item">
      <b>${esc(e.name)}</b>
      <span class="badge proto">${e.target}</span>
      <span class="lbl">${esc(filters)}</span>
      <div class="link-box" title="${subLink(e.token)}">${subLink(e.token)}</div>
      <button class="small" onclick="copyLink('${e.token}')">复制链接</button>
      <button class="small" onclick="previewExport('${e.token}', '${esc(e.name)}')">预览</button>
      <button class="small danger" onclick="delExport('${e.token}', '${esc(e.name)}')">删除</button>
    </div>`;
  }).join("");
}

window.copyLink = async (token) => {
  const link = subLink(token);
  try {
    await navigator.clipboard.writeText(link);
    toast("链接已复制");
  } catch {
    const ta = document.createElement("textarea");
    ta.value = link; document.body.appendChild(ta);
    ta.select(); document.execCommand("copy"); ta.remove();
    toast("链接已复制");
  }
};

window.previewExport = async (token, name) => {
  try {
    const resp = await fetch(`/sub/${token}`);
    const text = await resp.text();
    $("#preview-title").textContent = `预览：${name}（${token}）`;
    $("#preview-content").textContent = text.length > 100000
      ? text.slice(0, 100000) + "\n…（已截断）" : text;
    $("#preview-dialog").showModal();
  } catch (e) {
    toast("预览失败: " + e.message, "err");
  }
};

window.delExport = async (token, name) => {
  if (!confirm(`删除导出配置「${name}」？已分发的链接将失效。`)) return;
  const d = await api("DELETE", `/api/exports/${token}`);
  if (d !== null) { toast("已删除"); loadExports(); }
};

async function createExport() {
  const body = {
    name: $("#exp-name").value.trim() || "我的订阅",
    target: $("#exp-target").value,
    include_subs: [...state.expSubSel],
    alive_only: $("#exp-alive-only").checked,
    include_hidden: $("#exp-include-hidden").checked,
    name_filter: $("#exp-name-filter").value.trim(),
    regions: $("#exp-regions").value.split(/[,，]/).map((s) => s.trim()).filter(Boolean),
  };
  const d = await api("POST", "/api/exports", body);
  if (d) {
    toast("导出配置已创建");
    $("#exp-name").value = ""; state.expSubSel.clear();
    $("#exp-alive-only").checked = false; $("#exp-include-hidden").checked = false;
    $("#exp-name-filter").value = ""; $("#exp-regions").value = "";
    renderSubOptions(); loadExports();
  }
}

/* ---------------- 设置 ---------------- */
/** 按设置键取对应表单元素（键中的点号需转义为 CSS 标识符） */
function settingEl(key) {
  const el = document.getElementById("s-" + key);
  return el;
}

async function loadSettings() {
  const d = await api("GET", "/api/settings");
  if (!d) return;
  state.settings = d.settings;
  state.defaultRules = d.default_rules;
  $("#app-ver").textContent = "v" + d.version;
  $("#default-rules").textContent = d.default_rules.join("\n");
  const s = d.settings;
  const textKeys = ["fetch_ua", "fetch_timeout", "test_timeout", "test_concurrency",
    "listen_host", "listen_port", "clash.port", "clash.socks_port",
    "clash.mode", "clash.log_level", "clash.external_controller"];
  for (const k of textKeys) {
    const el = settingEl(k);
    if (el) el.value = s[k];
  }
  settingEl("clash.prepend_rules").value = fmtRules(s["clash.prepend_rules"]);
  settingEl("clash.append_rules").value = fmtRules(s["clash.append_rules"]);
  settingEl("dedup_enabled").checked = !!s["dedup_enabled"];
  settingEl("remove_stale").checked = !!s["remove_stale"];
  settingEl("clash.allow_lan").checked = !!s["clash.allow_lan"];
  settingEl("clash.dns_enable").checked = !!s["clash.dns_enable"];
  settingEl("probe.provider").value = s["probe.provider"] || "ip-api";
  settingEl("probe.ipinfo_token").value = s["probe.ipinfo_token"] || "";
  settingEl("probe.use_ip_region").checked = s["probe.use_ip_region"] !== false;  settingEl("probe.check_native").checked = !!s["probe.check_native"];
}

async function saveSettings() {
  const patch = {};
  ["fetch_ua", "fetch_timeout", "test_timeout", "test_concurrency", "listen_host",
    "listen_port", "clash.port", "clash.socks_port", "clash.mode",
    "clash.log_level", "clash.external_controller"].forEach((k) => {
    const el = settingEl(k);
    if (el) patch[k] = el.value.trim();
  });
  const numKeys = ["fetch_timeout", "test_timeout", "test_concurrency", "listen_port",
    "clash.port", "clash.socks_port"];
  numKeys.forEach((k) => { patch[k] = Number(patch[k]) || 0; });
  patch["clash.prepend_rules"] = settingEl("clash.prepend_rules").value;
  patch["clash.append_rules"] = settingEl("clash.append_rules").value;
  patch["dedup_enabled"] = settingEl("dedup_enabled").checked;
  patch["remove_stale"] = settingEl("remove_stale").checked;
  patch["clash.allow_lan"] = settingEl("clash.allow_lan").checked;
  patch["clash.dns_enable"] = settingEl("clash.dns_enable").checked;
  patch["probe.provider"] = settingEl("probe.provider").value;
  patch["probe.ipinfo_token"] = settingEl("probe.ipinfo_token").value.trim();
  patch["probe.use_ip_region"] = settingEl("probe.use_ip_region").checked;
  patch["probe.check_native"] = settingEl("probe.check_native").checked;
  const d = await api("PUT", "/api/settings", patch);
  if (d) toast("设置已保存（监听地址/端口重启后生效）");
}

/* ---------------- 地区 ---------------- */
async function loadRegions() {
  const d = await api("GET", "/api/regions");
  if (!d) return;
  state.regions = d;
  const cur = $("#f-region").value;
  $("#f-region").innerHTML = `<option value="">全部地区</option>` +
    d.map((r) => `<option value="${esc(r.region)}" ${r.region === cur ? "selected" : ""}>${r.flag} ${esc(r.region)} (${r.c})</option>`).join("");
}

/* ---------------- 账号安全 ---------------- */
async function loadAuthState() {
  const d = await api("GET", "/api/auth/status");
  const box = $("#auth-state");
  if (!d || !box) return;
  if (!d.enabled) {
    box.innerHTML = `<span class="badge unknown">未启用密码</span>
      <span class="lbl">任何人都可访问本界面，建议设置密码</span>`;
    $("#auth-username").value = "admin";
    $("#auth-old").disabled = true;
  } else {
    box.innerHTML = `<span class="badge alive">已启用密码</span>
      <span class="lbl">当前用户：${esc(d.username || "")}</span>`;
    $("#auth-username").value = d.username || "admin";
    $("#auth-old").disabled = false;
  }
}

async function savePassword() {
  const newPw = $("#auth-new").value;
  const confirmPw = $("#auth-confirm").value;
  if (!newPw || newPw.length < 6) return toast("新密码至少 6 位", "err");
  if (newPw !== confirmPw) return toast("两次输入的密码不一致", "err");
  const d = await api("POST", "/api/auth/password", {
    username: $("#auth-username").value.trim() || "admin",
    old_password: $("#auth-old").value,
    new_password: newPw,
  });
  if (d) {
    toast("密码已更新，请重新登录");
    setTimeout(() => { location.href = "/login"; }, 1200);
  }
}

async function logout() {
  await api("POST", "/api/auth/logout");
  location.href = "/login";
}

/* ---------------- 标签页 ---------------- */
function switchTab(name) {
  $$("#tabs button").forEach((b) => b.classList.toggle("active", b.dataset.tab === name));
  $$(".tab").forEach((s) => s.classList.toggle("active", s.id === "tab-" + name));
  if (name === "subs") { loadSubs(); }
  if (name === "nodes") { loadSubs(); loadRegions(); loadNodes(true); }
  if (name === "exports") { loadSubs(); loadExports(); }
  if (name === "settings") { loadSettings(); loadAuthState(); }
  loadOverview();
}

/* ---------------- 科技感动效 ---------------- */
/** 标题打字机效果（仅首次） */
function typewriter(el, text, speed = 55) {
  let i = 0;
  el.textContent = "";
  const tick = () => {
    if (i <= text.length) {
      el.textContent = text.slice(0, i++);
      setTimeout(tick, speed);
    }
  };
  tick();
}

/** 数字平滑滚动到目标值 */
function animateNumber(el, target) {
  const from = parseInt(el.dataset.val || "0", 10);
  el.dataset.val = target;
  if (from === target) { el.textContent = target; return; }
  const dur = 420, t0 = performance.now();
  const step = (now) => {
    const p = Math.min((now - t0) / dur, 1);
    const eased = 1 - Math.pow(1 - p, 3);
    el.textContent = Math.round(from + (target - from) * eased);
    if (p < 1) requestAnimationFrame(step);
  };
  requestAnimationFrame(step);
}

/** 时钟：在副标题右侧显示当前时间 */
function mountClock() {
  const sub = document.querySelector(".sub");
  if (!sub || $("#hud-clock")) return;
  const clk = document.createElement("span");
  clk.id = "hud-clock";
  clk.style.cssText = "color:var(--cyan);margin-left:10px;";
  sub.appendChild(clk);
  const update = () => {
    const d = new Date();
    const p = (n) => String(n).padStart(2, "0");
    clk.textContent = `${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
  };
  update();
  setInterval(update, 1000);
}

/* ---------------- 绑定 ---------------- */
$("#tabs").addEventListener("click", (e) => {
  const btn = e.target.closest("button");
  if (btn) switchTab(btn.dataset.tab);
});
$("#btn-add-sub").addEventListener("click", addSub);
$("#sub-url").addEventListener("keydown", (e) => { if (e.key === "Enter") addSub(); });
$("#btn-import").addEventListener("click", importNodes);
$("#btn-apply-filter").addEventListener("click", () => loadNodes(true));
$("#f-q").addEventListener("keydown", (e) => { if (e.key === "Enter") loadNodes(true); });
["f-sub", "f-region", "f-alive", "f-hidden", "f-order", "f-line", "f-risk", "f-probed"].forEach((id) =>
  $("#" + id).addEventListener("change", () => loadNodes(true)));
$("#btn-more").addEventListener("click", () => { state.offset += NODE_LIMIT; loadNodes(false); });
$("#btn-test-all").addEventListener("click", () => startTest({ all: true }, null));
$("#btn-test-sel").addEventListener("click", () => {
  const ids = selectedIds();
  if (!ids.length) return toast("请先勾选节点", "err");
  startTest({ ids });
});
$("#btn-probe-all").addEventListener("click", () => {
  if (!state.nodes.length) return toast("没有可探测的节点", "err");
  startProbe({});
});
$("#btn-probe-sel").addEventListener("click", () => {
  const ids = selectedIds();
  if (!ids.length) return toast("请先勾选节点", "err");
  startProbe({ ids });
});
$("#btn-hide-sel").addEventListener("click", () => batch("hide"));
$("#btn-unhide-sel").addEventListener("click", () => batch("unhide"));
$("#btn-del-sel").addEventListener("click", () =>
  batch("delete", `删除选中的 ${state.selected.size} 个节点？`));
$("#btn-add-export").addEventListener("click", createExport);
$("#btn-save-settings").addEventListener("click", saveSettings);
$("#btn-set-password").addEventListener("click", savePassword);
$("#btn-logout").addEventListener("click", logout);

/* 后台轮询：订阅状态与测活进度 */
setInterval(() => {
  if (document.visibilityState !== "visible") return;
  const active = $(".tab.active");
  if (!active) return;
  if (active.id === "tab-subs") loadSubs();
  if (state.testing) return; // 测试进度由 pollTest 刷新
  if (active.id === "tab-nodes" || active.id === "tab-subs") loadOverview();
}, 5000);

/* 初始化 */
mountClock();
const brandTitle = document.querySelector(".brand-text h1");
if (brandTitle) {
  const full = brandTitle.textContent;
  typewriter(brandTitle, full);
}
switchTab("subs");
