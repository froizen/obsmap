// Frontend sem framework. Regras: nada de innerHTML com dados; tudo via textContent.
// A política (permissão, risco, aprovação) é decidida no servidor; aqui é só conveniência.

const $ = (sel) => document.querySelector(sel);

const state = {
  me: null,
  csrf: "",
  inventory: { groups: {}, nodes: [] },
  actions: [],
  selected: null,
  auditCursor: null,
  health: null,
};

const HEALTH_LABEL = {
  ok: "ok",
  warning: "atenção",
  critical: "crítico",
  down: "fora do ar",
  unknown: "sem dados",
};
// Ordem de gravidade: o mapa mostra os piores primeiro dentro de cada grupo.
const SEVERITY = { down: 0, critical: 1, warning: 2, unknown: 3, ok: 4 };

// ---------- utilitários ----------

function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === "class") node.className = v;
    else if (k === "dataset") Object.assign(node.dataset, v);
    else if (k.startsWith("on")) node.addEventListener(k.slice(2), v);
    else if (v !== undefined && v !== null && v !== false) node.setAttribute(k, v === true ? "" : v);
  }
  for (const c of children.flat()) {
    if (c === null || c === undefined) continue;
    node.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return node;
}

function flash(msg, kind = "error") {
  const f = $("#flash");
  f.textContent = msg;
  f.className = `flash flash-${kind}`;
  f.hidden = !msg;
}

class ApiError extends Error {
  constructor(status, detail) {
    super(typeof detail === "string" ? detail : "erro na requisição");
    this.status = status;
  }
}

async function api(path, { method = "GET", body } = {}) {
  const headers = { Accept: "application/json" };
  if (method !== "GET") headers["X-CSRF-Token"] = state.csrf;
  if (body !== undefined) headers["Content-Type"] = "application/json";
  const res = await fetch(path, {
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
    credentials: "same-origin",
    cache: "no-store",
  });
  const data = res.headers.get("content-type")?.includes("json") ? await res.json() : null;
  if (!res.ok) {
    const detail = Array.isArray(data?.detail) ? "dados inválidos" : data?.detail;
    throw new ApiError(res.status, detail || res.statusText);
  }
  return data;
}

function fmtTime(ts) {
  if (!ts) return "";
  const d = typeof ts === "number" ? new Date(ts * 1000) : new Date(ts);
  return d.toLocaleString("pt-BR");
}

function show(view) {
  for (const id of ["view-login", "view-totp", "view-enroll", "view-main"]) {
    $(`#${id}`).hidden = id !== view;
  }
}

// ---------- sessão ----------

function applySession(me) {
  state.me = me;
  state.csrf = me?.csrf || "";
  $("#whoami").hidden = !me;
  if (me) {
    $("#who-name").textContent = me.username;
    $("#who-role").textContent = me.role;
  }
}

async function route() {
  const me = state.me;
  if (!me) return show("view-login");
  if (me.next === "totp") return show("view-totp");
  if (me.next === "enroll") {
    const setup = await api("/api/auth/totp/setup", { method: "POST" });
    $("#enroll-secret").textContent = setup.secret;
    $("#enroll-uri").textContent = setup.uri;
    return show("view-enroll");
  }
  show("view-main");
  await loadMain();
}

async function boot() {
  try {
    applySession(await api("/api/auth/me"));
  } catch {
    applySession(null);
  }
  await route();
}

$("#form-login").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const f = new FormData(ev.target);
  try {
    applySession(
      await api("/api/auth/login", {
        method: "POST",
        body: { username: f.get("username"), password: f.get("password") },
      }),
    );
    ev.target.reset();
    flash("");
    await route();
  } catch (e) {
    flash(e.message);
  }
});

for (const [formId, path] of [
  ["#form-totp", "/api/auth/totp"],
  ["#form-enroll", "/api/auth/totp/confirm"],
]) {
  $(formId).addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const code = new FormData(ev.target).get("code");
    try {
      applySession(await api(path, { method: "POST", body: { code } }));
      ev.target.reset();
      flash("");
      await route();
    } catch (e) {
      flash(e.message);
    }
  });
}

$("#btn-logout").addEventListener("click", async () => {
  try {
    await api("/api/auth/logout", { method: "POST" });
  } catch {
    /* sessão já pode ter expirado */
  }
  applySession(null);
  stopPolling();
  show("view-login");
});

// ---------- mapa ----------

async function loadMain() {
  const [inventory, actions] = await Promise.all([api("/api/inventory"), api("/api/actions")]);
  state.inventory = inventory;
  state.actions = actions;
  await loadHealth();
  renderMap();
  renderPanel();
  await loadRuns();
  const isAdmin = state.me.role === "admin";
  $("#audit-section").hidden = !isAdmin;
  if (isAdmin) await loadAudit(true);
  startPolling();
}

function nodeHealth(name) {
  return state.health?.nodes?.[name] || { status: "unknown", reasons: [], alerts: [] };
}

async function loadHealth() {
  try {
    state.health = await api("/api/health");
  } catch (e) {
    if (e.status === 401) return handleExpired();
    state.health = null;
  }
  renderHealthHeader();
}

function renderHealthHeader() {
  const h = state.health;
  const banner = $("#health-banner");
  const fresh = $("#health-freshness");
  const summary = $("#health-summary");
  summary.replaceChildren();
  if (!h) {
    banner.hidden = false;
    banner.textContent = "Não foi possível obter a saúde dos nós.";
    fresh.textContent = "";
    return;
  }
  if (!h.datasource) {
    banner.hidden = false;
    banner.textContent = "Nenhuma fonte de dados configurada (defina OBSMAP_PROMETHEUS_URL).";
  } else if (h.stale || h.error) {
    banner.hidden = false;
    banner.textContent = h.error
      ? `Fonte de dados (${h.datasource}) indisponível; mostrando o último estado conhecido.`
      : "Dados de saúde desatualizados.";
  } else {
    banner.hidden = true;
  }
  fresh.textContent = h.age_s === null ? "" : `atualizado há ${Math.round(h.age_s)}s via ${h.datasource}`;
  const counts = {};
  for (const n of Object.values(h.nodes)) counts[n.status] = (counts[n.status] || 0) + 1;
  for (const status of ["down", "critical", "warning", "ok", "unknown"]) {
    if (!counts[status]) continue;
    summary.append(
      el(
        "span",
        { class: `pill pill-${status}` },
        el("span", { class: `dot dot-${status}` }),
        `${counts[status]} ${HEALTH_LABEL[status]}`,
      ),
    );
  }
}

function renderMap() {
  const map = $("#map");
  map.replaceChildren();
  for (const [name, group] of Object.entries(state.inventory.groups)) {
    const nodes = state.inventory.nodes
      .filter((n) => n.group === name)
      .sort(
        (a, b) =>
          SEVERITY[nodeHealth(a.name).status] - SEVERITY[nodeHealth(b.name).status] ||
          a.name.localeCompare(b.name),
      );
    const cards = nodes.map((n) => {
      const h = nodeHealth(n.name);
      const firing = (h.alerts || []).filter((a) => a.state === "firing").length;
      const cpu = h.cpu_pct !== null && h.cpu_pct !== undefined ? ` · CPU ${Math.round(h.cpu_pct)}%` : "";
      return el(
        "button",
        {
          type: "button",
          class: `node node-${h.status} ${state.selected === n.name ? "selected" : ""}`,
          "aria-pressed": state.selected === n.name ? "true" : "false",
          "aria-label": `${n.name}: ${HEALTH_LABEL[h.status]}`,
          title: h.reasons?.length ? h.reasons.join(" | ") : HEALTH_LABEL[h.status],
          onclick: () => {
            state.selected = n.name;
            renderMap();
            renderPanel();
          },
        },
        el("span", { class: `dot dot-${h.status}` }),
        el("span", { class: "node-name" }, n.name),
        el("span", { class: "node-os" }, n.os, cpu, firing ? ` · ${firing} alerta(s)` : ""),
      );
    });
    map.append(
      el(
        "div",
        { class: "group" },
        el("h3", {}, name),
        group.description ? el("p", { class: "muted" }, group.description) : null,
        el("div", { class: "nodes" }, cards),
      ),
    );
  }
}

function selectedNode() {
  return state.inventory.nodes.find((n) => n.name === state.selected) || null;
}

function meter(label, value) {
  if (value === null || value === undefined) {
    return el("div", { class: "meter" }, el("span", {}, label), el("span", { class: "muted" }, "sem dado"), el("span"));
  }
  const pct = Math.max(0, Math.min(100, value));
  const level = pct >= 90 ? "bad" : pct >= 75 ? "warn" : "ok";
  const bar = el("progress", { max: "100", value: String(pct), class: `bar bar-${level}` });
  return el("div", { class: "meter" }, el("span", {}, label), bar, el("span", {}, `${pct.toFixed(0)}%`));
}

function renderNodeHealth(node) {
  const h = nodeHealth(node.name);
  const status = $("#panel-status");
  status.hidden = false;
  status.className = `node-status status-${h.status}`;
  status.replaceChildren(el("span", { class: `dot dot-${h.status}` }), ` ${HEALTH_LABEL[h.status]}`);
  const parts = [];
  if (h.reasons?.length) parts.push(el("ul", { class: "reasons" }, h.reasons.map((r) => el("li", {}, r))));
  parts.push(meter("CPU", h.cpu_pct), meter("Memória", h.memory_pct), meter("Disco", h.disk_pct));
  const alerts = h.alerts || [];
  if (alerts.length) {
    parts.push(el("h3", { class: "subhead" }, "Alertas"));
    for (const a of alerts) {
      const firing = a.state === "firing";
      parts.push(
        el(
          "div",
          { class: `alert ${firing ? `alert-${a.severity}` : "alert-pending"}` },
          el("strong", {}, a.name),
          ` · ${a.severity} · ${firing ? "disparado" : "pendente"}`,
          a.active_at ? ` desde ${fmtTime(a.active_at)}` : "",
          a.summary ? el("div", {}, a.summary) : null,
          a.description ? el("div", { class: "muted" }, a.description) : null,
        ),
      );
    }
  }
  $("#panel-health").replaceChildren(...parts);
}

function renderPanel() {
  const node = selectedNode();
  const form = $("#form-run");
  const details = $("#panel-details");
  details.replaceChildren();
  $("#panel-noactions").hidden = true;
  if (!node) {
    $("#panel-title").textContent = "Selecione um nó";
    $("#panel-status").hidden = true;
    $("#panel-health").replaceChildren();
    form.hidden = true;
    return;
  }
  $("#panel-title").textContent = node.name;
  renderNodeHealth(node);
  const rows = [
    ["Grupo", node.group],
    ["SO", node.os],
    ["Descrição", node.description || "-"],
    ...Object.entries(node.labels || {}).map(([k, v]) => [k, v]),
  ];
  for (const [k, v] of rows) details.append(el("dt", {}, k), el("dd", {}, v));

  const available = state.actions.filter((a) => a.os === node.os);
  if (available.length === 0) {
    form.hidden = true;
    $("#panel-noactions").hidden = state.me.role === "reader";
    return;
  }
  const select = $("#run-action");
  const previous = select.value;
  select.replaceChildren(...available.map((a) => el("option", { value: a.id }, a.title)));
  if (available.some((a) => a.id === previous)) select.value = previous;
  form.hidden = false;
  renderActionFields();
}

function currentAction() {
  return state.actions.find((a) => a.id === $("#run-action").value) || null;
}

function renderActionFields() {
  const action = currentAction();
  const box = $("#run-params");
  box.replaceChildren();
  if (!action) return;
  $("#run-action-desc").textContent = action.description || "";
  for (const [name, spec] of Object.entries(action.params)) {
    let input;
    if (spec.type === "enum") {
      input = el("select", { name, required: true }, spec.choices.map((c) => el("option", { value: c }, c)));
    } else if (spec.type === "int") {
      input = el("input", { name, type: "number", required: true, min: spec.min, max: spec.max, step: 1 });
    } else {
      // Sem `pattern` HTML: a validação real (regex de allowlist) é feita no servidor.
      input = el("input", { name, required: true, maxlength: 256 });
    }
    box.append(el("label", {}, spec.description || name, input));
  }
  const risky = action.risk !== "low";
  const risk = $("#run-risk");
  risk.hidden = !risky && !action.needs_approval;
  risk.textContent = action.needs_approval
    ? `Risco ${action.risk}: precisa de aprovação de outra pessoa antes de rodar.`
    : `Risco ${action.risk}.`;
  risk.className = `risk risk-${action.risk}`;
  $("#run-confirm-wrap").hidden = !risky;
  $("#run-confirm").checked = false;
}

$("#run-action").addEventListener("change", renderActionFields);

$("#form-run").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const action = currentAction();
  const node = selectedNode();
  if (!action || !node) return;
  if (action.risk !== "low" && !$("#run-confirm").checked) {
    flash("Confirme que entende o impacto da ação.");
    return;
  }
  const params = {};
  for (const [name, spec] of Object.entries(action.params)) {
    const raw = ev.target.elements[name].value;
    params[name] = spec.type === "int" ? Number.parseInt(raw, 10) : raw;
  }
  try {
    const run = await api("/api/runs", {
      method: "POST",
      body: { action: action.id, targets: [node.name], params },
    });
    flash(
      run.status === "pending_approval" ? "Pedido criado; aguardando aprovação." : "Execução iniciada.",
      "ok",
    );
    $("#run-confirm").checked = false;
    await loadRuns();
  } catch (e) {
    flash(e.message);
  }
});

// ---------- execuções ----------

const STATUS_LABEL = {
  pending_approval: "aguardando aprovação",
  running: "executando",
  succeeded: "sucesso",
  failed: "falhou",
  cancelled: "cancelada",
  rejected: "rejeitada",
  interrupted: "interrompida",
};

async function runVerb(id, verb) {
  try {
    await api(`/api/runs/${encodeURIComponent(id)}/${verb}`, { method: "POST" });
    await loadRuns();
  } catch (e) {
    flash(e.message);
  }
}

async function loadRuns() {
  let runs;
  try {
    runs = await api("/api/runs?limit=30");
  } catch (e) {
    if (e.status === 401) return handleExpired();
    throw e;
  }
  const me = state.me.username;
  const body = $("#runs-body");
  body.replaceChildren(
    ...runs.map((r) => {
      const buttons = [el("button", { type: "button", class: "link", onclick: () => openRun(r.id) }, "Detalhes")];
      if (r.status === "pending_approval" && r.requester !== me) {
        buttons.push(el("button", { type: "button", class: "link", onclick: () => runVerb(r.id, "approve") }, "Aprovar"));
        buttons.push(el("button", { type: "button", class: "link danger", onclick: () => runVerb(r.id, "reject") }, "Rejeitar"));
      }
      if ((r.status === "running" || r.status === "pending_approval") && (r.requester === me || state.me.role === "admin")) {
        buttons.push(el("button", { type: "button", class: "link danger", onclick: () => runVerb(r.id, "cancel") }, "Cancelar"));
      }
      return el(
        "tr",
        {},
        el("td", {}, fmtTime(r.created_at)),
        el("td", {}, r.action),
        el("td", {}, r.targets.join(", ")),
        el("td", {}, r.requester || "", r.approver ? ` (aprov. ${r.approver})` : ""),
        el("td", {}, el("span", { class: `status status-${r.status}` }, STATUS_LABEL[r.status] || r.status)),
        el("td", { class: "actions" }, buttons),
      );
    }),
  );
}

async function openRun(id) {
  const run = await api(`/api/runs/${encodeURIComponent(id)}`);
  $("#dlg-title").textContent = `${run.action} - ${STATUS_LABEL[run.status] || run.status}`;
  const parts = [
    el("p", { class: "muted" }, `Pedido por ${run.requester} em ${fmtTime(run.created_at)}`, run.approver ? `, aprovado por ${run.approver}` : ""),
  ];
  if (Object.keys(run.params).length) {
    parts.push(el("p", {}, "Parâmetros: ", el("code", {}, JSON.stringify(run.params))));
  }
  for (const r of run.results) {
    parts.push(
      el(
        "div",
        { class: "result" },
        el("h3", {}, `${r.node}: ${r.status}`, r.exit_code !== null ? ` (exit ${r.exit_code})` : "", ` - ${r.duration_ms} ms`),
        r.error ? el("p", { class: "risk risk-high" }, r.error) : null,
        r.stdout ? el("pre", {}, r.stdout) : null,
        r.stderr ? el("pre", { class: "stderr" }, r.stderr) : null,
        r.truncated ? el("p", { class: "muted" }, "Saída truncada no limite configurado.") : null,
      ),
    );
  }
  $("#dlg-body").replaceChildren(...parts);
  $("#dlg-run").showModal();
}

$("#dlg-close").addEventListener("click", () => $("#dlg-run").close());
$("#btn-refresh-runs").addEventListener("click", () => loadRuns());

// ---------- auditoria ----------

async function loadAudit(reset) {
  if (reset) {
    state.auditCursor = null;
    $("#audit-body").replaceChildren();
  }
  const q = new URLSearchParams({ limit: "25" });
  if (state.auditCursor !== null) q.set("before", String(state.auditCursor));
  const page = await api(`/api/audit?${q}`);
  for (const r of page.records) {
    $("#audit-body").append(
      el(
        "tr",
        {},
        el("td", {}, r.seq),
        el("td", {}, fmtTime(r.ts)),
        el("td", {}, r.event),
        el("td", {}, r.actor || "sistema"),
        el("td", {}, el("code", { class: "wrap" }, JSON.stringify(r.data))),
      ),
    );
  }
  state.auditCursor = page.next;
  $("#btn-audit-more").hidden = page.next === null;
}

$("#btn-audit-more").addEventListener("click", () => loadAudit(false));
$("#btn-audit-reload").addEventListener("click", () => loadAudit(true));

// ---------- polling ----------

// O navegador lê /api/health (cache em memória no servidor), nunca o Prometheus direto.
let pollTimer = null;
let healthTimer = null;

async function refreshHealth() {
  await loadHealth();
  renderMap();
  // só a parte de saúde do painel: não apaga o que o operador está digitando
  const node = selectedNode();
  if (node) renderNodeHealth(node);
}

function startPolling() {
  stopPolling();
  pollTimer = setInterval(() => {
    if (!document.hidden) loadRuns().catch(() => {});
  }, 4000);
  const every = Math.max(2, Math.min(state.health?.interval_s || 5, 15)) * 1000;
  healthTimer = setInterval(() => {
    if (!document.hidden) refreshHealth().catch(() => {});
  }, every);
}

function stopPolling() {
  if (pollTimer) clearInterval(pollTimer);
  if (healthTimer) clearInterval(healthTimer);
  pollTimer = null;
  healthTimer = null;
}

function handleExpired() {
  stopPolling();
  applySession(null);
  flash("Sessão expirada. Entre novamente.");
  show("view-login");
}

boot().catch((e) => flash(e.message));
