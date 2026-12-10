// Frontend sem framework. Regras: nada de innerHTML com dados; tudo via textContent.
// A política (permissão, risco, aprovação) é decidida no servidor; aqui é só conveniência.

import { DISTROS, KINDS, brandMark, icon, osBadge } from "./icons.js";

const $ = (sel) => document.querySelector(sel);
const $$ = (sel) => [...document.querySelectorAll(sel)];

const state = {
  me: null,
  csrf: "",
  inventory: { groups: {}, nodes: [] },
  workloads: new Map(), // id (cluster/namespace/tipo/nome) -> workload do Kubernetes (só leitura)
  actions: [],
  selected: null,
  auditCursor: null,
  health: null,
  tab: "map",
  filter: { status: null, text: "" },
  lastStatus: null, // nome -> status da última atualização (para avisar mudanças)
  changed: new Set(),
  runs: [],
  runVerif: null, // id -> resultado da verificação já visto (para avisar quando chega)
  confirm: null, // {node, action} aguardando confirmação no diálogo
  history: null, // CPU dos últimos minutos por nó (/api/history), para o gráfico do cartão
  historyStamp: 0,
  view: loadViewPrefs(), // só problemas, compacto, grupos recolhidos (salvo neste navegador)
  wall: false, // parede do NOC ligada
  events: [], // últimas mudanças de estado (linha do tempo da parede)
  since: {}, // nome -> quando o estado atual começou (visto por este navegador)
  lastHealthAt: 0, // quando chegou a última leitura de saúde (detecta conexão parada)
  liveState: "", // "", "live", "reconnecting" ou "polling"
  discovered: null, // admin: alvos do Prometheus fora do inventário (/api/discovered)
  discSel: new Set(), // instâncias marcadas para gerar o trecho de YAML
};

// Preferências de visualização: conveniência deste navegador, nunca dado de segurança.
function loadViewPrefs() {
  const base = { mode: "cards", problems: false, compact: false, collapsed: {} };
  try {
    const raw = JSON.parse(localStorage.getItem("obsmap-view") || "{}");
    return {
      mode: raw.mode === "hive" ? "hive" : "cards",
      problems: raw.problems === true,
      compact: raw.compact === true,
      collapsed: raw.collapsed && typeof raw.collapsed === "object" ? raw.collapsed : {},
    };
  } catch {
    return base;
  }
}

function saveViewPrefs() {
  try {
    localStorage.setItem("obsmap-view", JSON.stringify(state.view));
  } catch {
    /* sem armazenamento: vale só nesta aba */
  }
}

// Inventário grande: os grupos começam recolhidos, mostrando só o que pede atenção (a
// pessoa abre o grupo que quiser; a escolha fica salva neste navegador).
const AUTO_COLLAPSE_NODES = 30;

const RISK_LABEL = { low: "baixo", medium: "médio", high: "alto" };
const RISK_ORDER = { low: 0, medium: 1, high: 2 };

const HEALTH_LABEL = {
  ok: "ok",
  warning: "atenção",
  critical: "crítico",
  down: "fora do ar",
  unknown: "sem dados",
  maintenance: "manutenção",
};
// Ordem de gravidade: o mapa mostra os piores primeiro dentro de cada grupo.
const SEVERITY = { down: 0, critical: 1, warning: 2, unknown: 3, maintenance: 4, ok: 5 };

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
    if (c === null || c === undefined || c === false) continue;
    node.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return node;
}

// Avisos flutuantes (substituem o antigo bloco de mensagem).
const TOAST_ICON = { error: "alert", ok: "check", warn: "alert", info: "clock" };
function toast(msg, kind = "error", ms = 5000) {
  if (!msg) return;
  const box = $("#toasts");
  const t = el(
    "div",
    { class: `toast toast-${kind}`, role: kind === "error" ? "alert" : "status" },
    icon(TOAST_ICON[kind] || "clock"),
    el("span", { class: "toast-msg" }, msg),
    el("button", { type: "button", "aria-label": "Fechar aviso", onclick: () => dismiss() }, icon("x")),
  );
  const dismiss = () => {
    t.classList.add("leaving");
    setTimeout(() => t.remove(), 200);
  };
  box.append(t);
  while (box.children.length > 4) box.firstElementChild.remove();
  setTimeout(dismiss, ms);
}
const flash = (msg, kind = "error") => toast(msg, kind);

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

function toDate(ts) {
  return typeof ts === "number" ? new Date(ts * 1000) : new Date(ts);
}

function fmtTime(ts) {
  return ts ? toDate(ts).toLocaleString("pt-BR") : "";
}

function fmtAgo(ts) {
  if (!ts) return "";
  const s = Math.round((Date.now() - toDate(ts).getTime()) / 1000);
  if (s < 45) return "agora";
  if (s < 3600) return `há ${Math.round(s / 60)} min`;
  if (s < 86400) return `há ${Math.round(s / 3600)} h`;
  return `há ${Math.round(s / 86400)} d`;
}

function show(view) {
  for (const id of ["view-login", "view-totp", "view-enroll", "view-invite", "view-needinvite", "view-main", "view-wall"]) {
    $(`#${id}`).hidden = id !== view;
  }
  $("#nav").hidden = view !== "view-main";
  $("#live").hidden = view !== "view-main";
  document.body.classList.toggle("wall-on", view === "view-wall");
  if (view !== "view-wall") stopWall();
}

// ---------- tema ----------

function storedTheme() {
  try {
    return localStorage.getItem("obsmap-theme");
  } catch {
    return null;
  }
}

function effectiveTheme() {
  const t = document.documentElement.dataset.theme;
  if (t) return t;
  return matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
}

function applyTheme(theme) {
  if (theme) document.documentElement.dataset.theme = theme;
  const btn = $("#btn-theme");
  btn.replaceChildren(icon(effectiveTheme() === "dark" ? "sun" : "moon"));
}

$("#btn-theme").addEventListener("click", () => {
  const next = effectiveTheme() === "dark" ? "light" : "dark";
  try {
    localStorage.setItem("obsmap-theme", next);
  } catch {
    /* sem armazenamento: vale só nesta aba */
  }
  applyTheme(next);
});

// ---------- abas ----------

function setTab(tab) {
  state.tab = tab;
  for (const b of $$(".nav-btn")) b.classList.toggle("active", b.dataset.tab === tab);
  for (const t of ["map", "runs", "users", "audit"]) $(`#tab-${t}`).hidden = t !== tab;
  if (tab === "runs") loadRuns().catch(() => {});
  if (tab === "users") loadUsers().catch((e) => flash(e.message));
  // ao abrir, mostra os eventos mais recentes (antes ficava a lista carregada no login)
  if (tab === "audit") loadAudit(true).catch((e) => flash(e.message));
}

for (const b of $$(".nav-btn")) b.addEventListener("click", () => setTab(b.dataset.tab));

// ---------- sessão ----------

function applySession(me) {
  state.me = me;
  state.csrf = me?.csrf || "";
  $("#whoami").hidden = !me?.username || me.next;
  $("#ro-badge").hidden = !me?.read_only || Boolean(me.next);
  if (me) {
    $("#who-name").textContent = me.username;
    $("#who-role").textContent = me.role;
    $("#who-avatar").textContent = me.username.slice(0, 2);
  }
}

async function route() {
  const me = state.me;
  if (!me) return show("view-login");
  if (me.next === "totp") return show("view-totp");
  if (me.next === "invite") return show("view-needinvite");
  if (me.next === "enroll") {
    const setup = await api("/api/auth/totp/setup", { method: "POST" });
    $("#enroll-secret").textContent = setup.secret;
    $("#enroll-uri").textContent = setup.uri;
    return show("view-enroll");
  }
  if (me.role === "display") return loadWallOnly(); // conta da TV: só a parede
  show("view-main");
  await loadMain();
}

// SSO: botão "Entrar com ..." e o erro do retorno (?sso=codigo; o texto vem do servidor).
async function loadSso() {
  const params = new URLSearchParams(location.search);
  const code = params.get("sso");
  if (code) history.replaceState(null, "", location.pathname + location.hash);
  try {
    state.sso = await api("/api/auth/sso");
  } catch {
    state.sso = { enabled: false, messages: {} };
  }
  const sso = state.sso;
  $("#sso-box").hidden = !sso.enabled;
  if (sso.enabled) {
    $("#btn-sso").textContent = `Entrar com ${sso.name}`;
    // com o SSO como caminho principal, o botão da senha vira secundário
    $("#btn-login").classList.remove("btn-primary");
    if (sso.local_login === "admin-only") $("#sso-or").textContent = "ou com senha (só administradores)";
  }
  if (code) {
    $("#sso-error").textContent = sso.messages?.[code] || "Não foi possível entrar pelo SSO. Tente de novo.";
    $("#sso-error").hidden = false;
  }
}

async function boot() {
  for (const n of $$("[data-icon]")) n.prepend(icon(n.dataset.icon));
  $("#brand-mark").append(brandMark());
  for (const n of $$("[data-brand]")) n.append(brandMark());
  applyTheme(storedTheme());
  // Link de convite: o token vem no fragmento (#convite=...), que não vai ao servidor.
  // Tiramos da barra de endereço na hora (não fica no histórico nem em captura de tela).
  if (location.hash.startsWith("#convite=")) {
    const token = decodeURIComponent(location.hash.slice("#convite=".length));
    history.replaceState(null, "", location.pathname + location.search);
    return openInvite(token);
  }
  const sso = loadSso();
  try {
    applySession(await api("/api/auth/me"));
  } catch {
    applySession(null);
  }
  await sso;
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
      await route();
    } catch (e) {
      flash(e.message);
    }
  });
}

// ---------- convite (ativar conta) ----------

async function openInvite(token) {
  state.inviteToken = token;
  show("view-invite");
  const err = $("#invite-error");
  try {
    const info = await api("/api/invite/check", { method: "POST", body: { token } });
    state.inviteInfo = info;
    $("#invite-intro").textContent =
      `Conta ${info.username} (${info.role}). Defina sua senha (mínimo ${info.min_password} caracteres)` +
      (info.mfa_required ? " e cadastre o MFA." : ".");
    $("#invite-mfa").hidden = !info.mfa_required;
    $("#form-invite").elements.code.required = info.mfa_required;
    $("#invite-secret").textContent = info.secret || "";
    $("#invite-uri").textContent = info.uri || "";
    $("#form-invite").hidden = false;
    err.hidden = true;
  } catch (e) {
    $("#invite-intro").textContent = "";
    err.hidden = false;
    err.replaceChildren(icon("alert"), e.message);
    $("#invite-to-login").hidden = false;
  }
}

$("#form-invite").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const f = new FormData(ev.target);
  if (f.get("password") !== f.get("password2")) return flash("As senhas não conferem.", "warn");
  const body = { token: state.inviteToken, password: f.get("password") };
  if (state.inviteInfo?.mfa_required) body.code = String(f.get("code")).replace(/\s/g, "");
  try {
    const r = await api("/api/invite/accept", { method: "POST", body });
    ev.target.reset();
    state.inviteToken = null;
    $("#form-invite").hidden = true;
    $("#invite-intro").textContent = `Conta ${r.username} ativada. Entre com seu usuário e a senha que você acabou de definir.`;
    $("#invite-to-login").hidden = false;
    toast("Conta ativada.", "ok");
  } catch (e) {
    flash(e.message);
  }
});

$("#invite-to-login").addEventListener("click", () => {
  $("#invite-to-login").hidden = true;
  boot().catch((e) => flash(e.message));
});

$("#btn-needinvite-logout").addEventListener("click", () => $("#btn-logout").click());

$("#btn-logout").addEventListener("click", async () => {
  try {
    await api("/api/auth/logout", { method: "POST" });
  } catch {
    /* sessão já pode ter expirado */
  }
  applySession(null);
  stopLive();
  stopHistory();
  state.history = null;
  state.lastStatus = null;
  state.selected = null;
  show("view-login");
});

// ---------- mapa ----------

async function loadMain() {
  const [inventory, actions] = await Promise.all([api("/api/inventory"), api("/api/actions")]);
  state.inventory = inventory;
  state.actions = actions;
  resetMapView(); // outro usuário pode ver outros grupos: cartões novos
  await loadHealth();
  renderMap();
  renderPanel();
  await loadRuns();
  const isAdmin = state.me.role === "admin";
  $("#nav-audit").hidden = !isAdmin;
  $("#nav-users").hidden = !isAdmin;
  if (isAdmin) await loadAudit(true);
  setTab("map");
  startLive();
  startHistory();
  applyDeepLink();
}

// ---------- links diretos ----------
// Notificações do obsmap, Alertmanager e Zabbix apontam para cá:
//   #no=<nome do nó>  ou o valor de um label (ex.: #no=web-02:9100 vindo de {{ .Labels.instance }},
//                      #no=web02.interno vindo de {HOST.HOST} no Zabbix)
//   #execucao=<id>    abre a execução (ex.: pedido aguardando aprovação)
// Se ainda não há sessão, o fragmento fica na URL e é aplicado depois do login.

function findNode(value) {
  const nodes = state.inventory?.nodes || [];
  return (
    nodes.find((n) => n.name === value) ||
    nodes.find((n) => Object.values(n.labels || {}).some((v) => String(v) === value)) ||
    null
  );
}

function applyDeepLink() {
  const hash = location.hash;
  if (hash === "#parede" && state.inventory) return enterWall(); // favorito da TV
  if (!state.inventory || !(hash.startsWith("#no=") || hash.startsWith("#execucao="))) return;
  const [key, raw] = [hash.slice(1, hash.indexOf("=")), hash.slice(hash.indexOf("=") + 1)];
  let value = "";
  try {
    value = decodeURIComponent(raw).trim();
  } catch {
    value = "";
  }
  history.replaceState(null, "", location.pathname + location.search);
  if (!value) return;
  if (key === "no") {
    const node = findNode(value);
    if (!node) return flash(`"${value}" não está no inventário (ou você não tem acesso a ele).`);
    setTab("map");
    state.selected = node.name;
    renderMap();
    renderPanel();
    $("#panel").scrollIntoView({ behavior: "smooth", block: "start" });
  } else {
    setTab("runs");
    openRun(value).catch((e) => flash(e.message));
  }
}

window.addEventListener("hashchange", () => {
  if (state.me?.role === "display") return; // a TV fica na parede
  if (state.wall && location.hash !== "#parede") return exitWall();
  if (state.me && !$("#view-main").hidden) applyDeepLink();
});

// Em manutenção, o nó mostra "manutenção" no lugar do estado da fonte (que fica em `real`):
// sai da contagem de problemas, do filtro "Só problemas" e do destaque da parede.
function nodeHealth(name) {
  if (isWorkload(name)) return workloadOf(name) || { status: "unknown", reasons: [], alerts: [] };
  const h = state.health?.nodes?.[name];
  if (!h) return { status: "unknown", reasons: [], alerts: [] };
  if (!h.maintenance) return h;
  // o motivo da manutenção aparece no bloco próprio; aqui só o que a fonte de dados diz
  const reasons = h.status === "ok" ? [] : [`fonte de dados: ${HEALTH_LABEL[h.status]}`];
  return { ...h, status: "maintenance", real: h.status, reasons };
}

function fmtClock(ts) {
  const d = toDate(ts);
  const sameDay = d.toDateString() === new Date().toDateString();
  const hm = d.toLocaleTimeString("pt-BR", { hour: "2-digit", minute: "2-digit" });
  return sameDay ? hm : `${d.toLocaleDateString("pt-BR", { day: "2-digit", month: "2-digit" })} ${hm}`;
}

async function loadHealth() {
  try {
    state.health = await api("/api/health");
    state.lastHealthAt = Date.now();
  } catch (e) {
    if (e.status === 401) return handleExpired();
    state.health = null;
  }
  indexWorkloads();
  detectChanges();
  renderHealthHeader();
}

// Aviso em linguagem de operação: "web-02 caiu", "web-02 voltou a verde".
function changeMessage(name, before, after) {
  if (after === "maintenance") return [`${name} entrou em manutenção`, "info"];
  if (before === "maintenance") return [`${name} saiu da manutenção (${HEALTH_LABEL[after]})`, after === "ok" ? "ok" : "warn"];
  if (after === "down") return [`${name} caiu (fora do ar)`, "error"];
  if (after === "critical") return [`${name} em estado crítico`, "error"];
  if (after === "ok" && before !== "unknown") return [`${name} voltou a verde`, "ok"];
  if (after === "warning" && before === "ok") return [`${name} em atenção`, "warn"];
  if (after === "unknown") return [`${name}: sem dados`, "info"];
  const worse = SEVERITY[after] < SEVERITY[before];
  return [`${name}: ${HEALTH_LABEL[before]} → ${HEALTH_LABEL[after]}`, worse ? "warn" : "info"];
}

// Compara com a última leitura: destaca o cartão e avisa quando um nó muda de estado.
function detectChanges() {
  const keys = [...Object.keys(state.health?.nodes || {}), ...state.workloads.keys()];
  const prev = state.lastStatus;
  state.changed = new Set();
  if (prev) {
    for (const name of keys) {
      const h = nodeHealth(name);
      const before = prev[name];
      if (!before || before === h.status) continue;
      state.changed.add(name);
      state.since[name] = Date.now();
      const [msg, kind] = changeMessage(itemLabel(name), before, h.status);
      state.events.unshift({ text: msg, kind, status: h.status, at: Date.now() });
      state.events.length = Math.min(state.events.length, 20);
      if (!state.wall) toast(msg, kind, 7000); // na parede, a linha do tempo faz esse papel
    }
  }
  state.lastStatus = Object.fromEntries(keys.map((n) => [n, nodeHealth(n).status]));
}

function renderHealthHeader() {
  const h = state.health;
  const banner = $("#health-banner");
  const live = $("#live");
  const liveText = $("#live-text");
  banner.className = "banner";
  live.className = "live";
  if (!h) {
    banner.hidden = false;
    banner.classList.add("bad");
    banner.replaceChildren(icon("alert"), "Não foi possível obter a saúde dos nós.");
    live.classList.add("off");
    liveText.textContent = "sem conexão";
  } else if (!h.datasource) {
    banner.hidden = false;
    banner.replaceChildren(icon("alert"), "Nenhuma fonte de dados configurada (defina OBSMAP_PROMETHEUS_URL).");
    live.classList.add("off");
    liveText.textContent = "sem fonte de dados";
  } else if (h.stale || h.error) {
    banner.hidden = false;
    banner.classList.toggle("bad", Boolean(h.error));
    banner.replaceChildren(
      icon("alert"),
      h.error
        ? `Fonte de dados (${h.datasource}) indisponível; mostrando o último estado conhecido.`
        : "Dados de saúde desatualizados.",
    );
    live.classList.add("stale");
    liveText.textContent = h.age_s === null ? h.datasource : `${h.datasource} · ${Math.round(h.age_s)}s`;
  } else {
    banner.hidden = true;
    liveText.textContent = h.age_s === null ? h.datasource : `ao vivo · ${h.datasource} · ${Math.round(h.age_s)}s`;
  }
  renderStats();
}

// Contadores do topo: criados uma vez e atualizados no lugar (o pulso de "fora do ar"
// segue contínuo; o número que muda dá um pulinho).
function renderStats() {
  const keys = [...state.inventory.nodes.map((n) => n.name), ...state.workloads.keys()];
  const counts = { total: keys.length, ok: 0, warning: 0, critical: 0, down: 0, unknown: 0, maintenance: 0 };
  for (const k of keys) counts[nodeHealth(k).status] += 1;
  const totalLabel = state.workloads.size ? "itens no mapa" : "nós no mapa";
  const tiles = ["total", "ok", "warning", "critical", "down", "unknown", "maintenance"];
  if (!mapView.stats) {
    mapView.stats = new Map();
    for (const key of tiles) {
      const value = el("span", { class: "stat-value" });
      const tile = el(
        "button",
        {
          type: "button",
          onclick: () => {
            state.filter.status = key === "total" || state.filter.status === key ? null : key;
            renderStats();
            renderMap();
          },
        },
        value,
        el("span", { class: "stat-label" }, key === "total" ? null : el("span", { class: `dot dot-${key}` }), el("span", {}, key === "total" ? totalLabel : HEALTH_LABEL[key])),
      );
      tile.addEventListener("animationend", (ev) => {
        if (ev.animationName === "bump") value.classList.remove("bump");
      });
      mapView.stats.set(key, { tile, value });
    }
    $("#stats").replaceChildren(...tiles.map((k) => mapView.stats.get(k).tile));
  }
  mapView.stats.get("total").tile.querySelector(".stat-label").lastChild.textContent = totalLabel;
  const prev = mapView.counts;
  for (const key of tiles) {
    const { tile, value } = mapView.stats.get(key);
    const active = state.filter.status === key || (key === "total" && !state.filter.status);
    const alarm = (key === "down" || key === "critical") && counts[key] > 0;
    tile.className = `stat stat-${key}${active ? " active" : ""}${counts[key] === 0 ? " zero" : ""}${alarm ? " alarm" : ""}`;
    tile.setAttribute("aria-pressed", state.filter.status === key ? "true" : "false");
    value.textContent = String(counts[key]);
    if (prev && prev[key] !== counts[key]) {
      value.classList.remove("bump");
      void value.offsetWidth;
      value.classList.add("bump");
    }
  }
  mapView.counts = counts;
}

// "Problema": o que pede atenção de alguém agora.
const PROBLEM = new Set(["warning", "critical", "down"]);
function isProblem(name) {
  return PROBLEM.has(nodeHealth(name).status) || runPhase(name) !== null;
}

function matchesFilter(n) {
  const { status, text } = state.filter;
  if (state.view.problems && !isProblem(n.name)) return false;
  if (status && nodeHealth(n.name).status !== status) return false;
  if (!text) return true;
  const hay = [n.name, n.group, n.os, n.kind, n.distro, DISTROS[n.distro], n.description, ...Object.values(n.labels || {})]
    .filter(Boolean)
    .join(" ")
    .toLowerCase();
  return hay.includes(text);
}

// Tipos de workload em que cada operação de Kubernetes faz sentido (igual ao servidor).
const KUBE_KINDS = {
  "rollout-restart": ["deployment", "statefulset", "daemonset"],
  scale: ["deployment", "statefulset"],
  "delete-pod": ["deployment", "statefulset", "daemonset"],
};

// Mesma regra do servidor (Action.allows / allows_workload); aqui só decide o que mostrar.
// `node` é um nó do inventário ou um alvo de workload (workloadTarget).
function actionAllows(a, node) {
  if (node.wl) {
    if (a.os !== "kubernetes" || !(KUBE_KINDS[a.operation] || []).includes(node.wl.kind)) return false;
    return !a.targets || a.targets.groups.includes(node.wl.group);
  }
  if (a.os !== node.os) return false;
  if (!a.targets) return true;
  return a.targets.groups.includes(node.group) || a.targets.nodes.includes(node.name);
}

function actionTitle(id) {
  return state.actions.find((a) => a.id === id)?.title || id;
}

// Nome de alerta no runbook: exato, ou com curinga `*` (útil para triggers do Zabbix, cujo
// nome varia com o template, ex.: "*Zabbix agent is not available*"). Sem diferenciar caixa.
function alertMatches(pattern, name) {
  if (!pattern.includes("*")) return pattern === name;
  // sem regex: os pedaços entre os `*` precisam aparecer em ordem
  const parts = pattern.toLowerCase().split("*");
  const text = name.toLowerCase();
  if (!text.startsWith(parts[0]) || !text.endsWith(parts[parts.length - 1])) return false;
  let pos = parts[0].length;
  for (const part of parts.slice(1, -1)) {
    const i = text.indexOf(part, pos);
    if (i < 0) return false;
    pos = i + part.length;
  }
  return pos <= text.length - parts[parts.length - 1].length;
}

function matchedAlerts(action, firing) {
  return [...firing].filter((name) => (action.alerts || []).some((p) => alertMatches(p, name)));
}

function targetAlerts(t) {
  return (t.wl ? t.wl.alerts : nodeHealth(t.name).alerts) || [];
}

// Runbooks do formulário: recriar pod fica de fora (o botão está em cada pod).
function formActions(t) {
  return state.actions.filter((a) => actionAllows(a, t) && a.operation !== "delete-pod");
}

// Runbooks que declaram resolver algum alerta disparado neste nó (ou workload). Os que
// verificam o resultado vêm primeiro, depois os de menor risco.
function suggestedRunbooks(node) {
  const firing = new Set(targetAlerts(node).filter((a) => a.state === "firing").map((a) => a.name));
  if (!firing.size) return [];
  return formActions(node)
    .filter((a) => matchedAlerts(a, firing).length > 0)
    .sort((a, b) => Number(Boolean(b.verify)) - Number(Boolean(a.verify)) || RISK_ORDER[a.risk] - RISK_ORDER[b.risk]);
}

function verifyText(v) {
  if (!v) return null;
  const target = v.expect === "up" ? "volta a responder" : "volta a verde";
  return `depois de rodar, o painel confere se o alvo ${target} (até ${v.timeout_s} s)`;
}

function nodeIcon(n, lg = false) {
  const h = nodeHealth(n.name);
  const brand = n.distro ? `distro-${n.distro}` : `os-${n.os}`;
  return el(
    "span",
    { class: `node-icon st-${h.status} ${lg ? "lg" : ""}`, title: KINDS[n.kind] || n.kind },
    icon(n.kind || "server"),
    el("span", { class: `os-badge ${brand}`, title: n.os === "windows" ? "Windows" : "Linux" }, osBadge(n.os)),
  );
}

function distroChip(n) {
  const label = DISTROS[n.distro] || n.distro || (n.os === "windows" ? "Windows" : "Linux");
  const cls = n.distro ? `distro-${n.distro}` : `os-${n.os}`;
  return el("span", { class: `chip ${cls}` }, el("span", { class: "chip-dot" }), label);
}

function miniBar(label, value) {
  if (value === null || value === undefined) return null;
  const pct = Math.max(0, Math.min(100, value));
  const level = pct >= 90 ? "bad" : pct >= 75 ? "warn" : "ok";
  return el(
    "span",
    { class: "mini" },
    el("span", {}, label),
    el("progress", { max: "100", value: String(pct), class: `bar bar-${level}` }),
    el("span", {}, `${Math.round(pct)}%`),
  );
}

function selectNode(name) {
  state.selected = state.selected === name ? null : name;
  if (panelLive && panelLive.only !== state.selected) {
    panelLive.close(); // outro nó (ou painel fechado): a saída ao vivo do anterior acaba
    panelLive = null;
  }
  if (isWorkload(state.selected)) {
    wlDetail.data = null;
    loadWorkloadDetail(state.selected);
  }
  renderMap();
  renderPanel();
  if (state.selected && matchMedia("(max-width: 1050px)").matches) {
    $("#panel").scrollIntoView({ behavior: "smooth", block: "start" });
  }
}

// Execução em andamento num nó (anel girando no cartão): "running", "verifying" ou null.
const RUN_PHASE_LABEL = { running: "executando runbook", verifying: "verificando" };
function runPhase(name) {
  let phase = null;
  for (const r of state.runs) {
    if (!r.targets.includes(name)) continue;
    if (r.status === "running") return "running";
    if (r.status === "verifying") phase = "verifying";
  }
  return phase;
}

// O mapa não é recriado a cada atualização: cada nó tem um cartão fixo, que só é
// redesenhado quando algo nele muda. Assim as animações (pulso, anel) seguem contínuas e
// os cartões podem deslizar para a nova posição quando a ordem muda.
const mapView = { zones: new Map(), cards: new Map(), hexes: new Map(), hive: null, stats: null, counts: null };

function resetMapView() {
  mapView.zones.clear();
  mapView.cards.clear();
  mapView.hexes.clear();
  mapView.hive = null;
  wallView.tiles.clear();
  wallView.counts = null;
  wallView.tickerKey = null; // força o primeiro desenho (inclusive do "nenhuma mudança")
  $("#wall-tiles").replaceChildren();
  mapView.stats = null;
  mapView.counts = null;
  $("#map").replaceChildren();
}

const reducedMotion = () => matchMedia("(prefers-reduced-motion: reduce)").matches;

// Gráfico de CPU do cartão: últimos 15 min (/api/history) + o valor ao vivo no fim.
// SVG montado por createElementNS: nada de innerHTML, e a CSP não precisa de exceção.
const SVG_NS = "http://www.w3.org/2000/svg";
function svgEl(tag, attrs) {
  const node = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs)) node.setAttribute(k, v);
  return node;
}

function cpuSeries(name) {
  const row = state.history?.nodes?.[name];
  if (!row || !row.length) return null;
  // o último ponto é sempre o ao vivo: nó fora do ar termina em buraco e "—", não no
  // valor antigo do histórico
  const live = nodeHealth(name).cpu_pct;
  return [...row.slice(1), live === undefined ? null : live];
}

function sparkline(name) {
  const series = cpuSeries(name);
  if (!series || !series.some((v) => v !== null)) return null;
  const W = 120;
  const H = 30;
  const x = (i) => ((i * W) / (series.length - 1)).toFixed(1);
  const y = (v) => (H - 2 - (Math.max(0, Math.min(100, v)) / 100) * (H - 4)).toFixed(1);
  let line = "";
  let area = "";
  let run = [];
  const flush = () => {
    if (run.length > 1) {
      const pts = run.map(([i, v]) => `${x(i)},${y(v)}`).join("L");
      line += `M${pts}`;
      area += `M${x(run[0][0])},${H}L${pts}L${x(run[run.length - 1][0])},${H}Z`;
    }
    run = [];
  };
  series.forEach((v, i) => (v === null ? flush() : run.push([i, v])));
  flush();
  const last = series[series.length - 1];
  const level = last === null ? "none" : last >= 90 ? "bad" : last >= 75 ? "warn" : "ok";
  const svg = svgEl("svg", { viewBox: `0 0 ${W} ${H}`, preserveAspectRatio: "none", "aria-hidden": "true", class: "spark-svg" });
  svg.append(svgEl("path", { d: area, class: "spark-area" }), svgEl("path", { d: line, class: "spark-line" }));
  if (last !== null) svg.append(svgEl("path", { d: `M${W},${y(last)}l0,0`, class: "spark-end" }));
  return el(
    "span",
    { class: `spark spark-${level}`, title: "CPU nos últimos 15 minutos" },
    el("span", {}, "CPU"),
    svg,
    el("span", {}, last === null ? "—" : `${Math.round(last)}%`),
  );
}

function fillCard(card, n) {
  const h = nodeHealth(n.name);
  const firing = (h.alerts || []).filter((a) => a.state === "firing").length;
  const selected = state.selected === n.name;
  const phase = runPhase(n.name);
  const round = (v) => (v === null || v === undefined ? null : Math.round(v));
  // com histórico, a CPU vira gráfico; sem (ex.: só Zabbix), continua a barra
  // compacto: uma linha só ("CPU 23% · MEM 41% · DSK 37%"), valor alto em cor
  const compactLine = metricsOf(h).length
    ? el(
        "span",
        { class: "compact-metrics" },
        metricsOf(h).map(([label, v]) => el("span", { class: `cm cm-${metricLevel(v)}` }, `${label} ${Math.round(v)}%`)),
      )
    : null;
  const meters = state.view.compact
    ? [compactLine].filter(Boolean)
    : [sparkline(n.name) || miniBar("CPU", round(h.cpu_pct)), miniBar("MEM", round(h.memory_pct)), miniBar("DSK", round(h.disk_pct))].filter(Boolean);
  const hasRunbook = state.me?.role !== "reader" && suggestedRunbooks(n).length > 0;
  const changed = card.classList.contains("changed");
  card.className = `node node-${h.status}${selected ? " selected" : ""}${phase ? ` run-${phase}` : ""}${changed ? " changed" : ""}`;
  card.setAttribute("aria-pressed", selected ? "true" : "false");
  card.setAttribute("aria-label", `${n.name}: ${HEALTH_LABEL[h.status]}${phase ? `, ${RUN_PHASE_LABEL[phase]}` : ""}`);
  card.title = h.reasons?.length ? h.reasons.join(" | ") : HEALTH_LABEL[h.status];
  // replaceChildren escreveria "null" na tela: só elementos de verdade
  const children = [
    el(
      "span",
      { class: "node-top" },
      nodeIcon(n),
      el(
        "span",
        { class: "pills" },
        el("span", { class: "state-pill" }, el("span", { class: "dot" }), HEALTH_LABEL[h.status]),
        phase ? el("span", { class: `run-pill run-pill-${phase}` }, RUN_PHASE_LABEL[phase]) : null,
        h.ack ? el("span", { class: "ack-pill", title: ackText(h.ack) }, icon("eye"), h.ack.by) : null,
      ),
    ),
    el("span", { class: "node-name" }, n.name),
    el("span", { class: "node-desc" }, n.description || KINDS[n.kind] || ""),
    meters.length ? el("span", { class: "node-meters" }, meters) : null,
    el(
      "span",
      { class: "node-foot" },
      distroChip(n),
      el(
        "span",
        { class: "foot-right" },
        firing ? el("span", { class: "alert-count" }, icon("alert"), `${firing} alerta${firing > 1 ? "s" : ""}`) : null,
        hasRunbook ? el("span", { class: "rb-chip", title: "Há runbook para este alerta" }, icon("play"), "runbook") : null,
      ),
    ),
  ];
  card.replaceChildren(...children.filter(Boolean));
}

function nodeCard(n) {
  let card = mapView.cards.get(n.name);
  if (!card) {
    card = el("button", { type: "button", onclick: () => selectNode(n.name) });
    card.addEventListener("animationend", (ev) => {
      if (ev.animationName === "flashc") card.classList.remove("changed");
    });
    mapView.cards.set(n.name, card);
  }
  const h = nodeHealth(n.name);
  const round = (v) => (v === null || v === undefined ? null : Math.round(v));
  const sig = JSON.stringify([
    h.status,
    h.reasons,
    h.ack?.by,
    round(h.cpu_pct),
    round(h.memory_pct),
    round(h.disk_pct),
    (h.alerts || []).map((a) => [a.name, a.state]),
    state.selected === n.name,
    runPhase(n.name),
    state.actions.length,
    state.historyStamp,
    state.view.compact,
  ]);
  if (card._sig !== sig) {
    card._sig = sig;
    fillCard(card, n);
  }
  return card;
}

// Pisca o cartão que mudou de estado (reinicia a animação se já estava piscando).
function flashCard(card) {
  card.classList.remove("changed");
  void card.offsetWidth;
  card.classList.add("changed");
}

// Coloca `els` em `container` nessa ordem, movendo só o que saiu do lugar (um elemento
// tirado do DOM reinicia as animações). Com `animate`, quem mudou de posição desliza.
function placeChildren(container, els, animate) {
  const current = [...container.children];
  if (current.length === els.length && current.every((e, i) => e === els[i])) return;
  const before = animate && !reducedMotion() ? new Map(current.map((e) => [e, e.getBoundingClientRect()])) : null;
  els.forEach((e, i) => {
    if (container.children[i] !== e) container.insertBefore(e, container.children[i] || null);
  });
  while (container.children.length > els.length) container.lastElementChild.remove();
  if (!before) return;
  for (const e of els) {
    const a = before.get(e);
    if (!a) continue;
    const b = e.getBoundingClientRect();
    const dx = a.left - b.left;
    const dy = a.top - b.top;
    if (Math.abs(dx) < 1 && Math.abs(dy) < 1) continue;
    e.animate([{ transform: `translate(${dx}px, ${dy}px)` }, { transform: "none" }], {
      duration: 450,
      easing: "cubic-bezier(.2,.8,.2,1)",
    });
  }
}

function zoneView(name, group) {
  let z = mapView.zones.get(name);
  if (!z) {
    const dots = el("span", { class: "zone-dots", "aria-hidden": "true" });
    const nodes = el("div", { class: "nodes" });
    const summary = el("p", { class: "zone-summary muted" });
    const toggle = el(
      "button",
      { type: "button", class: "zone-toggle", "aria-controls": `zone-${name}` },
      icon("chevron"),
      el("span", {}, name),
    );
    toggle.addEventListener("click", () => {
      // a escolha manual vale até a pessoa mudar de novo (salva neste navegador)
      state.view.collapsed[name] = toggle.getAttribute("aria-expanded") === "true";
      saveViewPrefs();
      renderMap();
    });
    nodes.id = `zone-${name}`;
    const section = el(
      "section",
      { class: "zone" },
      el("div", { class: "zone-head" }, el("h3", {}, toggle), el("span", { class: "muted" }, group.description || ""), dots),
      summary,
      nodes,
    );
    z = { section, dots, nodes, summary, toggle };
    mapView.zones.set(name, z);
  }
  return z;
}

// Resumo do grupo recolhido: "38 ok · 1 sem dados".
function zoneSummary(nodes, showing) {
  const counts = {};
  for (const n of nodes) {
    const s = nodeHealth(n.name).status;
    counts[s] = (counts[s] || 0) + 1;
  }
  const parts = ["down", "critical", "warning", "unknown", "ok"]
    .filter((s) => counts[s])
    .map((s) => `${counts[s]} ${HEALTH_LABEL[s]}`);
  const text = parts.join(" · ");
  return showing ? `${text} (recolhido: mostrando só os que pedem atenção)` : text;
}

function renderMap({ animate = false } = {}) {
  const map = $("#map");
  map.classList.toggle("compact", state.view.compact);
  const filtering = Boolean(state.filter.status || state.filter.text || state.view.problems);
  $("#btn-clear-filter").hidden = !(state.filter.status || state.filter.text);
  const hive = state.view.mode === "hive";
  for (const [id, on] of [
    ["#btn-problems", state.view.problems],
    ["#btn-compact", state.view.compact],
    ["#btn-mode-cards", !hive],
    ["#btn-mode-hive", hive],
  ]) {
    $(id).setAttribute("aria-pressed", on ? "true" : "false");
  }
  $("#btn-compact").hidden = hive; // a colmeia já é compacta
  map.classList.toggle("hive-mode", hive);
  if (hive) {
    renderHive({ animate });
    flashChanged(animate);
    return;
  }
  const big = state.inventory.nodes.length > AUTO_COLLAPSE_NODES;
  const sections = [];
  for (const [name, group] of Object.entries(state.inventory.groups)) {
    const all = state.inventory.nodes.filter((n) => n.group === name);
    if (all.length === 0) continue;
    const matching = all
      .filter(matchesFilter)
      .sort(
        (a, b) =>
          (runPhase(a.name) ? -1 : 0) - (runPhase(b.name) ? -1 : 0) ||
          SEVERITY[nodeHealth(a.name).status] - SEVERITY[nodeHealth(b.name).status] ||
          a.name.localeCompare(b.name),
      );
    if (matching.length === 0 && filtering) continue;
    // Recolhido nunca esconde problema: mostra só os nós que pedem atenção. Com inventário
    // grande, todo grupo começa recolhido (uma queda não abre 100 cartões de uma vez).
    const manual = state.view.collapsed[name];
    const collapsed = typeof manual === "boolean" ? manual : big;
    const nodes = collapsed ? matching.filter((n) => isProblem(n.name)) : matching;
    const z = zoneView(name, group);
    z.dots.replaceChildren(...all.map((n) => el("span", { class: `dot dot-${nodeHealth(n.name).status}`, title: n.name })));
    z.toggle.setAttribute("aria-expanded", collapsed ? "false" : "true");
    z.toggle.title = collapsed ? "Mostrar todos os nós do grupo" : "Recolher o grupo";
    z.section.classList.toggle("collapsed", collapsed);
    z.summary.hidden = !collapsed;
    z.summary.textContent = collapsed ? zoneSummary(all, nodes.length > 0) : "";
    const cards = nodes.map(nodeCard);
    sections.push(z.section);
    // a zona ainda fora da página não tem posição de origem: entra sem deslizar
    placeChildren(z.nodes, cards, animate && z.section.isConnected);
  }
  sections.push(...clusterSections(filtering), ...discoveredSection());
  if (sections.length === 0) {
    const msg = !state.inventory.nodes.length && !(state.health?.clusters || []).length
      ? "O inventário está vazio."
      : state.view.problems && !state.filter.status && !state.filter.text
        ? "Tudo em ordem: nenhum nó com problema agora."
        : "Nenhum nó corresponde ao filtro.";
    sections.push(el("div", { class: "zone zone-empty muted" }, msg));
  }
  placeChildren(map, sections, false);
  flashChanged(animate);
}

// Pisca o cartão (ou hexágono) de quem mudou de estado, uma vez só.
function flashChanged(animate) {
  if (!animate) return;
  for (const name of state.changed) {
    const target = (state.view.mode === "hive" ? mapView.hexes : mapView.cards).get(name);
    if (target) flashCard(target);
  }
  state.changed = new Set();
}

// ---------- Kubernetes (só leitura) ----------
// Workloads vêm do kube-state-metrics, pelo servidor. O id é cluster/namespace/tipo/nome:
// nome de nó nunca tem "/", então a mesma seleção (state.selected) serve para os dois.

const WORKLOAD_KIND = { deployment: "Deployment", statefulset: "StatefulSet", daemonset: "DaemonSet" };

function isWorkload(key) {
  return typeof key === "string" && key.includes("/");
}

function workloadOf(id) {
  return state.workloads.get(id) || null;
}

function itemLabel(key) {
  const w = workloadOf(key);
  return w ? `${w.namespace}/${w.name}` : key;
}

function indexWorkloads() {
  state.workloads = new Map();
  for (const c of state.health?.clusters || []) {
    for (const w of c.workloads) state.workloads.set(w.id, { ...w, cluster: c.name, cluster_actions: Boolean(c.actions) });
  }
}

// Alvo de runbook a partir de um workload: o id vai como nome do alvo e o servidor confere
// tudo de novo (cluster, namespace liberado, workload no retrato atual, permissão).
function workloadTarget(w) {
  return { name: w.id, label: `${w.namespace}/${w.name}`, wl: w };
}

function selectedTarget() {
  if (!isWorkload(state.selected)) return selectedNode();
  const w = workloadOf(state.selected);
  return w ? workloadTarget(w) : null;
}

const targetLabel = (t) => t.label || t.name;

// Alvo de uma execução em texto: workload vira namespace/nome (o id completo fica no title).
function targetText(id) {
  if (!isWorkload(id)) return id;
  const [, ns, , name] = id.split("/");
  return `${ns}/${name}`;
}

// Por que o workload não tem ações (ou null se tem).
function workloadNoActions(w) {
  if (state.me.read_only) return "Painel em modo só leitura: execução desligada no servidor.";
  if (!w.cluster_actions) return "Cluster só leitura: o inventário não liga ações nele (falta credential no cluster).";
  return null;
}

function matchesWorkload(w) {
  const { status, text } = state.filter;
  if (state.view.problems && !PROBLEM.has(w.status)) return false;
  if (status && w.status !== status) return false;
  if (!text) return true;
  const hay = [w.name, w.namespace, w.kind, w.cluster, w.group, "kubernetes", "k8s"].join(" ").toLowerCase();
  return hay.includes(text);
}

function fillWorkloadCard(card, w) {
  const selected = state.selected === w.id;
  const firing = (w.alerts || []).filter((a) => a.state === "firing").length;
  const changed = card.classList.contains("changed");
  card.className = `node node-${w.status} wl${selected ? " selected" : ""}${changed ? " changed" : ""}`;
  card.setAttribute("aria-pressed", selected ? "true" : "false");
  card.setAttribute("aria-label", `${w.namespace}/${w.name}: ${HEALTH_LABEL[w.status]}`);
  card.title = w.reasons?.length ? w.reasons.join(" | ") : HEALTH_LABEL[w.status];
  const replicas = `${w.available ?? "?"}/${w.desired ?? "?"} réplicas · ${w.pod_count} pod${w.pod_count === 1 ? "" : "s"}`;
  const children = [
    el(
      "span",
      { class: "node-top" },
      el("span", { class: `node-icon st-${w.status}`, title: WORKLOAD_KIND[w.kind] }, icon("kube")),
      el("span", { class: "pills" }, el("span", { class: "state-pill" }, el("span", { class: "dot" }), HEALTH_LABEL[w.status])),
    ),
    el("span", { class: "node-name" }, w.name),
    el("span", { class: "node-desc" }, `${w.namespace} · ${WORKLOAD_KIND[w.kind] || w.kind}`),
    el("span", { class: "wl-replicas" }, replicas),
    w.status !== "ok" && w.reasons?.length ? el("span", { class: "wl-reason" }, w.reasons[0]) : null,
    el(
      "span",
      { class: "node-foot" },
      el("span", { class: "chip" }, el("span", { class: "chip-dot" }), "Kubernetes"),
      el("span", { class: "foot-right" }, firing ? el("span", { class: "alert-count" }, icon("alert"), `${firing} alerta${firing > 1 ? "s" : ""}`) : null),
    ),
  ];
  card.replaceChildren(...children.filter(Boolean));
}

function workloadCard(w) {
  let card = mapView.cards.get(w.id);
  if (!card) {
    card = el("button", { type: "button", onclick: () => selectNode(w.id) });
    card.addEventListener("animationend", (ev) => {
      if (ev.animationName === "flashc") card.classList.remove("changed");
    });
    mapView.cards.set(w.id, card);
  }
  const sig = JSON.stringify([w.status, w.reasons, w.desired, w.available, w.pod_count, (w.alerts || []).map((a) => [a.name, a.state]), state.selected === w.id]);
  if (card._sig !== sig) {
    card._sig = sig;
    fillWorkloadCard(card, w);
  }
  return card;
}

function clusterZone(c) {
  const key = `k8s:${c.name}`;
  let z = mapView.zones.get(key);
  if (!z) {
    const dots = el("span", { class: "zone-dots", "aria-hidden": "true" });
    const nodes = el("div", { class: "nodes" });
    const summary = el("p", { class: "zone-summary muted" });
    const note = el("p", { class: "zone-note" });
    const toggle = el(
      "button",
      { type: "button", class: "zone-toggle", "aria-controls": `zone-${key}` },
      icon("chevron"),
      icon("kube"),
      el("span", {}, c.name),
    );
    toggle.addEventListener("click", () => {
      state.view.collapsed[key] = toggle.getAttribute("aria-expanded") === "true";
      saveViewPrefs();
      renderMap();
    });
    nodes.id = `zone-${key}`;
    const section = el(
      "section",
      { class: "zone zone-k8s" },
      el("div", { class: "zone-head" }, el("h3", {}, toggle), el("span", { class: "muted" }, c.description || "Kubernetes · só leitura"), dots),
      note,
      summary,
      nodes,
    );
    z = { section, dots, nodes, summary, note, toggle };
    mapView.zones.set(key, z);
  }
  return z;
}

// Uma seção por cluster, depois dos grupos de nós. Mesmas regras: recolhido mostra só
// o que pede atenção; filtro e "Só problemas" valem para os workloads também.
function clusterSections(filtering) {
  const out = [];
  for (const c of state.health?.clusters || []) {
    const key = `k8s:${c.name}`;
    const all = c.workloads.map((w) => workloadOf(w.id)).filter(Boolean);
    const matching = all
      .filter(matchesWorkload)
      .sort((a, b) => SEVERITY[a.status] - SEVERITY[b.status] || a.namespace.localeCompare(b.namespace) || a.name.localeCompare(b.name));
    const notes = [];
    if (c.error) notes.push("Sem dados do kube-state-metrics: confira se o Prometheus coleta este cluster (e o seletor no inventário).");
    else if (c.stale) notes.push("Dados do cluster desatualizados.");
    if (c.truncated) notes.push(`Cluster grande: mostrando os primeiros ${all.length} workloads.`);
    if (!c.error && !all.length) notes.push("Nenhum Deployment, StatefulSet ou DaemonSet nos namespaces liberados.");
    if (matching.length === 0 && filtering && !c.error) continue;
    const manual = state.view.collapsed[key];
    const collapsed = typeof manual === "boolean" ? manual : all.length > AUTO_COLLAPSE_NODES;
    const shown = collapsed ? matching.filter((w) => PROBLEM.has(w.status)) : matching;
    const z = clusterZone(c);
    z.dots.replaceChildren(...all.map((w) => el("span", { class: `dot dot-${w.status}`, title: `${w.namespace}/${w.name}` })));
    z.toggle.setAttribute("aria-expanded", collapsed ? "false" : "true");
    z.toggle.title = collapsed ? "Mostrar todos os workloads do cluster" : "Recolher o cluster";
    z.section.classList.toggle("collapsed", collapsed);
    z.note.hidden = notes.length === 0;
    z.note.textContent = notes.join(" ");
    z.note.classList.toggle("bad", Boolean(c.error));
    z.summary.hidden = !collapsed;
    z.summary.textContent = collapsed ? workloadSummary(all, shown.length > 0) : "";
    placeChildren(z.nodes, shown.map(workloadCard), z.section.isConnected);
    out.push(z.section);
  }
  return out;
}

// ---------- descobertos, não gerenciados (só admin) ----------
// Alvos do Prometheus que o inventário não lista. Só mostra: nada aqui vira alvo de ação.
// "Gerar YAML" pede ao servidor o trecho para uma pessoa revisar e colar no inventory.yaml;
// o painel nunca escreve o inventário.

async function loadDiscovered() {
  if (state.me?.role !== "admin") return;
  try {
    state.discovered = await api("/api/discovered");
  } catch (e) {
    if (e.status === 401) return handleExpired();
    return; // sem a lista, a seção só não aparece
  }
  const now = new Set((state.discovered.items || []).map((d) => d.instance));
  for (const i of state.discSel) if (!now.has(i)) state.discSel.delete(i);
  if (!$("#view-main").hidden && !state.wall) renderMap();
}

function matchesDiscovered(d) {
  const { status, text } = state.filter;
  if (status) return false; // os estados do topo contam só o que é gerenciado
  if (state.view.problems && d.up && !d.alerts) return false;
  return !text || [d.instance, d.job, "descoberto"].join(" ").toLowerCase().includes(text);
}

function discoveredZone() {
  let z = mapView.zones.get("discovered");
  if (z) return z;
  const summary = el("p", { class: "zone-summary muted" });
  const note = el("p", { class: "zone-note" });
  const nodes = el("div", { class: "nodes disc-list", id: "zone-discovered" });
  const count = el("span", { class: "muted" });
  const toggle = el(
    "button",
    { type: "button", class: "zone-toggle", "aria-controls": "zone-discovered" },
    icon("chevron"),
    icon("search"),
    el("span", {}, "Descobertos, não gerenciados"),
  );
  toggle.addEventListener("click", () => {
    state.view.collapsed.discovered = toggle.getAttribute("aria-expanded") === "true";
    saveViewPrefs();
    renderMap();
  });
  const gen = el("button", { type: "button", class: "btn btn-primary btn-sm", onclick: () => generateYaml() }, icon("copy"), "Gerar YAML");
  const all = el("button", { type: "button", class: "btn btn-sm", onclick: () => toggleAllDiscovered() }, "Marcar todos");
  const tools = el("div", { class: "disc-tools" }, gen, all, el("span", { class: "muted" }, "Marque os alvos e gere o trecho para colar no inventory.yaml."));
  const section = el(
    "section",
    { class: "zone zone-disc" },
    el("div", { class: "zone-head" }, el("h3", {}, toggle), count),
    note,
    summary,
    tools,
    nodes,
  );
  z = { section, summary, note, nodes, toggle, count, tools, gen, all, sig: "" };
  mapView.zones.set("discovered", z);
  return z;
}

function discoveredCard(d) {
  const checked = state.discSel.has(d.instance);
  const box = el("input", { type: "checkbox", "aria-label": `Marcar ${d.instance}` });
  box.checked = checked;
  box.addEventListener("change", () => {
    if (box.checked) state.discSel.add(d.instance);
    else state.discSel.delete(d.instance);
    renderMap();
  });
  const st = d.up ? "unmanaged" : "down";
  return el(
    "label",
    { class: `disc-card disc-${st}${checked ? " selected" : ""}`, title: d.instance },
    box,
    el(
      "span",
      { class: "disc-text" },
      el("strong", {}, d.instance),
      el("span", { class: "muted" }, [d.job ? `job ${d.job}` : "sem job", d.up ? "no ar" : "fora do ar", d.alerts ? `${d.alerts} alerta${d.alerts > 1 ? "s" : ""}` : null].filter(Boolean).join(" · ")),
    ),
  );
}

function discoveredSection() {
  const data = state.discovered;
  if (state.me?.role !== "admin" || !data?.enabled) return [];
  const items = data.items || [];
  const filtering = Boolean(state.filter.status || state.filter.text || state.view.problems);
  const matching = items.filter(matchesDiscovered);
  if (filtering && !matching.length) return [];
  if (!items.length && !data.error) return []; // nada fora do inventário: sem seção
  const manual = state.view.collapsed.discovered;
  const collapsed = typeof manual === "boolean" ? manual : true; // começa recolhida
  const z = discoveredZone();
  const down = items.filter((d) => !d.up).length;
  z.count.textContent = `${data.total} alvo${data.total === 1 ? "" : "s"}${down ? ` · ${down} fora do ar` : ""} · só admin vê`;
  z.toggle.setAttribute("aria-expanded", collapsed ? "false" : "true");
  z.toggle.title = collapsed ? "Mostrar os alvos descobertos" : "Recolher";
  z.section.classList.toggle("collapsed", collapsed);
  const notes = ["Alvos do Prometheus que o inventário não lista. Aqui eles só aparecem: para agir, declare no inventory.yaml."];
  if (data.error) notes.push("Prometheus indisponível: mostrando a última leitura.");
  if (data.truncated) notes.push(`Mostrando ${items.length} de ${data.total}.`);
  z.note.textContent = notes.join(" ");
  z.note.classList.toggle("bad", Boolean(data.error));
  z.summary.hidden = !collapsed;
  z.summary.textContent = collapsed ? "Recolhido. Abra para ver e gerar o YAML de inventário." : "";
  z.tools.hidden = collapsed;
  z.gen.disabled = state.discSel.size === 0;
  z.gen.lastChild.textContent = state.discSel.size ? `Gerar YAML (${state.discSel.size})` : "Gerar YAML";
  const shown = collapsed ? [] : matching;
  const sig = JSON.stringify([shown, [...state.discSel]]);
  if (z.sig !== sig) {
    z.sig = sig;
    z.nodes.replaceChildren(...shown.map(discoveredCard));
  }
  return [z.section];
}

function toggleAllDiscovered() {
  const items = (state.discovered?.items || []).filter(matchesDiscovered).slice(0, 50);
  const all = items.length && items.every((d) => state.discSel.has(d.instance));
  state.discSel = all ? new Set() : new Set(items.map((d) => d.instance));
  renderMap();
}

async function generateYaml() {
  const instances = [...state.discSel];
  if (!instances.length) return;
  if (instances.length > 50) return flash("Marque no máximo 50 alvos por vez.", "warn");
  let out;
  try {
    out = await api("/api/discovered/snippet", { method: "POST", body: { instances } });
  } catch (e) {
    if (e.status === 401) return handleExpired();
    return flash(e.message);
  }
  $("#yaml-text").value = out.yaml;
  const info = [`${out.nodes.length} nó${out.nodes.length === 1 ? "" : "s"}`];
  if (out.new_groups.length) info.push(`grupos novos: ${out.new_groups.join(", ")}`);
  if (out.missing.length) info.push(`fora do Prometheus agora (ficaram de fora): ${out.missing.join(", ")}`);
  $("#yaml-info").textContent = info.join(" · ");
  $("#dlg-yaml").showModal();
  $("#yaml-text").select();
}

$("#yaml-copy").addEventListener("click", async () => {
  try {
    await navigator.clipboard.writeText($("#yaml-text").value);
    toast("YAML copiado. Revise e cole no inventory.yaml.", "ok", 3500);
  } catch {
    $("#yaml-text").select();
    toast("Não deu para copiar automaticamente: use Ctrl+C.", "warn");
  }
});
$("#yaml-close").addEventListener("click", () => $("#dlg-yaml").close());

function workloadSummary(all, showing) {
  const counts = {};
  for (const w of all) counts[w.status] = (counts[w.status] || 0) + 1;
  const text = ["down", "critical", "warning", "unknown", "ok"]
    .filter((s) => counts[s])
    .map((s) => `${counts[s]} ${HEALTH_LABEL[s]}`)
    .join(" · ");
  return showing ? `${text} (recolhido: mostrando só os que pedem atenção)` : text;
}

// Detalhe (pods e containers) vem sob demanda: o stream de saúde leva só o resumo.
const wlDetail = { id: null, data: null, seq: 0 };

async function loadWorkloadDetail(id) {
  const seq = ++wlDetail.seq;
  let data;
  try {
    data = await api(`/api/k8s/${id.split("/").map(encodeURIComponent).join("/")}`);
  } catch (e) {
    if (e.status === 401) return handleExpired();
    data = { error: e.status === 404 ? "Este workload não aparece mais na última leitura do cluster." : e.message };
  }
  if (seq !== wlDetail.seq) return; // uma resposta mais nova já chegou
  wlDetail.id = id;
  wlDetail.data = data;
  if (state.selected === id) renderWorkloadHealth();
}

const fmtCores = (v) => (v === null || v === undefined ? "-" : v < 1 ? `${Math.round(v * 1000)}m` : v.toFixed(2));
function fmtBytes(v) {
  if (v === null || v === undefined) return "-";
  const mi = v / 1048576;
  return mi >= 1024 ? `${(mi / 1024).toFixed(1)} Gi` : `${Math.round(mi)} Mi`;
}

const BAD_WAITING = new Set(["CrashLoopBackOff", "ImagePullBackOff", "ErrImagePull", "InvalidImageName", "CreateContainerConfigError", "CreateContainerError", "RunContainerError"]);
function containerBad(c) {
  return BAD_WAITING.has(c.waiting_reason) || c.restarts_recent > 0 || c.ready === false;
}

function containerState(c) {
  const now = c.waiting_reason || (c.ready === true ? "pronto" : c.ready === false ? "não pronto" : "-");
  const last = c.last_terminated_reason && (c.restarts_recent > 0 || c.waiting_reason);
  return [el("span", { class: "c-state" }, now), last ? el("span", { class: "c-last" }, `último término: ${c.last_terminated_reason}`) : null];
}

function podsBlock(data, target) {
  if (!data) return [el("p", { class: "muted" }, "Carregando pods...")];
  const w = target?.wl;
  const recreate = w && !workloadNoActions(w) ? state.actions.find((a) => a.operation === "delete-pod" && actionAllows(a, target)) : null;
  if (data.error) return [el("p", { class: "muted" }, data.error)];
  const parts = [el("h3", { class: "subhead" }, `Pods (${data.pod_count})`)];
  if (data.pods.length < data.pod_count) parts.push(el("p", { class: "muted" }, `Mostrando ${data.pods.length}, os com problema primeiro.`));
  for (const p of data.pods) {
    const bad = ["Pending", "Failed", "Unknown"].includes(p.phase) || p.containers.some(containerBad);
    parts.push(
      el(
        "div",
        { class: `pod${bad ? " pod-bad" : ""}` },
        el(
          "div",
          { class: "pod-head" },
          el("strong", {}, p.name),
          el("span", { class: "alert-meta" }, [p.phase, p.node ? `nó ${p.node}` : null].filter(Boolean).join(" · ")),
          recreate
            ? el(
                "button",
                { type: "button", class: "btn btn-sm pod-recreate", title: recreate.title, onclick: () => openConfirm(target, recreate, { pod: p.name }) },
                icon("refresh"),
                "Recriar",
              )
            : null,
        ),
        p.containers.length
          ? el(
              "table",
              { class: "containers" },
              el("thead", {}, el("tr", {}, ["Container", "Estado", "Restarts", "CPU", "Memória"].map((h) => el("th", { scope: "col" }, h)))),
              el(
                "tbody",
                {},
                p.containers.map((c) =>
                  el(
                    "tr",
                    { class: containerBad(c) ? "bad" : "" },
                    el("td", {}, c.name),
                    el("td", {}, containerState(c)),
                    el("td", {}, el("span", { class: "c-state" }, String(c.restarts)), c.restarts_recent > 0 ? el("span", { class: "c-last" }, `+${c.restarts_recent} em 15 min`) : null),
                    el("td", {}, fmtCores(c.cpu_cores)),
                    el("td", {}, fmtBytes(c.memory_bytes)),
                  ),
                ),
              ),
            )
          : el("p", { class: "muted" }, "Sem dados de containers."),
      ),
    );
  }
  return parts;
}

// Painel inteiro do workload (ao selecionar). As atualizações seguintes redesenham só a
// saúde (renderWorkloadHealth), para não apagar o que o operador está preenchendo.
function renderWorkloadPanel() {
  const w = workloadOf(state.selected);
  $("#panel-empty").hidden = true;
  $("#panel-content").hidden = false;
  $("#panel-marks").hidden = true;
  $("#panel-links").hidden = true;
  const form = $("#form-run");
  const noactions = $("#panel-noactions");
  form.hidden = true;
  noactions.hidden = true;
  $("#run-nocred").hidden = true;
  if (w) {
    const target = workloadTarget(w);
    renderNodeRuns(target);
    const why = workloadNoActions(w);
    const available = why ? [] : formActions(target);
    if (available.length) {
      const select = $("#run-action");
      const previous = select.value;
      select.replaceChildren(...available.map((a) => el("option", { value: a.id }, a.title)));
      if (available.some((a) => a.id === previous)) select.value = previous;
      form.hidden = false;
      renderActionFields();
    } else if (state.me.role !== "reader") {
      noactions.hidden = false;
      noactions.textContent = why || "Nenhuma ação disponível para você neste workload.";
    }
  } else {
    $("#panel-runs").replaceChildren();
  }
  renderWorkloadHealth();
}

function renderWorkloadHealth() {
  const id = state.selected;
  const w = workloadOf(id);
  $("#panel-icon").replaceChildren(el("span", { class: `node-icon st-${w?.status || "unknown"} lg` }, icon("kube")));
  if (!w) {
    $("#panel-title").textContent = id.split("/").pop();
    $("#panel-tags").replaceChildren();
    renderStatusBanner({ status: "unknown", reasons: ["não aparece mais na última leitura do cluster"] });
    $("#panel-health").replaceChildren();
    $("#panel-details").replaceChildren();
    $("#panel-suggest").replaceChildren();
    return;
  }
  const target = workloadTarget(w);
  $("#panel-title").textContent = w.name;
  $("#panel-tags").replaceChildren(
    el("span", { class: "chip" }, WORKLOAD_KIND[w.kind] || w.kind),
    el("span", { class: "chip" }, `namespace ${w.namespace}`),
    el("span", { class: "chip" }, `cluster ${w.cluster}`),
  );
  renderStatusBanner(w);
  const detail = wlDetail.id === id ? wlDetail.data : null;
  $("#panel-health").replaceChildren(...alertsBlock(w.alerts || []), ...podsBlock(detail, target));
  if (workloadNoActions(w)) $("#panel-suggest").replaceChildren();
  else renderSuggest(target);
  const rows = [
    ["Cluster", w.cluster],
    ["Namespace", w.namespace],
    ["Tipo", WORKLOAD_KIND[w.kind] || w.kind],
    ["Grupo", w.group],
    ["Réplicas", `${w.available ?? "?"} disponíveis de ${w.desired ?? "?"}`],
    ["Pods", String(w.pod_count)],
  ];
  $("#panel-details").replaceChildren(...rows.flatMap(([k, v]) => [el("dt", {}, k), el("dd", {}, v)]));
}

// ---------- colmeia ----------
// Um hexágono por máquina, agrupado por grupo, em posição FIXA (ordem por nome): com o
// tempo o olho decora onde fica cada uma. A cor ocupa o hexágono inteiro, então o
// problema aparece mesmo de longe. Filtros apagam (não removem) quem não bate, para as
// posições não mudarem.
const HEX = { w: 64, gap: 4 };
HEX.h = Math.round(HEX.w * 1.1547);
HEX.dx = HEX.w + HEX.gap;
HEX.dy = (HEX.h + HEX.gap) * 0.75;

function hexEl(n) {
  let hex = mapView.hexes.get(n.name);
  if (!hex) {
    const name = el("span", { class: "hex-name" });
    const val = el("span", { class: "hex-val" });
    hex = el(
      "button",
      { type: "button", class: "hex", onclick: () => selectNode(n.name) },
      el("span", { class: "hex-shape" }),
      el("span", { class: "hex-in" }, name, val),
    );
    hex._name = name;
    hex._val = val;
    const show = () => showHiveDetail(n.name);
    hex.addEventListener("mouseenter", show);
    hex.addEventListener("focus", show);
    hex.addEventListener("animationend", (ev) => {
      if (ev.animationName === "hexflash") hex.classList.remove("changed");
    });
    mapView.hexes.set(n.name, hex);
  }
  const h = nodeHealth(n.name);
  const phase = runPhase(n.name);
  const changed = hex.classList.contains("changed");
  hex.className = `hex st-${h.status}${phase ? ` run-${phase}` : ""}${h.ack ? " acked" : ""}${state.selected === n.name ? " selected" : ""}${matchesFilter(n) ? "" : " dimmed"}${changed ? " changed" : ""}`;
  hex.setAttribute("aria-label", `${n.name}: ${HEALTH_LABEL[h.status]}${phase ? `, ${RUN_PHASE_LABEL[phase]}` : ""}`);
  hex.setAttribute("aria-pressed", state.selected === n.name ? "true" : "false");
  hex.title = `${n.name} · ${HEALTH_LABEL[h.status]}${h.ack ? ` · ${ackText(h.ack)}` : ""}`;
  hex._name.textContent = n.name;
  hex._val.textContent = phase
    ? "runbook"
    : h.status === "down"
      ? "fora"
      : h.cpu_pct === null || h.cpu_pct === undefined
        ? "—"
        : `${Math.round(h.cpu_pct)}%`;
  return hex;
}

function hiveView() {
  if (!mapView.hive) {
    const clusters = el("div", { class: "hive" });
    const detail = el("p", { class: "hive-detail muted", "aria-live": "polite" }, "Passe o mouse num hexágono para ver os detalhes; clique para abrir o nó.");
    const legend = el(
      "div",
      { class: "hive-legend", "aria-hidden": "true" },
      ["ok", "warning", "critical", "down", "unknown"].map((s) => el("span", {}, el("span", { class: `dot dot-${s}` }), HEALTH_LABEL[s])),
      el("span", {}, el("span", { class: "dot dot-run" }), "runbook"),
    );
    mapView.hive = { root: el("section", { class: "zone hive-panel" }, legend, clusters, detail), clusters, detail, groups: new Map() };
  }
  return mapView.hive;
}

function showHiveDetail(name) {
  const n = state.inventory.nodes.find((x) => x.name === name);
  if (!n || !mapView.hive) return;
  const h = nodeHealth(name);
  const phase = runPhase(name);
  const pct = (v) => (v === null || v === undefined ? "—" : `${Math.round(v)}%`);
  mapView.hive.hover = name;
  mapView.hive.detail.className = "hive-detail";
  mapView.hive.detail.replaceChildren(
    ...[
      el("strong", {}, n.name),
      el("span", { class: `state-pill st-${h.status}` }, el("span", { class: "dot" }), phase ? RUN_PHASE_LABEL[phase] : HEALTH_LABEL[h.status]),
      el("span", { class: "muted" }, `grupo ${n.group}`),
      el("span", { class: "muted" }, `CPU ${pct(h.cpu_pct)} · MEM ${pct(h.memory_pct)} · DSK ${pct(h.disk_pct)}`),
      h.reasons?.length ? el("span", {}, h.reasons.join("; ")) : null,
    ].filter(Boolean),
  );
}

function renderHive({ animate = false } = {}) {
  const hv = hiveView();
  const map = $("#map");
  // largura útil: o painel tem 16 px de respiro de cada lado
  const avail = Math.max(HEX.dx * 2, (map.clientWidth || 600) - 34);
  const clusters = [];
  for (const [name] of Object.entries(state.inventory.groups)) {
    const nodes = state.inventory.nodes.filter((n) => n.group === name).sort((a, b) => a.name.localeCompare(b.name));
    if (!nodes.length) continue;
    let g = hv.groups.get(name);
    if (!g) {
      const field = el("div", { class: "hive-field" });
      const label = el("span", { class: "hive-counts muted" });
      g = { root: el("div", { class: "hive-group" }, el("div", { class: "hive-label" }, el("strong", {}, name), label), field), field, label };
      hv.groups.set(name, g);
    }
    const bad = nodes.filter((n) => isProblem(n.name)).length;
    g.label.textContent = bad ? `${bad} de ${nodes.length} com problema` : `${nodes.length} ok`;
    g.label.classList.toggle("has-problem", bad > 0);
    // colunas: perto de um retângulo deitado, sem passar da largura disponível
    const maxCols = Math.max(1, Math.floor((avail - HEX.dx / 2 + HEX.gap) / HEX.dx));
    const cols = Math.max(1, Math.min(nodes.length, maxCols, Math.max(3, Math.ceil(Math.sqrt(nodes.length * 2)))));
    const rows = Math.ceil(nodes.length / cols);
    g.field.style.width = `${cols * HEX.dx - HEX.gap + (rows > 1 ? HEX.dx / 2 : 0)}px`;
    g.field.style.height = `${HEX.h + (rows - 1) * HEX.dy}px`;
    const hexes = nodes.map((n, i) => {
      const hex = hexEl(n);
      const r = Math.floor(i / cols);
      const c = i % cols;
      hex.style.left = `${c * HEX.dx + (r % 2 ? HEX.dx / 2 : 0)}px`;
      hex.style.top = `${r * HEX.dy}px`;
      return hex;
    });
    placeChildren(g.field, hexes, false);
    clusters.push(g.root);
  }
  placeChildren(hv.clusters, clusters, false);
  const filtering = Boolean(state.filter.status || state.filter.text || state.view.problems);
  placeChildren(map, [hv.root, ...clusterSections(filtering), ...discoveredSection()], false);
  if (hv.hover) showHiveDetail(hv.hover); // detalhe acompanha a atualização ao vivo
}

// a colmeia recalcula as colunas quando a largura muda
if (typeof ResizeObserver === "function") {
  let lastWidth = 0;
  new ResizeObserver((entries) => {
    const w = Math.round(entries[0].contentRect.width);
    if (w !== lastWidth && state.view.mode === "hive" && !$("#view-main").hidden) {
      lastWidth = w;
      renderHive();
    }
  }).observe($("#map"));
}

$("#map-search").addEventListener("input", (ev) => {
  state.filter.text = ev.target.value.trim().toLowerCase();
  renderMap();
});

for (const [id, mode] of [["#btn-mode-cards", "cards"], ["#btn-mode-hive", "hive"]]) {
  $(id).addEventListener("click", () => {
    if (state.view.mode === mode) return;
    state.view.mode = mode;
    saveViewPrefs();
    renderMap();
  });
}

$("#btn-problems").addEventListener("click", () => {
  state.view.problems = !state.view.problems;
  saveViewPrefs();
  renderMap();
});

$("#btn-compact").addEventListener("click", () => {
  state.view.compact = !state.view.compact;
  saveViewPrefs();
  renderMap();
});

$("#btn-clear-filter").addEventListener("click", () => {
  state.filter = { status: null, text: "" };
  $("#map-search").value = "";
  renderStats();
  renderMap();
});

document.addEventListener("keydown", (ev) => {
  if ($("#view-main").hidden || $("#dlg-run").open) return;
  const typing = ["INPUT", "SELECT", "TEXTAREA"].includes(document.activeElement?.tagName);
  if (ev.key === "/" && !typing) {
    ev.preventDefault();
    setTab("map");
    $("#map-search").focus();
  } else if (ev.key === "Escape") {
    if (document.activeElement === $("#map-search")) $("#map-search").blur();
    else if (state.selected) selectNode(state.selected);
  }
});

function selectedNode() {
  return state.inventory.nodes.find((n) => n.name === state.selected) || null;
}

function meter(label, value) {
  if (value === null || value === undefined) {
    return el("div", { class: "meter" }, el("span", {}, label), el("span", { class: "muted" }, "sem dado"), el("span"));
  }
  const pct = Math.max(0, Math.min(100, value));
  const level = pct >= 90 ? "bad" : pct >= 75 ? "warn" : "ok";
  const bar = el("progress", { max: "100", value: String(pct), class: `bar lg bar-${level}` });
  return el("div", { class: "meter" }, el("span", {}, label), bar, el("span", {}, `${pct.toFixed(0)}%`));
}

// ---------- estou vendo e manutenção ----------

const CAN_MARK = new Set(["operator", "admin"]);
const MAINT_OPTIONS = [
  [30, "30 min"],
  [60, "1 hora"],
  [120, "2 horas"],
  [240, "4 horas"],
  [480, "8 horas"],
  [1440, "24 horas"],
  [4320, "3 dias"],
];
const marksView = { form: null, open: null };

function ackText(ack) {
  return `${ack.by} está vendo (${fmtAgo(ack.since)})${ack.note ? `: ${ack.note}` : ""}`;
}

// Sem aviso próprio: a mudança de estado já gera o aviso ("web-02 entrou em manutenção").
async function markAction(path, method, body) {
  try {
    await api(path, { method, body });
    await refreshHealth();
    return true;
  } catch (e) {
    if (e.status === 401) handleExpired();
    else toast(e.message);
    return false;
  }
}

// O formulário é criado uma vez e reaproveitado: a atualização ao vivo redesenha o painel a
// cada poucos segundos e não pode apagar o que a pessoa está digitando.
function maintForm() {
  if (marksView.form) return marksView.form;
  const reason = el("input", { name: "reason", maxlength: "200", required: true, autocomplete: "off", placeholder: "ex.: troca de disco, patch do kernel" });
  const minutes = el("select", { name: "minutes" }, MAINT_OPTIONS.map(([v, l]) => el("option", { value: String(v) }, l)));
  minutes.value = "60";
  const form = el(
    "form",
    { class: "maint-form" },
    el("label", {}, "Motivo", reason),
    el("label", {}, "Duração", minutes),
    el(
      "div",
      { class: "marks-actions" },
      el("button", { type: "submit", class: "btn btn-primary" }, "Iniciar manutenção"),
      el("button", { type: "button", class: "btn btn-ghost", onclick: () => toggleMaintForm(null) }, "Cancelar"),
    ),
  );
  form.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const name = marksView.open;
    const ok = await markAction(
      `/api/nodes/${encodeURIComponent(name)}/maintenance`,
      "POST",
      { reason: reason.value, minutes: Number(minutes.value) },
    );
    if (ok) {
      reason.value = "";
      toggleMaintForm(null);
    }
  });
  form._reason = reason;
  marksView.form = form;
  return form;
}

function toggleMaintForm(name) {
  marksView.open = name;
  const node = selectedNode();
  if (node) renderNodeMarks(node, nodeHealth(node.name));
  if (name) marksView.form?._reason.focus();
}

function renderNodeMarks(node, h) {
  const box = $("#panel-marks");
  const base = `/api/nodes/${encodeURIComponent(node.name)}`;
  const can = CAN_MARK.has(state.me?.role);
  if (marksView.open && marksView.open !== node.name) marksView.open = null;
  const info = [];
  if (h.maintenance) {
    const m = h.maintenance;
    info.push(
      el(
        "div",
        { class: "mark mark-maint" },
        icon("clock"),
        el("span", {}, el("strong", {}, `Manutenção até ${fmtClock(m.until)}`), ` · ${m.by}: ${m.reason}`),
      ),
    );
  }
  if (h.ack) info.push(el("div", { class: "mark mark-ack" }, icon("eye"), el("span", {}, ackText(h.ack))));
  let buttons = null;
  if (can) {
    const mine = h.ack && h.ack.by === state.me?.username;
    const ackBtn = mine
      ? el("button", { type: "button", class: "btn", onclick: () => markAction(`${base}/ack`, "DELETE") }, icon("eye"), "Liberar")
      : el(
          "button",
          {
            type: "button",
            class: "btn",
            title: h.ack ? `Assumir no lugar de ${h.ack.by}` : "Avisar a equipe que você está cuidando deste nó",
            onclick: () => markAction(`${base}/ack`, "POST", { note: "" }),
          },
          icon("eye"),
          h.ack ? "Assumir" : "Estou vendo",
        );
    let maintBtn = null;
    if (h.maintenance) {
      maintBtn = el(
        "button",
        { type: "button", class: "btn", onclick: () => markAction(`${base}/maintenance`, "DELETE") },
        icon("clock"),
        "Encerrar manutenção",
      );
    } else if (marksView.open !== node.name) {
      maintBtn = el("button", { type: "button", class: "btn", onclick: () => toggleMaintForm(node.name) }, icon("clock"), "Manutenção");
    }
    buttons = el("div", { class: "marks-actions" }, ackBtn, maintBtn);
  }
  const form = can && !h.maintenance && marksView.open === node.name ? maintForm() : null;
  box.replaceChildren(...[...info, buttons, form].filter(Boolean));
  box.hidden = !info.length && !buttons;
}

function alertsBlock(alerts) {
  if (!alerts.length) return [];
  const parts = [el("h3", { class: "subhead" }, `Alertas (${alerts.length})`)];
  for (const a of alerts) {
    const firing = a.state === "firing";
    parts.push(
      el(
        "div",
        { class: `alert ${firing ? `alert-${a.severity}` : "alert-pending"}` },
        el(
          "div",
          { class: "alert-head" },
          el("strong", {}, a.name),
          el("span", { class: "alert-meta" }, [a.source, a.severity, firing ? "disparado" : "pendente"].filter(Boolean).join(" · ")),
        ),
        a.summary ? el("div", {}, a.summary) : null,
        a.description ? el("div", { class: "muted" }, a.description) : null,
        a.active_at ? el("div", { class: "alert-meta" }, `desde ${fmtTime(a.active_at)} (${fmtAgo(a.active_at)})`) : null,
      ),
    );
  }
  return parts;
}

// o motivo fica junto do estado (antes aparecia solto, no fim do painel)
function renderStatusBanner(h) {
  const status = $("#panel-status");
  status.className = `status-banner status-${h.status}`;
  status.replaceChildren(
    ...[
      el("span", { class: "status-line" }, el("span", { class: `dot dot-${h.status}` }), HEALTH_LABEL[h.status]),
      h.reasons?.length ? el("ul", { class: "reasons" }, h.reasons.map((r) => el("li", {}, r))) : null,
    ].filter(Boolean),
  );
}

function renderNodeHealth(node) {
  const h = nodeHealth(node.name);
  renderStatusBanner(h);
  renderNodeMarks(node, h);
  $("#panel-icon").replaceChildren(nodeIcon(node, true));
  const parts = [el("h3", { class: "subhead" }, "Métricas agora")];
  parts.push(meter("CPU", h.cpu_pct), meter("Memória", h.memory_pct), meter("Disco", h.disk_pct));
  parts.push(...alertsBlock(h.alerts || []));
  $("#panel-health").replaceChildren(...parts);
  renderSuggest(node);
}

function renderSuggest(node) {
  const box = $("#panel-suggest");
  const list = state.me.role === "reader" ? [] : suggestedRunbooks(node);
  if (!list.length) return box.replaceChildren();
  const firing = new Set(targetAlerts(node).filter((a) => a.state === "firing").map((a) => a.name));
  box.replaceChildren(
    el(
      "div",
      { class: "suggest" },
      el("div", { class: "suggest-head" }, icon("play"), el("strong", {}, list.length > 1 ? "Runbooks sugeridos" : "Runbook sugerido")),
      list.map((a) => {
        const matched = matchedAlerts(a, firing).join(", ");
        const meta = [`para ${matched}`, `risco ${RISK_LABEL[a.risk]}`];
        if (a.needs_approval) meta.push("exige aprovação de outra pessoa");
        return el(
          "div",
          { class: "suggest-item" },
          el(
            "div",
            { class: "suggest-text" },
            el("strong", {}, a.title),
            el("span", { class: "muted" }, meta.join(" · ")),
            a.verify ? el("span", { class: "verify-note" }, icon("check"), "verifica o resultado") : null,
          ),
          el(
            "button",
            { type: "button", class: "btn btn-primary btn-sm", onclick: () => quickRun(node, a) },
            a.needs_approval ? "Pedir" : "Executar",
          ),
        );
      }),
    ),
  );
}

// Comando exato que vai rodar, montado no servidor (o navegador nunca monta nem envia comando).
function commandBlock(text, label = "Comando") {
  return el("div", { class: "cmd" }, el("div", { class: "cmd-label" }, icon("vm"), label), el("pre", {}, text));
}

let previewSeq = 0;
async function showPreview(box, node, action, params) {
  const seq = ++previewSeq;
  // Kubernetes: o painel chama a API do cluster; o kubectl é só a forma legível do que acontece
  const label = action.os === "kubernetes" ? "O que vai ser feito (equivalente em kubectl)" : "Comando que vai rodar";
  box.replaceChildren(commandBlock("montando no servidor…", label));
  try {
    const p = await api("/api/runs/preview", { method: "POST", body: { action: action.id, targets: [node.name], params } });
    if (seq !== previewSeq) return; // resposta velha (parâmetro mudou no meio)
    box.replaceChildren(commandBlock(p.command, label));
  } catch (e) {
    if (seq !== previewSeq) return;
    box.replaceChildren(el("p", { class: "risk risk-medium" }, icon("alert"), el("span", {}, e.message)));
  }
}

function quickRun(node, action) {
  if (Object.keys(action.params).length) {
    // com parâmetros: usa o formulário completo, já com o runbook escolhido
    $("#run-action").value = action.id;
    renderActionFields();
    $("#form-run").scrollIntoView({ behavior: "smooth", block: "center" });
    toast("Preencha os parâmetros do runbook e confirme.", "info");
    return;
  }
  openConfirm(node, action);
}

function openConfirm(node, action, params = {}) {
  state.confirm = { target: node, action: action.id, params };
  $("#confirm-title").textContent = action.needs_approval ? "Pedir execução do runbook" : "Executar runbook";
  const rows = [
    node.wl ? ["Workload", `${targetLabel(node)} (${WORKLOAD_KIND[node.wl.kind] || node.wl.kind}, cluster ${node.wl.cluster})`] : ["Nó", node.name],
    ...Object.entries(params).map(([k, v]) => [k === "pod" ? "Pod" : k, String(v)]),
    ["Runbook", action.title],
    ["Risco", RISK_LABEL[action.risk]],
    ["Aprovação", action.needs_approval ? "outra pessoa precisa aprovar antes de rodar" : "não precisa"],
    ["Verificação", verifyText(action.verify) || "nenhuma"],
  ];
  const parts = [];
  if (action.description) parts.push(el("p", {}, action.description));
  parts.push(el("dl", { class: "details" }, rows.flatMap(([k, v]) => [el("dt", {}, k), el("dd", {}, v)])));
  const preview = el("div", { class: "cmd-preview" });
  parts.push(preview);
  showPreview(preview, node, action, params);
  if (node.credential_ok === false) {
    parts.push(el("p", { class: "risk risk-medium" }, icon("lock"), el("span", {}, "Este nó não tem credencial configurada: a execução vai falhar.")));
  }
  parts.push(el("p", { class: "muted" }, "A execução fica registrada na auditoria com seu usuário."));
  $("#confirm-body").replaceChildren(...parts);
  $("#confirm-ack-wrap").hidden = action.risk === "low";
  $("#confirm-ack").checked = false;
  $("#dlg-confirm").showModal();
}

$("#form-confirm").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const c = state.confirm;
  const action = state.actions.find((a) => a.id === c?.action);
  const node = c?.target;
  if (!action || !node) return $("#dlg-confirm").close();
  if (action.risk !== "low" && !$("#confirm-ack").checked) {
    flash("Confirme que entende o impacto da ação.", "warn");
    return;
  }
  if (await submitRun(node, action, c.params || {})) $("#dlg-confirm").close();
});
for (const id of ["#confirm-close", "#confirm-cancel"]) {
  $(id).addEventListener("click", () => $("#dlg-confirm").close());
}

async function submitRun(node, action, params) {
  try {
    const run = await api("/api/runs", {
      method: "POST",
      body: { action: action.id, targets: [node.name], params },
    });
    let msg;
    if (run.status === "pending_approval") {
      msg = `${action.title}: pedido criado. Outra pessoa com permissão precisa aprovar (quem pede não pode aprovar o próprio pedido).`;
    } else {
      msg = `${action.title} iniciada em ${targetLabel(node)}.`;
      if (action.verify) msg += " Depois o painel confere o resultado.";
    }
    flash(msg, "ok");
    await loadRuns();
    return true;
  } catch (e) {
    flash(e.message);
    return false;
  }
}

// ---------- saída ao vivo ----------
// Enquanto a execução roda, a saída chega por /api/runs/{id}/live (SSE), em pedaços. Só para
// quem pode ver a saída (o servidor confere). SSH e WinRM mandam em partes (no WinRM, a cada
// ciclo de leitura, até 5 s); runbook de cluster não tem saída de comando.

function liveCapable(target) {
  if (isWorkload(target)) return false;
  const node = state.inventory.nodes.find((n) => n.name === target);
  return Boolean(node);
}

function liveView(runId, { only = null, onDone = null } = {}) {
  const badge = el("span", { class: "live-badge" }, el("span", { class: "dot" }), "ao vivo");
  const body = el("div", { class: "live-body" });
  const empty = el("p", { class: "muted live-empty" }, "Aguardando a primeira saída…");
  const root = el("div", { class: "live-out" }, el("div", { class: "live-head" }, badge), empty, body);
  const blocks = new Map(); // "alvo|stream" -> <pre>
  let finished = false;
  const es = new EventSource(`/api/runs/${encodeURIComponent(runId)}/live`);
  const pre = (target, stream) => {
    const key = `${target}|${stream}`;
    let p = blocks.get(key);
    if (!p) {
      p = el("pre", { class: stream === "stderr" ? "stderr" : "" });
      // vários alvos: um título por alvo (no painel do nó, só o próprio nó aparece)
      if (!only && ![...blocks.keys()].some((k) => k.startsWith(`${target}|`))) body.append(el("h4", { class: "live-target" }, targetText(target)));
      blocks.set(key, p);
      body.append(p);
    }
    return p;
  };
  const finish = (text) => {
    if (finished) return;
    finished = true;
    es.close();
    badge.classList.add("off");
    badge.lastChild.textContent = text;
    if (!blocks.size) empty.textContent = "Sem saída.";
  };
  // cada conexão (inclusive a reconexão automática) manda tudo desde o começo
  es.addEventListener("open", () => {
    blocks.clear();
    body.replaceChildren();
  });
  es.addEventListener("output", (ev) => {
    let pieces;
    try {
      pieces = JSON.parse(ev.data);
    } catch {
      return;
    }
    for (const p of pieces) {
      if (only && p.target !== only) continue;
      const box = pre(p.target, p.stream);
      const atEnd = box.scrollTop + box.clientHeight >= box.scrollHeight - 8;
      box.append(p.text);
      if (atEnd) box.scrollTop = box.scrollHeight; // segue o fim, a menos que a pessoa tenha subido
    }
    empty.hidden = blocks.size > 0;
  });
  es.addEventListener("done", () => {
    finish("terminou");
    if (onDone) onDone();
  });
  es.addEventListener("expired", () => {
    finish("sessão encerrada");
    handleExpired();
  });
  es.addEventListener("error", () => {
    if (es.readyState === EventSource.CLOSED) finish("sem conexão");
  });
  return { runId, only, root, close: () => finish("fechado"), get finished() { return finished; } };
}

// No painel do nó: a execução em andamento mostra a saída logo abaixo da lista. Quando ela
// termina, a saída fica ali ("terminou") até outra execução no nó ou a troca de nó; o
// resultado completo está no detalhe da execução.
let panelLive = null;

function panelLiveFor(node, runs) {
  const mine = panelLive && panelLive.only === node.name ? panelLive : null;
  const r = runs.find((x) => x.status === "running" && x.output_visible);
  if (r && liveCapable(node.name)) {
    if (mine && mine.runId === r.id) return mine.root;
    panelLive?.close();
    panelLive = liveView(r.id, { only: node.name });
    return panelLive.root;
  }
  return mine ? mine.root : null;
}

function renderNodeRuns(node) {
  const box = $("#panel-runs");
  const runs = state.runs.filter((r) => r.targets.includes(node.name)).slice(0, 3);
  if (!runs.length) {
    return box.replaceChildren();
  }
  box.replaceChildren(
    el("h3", { class: "subhead" }, node.wl ? "Execuções recentes neste workload" : "Execuções recentes neste nó"),
    el(
      "div",
      { class: "node-runs" },
      runs.map((r) =>
        el(
          "button",
          { type: "button", class: "node-run", onclick: () => openRun(r.id), title: "Ver detalhes" },
          el("span", { class: "node-run-title" }, actionTitle(r.action), el("small", { class: "muted" }, fmtAgo(r.created_at))),
          el("span", { class: "node-run-status" }, runStatus(r.status), verifBadge(r.verification)),
        ),
      ),
    ),
    panelLiveFor(node, runs),
  );
}

// Atalhos para outras ferramentas (Grafana, Zabbix...). A URL vem pronta do servidor, a
// partir do inventário; aqui só conferimos o esquema antes de virar link.
const TOOL_ICONS = new Set(["grafana", "zabbix", "prometheus"]);
function renderNodeLinks(node) {
  const box = $("#panel-links");
  const links = (node.links || []).filter((l) => /^https?:\/\//i.test(l.url));
  box.hidden = links.length === 0;
  box.replaceChildren(
    ...links.map((l) =>
      el(
        "a",
        { class: "btn node-link", href: l.url, target: "_blank", rel: "noopener noreferrer" },
        icon(TOOL_ICONS.has(l.icon) ? l.icon : "external"),
        l.name,
      ),
    ),
  );
}

function renderPanel() {
  if (isWorkload(state.selected)) return renderWorkloadPanel();
  $("#panel-noactions").textContent = "";
  const node = selectedNode();
  const form = $("#form-run");
  const details = $("#panel-details");
  details.replaceChildren();
  $("#panel-noactions").hidden = true;
  $("#panel-empty").hidden = Boolean(node);
  $("#panel-content").hidden = !node;
  if (!node) {
    form.hidden = true;
    return;
  }
  $("#panel-title").textContent = node.name;
  $("#panel-tags").replaceChildren(
    distroChip(node),
    el("span", { class: "chip" }, KINDS[node.kind] || node.kind),
    el("span", { class: "chip" }, `grupo ${node.group}`),
  );
  renderNodeHealth(node);
  renderNodeRuns(node);
  renderNodeLinks(node);
  const rows = [
    ["Descrição", node.description || "-"],
    ["Tipo", KINDS[node.kind] || node.kind],
    ["Sistema", node.os === "windows" ? "Windows" : "Linux"],
    ["Distro", DISTROS[node.distro] || node.distro || "-"],
    ["Grupo", node.group],
    ...Object.entries(node.labels || {}).map(([k, v]) => [k, v]),
  ];
  for (const [k, v] of rows) details.append(el("dt", {}, k), el("dd", {}, v));

  const available = state.actions.filter((a) => actionAllows(a, node));
  if (available.length === 0) {
    form.hidden = true;
    const noactions = $("#panel-noactions");
    noactions.textContent = state.me.read_only
      ? "Painel em modo só leitura: execução desligada no servidor."
      : "Nenhuma ação disponível para você neste nó.";
    noactions.hidden = state.me.role === "reader" && !state.me.read_only;
    return;
  }
  const select = $("#run-action");
  const previous = select.value;
  select.replaceChildren(...available.map((a) => el("option", { value: a.id }, a.title)));
  if (available.some((a) => a.id === previous)) select.value = previous;
  form.hidden = false;
  const nocred = $("#run-nocred");
  nocred.hidden = node.credential_ok !== false;
  nocred.replaceChildren(
    icon("lock"),
    el(
      "span",
      {},
      "Este nó não tem credencial configurada no servidor: o pedido é registrado (e pode ser aprovado), ",
      "mas a execução vai falhar. Configure em credentials.yaml (tutorial, seção C).",
    ),
  );
  renderActionFields();
}

$("#panel-close").addEventListener("click", () => {
  state.selected = null;
  renderMap();
  renderPanel();
});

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
  risk.replaceChildren(
    icon(action.risk === "high" ? "shield" : "alert"),
    el(
      "span",
      {},
      action.needs_approval
        ? `Risco ${action.risk}: precisa de aprovação de outra pessoa antes de rodar.`
        : `Risco ${action.risk}.`,
    ),
  );
  risk.className = `risk risk-${action.risk}`;
  $("#run-confirm-wrap").hidden = !risky;
  $("#run-confirm").checked = false;
  updateRunPreview();
}

function formParams(action) {
  const form = $("#form-run");
  const params = {};
  for (const [name, spec] of Object.entries(action.params)) {
    const raw = form.elements[name].value;
    params[name] = spec.type === "int" ? Number.parseInt(raw, 10) : raw;
  }
  return params;
}

let previewTimer = null;
function updateRunPreview() {
  clearTimeout(previewTimer);
  const box = $("#run-preview");
  const action = currentAction();
  const node = selectedTarget();
  if (!action || !node) return box.replaceChildren();
  const params = formParams(action);
  const missing = Object.entries(params).some(([, v]) => v === "" || Number.isNaN(v));
  if (missing) {
    previewSeq++;
    return box.replaceChildren(el("p", { class: "muted" }, "Preencha os parâmetros para ver o comando que vai rodar."));
  }
  previewTimer = setTimeout(() => showPreview(box, node, action, params), 350);
}

$("#run-action").addEventListener("change", renderActionFields);
$("#run-params").addEventListener("input", updateRunPreview);

$("#form-run").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const action = currentAction();
  const node = selectedTarget();
  if (!action || !node) return;
  if (action.risk !== "low" && !$("#run-confirm").checked) {
    flash("Confirme que entende o impacto da ação.", "warn");
    return;
  }
  if (await submitRun(node, action, formParams(action))) $("#run-confirm").checked = false;
});

// ---------- execuções ----------

const STATUS_LABEL = {
  pending_approval: "aguardando aprovação",
  running: "executando",
  verifying: "verificando",
  succeeded: "sucesso",
  failed: "falhou",
  cancelled: "cancelada",
  rejected: "rejeitada",
  interrupted: "interrompida",
};

const runStatus = (s) => el("span", { class: `status status-${s}` }, STATUS_LABEL[s] || s);

function verifLabel(v) {
  const up = (v.expect || []).includes("warning");
  return {
    passed: [up ? "voltou a responder" : "voltou a verde", "ok"],
    failed: ["não normalizou", "bad"],
    unavailable: ["sem verificação", "neutral"],
    cancelled: ["verificação cancelada", "neutral"],
    interrupted: ["verificação interrompida", "neutral"],
    error: ["erro na verificação", "bad"],
  }[v.result] || [v.result, "neutral"];
}

function verifBadge(v) {
  if (!v) return null;
  const [text, kind] = verifLabel(v);
  return el("span", { class: `verif verif-${kind}`, title: "Verificação pós-runbook" }, icon(kind === "ok" ? "check" : kind === "bad" ? "alert" : "clock"), text);
}

// Avisa quando chega o resultado de uma verificação (o momento "voltou a verde" da demo).
function notifyVerifications(runs) {
  const seen = state.runVerif;
  state.runVerif = Object.fromEntries(runs.map((r) => [r.id, r.verification?.result || r.status]));
  if (!seen) return;
  for (const r of runs) {
    const v = r.verification;
    if (!v || seen[r.id] === undefined || seen[r.id] === v.result) continue;
    const [text, kind] = verifLabel(v);
    const where = r.targets.map(targetText).join(", ");
    const secs = v.elapsed_s !== undefined ? ` (${Math.round(v.elapsed_s)} s)` : "";
    toast(`${actionTitle(r.action)} em ${where}: ${text}${secs}`, kind === "ok" ? "ok" : kind === "bad" ? "error" : "info", 9000);
  }
}

async function runVerb(id, verb) {
  try {
    await api(`/api/runs/${encodeURIComponent(id)}/${verb}`, { method: "POST" });
    const done = { approve: "Execução aprovada.", reject: "Execução rejeitada.", cancel: "Execução cancelada." };
    flash(done[verb], verb === "approve" ? "ok" : "info");
    await loadRuns();
  } catch (e) {
    flash(e.message);
  }
}

const btn = (label, cls, onclick) => el("button", { type: "button", class: `btn btn-ghost btn-sm ${cls}`, onclick }, label);

function activePhases() {
  return state.runs
    .filter((r) => r.status === "running" || r.status === "verifying")
    .map((r) => `${r.id}:${r.status}`)
    .join("|");
}

async function loadRuns() {
  let runs;
  try {
    runs = await api("/api/runs?limit=30");
  } catch (e) {
    if (e.status === 401) return handleExpired();
    throw e;
  }
  const phasesBefore = activePhases();
  state.runs = runs;
  // detalhe aberto numa execução que mudou (ex.: verificação concluída): mostra o novo estado
  const shown = dlgRun && $("#dlg-run").open ? runs.find((r) => r.id === dlgRun.id) : null;
  if (shown && shown.status !== dlgRun.status && !dlgLive) openRun(shown.id).catch(() => {});
  notifyVerifications(runs);
  // runbook começou ou terminou num nó: o cartão ganha (ou perde) o anel
  if (activePhases() !== phasesBefore && !$("#view-main").hidden) renderMap({ animate: true });
  const target = selectedTarget();
  if (target) renderNodeRuns(target);
  const me = state.me.username;
  const canApprove = state.me.role !== "reader";
  let waitingMe = 0;
  const body = $("#runs-body");
  body.replaceChildren(
    ...runs.map((r) => {
      const buttons = [btn("Detalhes", "", () => openRun(r.id))];
      const needsMe = r.status === "pending_approval" && r.requester !== me && canApprove;
      if (needsMe) {
        waitingMe += 1;
        buttons.push(btn("Aprovar", "btn-ok", () => runVerb(r.id, "approve")));
        buttons.push(btn("Rejeitar", "btn-danger", () => runVerb(r.id, "reject")));
      }
      if (r.status === "pending_approval" && r.requester === me) {
        buttons.unshift(
          el("span", { class: "muted waiting", title: "Ações que exigem aprovação precisam de uma segunda pessoa, mesmo para admin." }, "aguardando outra pessoa aprovar"),
        );
      }
      if (["running", "verifying", "pending_approval"].includes(r.status) && (r.requester === me || state.me.role === "admin")) {
        buttons.push(btn("Cancelar", "btn-danger", () => runVerb(r.id, "cancel")));
      }
      return el(
        "tr",
        { class: needsMe ? "needs-me" : "" },
        el("td", { class: "when" }, fmtAgo(r.created_at), el("small", {}, fmtTime(r.created_at))),
        el("td", {}, el("strong", {}, actionTitle(r.action)), el("small", { class: "muted block" }, r.action)),
        el("td", { title: r.targets.join(", ") }, r.targets.map(targetText).join(", ")),
        el("td", {}, r.requester || "", r.approver ? el("small", { class: "muted" }, ` · aprov. ${r.approver}`) : null),
        el("td", {}, el("div", { class: "status-wrap" }, runStatus(r.status), verifBadge(r.verification))),
        el("td", { class: "actions" }, buttons),
      );
    }),
  );
  $("#runs-empty").hidden = runs.length > 0;
  const badge = $("#runs-badge");
  badge.hidden = waitingMe === 0;
  badge.textContent = String(waitingMe);
  badge.title = `${waitingMe} execução(ões) aguardando sua aprovação`;
}

let dlgLive = null;
let dlgRun = null; // {id, status} da execução no diálogo de detalhe

async function openRun(id) {
  const run = await api(`/api/runs/${encodeURIComponent(id)}`);
  dlgRun = { id: run.id, status: run.status };
  dlgLive?.close();
  dlgLive = null;
  $("#dlg-title").replaceChildren(`${actionTitle(run.action)} `, runStatus(run.status));
  const parts = [
    el(
      "p",
      { class: "muted" },
      `Pedido por ${run.requester} em ${fmtTime(run.created_at)}`,
      run.approver ? `, aprovado por ${run.approver}` : "",
    ),
  ];
  if (run.status === "pending_approval") {
    parts.push(
      el(
        "p",
        { class: "risk risk-medium" },
        icon("shield"),
        el(
          "span",
          {},
          run.requester === state.me.username
            ? "Aguardando aprovação de outra pessoa. Quem pede não pode aprovar o próprio pedido, mesmo sendo admin."
            : "Aguardando aprovação. Você pode aprovar ou rejeitar na lista de execuções.",
        ),
      ),
    );
  }
  if (Object.keys(run.params).length) {
    parts.push(el("p", {}, "Parâmetros: ", el("code", {}, JSON.stringify(run.params))));
  }
  if (run.command) {
    // runbook de cluster não roda comando: chama a API; o texto é o equivalente em kubectl
    const kube = run.targets.some(isWorkload);
    parts.push(commandBlock(run.command, kube ? "Equivalente em kubectl (o painel chamou a API do cluster)" : "Comando"));
  }
  if (!run.output_visible) {
    parts.push(
      el(
        "p",
        { class: "muted" },
        icon("lock"),
        " Você acompanha o comando e o resultado; a saída fica visível só para quem pode executar este runbook nestes nós.",
      ),
    );
  }
  for (const r of run.results) {
    const ok = r.status === "succeeded" || r.exit_code === 0;
    parts.push(
      el(
        "div",
        { class: "result" },
        el(
          "h3",
          {},
          el("span", { class: `dot dot-${ok ? "ok" : "down"}` }),
          r.node,
          el("span", { class: "muted" }, `${r.status}${r.exit_code !== null ? ` · exit ${r.exit_code}` : ""} · ${r.duration_ms} ms`),
        ),
        r.error ? el("p", { class: "risk risk-high" }, r.error) : null,
        r.stdout ? el("pre", {}, r.stdout) : null,
        r.stderr ? el("pre", { class: "stderr" }, r.stderr) : null,
        r.truncated ? el("p", { class: "muted" }, "Saída truncada no limite configurado.") : null,
      ),
    );
  }
  if (run.status === "running" && run.output_visible && run.targets.some(liveCapable)) {
    // ao terminar, o diálogo relê a execução e mostra o resultado gravado
    dlgLive = liveView(run.id, { onDone: () => $("#dlg-run").open && openRun(run.id) });
    parts.push(dlgLive.root);
    const later = run.targets.filter((t) => !liveCapable(t));
    if (later.length) parts.push(el("p", { class: "muted" }, `Sem saída ao vivo em ${later.map(targetText).join(", ")} (cluster): o resultado aparece no fim.`));
  } else if (!run.results.length) parts.push(el("p", { class: "muted" }, "Ainda sem resultados."));
  if (run.status === "verifying") {
    parts.push(el("p", { class: "risk risk-low" }, icon("clock"), el("span", {}, "Comandos concluídos. Conferindo na fonte de dados se o nó normalizou...")));
  }
  const v = run.verification;
  if (v) {
    const [text, kind] = verifLabel(v);
    const nodes = Object.entries(v.nodes || {}).map(([n, s]) => `${n}: ${HEALTH_LABEL[s] || s}`);
    parts.push(
      el(
        "div",
        { class: `verify-box verif-${kind}` },
        el("h3", {}, icon(kind === "ok" ? "check" : kind === "bad" ? "alert" : "clock"), `Verificação: ${text}`),
        nodes.length ? el("p", {}, `Estado final: ${nodes.join(", ")}`) : null,
        v.elapsed_s !== undefined ? el("p", { class: "muted" }, `Conferido em ${v.elapsed_s} s (prazo de ${v.timeout_s} s).`) : null,
        v.result === "unavailable" ? el("p", { class: "muted" }, "Sem fonte de dados configurada: não foi possível conferir.") : null,
      ),
    );
  }
  $("#dlg-body").replaceChildren(...parts);
  if (!$("#dlg-run").open) $("#dlg-run").showModal();
}

$("#dlg-close").addEventListener("click", () => $("#dlg-run").close());
$("#dlg-run").addEventListener("close", () => {
  dlgLive?.close();
  dlgLive = null;
});
$("#dlg-run").addEventListener("click", (ev) => {
  if (ev.target === ev.currentTarget) ev.currentTarget.close(); // clique fora fecha
});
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
        el("td", { class: "muted" }, r.seq),
        el("td", { class: "when" }, fmtAgo(r.ts), el("small", {}, fmtTime(r.ts))),
        el("td", {}, el("span", { class: "ev" }, r.event)),
        el("td", {}, r.actor || "sistema"),
        el("td", { class: "data" }, el("code", {}, JSON.stringify(r.data))),
      ),
    );
  }
  state.auditCursor = page.next;
  $("#btn-audit-more").hidden = page.next === null;
}

$("#btn-audit-more").addEventListener("click", () => loadAudit(false));
$("#btn-audit-reload").addEventListener("click", () => loadAudit(true));

// ---------- ao vivo (SSE) e polling de reserva ----------

// O servidor empurra a saúde logo depois de cada consulta à fonte de dados e avisa quando
// uma execução muda (/api/stream). Se o stream não estiver disponível (proxy que não deixa
// passar, limite de conexões), o painel volta a consultar de tempos em tempos e tenta o
// stream de novo depois de um minuto. O navegador nunca fala com o Prometheus direto.
let pollTimer = null;
let healthTimer = null;
let stream = null;
let streamRetry = null;
let slowRunsTimer = null;

// só a parte de saúde do painel: não apaga o que o operador está digitando
function afterHealth() {
  if (state.wall) return renderWall();
  renderMap({ animate: true });
  const node = selectedNode();
  if (node) renderNodeHealth(node);
  if (isWorkload(state.selected)) loadWorkloadDetail(state.selected); // pods do cache do servidor
}

async function refreshHealth() {
  await loadHealth();
  afterHealth();
}

// Histórico de CPU para o gráfico dos cartões: o servidor guarda em cache por 1 min.
let historyTimer = null;
async function loadHistory() {
  try {
    const h = await api("/api/history");
    state.history = h.supported ? h : null;
    state.historyStamp += 1;
    if (!$("#view-main").hidden) renderMap();
  } catch (e) {
    if (e.status === 401) handleExpired();
    /* sem histórico, o cartão mostra a barra de CPU */
  }
}

function startHistory() {
  if (historyTimer) clearInterval(historyTimer);
  loadHistory();
  loadDiscovered();
  historyTimer = setInterval(() => {
    if (document.hidden) return;
    loadHistory();
    loadDiscovered();
  }, 60000);
}

function startLive() {
  stopLive();
  if (typeof EventSource !== "function") return startPolling();
  const es = new EventSource("/api/stream");
  stream = es;
  es.addEventListener("health", (ev) => {
    stopPolling(); // stream de pé: não precisa consultar
    let data;
    try {
      data = JSON.parse(ev.data);
    } catch {
      return;
    }
    state.health = data;
    state.lastHealthAt = Date.now();
    state.liveState = "live";
    indexWorkloads();
    detectChanges();
    renderHealthHeader();
    afterHealth();
  });
  es.addEventListener("runs", () => loadRuns().catch(() => {}));
  es.addEventListener("expired", () => handleExpired());
  es.addEventListener("error", () => {
    if (stream !== es) return;
    if (es.readyState !== EventSource.CLOSED) {
      // o navegador reconecta sozinho; enquanto isso, deixa claro que pode estar defasado
      state.liveState = "reconnecting";
      if (state.wall) renderWallStatus();
      $("#live").className = "live stale";
      $("#live-text").textContent = "reconectando…";
      return;
    }
    stream = null;
    state.liveState = "polling";
    startPolling(); // se a sessão caiu, o polling recebe 401 e leva ao login
    streamRetry = setTimeout(startLive, 60000);
  });
  // a lista de execuções muda pelo stream; esta releitura lenta só atualiza o "há N min"
  slowRunsTimer = setInterval(() => {
    if (!document.hidden) loadRuns().catch(() => {});
  }, 30000);
}

// startLive() chama stopLive() ao reconectar: o histórico tem parada própria (stopHistory)
function stopHistory() {
  if (historyTimer) clearInterval(historyTimer);
  historyTimer = null;
}

function stopLive() {
  if (stream) stream.close();
  stream = null;
  if (streamRetry) clearTimeout(streamRetry);
  if (slowRunsTimer) clearInterval(slowRunsTimer);
  streamRetry = null;
  slowRunsTimer = null;
  stopPolling();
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
  stopLive();
  stopHistory();
  applySession(null);
  flash("Sessão expirada. Entre novamente.", "warn");
  show("view-login");
}

// ---------- parede do NOC (TV) ----------
// Tela cheia, só leitura, legível de longe. O que tem problema ocupa o dobro e vai para o
// começo; com inventário grande, só os problemas viram cartão e o resto vira resumo por
// grupo. Se a conexão parar, a parede avisa em letras grandes: uma TV nunca pode mostrar
// "tudo verde" com dado velho.
const WALL_TILE_LIMIT = 48;
const wallView = { tiles: new Map(), counts: null, tickerKey: null, allOk: null };
let wallTimer = null;
let wakeLock = null;
let idleTimer = null;

async function loadWallOnly() {
  // conta tela: só inventário e saúde (o servidor recusa o resto)
  state.inventory = await api("/api/inventory");
  state.actions = [];
  state.runs = [];
  resetMapView();
  await loadHealth();
  startLive();
  enterWall();
}

function enterWall() {
  show("view-wall");
  state.wall = true;
  $("#wall-exit").textContent = state.me?.role === "display" ? "Sair" : "Sair da parede";
  if (location.hash !== "#parede") history.replaceState(null, "", "#parede");
  renderWall();
  if (wallTimer) clearInterval(wallTimer);
  wallTimer = setInterval(() => {
    renderWallClock();
    renderWallStatus();
    renderWallTimes();
  }, 1000);
  keepAwake();
  wakeCursor();
}

function stopWall() {
  if (!state.wall) return;
  state.wall = false;
  if (wallTimer) clearInterval(wallTimer);
  wallTimer = null;
  wakeLock?.release().catch(() => {});
  wakeLock = null;
}

function exitWall() {
  if (state.me?.role === "display") return $("#btn-logout").click(); // a TV só sai deslogando
  history.replaceState(null, "", location.pathname + location.search);
  if (document.fullscreenElement) document.exitFullscreen().catch(() => {});
  show("view-main");
  renderStats();
  renderMap();
}

function fmtDuration(ms) {
  const s = Math.max(0, Math.round(ms / 1000));
  if (s < 60) return `${s} s`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m} min`;
  const h = Math.floor(m / 60);
  if (h < 48) return `${h} h ${m % 60} min`;
  return `${Math.floor(h / 24)} dias`;
}

// Desde quando o nó está com problema: o alerta mais antigo disparado (vale mesmo para quem
// abriu a parede depois da queda); sem alerta, quando este navegador viu a mudança.
function statusSince(name, h) {
  if (PROBLEM.has(h.status)) {
    const starts = (h.alerts || [])
      .filter((a) => a.state === "firing" && a.active_at)
      .map((a) => Date.parse(a.active_at))
      .filter(Number.isFinite);
    if (starts.length) return Math.min(...starts);
  }
  return state.since[name] || null;
}

function wallMeta(name, h) {
  // workload não tem CPU/memória/disco: as réplicas fazem o papel das barras
  const replicas = isWorkload(name) ? `${h.available ?? "?"}/${h.desired ?? "?"} réplicas` : "";
  if (PROBLEM.has(h.status)) {
    const since = statusSince(name, h);
    const reason = (h.reasons || [])[0] || replicas; // o motivo do workload já cita as réplicas
    return [since ? `há ${fmtDuration(Date.now() - since)}` : "", reason].filter(Boolean).join(" · ");
  }
  if (h.status === "unknown") return "sem dados da fonte";
  if (h.status === "maintenance") return `até ${fmtClock(h.maintenance.until)} · ${h.maintenance.reason}`;
  return replicas; // ok: as barras de CPU, memória e disco já dizem tudo
}

// CPU, memória e disco do nó: [rótulo, valor] só do que tem dado.
function metricsOf(h) {
  return [
    ["CPU", h.cpu_pct],
    ["MEM", h.memory_pct],
    ["DSK", h.disk_pct],
  ].filter(([, v]) => v !== null && v !== undefined);
}

// Mesmos limites das barras dos cartões: 75% atenção, 90% crítico.
const metricLevel = (v) => (v >= 90 ? "bad" : v >= 75 ? "warn" : "ok");

function wallBar(label, value) {
  const pct = Math.max(0, Math.min(100, value));
  const fill = el("span", { class: "wb-fill" });
  fill.style.width = `${pct}%`; // CSSOM: permitido pela CSP (não é atributo style inline)
  return el(
    "span",
    { class: `wb wb-${metricLevel(pct)}` },
    el("span", { class: "wb-label" }, label),
    el("span", { class: "wb-track" }, fill),
    el("span", { class: "wb-value" }, `${Math.round(pct)}%`),
  );
}

function wallTile(n) {
  let t = wallView.tiles.get(n.name);
  if (!t) {
    const st = el("span", { class: "wt-state" });
    const meta = el("span", { class: "wt-meta" });
    const bars = el("span", { class: "wt-bars" });
    const ack = el("span", { class: "wt-ack" });
    const name = el("span", { class: "wt-name", title: n.name }, isWorkload(n.name) ? icon("kube") : null, itemLabel(n.name));
    t = el("div", { class: "wtile" }, name, st, ack, bars, meta);
    t._ack = ack;
    t._st = st;
    t._meta = meta;
    t._bars = bars;
    t._name = n.name;
    t.addEventListener("animationend", (ev) => {
      if (ev.animationName === "flashc") t.classList.remove("changed");
    });
    wallView.tiles.set(n.name, t);
  }
  const h = nodeHealth(n.name);
  const changed = t.classList.contains("changed");
  t.className = `wtile st-${h.status}${PROBLEM.has(h.status) ? " big" : ""}${isWorkload(n.name) ? " wt-k8s" : ""}${changed ? " changed" : ""}`;
  t._st.replaceChildren(el("span", { class: "dot" }), HEALTH_LABEL[h.status]);
  const metrics = metricsOf(h);
  t._bars.hidden = metrics.length === 0; // fora do ar: sem métrica, fica o motivo
  t._bars.replaceChildren(...metrics.map(([label, v]) => wallBar(label, v)));
  t._meta.textContent = wallMeta(n.name, h);
  t._ack.hidden = !h.ack;
  t._ack.replaceChildren(...(h.ack ? [icon("eye"), `${h.ack.by} está vendo`] : []));
  return t;
}

function renderWall() {
  if (!state.wall) return;
  const nodes = state.inventory.nodes;
  const workloads = [...state.workloads.values()];
  const counts = { down: 0, critical: 0, warning: 0, ok: 0, unknown: 0, maintenance: 0 };
  for (const n of nodes) counts[nodeHealth(n.name).status] += 1;
  for (const w of workloads) if (w.status in counts) counts[w.status] += 1;
  if (!wallView.counts) {
    wallView.counts = new Map();
    for (const key of ["down", "critical", "warning", "ok", "unknown", "maintenance"]) {
      const value = el("b", {});
      const box = el("div", { class: `wc st-${key}` }, value, el("span", {}, HEALTH_LABEL[key]));
      wallView.counts.set(key, { box, value });
    }
    $("#wall-counts").replaceChildren(...[...wallView.counts.values()].map((c) => c.box));
  }
  for (const [key, c] of wallView.counts) {
    c.value.textContent = String(counts[key]);
    c.box.classList.toggle("zero", counts[key] === 0);
    c.box.classList.toggle("alarm", (key === "down" || key === "critical") && counts[key] > 0);
  }

  // Workloads: só os com problema viram cartão (um cluster tem dezenas de Deployments);
  // os saudáveis entram no resumo por cluster, abaixo.
  const big = nodes.length > WALL_TILE_LIMIT;
  const list = [
    ...nodes.filter((n) => !big || PROBLEM.has(nodeHealth(n.name).status)).map((n) => n.name),
    ...workloads.filter((w) => PROBLEM.has(w.status)).map((w) => w.id),
  ].sort((a, b) => SEVERITY[nodeHealth(a).status] - SEVERITY[nodeHealth(b).status] || itemLabel(a).localeCompare(itemLabel(b)));
  let tiles = list.map((name) => wallTile({ name }));
  if (big && !tiles.length) {
    wallView.allOk ||= el("div", { class: "wall-allok" }, el("span", { class: "dot st-ok" }), "Tudo em ordem");
    tiles = [wallView.allOk];
  }
  placeChildren($("#wall-tiles"), tiles, true);
  for (const name of state.changed) {
    const t = wallView.tiles.get(name);
    if (t?.isConnected) flashCard(t);
  }
  state.changed = new Set();

  const groups = big
    ? Object.keys(state.inventory.groups).map((g) => {
        const members = nodes.filter((n) => n.group === g);
        if (!members.length) return null;
        const bad = members.filter((n) => PROBLEM.has(nodeHealth(n.name).status)).length;
        return el(
          "span",
          { class: `wall-group${bad ? " has-problem" : ""}` },
          el("strong", {}, g),
          bad ? `${bad} com problema · ${members.length - bad} ok` : `${members.length} ok`,
        );
      })
    : [];
  const summary = $("#wall-summary");
  const entries = [...groups, ...wallClusterSummary()].filter(Boolean);
  summary.hidden = entries.length === 0;
  summary.replaceChildren(...entries);
  renderWallTicker();
  renderWallStatus();
  renderWallClock();
}

// Uma linha por cluster: quantos workloads estão bem. Sem dados do kube-state-metrics, a
// linha avisa: a TV não pode deixar um cluster "sumir" e parecer tudo verde.
function wallClusterSummary() {
  return (state.health?.clusters || []).map((c) => {
    const all = c.workloads.map((w) => workloadOf(w.id)).filter(Boolean);
    const bad = all.filter((w) => PROBLEM.has(w.status)).length;
    let text;
    if (c.error) text = "sem dados do kube-state-metrics";
    else if (!all.length) text = "nenhum workload nos namespaces liberados";
    else text = bad ? `${bad} com problema · ${all.length - bad} ok` : `${all.length} workloads ok`;
    if (!c.error && c.stale) text += " · dados desatualizados";
    return el(
      "span",
      { class: `wall-group wall-k8s${bad || c.error ? " has-problem" : ""}` },
      icon("kube"),
      el("strong", {}, c.name),
      text,
    );
  });
}

function renderWallTimes() {
  for (const t of wallView.tiles.values()) {
    if (t.isConnected) t._meta.textContent = wallMeta(t._name, nodeHealth(t._name));
  }
}

function renderWallTicker() {
  const key = state.events.map((e) => e.at).join(",");
  if (key === wallView.tickerKey) return;
  wallView.tickerKey = key;
  const items = state.events.slice(0, 5).map((e) =>
    el(
      "li",
      {},
      el("time", {}, new Date(e.at).toLocaleTimeString("pt-BR", { hour: "2-digit", minute: "2-digit" })),
      el("span", { class: `dot st-${e.status}` }),
      el("span", {}, e.text),
    ),
  );
  $("#wall-ticker").replaceChildren(...(items.length ? items : [el("li", { class: "muted-wall" }, "Nenhuma mudança desde que a parede abriu.")]));
}

function renderWallClock() {
  $("#wall-clock").textContent = new Date().toLocaleTimeString("pt-BR");
}

function renderWallStatus() {
  if (!state.wall) return;
  const h = state.health;
  const limitMs = Math.max(30, (h?.interval_s || 10) * 3) * 1000;
  const age = state.lastHealthAt ? Date.now() - state.lastHealthAt : 0;
  let msg = "";
  if (state.lastHealthAt && age > limitMs) {
    msg = `Sem atualização há ${fmtDuration(age)}: a conexão com o painel caiu. Os dados abaixo podem estar desatualizados.`;
  } else if (h && !h.datasource) {
    msg = "Nenhuma fonte de dados configurada no painel.";
  } else if (h && (h.stale || h.error)) {
    const since = h.age_s === null || h.age_s === undefined ? "" : ` há ${fmtDuration(h.age_s * 1000)}`;
    msg = `A fonte de dados (${h.datasource}) não responde${since}: mostrando o último estado conhecido.`;
  }
  const banner = $("#wall-stale");
  banner.hidden = !msg;
  banner.textContent = msg;
  $("#view-wall").classList.toggle("is-stale", Boolean(msg));
  const reconnecting = state.liveState === "reconnecting";
  $("#wall-live").className = `wall-live${msg ? " bad" : reconnecting ? " warn" : ""}`;
  $("#wall-live-text").textContent = msg
    ? "desatualizado"
    : reconnecting
      ? "reconectando…"
      : state.liveState === "polling"
        ? "ao vivo (consulta periódica)"
        : state.lastHealthAt
          ? `ao vivo · ${h?.datasource || ""}`
          : "conectando…";
}

// A TV não pode apagar a tela sozinha (quando o navegador permite).
async function keepAwake() {
  if (!state.wall || document.hidden || !("wakeLock" in navigator)) return;
  try {
    wakeLock = await navigator.wakeLock.request("screen");
  } catch {
    /* recusado: vale a configuração de energia da própria TV */
  }
}
document.addEventListener("visibilitychange", () => {
  if (!document.hidden) keepAwake();
});

// Cursor e botões somem depois de 3 s sem mexer o mouse.
function wakeCursor() {
  const wall = $("#view-wall");
  wall.classList.remove("idle");
  clearTimeout(idleTimer);
  idleTimer = setTimeout(() => wall.classList.add("idle"), 3000);
}
$("#view-wall").addEventListener("mousemove", wakeCursor);
$("#view-wall").addEventListener("keydown", wakeCursor);

$("#wall-fullscreen").addEventListener("click", () => {
  if (document.fullscreenElement) document.exitFullscreen().catch(() => {});
  else document.documentElement.requestFullscreen?.().catch(() => {});
});
document.addEventListener("fullscreenchange", () => {
  $("#wall-fullscreen").textContent = document.fullscreenElement ? "Sair da tela cheia" : "Tela cheia";
});
$("#wall-exit").addEventListener("click", exitWall);
$("#btn-wall").addEventListener("click", enterWall);

// ---------- usuários (admin) ----------

const ROLE_LABEL = { display: "tela", reader: "leitor", operator: "operador", admin: "admin" };
// leitor e tela não usam MFA nem executam nada (mesma regra do servidor: Role.requires_mfa)
const NO_MFA_ROLES = new Set(["display", "reader"]);

function mfaStatus(u) {
  if (NO_MFA_ROLES.has(u.role)) return ["não exige", "neutral"];
  if (u.sso && state.sso?.mfa === "idp") return ["pelo provedor (SSO)", "ok"];
  if (u.totp_enabled) return ["ativo", "ok"];
  if (u.invite_until) return [`convite até ${fmtTime(u.invite_until)}`, "warn"];
  if (u.self_enroll) return ["cadastra no 1º login", "warn"];
  return ["sem convite válido", "bad"];
}

function listText(values) {
  if (!values.length) return el("span", { class: "muted" }, "nenhum");
  if (values.includes("*")) return el("span", { class: "chip" }, "todos");
  return el("span", { class: "chips" }, values.map((v) => el("span", { class: "chip" }, v)));
}

async function loadUsers() {
  const users = await api("/api/admin/users");
  state.users = users;
  const me = state.me.username;
  $("#users-body").replaceChildren(
    ...users.map((u) => {
      const [mfa, kind] = mfaStatus(u);
      const self = u.username === me;
      // conta do SSO: papel e permissões vêm do sso.yaml; aqui só desativar e derrubar sessões
      const buttons = u.sso ? [] : [btn("Editar", "", () => openUserDialog(u))];
      if (!self) {
        if (!u.sso) buttons.push(btn("Resetar acesso", "", () => resetAccess(u)));
        else if (u.totp_enabled) buttons.push(btn("Resetar MFA", "", () => resetSsoMfa(u)));
        buttons.push(btn("Revogar sessões", "", () => revokeSessions(u)));
        buttons.push(
          u.disabled
            ? btn("Reativar", "btn-ok", () => patchUser(u, { disabled: false }, "Conta reativada."))
            : btn("Desativar", "btn-danger", () => {
                if (confirm(`Desativar ${u.username}? As sessões abertas caem na hora.`)) {
                  patchUser(u, { disabled: true }, "Conta desativada.");
                }
              }),
        );
      }
      return el(
        "tr",
        { class: u.disabled ? "row-disabled" : "" },
        el(
          "td",
          {},
          el("span", { class: "user-cell" }, el("span", { class: "avatar sm" }, u.username.slice(0, 2)),
            el("span", {}, el("strong", {}, u.username), self ? el("small", { class: "muted" }, " (você)") : null,
              u.sso ? el("span", { class: "chip chip-sso", title: "Entra pelo SSO; papel e permissões vêm do sso.yaml" }, "SSO") : null,
              u.disabled ? el("small", { class: "muted block" }, "desativada") : null)),
        ),
        el("td", {}, el("span", { class: `role-badge role-${u.role}` }, ROLE_LABEL[u.role] || u.role)),
        el("td", {}, el("span", { class: `verif verif-${kind}` }, mfa)),
        el("td", {}, listText(u.groups)),
        el("td", {}, NO_MFA_ROLES.has(u.role) ? el("span", { class: "muted" }, "-") : listText(u.actions)),
        el("td", { class: "actions" }, buttons),
      );
    }),
  );
  await loadHostKeys();
}

function checkGrid(box, name, options, selected) {
  const all = selected.includes("*");
  const items = [["*", "todos (inclui futuros)"], ...options.map((o) => [o, o])];
  box.replaceChildren(
    ...items.map(([value, label]) =>
      el(
        "label",
        { class: "check" },
        el("input", { type: "checkbox", name, value, checked: value === "*" ? all : !all && selected.includes(value) }),
        label,
      ),
    ),
  );
  // "todos" desmarca o resto e vice-versa (atribuição: não acumula a cada abertura)
  box.onchange = (ev) => {
    if (ev.target.value === "*" && ev.target.checked) {
      for (const c of box.querySelectorAll("input")) if (c.value !== "*") c.checked = false;
    } else if (ev.target.checked) {
      box.querySelector('input[value="*"]').checked = false;
    }
  };
}

function checked(box) {
  return [...box.querySelectorAll("input:checked")].map((c) => c.value);
}

function openUserDialog(user = null) {
  state.editingUser = user;
  $("#user-title").textContent = user ? `Editar ${user.username}` : "Novo usuário";
  $("#user-name-wrap").hidden = Boolean(user);
  $("#user-name").required = !user;
  $("#user-name").value = "";
  $("#user-role").value = user?.role || "operator";
  const groups = Object.keys(state.inventory.groups);
  const actions = [...new Set([...state.actions.map((a) => a.id), ...(user?.actions || [])])].filter((a) => a !== "*").sort();
  checkGrid($("#user-groups"), "groups", groups, user?.groups || []);
  checkGrid($("#user-actions"), "actions", actions, user?.actions || []);
  $("#user-disabled-wrap").hidden = !user || user.username === state.me.username;
  $("#user-disabled").checked = Boolean(user?.disabled);
  $("#user-submit").textContent = user ? "Salvar" : "Criar e gerar convite";
  syncRoleFields();
  $("#dlg-user").showModal();
}

function syncRoleFields() {
  // leitor não executa nada: esconde a lista de runbooks
  $("#user-actions-wrap").hidden = NO_MFA_ROLES.has($("#user-role").value);
}
$("#user-role").addEventListener("change", syncRoleFields);

$("#form-user").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const user = state.editingUser;
  const role = $("#user-role").value;
  const body = {
    role,
    groups: checked($("#user-groups")),
    actions: NO_MFA_ROLES.has(role) ? [] : checked($("#user-actions")),
  };
  try {
    if (user) {
      if (!$("#user-disabled-wrap").hidden) body.disabled = $("#user-disabled").checked;
      await api(`/api/admin/users/${user.id}`, { method: "PATCH", body });
      $("#dlg-user").close();
      toast(`${user.username} atualizado.`, "ok");
    } else {
      const created = await api("/api/admin/users", {
        method: "POST",
        body: { username: $("#user-name").value.trim().toLowerCase(), ...body },
      });
      $("#dlg-user").close();
      showInvite(created);
    }
    await loadUsers();
  } catch (e) {
    flash(e.message);
  }
});
for (const id of ["#user-close", "#user-cancel"]) $(id).addEventListener("click", () => $("#dlg-user").close());

function showInvite(user) {
  $("#invite-for").textContent = `Envie este link para ${user.username} (${ROLE_LABEL[user.role]}). ` +
    (user.role === "display"
      ? "Abra o link no navegador da TV e defina a senha da conta tela (sem MFA)."
      : "Ao abrir, a pessoa define a própria senha" + (user.role === "reader" ? "." : " e cadastra o MFA."));
  $("#invite-link").value = user.invite.url;
  $("#invite-expires").textContent = `Vale até ${fmtTime(user.invite.expires_at)}, uma vez só.`;
  $("#dlg-invite").showModal();
  $("#invite-link").select();
}

$("#invite-copy").addEventListener("click", async () => {
  try {
    await navigator.clipboard.writeText($("#invite-link").value);
    toast("Link copiado.", "ok", 2500);
  } catch {
    $("#invite-link").select();
    toast("Não deu para copiar automaticamente: use Ctrl+C.", "warn");
  }
});
$("#invite-close").addEventListener("click", () => {
  $("#invite-link").value = "";
  $("#dlg-invite").close();
});

async function resetAccess(u) {
  const msg = `Resetar o acesso de ${u.username}?\n\nO MFA atual deixa de valer, as sessões abertas caem e ` +
    "a pessoa só volta a entrar pelo novo link de convite.";
  if (!confirm(msg)) return;
  try {
    showInvite(await api(`/api/admin/users/${u.id}/invite`, { method: "POST" }));
    await loadUsers();
  } catch (e) {
    flash(e.message);
  }
}

async function resetSsoMfa(u) {
  const msg = `Resetar o MFA de ${u.username}?\n\nO TOTP atual deixa de valer e as sessões abertas caem. ` +
    "No próximo login pelo SSO, a pessoa cadastra um TOTP novo.";
  if (!confirm(msg)) return;
  try {
    await api(`/api/admin/users/${u.id}/invite`, { method: "POST" });
    toast(`MFA de ${u.username} resetado.`, "ok");
    await loadUsers();
  } catch (e) {
    flash(e.message);
  }
}

async function revokeSessions(u) {
  try {
    const r = await api(`/api/admin/users/${u.id}/revoke-sessions`, { method: "POST" });
    toast(`${r.revoked} sessão(ões) de ${u.username} encerrada(s).`, "ok");
  } catch (e) {
    flash(e.message);
  }
}

async function patchUser(u, body, okMsg) {
  try {
    await api(`/api/admin/users/${u.id}`, { method: "PATCH", body });
    toast(okMsg, "ok");
    await loadUsers();
  } catch (e) {
    flash(e.message);
  }
}

$("#btn-user-new").addEventListener("click", () => openUserDialog());

async function loadHostKeys() {
  const keys = await api("/api/admin/host-keys");
  $("#hostkeys-empty").hidden = keys.length > 0;
  $("#hostkeys-body").replaceChildren(
    ...keys.map((k) =>
      el(
        "tr",
        {},
        el("td", {}, el("strong", {}, k.node)),
        el("td", {}, el("code", { class: "wrap" }, k.fingerprint)),
        el("td", { class: "when" }, fmtAgo(k.first_seen), el("small", {}, fmtTime(k.first_seen))),
        el(
          "td",
          { class: "actions" },
          btn("Esquecer", "btn-danger", async () => {
            if (!confirm(`Esquecer a chave de ${k.node}? A próxima conexão registra a chave que o nó apresentar (TOFU).`)) return;
            try {
              await api(`/api/admin/host-keys/${encodeURIComponent(k.node)}`, { method: "DELETE" });
              toast(`Chave de ${k.node} esquecida.`, "ok");
              await loadHostKeys();
            } catch (e) {
              flash(e.message);
            }
          }),
        ),
      ),
    ),
  );
}

$("#btn-hostkeys-reload").addEventListener("click", () => loadHostKeys().catch((e) => flash(e.message)));

boot().catch((e) => flash(e.message));
