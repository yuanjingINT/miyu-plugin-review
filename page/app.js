// 「插件安全」后台页：社区包的审查结论、信号明细，以及「审查勾选 / 审查全部」。
// 页面跑在隔离的框里，通过网页交进来的 MessagePort 照 JSON-RPC 说话：
// context、settings.get、call（转到本包扩展的 method.call）。

const T = {
  zh: {
    title: "插件安全",
    subtitle: "Miyu 社区软件包审查记录",
    refresh: "刷新",
    all: "全选",
    picked: "审查勾选",
    reviewAll: "审查全部",
    none: "还没有审查记录。",
    loading: "正在读审查记录…",
    failed: "读不到审查记录：扩展可能没在运行。",
    checking: "已选 {n} 个",
    started: "已开始审查 {n} 个，结论会陆续更新。",
    startFailed: "审查没能启动。",
    updated: "上次审查 {at}",
    never: "还没审过",
    findings: "{n} 条信号",
    noFindings: "没有发现可疑的地方",
    levels: { low: "安全", medium: "谨慎", high: "风险", pending: "待审", reviewing: "审查中" },
    counts: "社区包 {total} · 安全 {safe} · 谨慎或风险 {warn} · 待审 {pending}",
    reviewing: " · 审查中 {n}",
  },
  en: {
    title: "Plugin safety",
    subtitle: "Review records for Miyu community packages",
    refresh: "Refresh",
    all: "Select all",
    picked: "Review checked",
    reviewAll: "Review all",
    none: "No review records yet.",
    loading: "Loading review records…",
    failed: "Cannot load the records; the extension may be stopped.",
    checking: "{n} checked",
    started: "Started reviewing {n}; results will show up as they come.",
    startFailed: "Could not start the review.",
    updated: "Last review {at}",
    never: "never",
    findings: "{n} findings",
    noFindings: "nothing suspicious",
    levels: { low: "safe", medium: "caution", high: "risky", pending: "to review", reviewing: "reviewing" },
    counts: "{total} community · {safe} safe · {warn} flagged · {pending} to review",
    reviewing: " · {n} reviewing",
    models: "审查模型",
  },
};

const RANK = { high: 0, medium: 1, reviewing: 2, pending: 3, low: 4 };

const app = document.getElementById("app");
const state = { channel: null, t: T.zh, data: null, selected: new Set(), starting: false, status: "", poll: 0 };

function h(tag, props, ...children) {
  const el = document.createElement(tag);
  for (const [key, value] of Object.entries(props || {})) {
    if (value == null || value === false) continue;
    if (key === "class") el.className = value;
    else if (key === "text") el.textContent = value;
    else if (key.startsWith("on")) el.addEventListener(key.slice(2), value);
    else el.setAttribute(key, value === true ? "" : String(value));
  }
  el.append(...children.flat().filter((child) => child != null && child !== false));
  return el;
}

function say(key, fields = {}) {
  const template = state.t[key] ?? key;
  return String(template).replace(/\{([a-z_]+)\}/g, (match, name) => (name in fields ? String(fields[name]) : match));
}

class Channel {
  constructor(port) {
    this.port = port;
    this.n = 0;
    this.waiting = new Map();
    this.handlers = {};
    port.onmessage = (event) => this.receive(event.data);
  }

  receive(message) {
    if (message.method && !message.id) {
      const handler = this.handlers[message.method];
      if (handler) handler(message.params ?? {});
      return;
    }
    const waiter = this.waiting.get(message.id);
    if (!waiter) return;
    this.waiting.delete(message.id);
    if (!message.error) return waiter.resolve(message.result);
    const { message: said, code, data } = message.error;
    waiter.reject(Object.assign(new Error(said ?? String(code)), { code, data: data ?? null }));
  }

  call(method, params) {
    return new Promise((resolve, reject) => {
      const id = ++this.n;
      this.waiting.set(id, { resolve, reject });
      this.port.postMessage(params === undefined ? { jsonrpc: "2.0", id, method } : { jsonrpc: "2.0", id, method, params });
    });
  }

  on(method, handler) {
    this.handlers[method] = handler;
  }
}

function look(theme, colors) {
  const root = document.documentElement;
  root.dataset.theme = theme === "dark" ? "dark" : "light";
  const names = {
    accent: "--accent", surface: "--surface", surface_2: "--surface-2", text: "--text",
    text_soft: "--text-soft", line: "--line", danger: "--danger",
  };
  for (const [name, variable] of Object.entries(names)) {
    const color = colors && colors[name];
    if (typeof color === "string" && color) root.style.setProperty(variable, color);
    else root.style.removeProperty(variable);
  }
}

function stateOf(id, data) {
  if ((data.reviewing || []).includes(id)) return "reviewing";
  const verdict = (data.verdicts || {})[id];
  return verdict ? verdict.level : "pending";
}

function rowsOf(data) {
  return (data.community || [])
    .map((id) => {
      const verdict = (data.verdicts || {})[id] || null;
      const level = stateOf(id, data);
      return { id, level, verdict };
    })
    .sort((a, b) => (RANK[a.level] - RANK[b.level]) || a.id.localeCompare(b.id));
}

function paint() {
  const data = state.data;
  if (!data) {
    app.className = "boot";
    app.textContent = say(state.status || "loading");
    return;
  }
  const rows = rowsOf(data);
  const counts = data.counts || {};
  const picked = [...state.selected].filter((id) => (data.community || []).includes(id));
  const stats = say("counts", {
    total: counts.total ?? rows.length,
    safe: counts.safe ?? 0,
    warn: (counts.warn ?? 0),
    pending: counts.pending ?? 0,
  }) + ((counts.reviewing ?? 0) ? say("reviewing", { n: counts.reviewing }) : "");

  const bar = h("div", { class: "bar" },
    h("label", { class: "pickall" },
      h("input", {
        type: "checkbox",
        checked: picked.length > 0 && picked.length === (data.community || []).length,
        onchange: (event) => {
          state.selected.clear();
          if (event.target.checked) for (const id of data.community || []) state.selected.add(id);
          paint();
        },
      }),
      h("span", { text: say("all") })),
    h("span", { class: "muted", text: say("checking", { n: picked.length }) }),
    h("button", {
      class: "btn", type: "button", text: say("picked"), disabled: state.starting || picked.length === 0,
      onclick: () => review(picked),
    }),
    h("button", {
      class: "btn primary", type: "button", text: say("reviewAll"), disabled: state.starting || !(data.community || []).length,
      onclick: () => review(data.community || []),
    }),
    h("button", { class: "btn ghost", type: "button", text: say("refresh"), onclick: () => load() }),
    state.status ? h("span", { class: "status", text: state.status }) : null);

  const list = h("div", { class: "list" }, rows.map((row) => {
    const verdict = row.verdict;
    const chip = h("span", { class: `chip is-${row.level}`, text: state.t.levels[row.level] || row.level });
    const details = verdict && (verdict.findings || []).length
      ? h("details", { class: "findings" },
        h("summary", { text: say("findings", { n: verdict.findings.length }) }),
        h("ul", {}, (verdict.findings || []).map((line) => h("li", { text: line }))))
      : null;
    return h("div", { class: "row" },
      h("input", {
        type: "checkbox", class: "pick", checked: state.selected.has(row.id),
        onchange: (event) => {
          if (event.target.checked) state.selected.add(row.id);
          else state.selected.delete(row.id);
          paint();
        },
      }),
      h("div", { class: "main" },
        h("div", { class: "top" },
          h("strong", { text: row.id }),
          verdict ? h("span", { class: "muted", text: `v${verdict.version}` }) : null,
          chip,
          verdict && verdict.model ? h("span", { class: "muted model", text: verdict.model }) : null),
        h("div", { class: "summary", text: (verdict && verdict.summary) || "" }),
        details));
  }));

  const models = {};
  for (const verdict of Object.values(data.verdicts || {})) {
    if (verdict && verdict.model) models[verdict.model] = (models[verdict.model] || 0) + 1;
  }
  const byModel = Object.entries(models)
    .sort((a, b) => b[1] - a[1])
    .map(([name, count]) => `${name} ×${count}`)
    .join(" · ");

  const updated = data.updated
    ? say("updated", { at: new Date(data.updated * 1000).toLocaleString() })
    : say("never");

  app.className = "wrap";
  app.replaceChildren(
    h("header", {},
      h("h1", { text: say("title") }),
      h("span", { class: "sub", text: say("subtitle") }),
      h("span", { class: "muted updated", text: updated })),
    h("p", { class: "stats", text: stats }),
    byModel ? h("p", { class: "stats models", text: `${say("models")}：${byModel}` }) : null,
    bar,
    rows.length ? list : h("p", { class: "boot", text: say("none") }));
}

async function review(ids) {
  if (state.starting || !ids.length) return;
  state.starting = true;
  state.status = "";
  paint();
  try {
    const result = await state.channel.call("call", { method: "review", params: { packages: ids } });
    state.status = say("started", { n: (result && result.started) || ids.length });
    state.selected.clear();
    setTimeout(() => load().catch(() => {}), 2000);
  } catch (error) {
    state.status = say("startFailed");
  } finally {
    state.starting = false;
    paint();
  }
}

async function load() {
  try {
    const data = await state.channel.call("call", { method: "badges" });
    state.data = data || {};
    state.status = "";
  } catch (error) {
    if (!state.data) state.status = "failed";
  }
  paint();
}

function listen(channel) {
  channel.on("theme.changed", (params) => look(params.theme, params.colors));
  channel.on("settings.changed", () => {});
  channel.on("resync", () => load().catch(() => {}));
  document.addEventListener("visibilitychange", () => {
    if (document.visibilityState === "visible") load().catch(() => {});
  });
}

function start() {
  state.channel.call("context").then((context) => {
    const language = String((context && context.language) || "zh").toLowerCase();
    state.t = language.startsWith("en") ? T.en : T.zh;
    document.documentElement.lang = language;
    look(context && context.theme, context && context.colors);
    return load();
  }).catch(() => {
    state.status = "failed";
    paint();
  });
  state.poll = setInterval(() => load().catch(() => {}), 15000);
}

window.addEventListener("message", (event) => {
  if (state.channel || event.source !== window.parent || !event.data || event.data.miyu !== "port" || !event.ports || !event.ports[0]) return;
  state.channel = new Channel(event.ports[0]);
  listen(state.channel);
  start();
});
