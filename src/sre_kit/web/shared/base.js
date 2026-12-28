/* sre-kit shared dashboard helpers. No dependencies, no build step.
   All external text goes through textContent (el()), never innerHTML. */
"use strict";

const SRE = (() => {
  const csrf = document.querySelector('meta[name="csrf-token"]')?.content || "";
  const mode = document.querySelector('meta[name="sre-mode"]')?.content || "live";
  /** Where this app is mounted: "" alone, "/detection" inside the console. */
  const root = document.querySelector('meta[name="sre-root"]')?.content || "";
  /** "console" when served by the Incident Console, "standalone" when the tool runs alone. */
  const shellKind = document.querySelector('meta[name="sre-shell"]')?.content || "standalone";
  const inConsole = shellKind === "console";
  const tool = document.body?.dataset.tool || "";

  /** Build an element. attrs: class, text, title, href, on<event>, aria-*, data-*, plain attributes. */
  function el(tag, attrs = {}, ...children) {
    const node = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs || {})) {
      if (v === null || v === undefined || v === false) continue;
      if (k === "class") node.className = v;
      else if (k === "text") node.textContent = String(v);
      else if (k.startsWith("on") && typeof v === "function") node.addEventListener(k.slice(2), v);
      else if (k === "href") node.setAttribute("href", safeHref(v));
      else node.setAttribute(k, v === true ? "" : String(v));
    }
    for (const c of children.flat()) {
      if (c === null || c === undefined || c === false) continue;
      node.append(c instanceof Node ? c : document.createTextNode(String(c)));
    }
    return node;
  }

  /** Only http(s) and same-page links; anything else becomes inert. */
  function safeHref(v) {
    const s = String(v);
    if (s.startsWith("?") || s.startsWith("#") || (s.startsWith("/") && !s.startsWith("//"))) return s;
    try {
      const u = new URL(s);
      if (u.protocol === "http:" || u.protocol === "https:") return u.href;
    } catch (_) { /* fall through */ }
    return "#";
  }

  function clear(node) { while (node.firstChild) node.removeChild(node.firstChild); return node; }

  class ApiError extends Error {
    constructor(status, message) { super(message); this.status = status; }
  }

  /** Call this tool's API (path relative to where it is mounted), or the console's with top: true. */
  async function api(path, { method = "GET", body, top = false } = {}) {
    path = (top ? "" : root) + path;
    const opts = { method, headers: { "Accept": "application/json" }, credentials: "same-origin" };
    if (method !== "GET") {
      opts.headers["X-CSRF-Token"] = csrf;
      opts.headers["Content-Type"] = "application/json";
      opts.body = JSON.stringify(body || {});
    }
    let resp;
    try {
      resp = await fetch(path, opts);
    } catch (e) {
      throw new ApiError(0, "Can't reach this tool's server (is it still running?)");
    }
    if (resp.status === 401) { location.href = "/login?next=" + encodeURIComponent(location.pathname + location.search); }
    const type = resp.headers.get("content-type") || "";
    const data = type.includes("json") ? await resp.json() : { detail: await resp.text() };
    if (!resp.ok) {
      let detail = data.detail;
      if (Array.isArray(detail)) detail = detail.map((d) => d.msg || JSON.stringify(d)).join("; ");
      throw new ApiError(resp.status, detail || `HTTP ${resp.status}`);
    }
    return data;
  }

  // --- states ---------------------------------------------------------------
  const ICONS = {
    firing: "‼", warning: "▲", healthy: "✓", unknown: "?", not_configured: "○",
    ready: "●", needs_attention: "▲", done: "✓", not_connected: "○", not_built: "–",
  };
  function stateBadge(state, text) {
    return el("span", { class: `badge s-${state}` }, el("span", { "aria-hidden": "true", text: ICONS[state] || "•" }), text);
  }
  function stateLabel(state, text) {
    return el("span", { class: "state" }, el("span", { class: "icon", "aria-hidden": "true", text: ICONS[state] || "•" }), text);
  }

  // --- time -----------------------------------------------------------------
  function ago(seconds) {
    if (seconds === null || seconds === undefined || Number.isNaN(seconds)) return "no data";
    const s = Math.max(0, Math.round(seconds));
    if (s < 90) return `${s} s ago`;
    if (s < 5400) return `${Math.round(s / 60)} min ago`;
    if (s < 172800) return `${Math.round(s / 3600)} h ago`;
    return `${Math.round(s / 86400)} days ago`;
  }
  function since(iso) { return iso ? ago((Date.now() - Date.parse(iso)) / 1000) : "never"; }
  function clock(iso) {
    if (!iso) return "—";
    const d = new Date(iso);
    return d.toISOString().replace("T", " ").slice(0, 16) + "Z";
  }

  // --- sparkline ------------------------------------------------------------
  function sparkline(values, { limit = null, label = "trend" } = {}) {
    const ns = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(ns, "svg");
    svg.setAttribute("class", "spark");
    svg.setAttribute("viewBox", "0 0 120 28");
    svg.setAttribute("role", "img");
    const nums = values.filter((v) => typeof v === "number" && Number.isFinite(v));
    const title = document.createElementNS(ns, "title");
    title.textContent = nums.length ? `${label}: ${nums.length} points` : `${label}: no data`;
    svg.append(title);
    if (nums.length < 2) return svg;
    let lo = Math.min(...nums), hi = Math.max(...nums);
    if (typeof limit === "number" && Number.isFinite(limit)) { lo = Math.min(lo, limit); hi = Math.max(hi, limit); }
    if (hi === lo) { hi += 1; lo -= 1; }
    const y = (v) => 26 - ((v - lo) / (hi - lo)) * 24;
    const step = 120 / Math.max(1, values.length - 1);
    const pts = [];
    values.forEach((v, i) => { if (typeof v === "number" && Number.isFinite(v)) pts.push(`${(i * step).toFixed(1)},${y(v).toFixed(1)}`); });
    const line = document.createElementNS(ns, "polyline");
    line.setAttribute("points", pts.join(" "));
    svg.append(line);
    if (typeof limit === "number" && Number.isFinite(limit)) {
      const l = document.createElementNS(ns, "line");
      l.setAttribute("class", "limit");
      l.setAttribute("x1", "0"); l.setAttribute("x2", "120");
      l.setAttribute("y1", y(limit).toFixed(1)); l.setAttribute("y2", y(limit).toFixed(1));
      svg.append(l);
    }
    return svg;
  }

  // --- URL state: every item has its own address ----------------------------
  function param(name) { return new URLSearchParams(location.search).get(name); }
  function setParams(updates, { push = true } = {}) {
    const p = new URLSearchParams(location.search);
    for (const [k, v] of Object.entries(updates)) { if (v === null || v === undefined || v === "") p.delete(k); else p.set(k, v); }
    const q = p.toString();
    const url = location.pathname + (q ? "?" + q : "");
    if (url !== location.pathname + location.search) history[push ? "pushState" : "replaceState"](null, "", url);
  }

  // --- shared shell: menu, selected incident, progress -----------------------
  const SELECT_KEY = "sre-kit-incident";

  /** The incident picked in any tool; it stays selected while moving from 1 to 6. */
  function selected() {
    const fromUrl = param("incident");
    if (fromUrl) { sessionStorage.setItem(SELECT_KEY, fromUrl); return fromUrl; }
    return sessionStorage.getItem(SELECT_KEY) || null;
  }
  function select(id) {
    if (id) sessionStorage.setItem(SELECT_KEY, id); else sessionStorage.removeItem(SELECT_KEY);
    renderMenu(lastMenu);
    renderProgress();
  }
  function withIncident(url) {
    const id = selected();
    if (!url || !id || !inConsole) return url;
    return url + (url.includes("?") ? "&" : "?") + "incident=" + encodeURIComponent(id);
  }

  let lastMenu = null;
  function renderMenu(data) {
    const list = document.getElementById("menu-list");
    const brand = document.getElementById("brand");
    if (!list || !data) return;
    if (brand) {
      brand.textContent = inConsole ? "Incident Console" : `${document.querySelector("h1")?.textContent || "Tool"} (running alone)`;
      brand.setAttribute("href", inConsole ? withIncident("/") : "/");
      if (inConsole && !tool) brand.setAttribute("aria-current", "page");
    }
    clear(list);
    let separated = false;
    for (const t of data.menu) {
      if (!t.number && !separated) { list.append(el("li", { class: "sep", "aria-hidden": "true" })); separated = true; }
      const current = t.key === tool;
      const count = typeof t.attention === "number" && t.attention > 0
        ? el("span", { class: "count", "aria-label": `${t.attention} need attention`, text: String(t.attention) }) : null;
      const err = t.error ? el("span", { class: "count error", "aria-label": "this tool has an error", text: "!" }) : null;
      const num = t.number ? el("span", { class: "num", "aria-hidden": "true", text: String(t.number) }) : null;
      const sr = t.number ? el("span", { class: "sr-only", text: `${t.number} ` }) : null;
      let item;
      if (!t.built) {
        item = el("span", { class: "item disabled", "aria-disabled": "true" }, num, sr,
          el("span", { class: "name", text: t.name }), el("span", { class: "soon", text: "Not built yet" }));
      } else if (!inConsole && !current) {
        // alone: other tools are separate processes on their own ports and may be off
        item = el("a", { class: "item", href: t.url, title: "Opens that tool on its own port, if it is running" },
          num, sr, el("span", { class: "name", text: t.name }), count, err);
      } else {
        item = el("a", { class: "item", href: current ? withIncident(`${root}/`) : withIncident(t.url),
                         "aria-current": current ? "page" : null }, num, sr, el("span", { class: "name", text: t.name }), count, err);
      }
      list.append(el("li", {}, item));
    }
    if (!inConsole) list.append(el("li", { class: "hint", text: "Running alone. Start every tool together with: sre-kit ui" }));
  }

  async function shell() {
    const toggle = document.getElementById("menu-toggle");
    const nav = document.getElementById("menu");
    if (toggle && nav && !toggle.dataset.bound) {
      toggle.dataset.bound = "1";
      toggle.addEventListener("click", () => {
        const open = toggle.getAttribute("aria-expanded") !== "true";
        toggle.setAttribute("aria-expanded", String(open));
        nav.classList.toggle("open", open);
      });
    }
    try {
      const data = inConsole ? await api("/api/menu", { top: true }) : await api("/api/session");
      lastMenu = data;
      renderMenu(data);
      return data;
    } catch (e) {
      const list = document.getElementById("menu-list");
      if (list && !lastMenu) clear(list).append(el("li", { class: "hint", text: `Menu unavailable: ${e.message}` }));
      return null;
    } finally {
      if (!shell.timer) shell.timer = setInterval(shell, 15000);
      if (inConsole) renderProgress();
    }
  }

  /** Console only: the selected incident's progress through steps 1-6, and "Next". */
  async function renderProgress() {
    const box = document.getElementById("progress");
    if (!box || !inConsole) return;
    const id = selected();
    if (!id) { box.hidden = true; clear(box); return; }
    let p;
    try { p = await api(`/api/progress/${encodeURIComponent(id)}`, { top: true }); }
    catch (e) {
      if (e.status === 404) { sessionStorage.removeItem(SELECT_KEY); box.hidden = true; clear(box); return; }
      box.hidden = false; clear(box).append(el("p", { class: "msg error", text: `Progress unavailable: ${e.message}` }));
      return;
    }
    const i = p.incident;
    const steps = el("ol", { class: "steps" }, p.steps.map((s) => {
      const word = s.state === "not_built" ? "Not built yet" : stateWord(s.state);
      const label = [el("span", { class: "step-name" }, el("span", { class: "icon", "aria-hidden": "true", text: ICONS[s.state] || "?" }),
                       ` ${s.label}`, el("span", { class: "sr-only", text: `: ${word}.` })),
                     el("span", { class: "step-text", text: s.text })];
      const inner = s.built ? el("a", { class: `s-${s.state}`, href: s.url, title: word, "aria-current": s.key === tool ? "step" : null }, ...label)
                            : el("span", { class: "s-not_built", title: word, "aria-disabled": "true" }, ...label);
      return el("li", { class: s.key === tool ? "here" : null }, inner);
    }));
    const order = p.steps.map((s) => s.key);
    const here = order.indexOf(tool);
    const nxt = p.steps[here + 1] || (here === -1 ? p.steps.find((s) => s.state !== "done") : null);
    let next = null;
    if (nxt) {
      next = nxt.built ? el("a", { class: "button primary", href: nxt.url, text: `Next: ${nxt.label}` })
                       : el("span", { class: "button disabled", "aria-disabled": "true", text: `Next: ${nxt.label} (not built yet)` });
    }
    clear(box).append(
      el("div", { class: "progress-head" },
        el("strong", { text: "Selected incident: " }), el("span", { class: "mono", text: i.id }),
        el("span", { text: ` · ${i.service} · ${i.severity} · ${i.status === "resolved" ? "resolved" : i.acknowledged_at ? "acknowledged" : "not acknowledged"}` }),
        next,
        el("button", { type: "button", onclick: () => { select(null); setParams({ incident: null }); }, text: "Clear selection" })),
      steps);
    // Response sits beside the six steps, unnumbered
    const r = p.response, rw = r.state === "not_built" ? "Not built yet" : stateWord(r.state);
    const rLabel = [el("span", { class: "step-name", text: r.label || "Response" }), el("span", { class: "step-text", text: r.text })];
    steps.append(el("li", { class: `response${r.key === tool ? " here" : ""}` },
      r.built ? el("a", { class: `s-${r.state}`, href: r.url, title: rw }, ...rLabel)
              : el("span", { class: "s-not_built", title: rw, "aria-disabled": "true" }, ...rLabel)));
    box.hidden = false;
  }

  function stateWord(state) {
    return { done: "Done", ready: "Ready", needs_attention: "Needs attention", unknown: "Unknown",
             not_connected: "Not connected" }[state] || state;
  }

  async function renderCoverage(container) {
    clear(container);
    container.append(el("h2", { id: "coverage-h", text: "Coverage" }),
      el("p", { class: "muted", text: "Built means the code exists. Connected means it returned real data here. Proven means a lab or live run showed it working, with the date." }));
    let data;
    try { data = await api("/api/coverage"); }
    catch (e) { container.append(el("p", { class: "msg error", text: `Coverage unavailable: ${e.message}` })); return; }
    if (!data.items.length) { container.append(el("p", { class: "empty", text: "Nothing to list yet." })); return; }
    const yes = (b, t) => el("td", { class: b ? "yes" : "no" }, b ? "✓ " : "✗ ", t);
    const rows = data.items.map((it) => el("tr", {},
      el("th", { scope: "row", text: it.capability }),
      yes(it.built, it.built ? `Built (${it.built_detail})` : "Not built"),
      yes(it.connected, it.connected ? `Connected: ${it.connected_detail}` : `Not connected: ${it.connected_detail}`),
      yes(it.proven, it.proven ? `Proven ${clock(it.proven_at)} (${it.proven_detail})` : `Not proven: ${it.proven_detail}`)));
    container.append(el("div", { class: "table-wrap" }, stack(el("table", {},
      el("thead", {}, el("tr", {}, el("th", { text: "Capability" }), el("th", { text: "Built" }), el("th", { text: "Connected" }), el("th", { text: "Proven" }))),
      el("tbody", {}, rows)))));
  }

  /** Mark a table for phone width: cells get their column names, rows stack as cards. */
  function stack(table) {
    table.classList.add("stack");
    const names = [...table.querySelectorAll("thead th")].map((th) => th.textContent);
    for (const tr of table.querySelectorAll("tbody tr")) {
      [...tr.children].forEach((cell, i) => { if (cell.tagName === "TD" && names[i]) cell.dataset.label = names[i]; });
    }
    return table;
  }

  function message(node, text, kind = "error") {
    clear(node);
    if (text) node.append(el("p", { class: `msg ${kind}`, role: kind === "error" ? "alert" : "status", text }));
  }

  /** The name a person types once; sent with each action (stored only in this browser). */
  function actor() { return localStorage.getItem("sre-kit-actor") || ""; }
  function setActor(v) { localStorage.setItem("sre-kit-actor", v.slice(0, 64)); }

  return { el, clear, api, ApiError, stateBadge, stateLabel, stateWord, ICONS, ago, since, clock, sparkline, param,
           setParams, shell, renderCoverage, renderProgress, message, stack, actor, setActor, mode, root, inConsole,
           tool, selected, select, withIncident };
})();
