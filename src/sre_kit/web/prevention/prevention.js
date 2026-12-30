/* Prevention dashboard. Eight tiles over the folders the config allows; each expands in
   place (?tile=). Every finding, rule and comparison is computed on the server; this page
   lays it out and sends your changes (rescan, suppress, link a lesson, compare versions).
   File contents, alert text and anything else external is inserted with textContent only. */
"use strict";
(() => {
  const { el, clear, api, stateLabel, clock, since, param, setParams, message, stack } = SRE;
  const demo = SRE.mode === "demo";
  const $ = (id) => document.getElementById(id);
  let last = null;        // last /api/prevention response
  let timer = null;
  let dirty = false;      // something typed in a tile and not sent yet

  const body = (extra = {}) => ({ actor: SRE.actor(), ...extra });
  const CATEGORIES = ["workload", "resilience", "security", "terraform", "alerts"];

  function badge(cls, text) {
    return el("span", { class: `badge s-${cls}` }, el("span", { "aria-hidden": "true", text: SRE.ICONS[cls] || "?" }), text);
  }

  function table(caption, heads, rows) {
    if (!rows.length) return el("p", { class: "empty", text: `${caption}: none.` });
    return el("div", { class: "table-wrap" }, stack(el("table", {},
      el("caption", { class: "sr-only", text: caption }),
      el("thead", {}, el("tr", {}, heads.map((h) => el("th", { scope: "col", text: h })))),
      el("tbody", {}, rows))));
  }

  function section(title, ...children) { return el("div", { class: "lbox" }, el("h4", { text: title }), ...children); }

  async function post(path, payload, okText) {
    try {
      const r = await api(`/api/prevention/${path}`, { method: "POST", body: body(payload) });
      dirty = false;
      if (okText) message($("msg"), typeof okText === "function" ? okText(r) : okText, "ok");
      return r;
    } catch (err) {
      message($("msg"), err.message);
      return null;
    } finally {
      load();
    }
  }

  function form(onsubmit, ...children) {
    return el("form", { class: "lform", oninput: () => { dirty = true; }, onsubmit: (e) => {
      e.preventDefault();
      onsubmit(new FormData(e.target), e.target);
    } }, ...children);
  }

  const levelBadge = (level) => badge(level === "critical" ? "needs_attention" : "ready", level === "critical" ? "Critical" : "Warning");

  // --- status line ------------------------------------------------------------
  function renderStatus(err) {
    const s = clear($("status"));
    s.append(el("span", { class: `mode ${demo ? "demo" : "live"}`, text: demo ? "DEMO" : "LIVE" }));
    if (last) {
      const sc = last.scan;
      if (sc.running) s.append(el("span", { text: `Scanning since ${clock(sc.started_at)}…` }));
      if (sc.at) s.append(el("span", { text: `Last scan ${clock(sc.at)} (${since(sc.at)})` }));
      else if (!sc.running) s.append(el("span", { class: "problem", text: "Not scanned yet" }));
      if (sc.error) s.append(el("span", { class: "bad", text: `Scan failed: ${sc.error}` }));
      s.append(el("span", { text: `${last.targets_allowed.length} folder${last.targets_allowed.length === 1 ? "" : "s"} allowed` }));
      if (sc.at) {
        const crit = last.findings.filter((f) => f.level === "critical").length;
        const nw = last.findings.filter((f) => f.new).length;
        s.append(el("span", { text: `${last.findings.length} findings, ${crit} critical${nw ? `, ${nw} new` : ""}` }));
        if (last.unknowns.length) s.append(el("span", { class: "problem", text: `${last.unknowns.length} not checked (Unknown)` }));
        s.append(el("span", { class: "muted", text: last.tools_line }));
      }
    }
    if (err) s.append(el("span", { class: "bad", text: `Can't refresh: ${err}${last ? " (showing the last result)" : ""}` }));
    s.append(el("span", { class: "spacer" }));
    if (last?.next_url) s.append(el("a", { class: "button", href: SRE.withIncident(last.next_url), text: "Next: 6 Verification" }));
  }

  // --- tiles ------------------------------------------------------------------
  const TILE_NAMES = [["workload", "Workload basics"], ["resilience", "Resilience"], ["security", "Security"],
    ["terraform", "Terraform"], ["alerts", "Alerts and SLOs"], ["change", "Risky change"], ["lessons", "Lessons"],
    ["history", "History"]];

  function emptyTiles() {
    return TILE_NAMES.map(([key, title]) => ({ key, title, state: "unknown", state_text: "Unknown", line: "Loading…", reason: "" }));
  }

  function tile(t, expanded) {
    const headId = `tile-${t.key}-head`, bodyId = `tile-${t.key}-body`;
    const head = el("button", { class: "tile-head", type: "button", id: headId, "aria-expanded": expanded ? "true" : "false",
      "aria-controls": bodyId, "data-key": t.key, onclick: () => toggleTile(t.key) },
      el("span", { class: "tile-title", text: t.title }),
      stateLabel(t.state, t.state_text),
      el("span", { class: "line", text: t.line }),
      el("span", { class: "reason", text: t.reason || "" }));
    const node = el("article", { class: `tile s-${t.state}${expanded ? " expanded" : ""}`, "aria-labelledby": headId }, head);
    if (expanded) {
      const b = el("div", { class: "body", id: bodyId });
      try {
        if (!last) b.append(el("p", { class: "empty", text: "Loading…" }));
        else if (CATEGORIES.includes(t.key)) category(b, t.key);
        else BODIES[t.key](b);
      } catch (e) {
        b.append(el("p", { class: "msg error", text: `Couldn't show this tile: ${e.message}` }));
      }
      node.append(b);
    }
    return node;
  }

  function suppressForm(f) {
    const max = new Date(Date.now() + 365 * 86400000).toISOString().slice(0, 10);
    const def = new Date(Date.now() + 30 * 86400000).toISOString().slice(0, 10);
    return el("details", {}, el("summary", { text: "Suppress" }),
      form((d) => post("suppress", { fingerprint: f.fingerprint, reason: d.get("reason"), expires: d.get("expires") }, "Suppressed until the date you chose"),
        el("label", {}, "Why (recorded)", el("input", { name: "reason", required: true, minlength: "5", maxlength: "1000", autocomplete: "off" })),
        el("label", {}, "Until (at most a year)", el("input", { name: "expires", type: "date", required: true, value: def, max })),
        el("button", { type: "submit", text: "Suppress this finding" })));
  }

  function findingRows(fs) {
    return fs.map((f) => el("tr", { class: f.new ? "new-finding" : null },
      el("td", {}, levelBadge(f.level), f.new ? el("small", { class: "new", text: " new" }) : null),
      el("td", { class: "mono" }, el("span", { class: "untrusted", text: `${f.file}:${f.line}` })),
      el("td", {}, el("code", { text: f.rule }), el("br"), el("small", { class: "muted", text: f.rule_title })),
      el("td", {}, el("span", { class: "untrusted", text: f.resource })),
      el("td", {}, el("span", { class: "untrusted", text: f.message }), f.sources.length > 1 ? el("small", { class: "muted", text: ` (also ${f.sources.filter((x) => x !== "built-in").join(", ")})` }) : null),
      el("td", {}, el("span", { text: f.fix })),
      el("td", {}, suppressForm(f))));
  }

  function category(b, key) {
    const fs = last.findings.filter((f) => f.category === key);
    const unk = last.unknowns.filter((u) => u.category === key || (u.category === "render" && !["terraform", "alerts"].includes(key)));
    if (unk.length) {
      b.append(section("Not checked (Unknown, not a pass)", el("ul", { class: "results" }, unk.map((u) =>
        el("li", {}, badge("unknown", "Unknown"), " ", el("span", { class: "untrusted", text: `${u.what}: ${u.reason}` }))))));
    }
    b.append(table(`${last.categories[key]} findings`, ["Level", "File:line", "Rule", "Resource", "Reason", "Suggested fix", ""], findingRows(fs)));
    const sup = last.suppressed.filter((f) => f.category === key);
    if (sup.length) {
      b.append(section(`Suppressed (${sup.length})`, el("ul", { class: "results" }, sup.map((f) => el("li", {},
        el("code", { text: f.rule }), " ", el("span", { class: "untrusted", text: `${f.file}:${f.line} ${f.resource}` }),
        el("small", { class: "muted", text: ` until ${f.suppression.expires_at.slice(0, 10)}: ${f.suppression.reason} (${f.suppression.created_by})` }))))));
    }
  }

  const BODIES = {
    change(b) {
      const c = last.change;
      b.append(el("p", { class: "muted", text: "Read-only Git comparison of two versions of an allowed repository. Commit messages aren't read. Secret values are never shown." }));
      if (!c.repos.length) {
        b.append(el("p", { class: "empty", text: "No Git repository is in scan.paths." }));
      } else {
        const lastRepo = c.last?.repo;
        b.append(form((d) => post("compare", { repo: d.get("repo"), base: d.get("base"), head: d.get("head") }, (r) => `${r.changes.length} risky changes between ${r.base_sha} and ${r.head_sha}`),
          el("label", {}, "Repository", el("select", { name: "repo" }, c.repos.map((r) => el("option", { value: r, selected: r === lastRepo, text: r })))),
          el("div", { class: "row" },
            el("label", { class: "inline" }, "From (branch, tag or commit)", el("input", { name: "base", required: true, maxlength: "100", autocomplete: "off", value: c.last?.base || "HEAD~1" })),
            el("label", { class: "inline" }, "To", el("input", { name: "head", required: true, maxlength: "100", autocomplete: "off", value: c.last?.head || "HEAD" }))),
          el("button", { type: "submit", text: "Compare" })));
      }
      const r = c.last;
      if (!r) return;
      b.append(el("p", { text: `${r.base} (${r.base_sha}) → ${r.head} (${r.head_sha}): ${r.files_changed} files changed${r.skipped_files ? `, ${r.skipped_files} not read (limit)` : ""}.` }));
      const kinds = Object.fromEntries(c.kinds.map((k) => [k.kind, k.title]));
      b.append(table("Risky changes", ["Kind", "File:line", "Resource", "Field", "Before", "After", "Why it matters"], r.changes.map((x) => el("tr", {},
        el("td", { text: kinds[x.kind] || x.kind }),
        el("td", { class: "mono" }, el("span", { class: "untrusted", text: `${x.file}:${x.line}` })),
        el("td", {}, el("span", { class: "untrusted", text: x.resource })),
        el("td", { class: "mono" }, el("span", { class: "untrusted", text: x.field || "" })),
        el("td", { class: "mono" }, el("span", { class: "untrusted", text: x.before ?? "—" })),
        el("td", { class: "mono" }, el("span", { class: "untrusted", text: x.after ?? "—" })),
        el("td", { text: x.reason })))));
    },

    lessons(b) {
      const ls = last.lessons;
      if (!ls) { b.append(el("p", { class: "msg error", text: `Couldn't read action items: ${last.lessons_error || ""}` })); return; }
      b.append(el("p", { class: "muted", text: "Each postmortem action item, and the check that now catches a repeat. Suggestions come from the action's words; you choose." }));
      b.append(table("Action items", ["Postmortem", "Action", "Status", "Check", "Fires now"], ls.items.map((i) => {
        const suggested = new Set(i.suggestions.map((s) => s.rule));
        const sel = el("select", { name: "rule", "aria-label": `Check for ${i.title}` },
          el("option", { value: "", text: "No check yet" }),
          i.suggestions.length ? el("optgroup", { label: "Suggested" }, i.suggestions.map((s) => el("option", { value: s.rule, selected: s.rule === i.rule, text: s.title }))) : null,
          el("optgroup", { label: "All checks" }, ls.targets.filter((t) => !suggested.has(t.rule)).map((t) => el("option", { value: t.rule, selected: t.rule === i.rule, text: t.title }))));
        return el("tr", { class: i.rule ? null : "unlinked" },
          el("td", {}, el("a", { href: `${last.learning_url}?doc=${encodeURIComponent(i.doc)}&tile=actions`, text: i.doc_title })),
          el("td", {}, el("span", { class: "untrusted", text: i.title }), i.owner ? el("small", { class: "muted", text: ` (${i.owner})` }) : null),
          el("td", { text: i.status }),
          el("td", {}, form((d) => post("lessons", { action_id: i.id, rule: d.get("rule") }, d.get("rule") ? "Linked" : "Link removed"),
            el("div", { class: "row" }, sel, el("button", { type: "submit", text: "Save" }))),
            i.rule ? el("small", { class: "muted", text: `linked by ${i.linked_by}` }) : badge("needs_attention", "No check")),
          el("td", { text: i.firing_now === null ? "—" : String(i.firing_now) }));
      })));
    },

    history(b) {
      b.append(table("Scans", ["When", "Folder", "Findings", "Critical", "New", "Fixed"], last.history.map((h) => el("tr", {},
        el("td", { class: "mono", text: clock(h.ts) }),
        el("td", { class: "mono" }, el("span", { class: "untrusted", text: h.target })),
        el("td", { text: String(h.total) }), el("td", { text: String(h.critical) }),
        el("td", { text: h.new === null ? "first scan" : String(h.new) }),
        el("td", { text: h.fixed === null ? "—" : String(h.fixed) })))));
      b.append(section("Suppressions", last.suppressions.length ? table("Suppressions", ["Rule", "Reason", "Until", "By", "State", ""], last.suppressions.map((s) => el("tr", {},
        el("td", {}, el("code", { text: s.rule })),
        el("td", {}, el("span", { class: "untrusted", text: s.reason })),
        el("td", { class: "mono", text: s.expires_at.slice(0, 10) }),
        el("td", { text: s.created_by }),
        el("td", {}, badge(s.state === "active" ? "ready" : s.state === "expired" ? "needs_attention" : "done", s.state), s.revoked_by ? el("small", { class: "muted", text: ` by ${s.revoked_by}` }) : null),
        el("td", {}, s.state === "active" ? el("button", { type: "button", onclick: () => post(`suppressions/${s.id}/revoke`, {}, "Revoked"), text: "Revoke" }) : null))))
        : el("p", { class: "empty", text: "No suppressions. Suppress a finding from its tile, with a reason and an end date." })));
      const ignored = last.targets.flatMap((t) => t.ignored_list);
      if (ignored.length) {
        b.append(section(`Excepted in the files (${ignored.length})`, el("p", { class: "muted", text: "ignore-check.sre-kit/<rule> annotations, with the reason written next to them." }),
          table("Annotation exceptions", ["Rule", "File:line", "Resource", "Reason"], ignored.map((i) => el("tr", {},
            el("td", {}, el("code", { text: i.rule })), el("td", { class: "mono" }, el("span", { class: "untrusted", text: `${i.file}:${i.line}` })),
            el("td", {}, el("span", { class: "untrusted", text: i.resource })), el("td", {}, el("span", { class: "untrusted", text: i.reason })))))));
      }
    },
  };

  function renderBoard() {
    const board = $("board");
    const focused = document.activeElement?.dataset?.key;
    const open = param("tile");
    clear(board);
    for (const t of last ? last.tiles : emptyTiles()) board.append(tile(t, t.key === open));
    if (focused) board.querySelector(`[data-key="${CSS.escape(focused)}"]`)?.focus();
  }

  function toggleTile(key) {
    setParams({ tile: param("tile") === key ? null : key });
    dirty = false;
    renderBoard();
  }

  function renderDetail() {
    const t = clear($("targets"));
    if (!last) return;
    if (!last.targets_allowed.length) t.append(el("p", { class: "empty", text: "No folders allowed. Add them to scan.paths in the config." }));
    const byTarget = Object.fromEntries(last.targets.map((x) => [x.target, x]));
    t.append(el("ul", { class: "results" }, last.targets_allowed.map((p) => {
      const x = byTarget[p];
      return el("li", {}, el("span", { class: "mono untrusted", text: p }), " ",
        !x ? el("small", { class: "muted", text: "not scanned yet" })
          : x.error ? badge("unknown", `Unknown: ${x.error}`)
            : el("small", { class: "muted", text: `${x.findings} findings${x.new ? `, ${x.new} new` : ""}${x.suppressed ? `, ${x.suppressed} suppressed` : ""}${x.ignored ? `, ${x.ignored} excepted` : ""}${x.previous_at ? "" : " (first scan: the baseline)"}` }));
    })));
    const tl = clear($("tools"));
    const names = Object.keys(last.tools);
    if (!names.length) { tl.append(el("p", { class: "empty", text: "Shown after the first scan." })); return; }
    tl.append(el("ul", { class: "results" }, names.map((n) => {
      const s = last.tools[n];
      return el("li", {}, el("code", { text: n }), " ", el("span", { text: s.status }), s.detail ? el("small", { class: "muted", text: ` (${s.detail})` }) : null);
    })));
  }

  // --- loading -------------------------------------------------------------------
  async function load() {
    clearTimeout(timer);
    let err = null;
    try { last = await api("/api/prevention"); } catch (e) { err = e.message; }
    renderStatus(err);
    renderDetail();
    const active = document.activeElement;
    const typing = active && $("board").contains(active) && ["INPUT", "TEXTAREA", "SELECT"].includes(active.tagName);
    if (!typing && !dirty) renderBoard();
    timer = setTimeout(load, last?.scan?.running ? 2000 : 20000);
  }

  $("rescan").addEventListener("click", () => post("scan", {}, (r) => r.started ? "Scanning…" : "A scan is already running"));

  const actorInput = $("actor");
  actorInput.value = SRE.actor();
  actorInput.addEventListener("change", () => SRE.setActor(actorInput.value.trim()));

  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape" && param("tile")) {
      const k = param("tile");
      toggleTile(k);
      document.querySelector(`[data-key="${CSS.escape(k)}"]`)?.focus();
    }
  });
  window.addEventListener("popstate", () => renderBoard());

  SRE.shell();
  load();
  SRE.renderCoverage($("coverage"));
  setInterval(() => SRE.renderCoverage($("coverage")), 60000);
})();
