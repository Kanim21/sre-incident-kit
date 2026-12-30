/* Learning dashboard. Eight tiles for one postmortem (an incident, or one written by hand);
   each expands in place (?tile=) and holds its own editor. Everything shown is computed on
   the server; this page lays it out and sends your edits. External text (alert text, change
   summaries, notes, documents) is inserted with textContent only. */
"use strict";
(() => {
  const { el, clear, api, stateLabel, clock, since, param, setParams, message, stack } = SRE;
  const demo = SRE.mode === "demo";
  const $ = (id) => document.getElementById(id);
  const enc = encodeURIComponent;
  const NEEDS = "Needs your input";
  let last = null;        // last /api/learning/<key> response
  let docs = null;        // last /api/docs response
  let docsError = null;
  let timer = null;
  let dirty = false;      // something typed in a tile and not saved yet
  let viewing = null;     // an older document version being read

  const current = () => param("doc") || param("incident") || SRE.selected();
  const body = (extra = {}) => ({ actor: SRE.actor(), ...extra });
  const lines = (text) => text.split("\n").map((s) => s.trim()).filter(Boolean);
  const STATUS = ["open", "in progress", "done"];

  function badge(cls, text) {
    return el("span", { class: `badge s-${cls}` }, el("span", { "aria-hidden": "true", text: SRE.ICONS[cls] || "?" }), text);
  }
  const needs = (what) => el("p", { class: "needs" }, badge("needs_attention", NEEDS), what ? ` ${what}` : "");

  function table(caption, heads, rows) {
    if (!rows.length) return el("p", { class: "empty", text: `${caption}: none.` });
    return el("div", { class: "table-wrap" }, stack(el("table", {},
      el("caption", { class: "sr-only", text: caption }),
      el("thead", {}, el("tr", {}, heads.map((h) => el("th", { scope: "col", text: h })))),
      el("tbody", {}, rows))));
  }

  function copyButton(text, label = "Copy") {
    return el("button", { type: "button", onclick: async (e) => {
      try { await navigator.clipboard.writeText(text); e.target.textContent = "Copied"; }
      catch (_) { e.target.textContent = "Select and copy"; }
    }, text: label });
  }

  function section(title, ...children) { return el("div", { class: "lbox" }, el("h4", { text: title }), ...children); }

  async function post(path, payload, okText) {
    try {
      const r = await api(`/api/learning/${enc(current())}/${path}`, { method: "POST", body: body(payload) });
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

  // --- status line ------------------------------------------------------------
  function renderStatus(err) {
    const s = clear($("status"));
    s.append(el("span", { class: `mode ${demo ? "demo" : "live"}`, text: demo ? "DEMO" : "LIVE" }));
    const id = current();
    const options = [];
    for (const d of docs?.incidents || []) options.push({ key: d.key, text: `${d.key} · ${d.service}${d.status === "resolved" ? " (resolved)" : ""}` });
    for (const d of docs?.manual || []) options.push({ key: d.key, text: `${d.title} (by hand)` });
    for (const d of docs?.other || []) options.push({ key: d.key, text: `${d.title}` });
    if (id && !options.some((o) => o.key === id)) options.unshift({ key: id, text: id });
    const sel = el("select", { "aria-label": "Postmortem", onchange: (e) => openDoc(e.target.value || null) },
      el("option", { value: "", text: options.length ? "Choose an incident or postmortem…" : "No incidents yet" }),
      options.map((o) => el("option", { value: o.key, selected: o.key === id, text: o.text })));
    s.append(el("label", { class: "inline" }, el("span", { class: "sr-only", text: "Postmortem" }), sel));
    if (docsError) s.append(el("span", { class: "bad", text: `List unavailable: ${docsError}` }));
    if (!id) {
      s.append(el("span", { class: "muted", text: "Pick an incident, or write a postmortem by hand below." }));
    } else if (last && last.doc.key === id) {
      if (last.doc.manual) s.append(el("span", { text: "Written by hand: no incident data" }));
      else if (last.evidence) s.append(el("span", { text: `Evidence from ${clock(last.evidence.generated_at)} (${since(last.evidence.generated_at)})` }));
      else s.append(el("span", { class: "problem", text: "Not triaged: most tiles need your input" }));
      const v = last.latest;
      s.append(el("span", { text: v ? `Document v${v.version} · ${v.review_state}` : "No document saved yet" }));
    }
    if (err) s.append(el("span", { class: "bad", text: `Can't refresh: ${err}${last ? " (showing the last result)" : ""}` }));
    s.append(el("span", { class: "spacer" }));
    if (last?.links?.mitigation && !last.doc.manual) s.append(el("a", { class: "button", href: SRE.withIncident(last.links.mitigation), text: "Back: 3 Mitigation" }));
    if (last?.next_url && last.latest) s.append(el("a", { class: "button", href: SRE.withIncident(last.next_url), text: "Next: 5 Prevention" }));
  }

  // --- tiles ------------------------------------------------------------------
  const TILE_NAMES = [["timeline", "Timeline"], ["impact", "Impact"], ["factors", "Contributing factors"],
    ["review", "What went well and what didn't"], ["actions", "Action items"], ["decisions", "Decisions"],
    ["document", "Document"], ["trends", "Trends"]];

  function emptyTiles() {
    return TILE_NAMES.map(([key, title]) => ({ key, title, state: "ready", state_text: "Ready",
      line: current() ? "Loading…" : "Pick an incident or postmortem", reason: "" }));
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
        if (!last) b.append(el("p", { class: "empty", text: t.reason || "Pick an incident or postmortem first." }));
        else BODIES[t.key](b);
      } catch (e) {
        b.append(el("p", { class: "msg error", text: `Couldn't show this tile: ${e.message}` }));
      }
      node.append(b);
    }
    return node;
  }

  const link = (tool, tile, text) => {
    const url = last.links?.[tool];
    return url ? el("a", { href: `${SRE.withIncident(url)}&tile=${enc(tile)}`, text }) : el("span", { text });
  };

  const BODIES = {
    timeline(b) {
      b.append(el("p", { class: "muted", text: "Alerts, changes, notes, mitigation and recovery, merged. Correct or hide any entry; the original stays in the record." }));
      b.append(table("Timeline", ["Time", "Event", "Source", ""], last.timeline.map((e) => {
        const fix = el("details", {}, el("summary", { text: "Correct" }),
          form((f) => post("timeline/edit", { entry: e.key, corrected: f.get("text") }, "Correction saved"),
            el("label", {}, "Corrected text", el("textarea", { name: "text", rows: "2", maxlength: "4000", text: e.corrected || e.text })),
            el("div", { class: "row" }, el("button", { type: "submit", text: "Save correction" }),
              e.corrected ? el("button", { type: "button", onclick: () => post("timeline/edit", { entry: e.key, corrected: "" }, "Correction removed"), text: "Remove correction" }) : null)));
        return el("tr", { class: e.hidden ? "hidden-entry" : null },
          el("td", { class: "mono", text: clock(e.ts) }),
          el("td", {}, el("span", { class: "untrusted", text: e.display }),
            e.corrected ? el("small", { class: "muted", text: ` (corrected${e.edited_by ? ` by ${e.edited_by}` : ""}; was: ${e.text})` }) : null,
            e.hidden ? el("small", { class: "muted", text: " (hidden from the document)" }) : null),
          el("td", { text: e.source + (e.author ? ` · ${e.author}` : "") }),
          el("td", {}, el("button", { type: "button", onclick: () => post("timeline/edit", { entry: e.key, hidden: !e.hidden }, e.hidden ? "Shown again" : "Hidden"), text: e.hidden ? "Show" : "Hide" }), fix));
      })));
      b.append(section("Add an entry", form((f, node) => post("timeline", { at: f.get("at"), text: f.get("text") }, "Entry added").then((r) => { if (r) node.reset(); }),
        el("label", {}, "When (UTC, for example 2026-11-17T14:05Z)", el("input", { name: "at", required: true, maxlength: "40", autocomplete: "off", value: new Date().toISOString().slice(0, 16) + "Z" })),
        el("label", {}, "What happened", el("textarea", { name: "text", rows: "2", required: true, maxlength: "4000" })),
        el("button", { type: "submit", text: "Add to the timeline" }))));
    },

    impact(b) {
      const i = last.impact;
      const row = (label, value, src) => [el("dt", { text: label }), el("dd", {}, value === null || value === undefined
        ? badge("needs_attention", NEEDS) : el("span", { text: value }), src ? el("small", { class: "muted", text: ` (${src})` }) : null)];
      b.append(el("dl", { class: "kv" },
        row("Started", i.started_at ? clock(i.started_at) : null, i.started_source),
        row("Recovered", i.ended_at ? clock(i.ended_at) : null, i.ended_source),
        row("Duration", i.duration_minutes !== null ? `${Math.round(i.duration_minutes)} min` : null, i.duration_source),
        row("Failed requests", i.failed_requests !== null ? `${Math.round(i.failed_requests)} of ${Math.round(i.total_requests || 0)} (${((i.error_ratio || 0) * 100).toFixed(1)}%)` : null, i.failed_requests !== null ? `measured over ${Math.round(i.window_minutes || 0)} min` : null),
        row("Error budget used", i.budget_percent !== null ? `${i.budget_percent}% of 30 days at ${(i.slo_target * 100).toFixed(2)}%` : null, i.budget_percent !== null ? "measured" : null)));
      if (i.missing.length) b.append(needs(i.missing.join("; ") + "."));
      b.append(section("Customer impact (in your words)", form((f) => post("input", { field: "impact", value: f.get("impact") }, "Saved"),
        el("textarea", { name: "impact", rows: "3", maxlength: "4000", "aria-label": "Customer impact", text: i.customer_impact || "" }),
        el("button", { type: "submit", text: "Save" }))));
      if (!i.started_source || i.started_source !== "measured" || !i.ended_source || i.ended_source !== "measured") {
        b.append(section("Times not measured", el("p", { class: "muted", text: "Enter them if you know them. Measured times always win." }),
          form((f) => post("input", { field: "started_at", value: f.get("s") || null }).then(() => post("input", { field: "ended_at", value: f.get("e") || null }, "Times saved")),
            el("label", {}, "Started (UTC)", el("input", { name: "s", maxlength: "40", autocomplete: "off", placeholder: "2026-11-17T14:05Z", value: last.inputs.started_at || "" })),
            el("label", {}, "Recovered (UTC)", el("input", { name: "e", maxlength: "40", autocomplete: "off", placeholder: "2026-11-17T14:40Z", value: last.inputs.ended_at || "" })),
            el("button", { type: "submit", text: "Save times" }))));
      }
    },

    factors(b) {
      const fac = last.factors;
      b.append(el("p", { class: "muted", text: "Each factor links to its evidence. The kit says “likely contributing change”; it never names a root cause. Only you can write that." }));
      const hidden = fac.items.filter((x) => x.by === "evidence" && x.hidden).map((x) => x.id);
      b.append(el("ul", { class: "factors" }, fac.items.map((x) => el("li", { class: x.hidden ? "hidden-entry" : null },
        el("span", { class: "untrusted", text: x.text }), x.by === "you" ? el("small", { class: "muted", text: " (yours)" }) : null,
        x.evidence.length ? el("ul", {}, x.evidence.map((e) => el("li", {}, link(e.tool, e.tile, `${e.tool} · ${e.tile}`), ": ", el("span", { class: "untrusted", text: e.text })))) : null,
        x.by === "evidence" ? el("button", { type: "button", onclick: () => post("input", { field: "factors_hidden", value: x.hidden ? hidden.filter((h) => h !== x.id) : hidden.concat([x.id]) }, x.hidden ? "Shown" : "Hidden"), text: x.hidden ? "Show" : "Hide" }) : null))));
      if (fac.needs_more) b.append(needs("Incidents rarely have one cause. Add the factors the evidence can't show."));
      const mine = fac.items.filter((x) => x.by === "you").map((x) => x.text).join("\n");
      b.append(section("Your factors (one per line)", form((f) => post("input", { field: "factors_extra", value: lines(f.get("t")) }, "Factors saved"),
        el("textarea", { name: "t", rows: "3", maxlength: "20000", "aria-label": "Your factors", text: mine }),
        el("button", { type: "submit", text: "Save factors" }))));
    },

    review(b) {
      const r = last.review;
      b.append(el("p", { class: "muted", text: r.edited ? `Edited${r.edited_by ? ` by ${r.edited_by}` : ""}. Suggestions are listed below for reference.` : "Suggested from the evidence. Edit them and save: the document uses your lists once saved." }));
      b.append(form((f) => post("input", { field: "well", value: lines(f.get("well")) }).then(() => post("input", { field: "didnt", value: lines(f.get("didnt")) }, "Saved")),
        el("div", { class: "lgrid" },
          el("label", {}, "What went well (one per line)", el("textarea", { name: "well", rows: "6", maxlength: "20000", text: (r.well ?? r.suggested_well).join("\n") })),
          el("label", {}, "What didn't (one per line)", el("textarea", { name: "didnt", rows: "6", maxlength: "20000", text: (r.didnt ?? r.suggested_didnt).join("\n") }))),
        el("button", { type: "submit", class: "primary", text: "Save both lists" })));
      if (r.edited) {
        b.append(el("details", { class: "more" }, el("summary", { text: "Suggestions from the evidence" }),
          el("h4", { text: "Went well" }), el("ul", {}, r.suggested_well.map((x) => el("li", { class: "untrusted", text: x }))),
          el("h4", { text: "Didn't" }), el("ul", {}, r.suggested_didnt.map((x) => el("li", { class: "untrusted", text: x })))));
      }
    },

    actions(b) {
      const a = last.actions;
      b.append(table("Action items", ["Action", "Owner", "Due", "Status", ""], a.items.map((x) => el("tr", { class: x.overdue ? "overdue" : null },
        el("td", {}, el("span", { class: "untrusted", text: x.title }), x.overdue ? el("span", {}, " ", badge("needs_attention", "Overdue")) : null),
        el("td", {}, x.owner ? el("span", { class: "untrusted", text: x.owner }) : badge("needs_attention", NEEDS)),
        el("td", {}, x.due ? el("span", { class: "mono", text: x.due }) : badge("needs_attention", NEEDS)),
        el("td", { text: x.status }),
        el("td", {},
          el("details", {}, el("summary", { text: "Edit" }), form((f) => post(`actions/${x.id}`, { owner: f.get("owner"), due: f.get("due"), status: f.get("status") }, "Updated"),
            el("label", {}, "Owner", el("input", { name: "owner", maxlength: "64", autocomplete: "off", value: x.owner || "" })),
            el("label", {}, "Due", el("input", { name: "due", type: "date", value: x.due || "" })),
            el("label", {}, "Status", el("select", { name: "status" }, STATUS.map((s) => el("option", { value: s, selected: s === x.status, text: s })))),
            el("button", { type: "submit", text: "Save" }))),
          el("details", {}, el("summary", { text: "GitHub issue draft" }),
            el("p", { class: "muted", text: "Copy only: the kit never files issues." }),
            el("pre", { class: "mono untrusted", text: x.issue.title }), copyButton(x.issue.title, "Copy title"),
            el("pre", { class: "mono untrusted", text: x.issue.body }), copyButton(x.issue.body, "Copy body")))))));
      const open = a.suggestions.filter((s) => !s.added);
      b.append(section("Suggested for this incident", open.length ? el("ul", { class: "factors" }, open.map((s) => el("li", {},
        el("strong", { class: "untrusted", text: s.title }), el("br"), el("small", { class: "muted untrusted", text: s.why }), " ",
        el("button", { type: "button", onclick: () => post("actions", { suggestion: s.key }, "Added: set the owner and due date"), text: "Add" }))))
        : el("p", { class: "muted", text: a.suggestions.length ? "All suggestions are added." : "The evidence suggests nothing specific. Add your own." })));
      b.append(section("Add your own", form((f, node) => post("actions", { title: f.get("title"), owner: f.get("owner"), due: f.get("due") }, "Added").then((r) => { if (r) node.reset(); }),
        el("label", {}, "Action", el("input", { name: "title", required: true, maxlength: "300", autocomplete: "off" })),
        el("div", { class: "lgrid" }, el("label", {}, "Owner", el("input", { name: "owner", maxlength: "64", autocomplete: "off" })),
          el("label", {}, "Due", el("input", { name: "due", type: "date" }))),
        el("button", { type: "submit", text: "Add action" }))));
    },

    decisions(b) {
      const n = last.adr_numbering;
      if (last.adrs.length) {
        b.append(el("ul", { class: "factors" }, last.adrs.map((a) => el("li", {},
          el("strong", { text: `ADR-${String(a.number).padStart(4, "0")}: ` }), el("span", { class: "untrusted", text: a.title }), " ",
          el("a", { href: `${SRE.root}/api/learning/${enc(current())}/adr/${a.number}`, download: a.filename, text: `Download ${a.filename}` }), " ",
          copyButton(a.markdown, "Copy Markdown")))));
      }
      const s = last.adr_suggestion;
      b.append(section(`New draft: ADR-${String(n.next_after + 1).padStart(4, "0")}`,
        el("p", { class: "muted", text: `Numbered ${n.note}. The kit never writes into your ADR folder: download the draft and commit it yourself.` }),
        form((f, node) => post("adr", { title: f.get("title"), context: f.get("context"), decision: f.get("decision"), consequences: f.get("consequences") }, (r) => `Drafted ADR-${String(r.number).padStart(4, "0")}`).then((r) => { if (r) node.reset(); }),
          el("label", {}, "Title", el("input", { name: "title", required: true, maxlength: "200", autocomplete: "off", value: s.title })),
          el("label", {}, "Context", el("textarea", { name: "context", rows: "3", maxlength: "4000", text: s.context })),
          el("label", {}, "Decision (blank means Needs your input)", el("textarea", { name: "decision", rows: "2", maxlength: "4000" })),
          el("label", {}, "Consequences", el("textarea", { name: "consequences", rows: "2", maxlength: "4000" })),
          el("button", { type: "submit", text: "Draft the ADR" }))));
    },

    document(b) {
      const v = last.latest;
      const exportUrl = (n) => `${SRE.root}/api/learning/${enc(current())}/export${n ? `?version=${n}` : ""}`;
      b.append(el("div", { class: "row" },
        el("button", { type: "button", class: v ? null : "primary", onclick: () => post("generate", { expect_version: v ? v.version : 0 }, (r) => `Generated v${r.version}. Your earlier versions are unchanged.`), text: v ? "Regenerate (new version)" : "Generate the draft" }),
        v ? el("a", { class: "button", href: exportUrl(null), download: "", text: "Export Markdown" }) : null));
      if (!v) {
        b.append(el("p", { class: "muted", text: "Preview of what Generate would save:" }), el("pre", { class: "mono doc untrusted", text: last.preview || "Couldn't build the preview." }));
        return;
      }
      b.append(section(`Edit v${v.version} (${v.kind})`, form((f) => post("save", { markdown: f.get("md"), expect_version: v.version }, (r) => `Saved as v${r.version}`),
        el("textarea", { name: "md", rows: "16", class: "mono", maxlength: "200000", "aria-label": "Postmortem Markdown", text: v.markdown }),
        el("div", { class: "row" }, el("button", { type: "submit", class: "primary", text: "Save as a new version" }),
          el("label", { class: "inline" }, "Review state ", el("select", { onchange: (e) => post("review", { version: v.version, state: e.target.value }, `v${v.version}: ${e.target.value}`) },
            ["draft", "in review", "approved"].map((s) => el("option", { value: s, selected: s === v.review_state, text: s }))))))));
      b.append(section("Versions", table("Versions", ["Version", "Kind", "Review", "By", "Saved", ""], last.versions.slice().reverse().map((x) => el("tr", {},
        el("td", { text: `v${x.version}` }), el("td", { text: x.kind }), el("td", { text: x.review_state }),
        el("td", { class: "untrusted", text: x.author || "" }), el("td", { text: clock(x.created_at) }),
        el("td", {}, el("button", { type: "button", onclick: () => viewVersion(x.version), text: "View" }), " ",
          el("a", { href: exportUrl(x.version), download: "", text: "Export" })))))));
      if (viewing) b.append(section(`v${viewing.version} (${viewing.kind}, read only)`, el("pre", { class: "mono doc untrusted", text: viewing.markdown }),
        el("button", { type: "button", onclick: () => { viewing = null; renderBoard(); }, text: "Close" })));
    },

    trends(b) {
      const t = last.trends;
      if (t.conclusion) b.append(el("p", { class: "problem", text: t.conclusion }));
      const NAMES = { detect: "Time to detect (onset to alert)", acknowledge: "Time to acknowledge", mitigate: "Time to mitigate (opened to first finished mitigation)", recover: "Time to recover (onset to measured recovery)" };
      b.append(table("Response times", ["Measure", "Median", "Worst", "Incidents measured"], Object.entries(t.metrics).map(([k, m]) => el("tr", {},
        el("td", { text: NAMES[k] }),
        el("td", { text: m.median_minutes === null ? "Unknown (not measured)" : `${m.median_minutes} min` }),
        el("td", { text: m.max_minutes === null ? "" : `${m.max_minutes} min` }),
        el("td", { text: `${m.n} of ${t.incidents}` })))));
      b.append(section("Repeat causes", t.repeats.length ? el("ul", {}, t.repeats.map((r) => el("li", { text: `${r.service ? `${r.service}: ${r.kind} changes` : `${r.kind} failures`} in ${r.incidents.length} incidents (${r.incidents.join(", ")})` })))
        : el("p", { class: "muted", text: "None seen twice." })));
      b.append(el("p", { text: `${t.open_actions} open action items across all postmortems, ${t.overdue_actions} overdue.` }));
    },
  };

  async function viewVersion(n) {
    try { viewing = await api(`/api/learning/${enc(current())}/version/${n}`); }
    catch (e) { message($("msg"), e.message); }
    renderBoard();
  }

  function renderBoard() {
    const board = $("board");
    const focused = document.activeElement?.dataset?.key;
    const open = param("tile");
    const tiles = last && last.doc.key === current() ? last.tiles : emptyTiles();
    clear(board);
    for (const t of tiles) board.append(tile(t, t.key === open));
    if (focused) board.querySelector(`[data-key="${CSS.escape(focused)}"]`)?.focus();
  }

  function toggleTile(key) {
    setParams({ tile: param("tile") === key ? null : key });
    dirty = false;
    renderBoard();
  }

  // --- search and writing by hand ------------------------------------------------
  $("search").addEventListener("submit", async (e) => {
    e.preventDefault();
    const box = clear($("results"));
    try {
      const r = await api(`/api/search?q=${enc($("q").value)}`);
      if (!r.results.length) { box.append(el("p", { class: "muted", text: "No postmortem contains that." })); return; }
      box.append(el("ul", { class: "results" }, r.results.map((x) => el("li", {},
        el("a", { href: `?doc=${enc(x.doc)}&tile=document`, onclick: (ev) => { ev.preventDefault(); openDoc(x.doc, "document"); }, text: x.title }),
        el("small", { class: "muted", text: ` v${x.version} · ${x.review_state} · ${x.matches} match${x.matches === 1 ? "" : "es"}` }),
        el("p", { class: "snippet untrusted", text: x.snippet })))));
    } catch (err) {
      box.append(el("p", { class: "msg error", text: err.message }));
    }
  });

  $("manual").addEventListener("submit", async (e) => {
    e.preventDefault();
    const f = new FormData(e.target);
    try {
      const r = await api("/api/manual", { method: "POST", body: body({ title: f.get("title"), service: f.get("service") }) });
      e.target.reset();
      message($("msg"), "Started. Add the timeline and impact.", "ok");
      openDoc(r.key, "timeline");
    } catch (err) {
      message($("msg"), err.message);
    }
  });

  // --- loading -------------------------------------------------------------------
  function openDoc(key, tile = null) {
    const manual = key && key.startsWith("manual-");
    setParams({ doc: manual ? key : null, incident: manual ? null : key, tile });
    if (!manual) SRE.select(key);
    last = null;
    viewing = null;
    dirty = false;
    message($("msg"), "");
    load();
  }

  async function load() {
    clearTimeout(timer);
    let err = null;
    try { docs = await api("/api/docs"); docsError = null; } catch (e) { docsError = e.message; }
    const id = current();
    if (id) {
      try {
        last = await api(`/api/learning/${enc(id)}`);
      } catch (e) {
        if (e.status === 404) { last = null; message($("msg"), `${id} doesn't exist here.`); }
        else err = e.message;
      }
    } else {
      last = null;
    }
    renderStatus(err);
    const active = document.activeElement;
    const typing = active && $("board").contains(active) && ["INPUT", "TEXTAREA", "SELECT"].includes(active.tagName);
    if (!typing && !dirty) renderBoard();
    timer = setTimeout(load, 20000);
  }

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
  window.addEventListener("popstate", () => { if (param("incident")) SRE.select(param("incident")); load(); });

  if (!param("incident") && !param("doc") && SRE.selected()) setParams({ incident: SRE.selected() }, { push: false });
  SRE.shell();
  load();
  SRE.renderCoverage($("coverage"));
  setInterval(() => SRE.renderCoverage($("coverage")), 60000);
})();
