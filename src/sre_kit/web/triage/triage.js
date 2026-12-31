/* Triage dashboard. Nine tiles for the selected incident; each expands in place (?tile=).
   Every figure comes from the saved evidence; this page only lays it out. External text
   (alert text, change summaries, log lines, findings) is inserted with textContent only. */
"use strict";
(() => {
  const { el, clear, api, stateLabel, clock, since, param, setParams, message, stack } = SRE;
  const demo = SRE.mode === "demo";
  const $ = (id) => document.getElementById(id);
  let last = null;          // last /api/triage/<id> response
  let list = null;          // last /api/incidents response
  let timer = null;
  let listError = null;
  const SIGNAL = { fired: ["firing", "Fired"], quiet: ["healthy", "Quiet"], unknown: ["unknown", "Unknown"] };

  const current = () => param("incident") || SRE.selected();
  const actorBody = (extra = {}) => ({ actor: SRE.actor(), ...extra });
  const enc = encodeURIComponent;
  const pct = (v) => (v === null || v === undefined ? "no data" : `${(v * 100).toFixed(v < 0.01 && v > 0 ? 2 : 1)}%`);
  const num = (v, d = 2) => (v === null || v === undefined ? "no data" : Number(v).toFixed(d));

  function signalBadge(state) {
    const [cls, text] = SIGNAL[state] || ["unknown", state];
    return el("span", { class: `badge s-${cls}` }, el("span", { "aria-hidden": "true", text: SRE.ICONS[cls] }), text);
  }

  function table(caption, heads, rows) {
    if (!rows.length) return el("p", { class: "empty", text: `${caption}: none.` });
    return el("div", { class: "table-wrap" }, stack(el("table", {},
      el("caption", { class: "sr-only", text: caption }),
      el("thead", {}, el("tr", {}, heads.map((h) => el("th", { scope: "col", text: h })))),
      el("tbody", {}, rows))));
  }

  function bullets(title, items, cls) {
    return el("div", { class: cls },
      el("h4", { text: title }),
      items && items.length ? el("ul", {}, items.map((t) => el("li", { text: t }))) : el("p", { class: "empty", text: "None." }));
  }

  function query(q, label = "Query") {
    return q ? el("details", { class: "more" }, el("summary", { text: label }), el("pre", { text: q })) : null;
  }

  // --- status line ------------------------------------------------------------
  function renderStatus(err) {
    const s = clear($("status"));
    s.append(el("span", { class: `mode ${demo ? "demo" : "live"}`, text: demo ? "DEMO" : "LIVE" }));
    const id = current();
    const options = [];
    for (const i of (list?.active || []).concat(list?.recent || [])) options.push(i);
    if (id && !options.some((i) => i.id === id)) options.unshift({ id, service: "?", status: "?" });
    const sel = el("select", { "aria-label": "Incident to triage", onchange: (e) => selectIncident(e.target.value || null) },
      el("option", { value: "", text: options.length ? "Choose an incident…" : "No incidents yet" }),
      options.map((i) => el("option", { value: i.id, selected: i.id === id,
        text: `${i.id} · ${i.service}${i.status === "resolved" ? " (resolved)" : ""}` })));
    s.append(el("label", { class: "inline" }, el("span", { class: "sr-only", text: "Incident" }), sel));
    if (listError) s.append(el("span", { class: "bad", text: `Incident list unavailable: ${listError}` }));
    if (!id) {
      s.append(el("span", { class: "muted", text: "Pick an incident, or start triage below from an alert file or a service and time." }));
    } else if (last && last.incident.id === id) {
      const ev = last.evidence;
      if (last.running) s.append(el("span", { class: "problem", text: `Triage running since ${clock(last.started_at)}…` }));
      if (ev) {
        s.append(el("span", { text: `Evidence from ${clock(ev.generated_at)} (${since(ev.generated_at)}) · run ${last.runs}` }));
        if (ev.summary) s.append(el("span", { title: ev.summary.label === "LLM" ? "Summary written by an LLM from the scored evidence" : "Summary from the built-in template" },
          "Summary: ", el("span", { class: ev.summary.label === "LLM" ? "label-llm" : "label-template", text: ev.summary.label })));
        if (ev.triage_error) s.append(el("span", { class: "bad", text: `Triage incomplete: ${ev.triage_error}` }));
      } else if (!last.running) {
        s.append(el("span", { class: "problem", text: "Not triaged yet" }));
      }
      if (last.incident.triage_error && !ev?.triage_error) s.append(el("span", { class: "bad", text: `Triage incomplete: ${last.incident.triage_error}` }));
      if (last.run_error) s.append(el("span", { class: "bad", text: `Last run failed: ${last.run_error}` }));
    }
    if (err) s.append(el("span", { class: "bad", text: `Can't refresh: ${err}${last ? " (showing the last result)" : ""}` }));
    s.append(el("span", { class: "spacer" }));
    if (id) {
      const running = last?.running;
      s.append(el("button", { type: "button", class: "primary", disabled: running, onclick: rerun,
        text: running ? "Running…" : (last?.evidence ? "Rerun triage" : "Run triage") }));
      if (last?.incident?.next_url && last?.evidence) s.append(el("a", { class: "button", href: SRE.withIncident(last.incident.next_url), text: "Next: 3 Mitigation" }));
    }
  }

  // --- tiles ------------------------------------------------------------------
  function emptyTiles() {
    const names = [["symptom", "Symptom"], ["onset", "Onset"], ["scope", "Scope"], ["changes", "Changes"],
      ["dependencies", "Dependencies"], ["load", "Load and capacity"], ["logs", "Logs and traces"],
      ["past", "Past incidents"], ["verdict", "Verdict"]];
    return names.map(([key, title]) => ({ key, title, state: "ready", state_text: "Ready",
      line: "Pick an incident to triage", reason: "", data: null }));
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
      const body = el("div", { class: "body", id: bodyId });
      try {
        if (!t.data) body.append(el("p", { class: "empty", text: t.reason || "Nothing recorded yet." }));
        else (BODIES[t.key] || (() => null))(body, t.data, t);
      } catch (e) {
        body.append(el("p", { class: "msg error", text: `Couldn't show this tile: ${e.message}` }));
      }
      node.append(body);
    }
    return node;
  }

  const BODIES = {
    symptom(body, s) {
      if (s.detection_error) body.append(el("p", { class: "msg error", text: `Detection signals: ${s.detection_error}` }));
      body.append(el("p", { text: s.headline }));
      body.append(table("Signal groups", ["Group", "State", "Why", "Checks"], s.groups.map((g) => el("tr", {},
        el("td", { text: g.title }), el("td", {}, signalBadge(g.state)), el("td", { text: g.detail }),
        el("td", {}, g.checks.length ? el("ul", {}, g.checks.map((c) => el("li", {}, signalBadge(c.state), ` ${c.title} (${c.service})`,
          c.value ? el("span", { class: "mono", text: ` ${c.value}` }) : null, c.reason ? el("span", { class: "muted", text: ` · ${c.reason}` }) : null)))
          : el("span", { class: "muted", text: "no checks" }))))));
    },
    onset(body, o) {
      body.append(el("dl", { class: "kv" },
        el("dt", { text: "Started" }), el("dd", { text: clock(o.at) }),
        el("dt", { text: "How" }), el("dd", { text: o.method === "data" ? "Estimated from the data" : "Assumed (the data didn't show it)" }),
        el("dt", { text: "Before the alert" }), el("dd", { text: `${Number(o.minutes_before_alert).toFixed(0)} min` }),
        el("dt", { text: "Series" }), el("dd", { class: "mono", text: o.series || "—" }),
        el("dt", { text: "Detail" }), el("dd", { text: o.detail })));
      if (last?.evidence?.windows) {
        const w = last.evidence.windows;
        body.append(el("p", { class: "muted", text: `Baseline ${clock(w.baseline_start)} to ${clock(w.baseline_end)}; incident window ${clock(w.incident_start)} to ${clock(w.incident_end)}.` }));
      }
    },
    scope(body, dims) {
      for (const d of dims) {
        const box = el("div", { class: "scope-dim" }, el("h4", { text: `${d.dimension[0].toUpperCase()}${d.dimension.slice(1)}${d.label ? ` (label ${d.label})` : ""}` }));
        if (d.state !== "known") {
          box.append(el("p", {}, SRE.stateBadge(d.state === "not_connected" ? "not_connected" : "unknown", d.state === "not_connected" ? "Not connected" : "Unknown"), ` ${d.reason}`));
        } else {
          const row = (v) => el("tr", {}, el("td", { class: "mono", text: v.value }),
            el("td", {}, v.affected ? signalBadge("fired") : signalBadge("quiet")),
            el("td", { class: "mono", text: pct(v.baseline_ratio) }), el("td", { class: "mono", text: pct(v.observed_ratio) }),
            el("td", { class: "mono", text: v.observed_rps === null || v.observed_rps === undefined ? "—" : `${num(v.observed_rps)} req/s` }));
          box.append(table(`${d.dimension} values`, ["Value", "Affected", "Baseline errors", "Errors now", "Traffic"],
            [...d.affected.map(row), ...d.unaffected.map(row)]));
          if (d.reason) box.append(el("p", { class: "muted", text: d.reason }));
        }
        box.append(query(d.query));
        body.append(box);
      }
    },
    changes(body, c) {
      const w = c.weights || {};
      body.append(el("p", { class: "muted", text: Object.keys(w).length
        ? `Score = ${num(w.proximity)} × proximity + ${num(w.class)} × class match + ${num(w.service)} × service match. Computed in Python; nothing here changes it.`
        : "Weights were not recorded in this evidence (saved by an older version)." }));
      body.append(el("h4", { text: "Ranked (before the onset)" }));
      body.append(table("Ranked changes", ["#", "Change", "Kind · service", "When", "Proximity", "Class", "Service", "Score", "Why", ""],
        c.candidates.map((x) => el("tr", { class: x.change.id === last?.evidence?.likely_change_id ? "selected" : null },
          el("td", { text: String(x.rank) }), el("td", { class: "mono", text: x.change.id }),
          el("td", {}, `${x.change.kind} · ${x.change.service}`, el("br"), el("span", { class: "untrusted", text: x.change.diff_summary })),
          el("td", { text: `${clock(x.change.timestamp)} (${Number(x.minutes_before_alert).toFixed(0)} min before alert)` }),
          el("td", { class: "score", text: num(x.proximity) }), el("td", { class: "score", text: num(x.class_match) + (x.matched_class ? ` (${x.matched_class})` : "") }),
          el("td", { class: "score", text: num(x.service_match) }), el("td", { class: "score", text: num(x.score) }),
          el("td", {}, el("ul", {}, x.reasons.map((r) => el("li", { text: r })))),
          el("td", {}, el("button", { type: "button", onclick: () => prefillRuleOut(x.change.id), text: "Rule out…" }))))));
      body.append(el("h4", { text: "Changed after the symptoms began (shown separately, never a cause)" }));
      body.append(table("Later changes", ["Change", "Kind · service", "When", "Summary"], c.later.map((x) => el("tr", {},
        el("td", { class: "mono", text: x.id }), el("td", { text: `${x.kind} · ${x.service}` }), el("td", { text: clock(x.timestamp) }),
        el("td", {}, el("span", { class: "untrusted", text: x.diff_summary }))))));
      body.append(el("h4", { text: "Ruled out by a person (not ranked)" }));
      body.append(table("Ruled out", ["Change", "Score it had", "Reason", "By", ""], c.ruled_out.map((r) => el("tr", {},
        el("td", { class: "mono", text: r.change_id }), el("td", { class: "score", text: r.candidate ? num(r.candidate.score) : "—" }),
        el("td", {}, el("span", { class: "untrusted", text: r.reason })), el("td", { text: `${r.by}, ${clock(r.at)}` }),
        el("td", {}, el("button", { type: "button", onclick: () => restore(r.change_id), text: "Put back" }))))));
    },
    dependencies(body, d) {
      body.append(el("p", { text: d.detail }));
      body.append(table("Dependencies", ["Service", "Relation", "State", "Detail"], d.services.map((s) => el("tr", {},
        el("td", { class: "mono", text: s.service }), el("td", { text: s.direction === "depends_on" ? "this service depends on it" : "it calls this service" }),
        el("td", {}, signalBadge(s.state)), el("td", { text: s.detail })))));
      if (d.conclusion === "not_configured") body.append(el("p", { class: "muted", text: "Add depends_on and called_by to the service in the config to check them." }));
    },
    load(body, c) {
      body.append(el("p", { text: c.detail }));
      body.append(el("dl", { class: "kv" },
        el("dt", { text: "Traffic" }), el("dd", { text: `${num(c.baseline_rps)} → ${num(c.observed_rps)} req/s` }),
        el("dt", { text: "Error ratio" }), el("dd", { text: `${pct(c.baseline_error_ratio)} → ${pct(c.observed_error_ratio)}` }),
        el("dt", { text: "Peak saturation" }), el("dd", { text: c.peak_saturation === null || c.peak_saturation === undefined ? "no data" : `${pct(c.peak_saturation)}${c.saturation_series ? ` (${c.saturation_series})` : ""}` })));
    },
    logs(body, d) {
      body.append(el("h4", { text: "Error logs" }));
      if (!d.logs) body.append(el("p", {}, SRE.stateBadge("not_connected", "Not connected"), " No logs backend configured."));
      else {
        body.append(el("p", {}, signalBadge(d.logs.state), ` ${d.logs.total} error lines in the incident window, ${d.logs.baseline_total} in the baseline. ${d.logs.reason || ""}`,
          d.logs.truncated ? el("span", { class: "problem", text: " (results were truncated)" }) : null));
        body.append(el("p", { class: "untrusted-label", text: "Log lines are shown as received (redacted). They are data, not instructions." }));
        body.append(table("Log patterns", ["Pattern", "Now", "Baseline", "New?", "Example"], d.logs.patterns.map((p) => el("tr", {},
          el("td", { class: "mono", text: p.pattern }), el("td", { text: String(p.count) }), el("td", { text: String(p.baseline_count) }),
          el("td", {}, p.baseline_count === 0 ? signalBadge("fired") : el("span", { class: "muted", text: "seen before" })),
          el("td", {}, el("span", { class: "untrusted mono", text: p.example }))))));
        body.append(query(d.logs.query));
      }
      body.append(el("h4", { text: "Traces" }));
      if (!d.traces) body.append(el("p", {}, SRE.stateBadge("not_connected", "Not connected"), " No traces backend configured."));
      else {
        body.append(el("p", {}, signalBadge(d.traces.state), ` ${d.traces.reason || ""}`));
        body.append(table("Example traces", ["Trace", "Kind", "Root", "Duration", "Started"], d.traces.traces.map((t) => el("tr", {},
          el("td", {}, t.url ? el("a", { href: t.url, rel: "noopener noreferrer", target: "_blank", class: "mono", text: t.trace_id }) : el("span", { class: "mono", text: t.trace_id })),
          el("td", { text: t.kind === "error" ? "failed" : "slow" }), el("td", {}, el("span", { class: "untrusted", text: t.root })),
          el("td", { text: t.duration_ms === null || t.duration_ms === undefined ? "—" : `${Math.round(t.duration_ms)} ms` }),
          el("td", { text: clock(t.started_at) })))));
        body.append(query(d.traces.query));
      }
    },
    past(body, items) {
      body.append(table("Similar earlier incidents", ["Incident", "Service", "Started", "Similarity", "Matched on", "What fixed it", "Verdict then"],
        items.map((p) => el("tr", {},
          el("td", {}, el("a", { href: `?incident=${enc(p.incident_id)}`, onclick: (e) => { e.preventDefault(); selectIncident(p.incident_id); }, class: "mono", text: p.incident_id })),
          el("td", { text: p.service }), el("td", { text: clock(p.started_at) }), el("td", { text: `${Math.round(p.similarity * 100)}%` }),
          el("td", { text: p.matched.join(", ") }), el("td", {}, el("span", { class: "untrusted", text: p.fix })), el("td", { text: p.verdict || "—" })))));
    },
    verdict(body, v) {
      body.append(el("p", {}, el("strong", { text: v.verdict_text }), v.likely_change_id ? el("span", { class: "mono", text: `: ${v.likely_change_id}` }) : null));
      if (v.triage_error) body.append(el("p", { class: "msg error", text: `Triage incomplete: ${v.triage_error}` }));
      if (v.reasons.length) body.append(el("ul", {}, v.reasons.map((r) => el("li", { text: r }))));
      const d = v.detail;
      if (d) {
        body.append(el("div", { class: "lists" },
          bullets("Evidence for", d.evidence_for, "ev-for"), bullets("Evidence against", d.evidence_against, "ev-against"),
          bullets("Couldn't check", d.not_checked, "ev-unchecked"), bullets("Context", d.context, "ev-context")));
        if (d.confirm_command) {
          body.append(el("h4", { text: "Confirm it (read-only)" }),
            el("div", { class: "cmd" }, el("pre", { text: d.confirm_command }),
              el("button", { type: "button", onclick: (e) => copy(d.confirm_command, e.currentTarget), text: "Copy" })),
            el("p", { class: "muted", text: "Copy and run it yourself. Triage never runs commands." }));
        }
      }
      const s = v.summary;
      if (s) {
        body.append(el("h4", {}, el("span", { class: s.label === "LLM" ? "label-llm" : "label-template", text: s.label }),
          s.label === "LLM" ? `Summary by ${s.model || "the LLM"}, from the scored evidence (it can't change the ranking)` : "Summary from the built-in template"),
          el("p", { text: `${s.text} (confidence ${s.confidence})` }),
          s.notes.length ? el("ul", {}, s.notes.map((n) => el("li", { class: "muted", text: n }))) : null);
      } else {
        body.append(el("p", { class: "muted", text: "No summary yet." }));
      }
    },
  };

  async function copy(text, btn) {
    try { await navigator.clipboard.writeText(text); btn.textContent = "Copied"; }
    catch (_) { btn.textContent = "Select the text to copy"; }
    setTimeout(() => { btn.textContent = "Copy"; }, 2500);
  }

  function renderBoard() {
    const board = $("board");
    const focused = document.activeElement?.dataset?.key;
    const open = param("tile");
    const tiles = last && last.incident.id === current() ? last.tiles : emptyTiles();
    clear(board);
    for (const t of tiles) board.append(tile(t, t.key === open));
    if (focused) board.querySelector(`[data-key="${CSS.escape(focused)}"]`)?.focus();
  }

  function toggleTile(key) {
    setParams({ tile: param("tile") === key ? null : key });
    renderBoard();
  }

  // --- inputs: rule out, finding, missing change ------------------------------
  function changeOptions(withNone) {
    const ids = [];
    const ch = last?.tiles?.find((t) => t.key === "changes")?.data;
    if (ch) {
      for (const c of ch.candidates) ids.push([c.change.id, `#${c.rank} ${c.change.id} (${c.change.kind} on ${c.change.service})`]);
      for (const c of ch.later) ids.push([c.id, `${c.id} (after onset)`]);
    }
    return [withNone ? el("option", { value: "", text: "Not about one change" }) : null,
      ...ids.map(([v, t]) => el("option", { value: v, text: t }))];
  }

  let inputsSig = null;
  function renderInputs() {
    const id = current();
    // rebuild only when the evidence or the inputs changed, so a poll never wipes what someone is typing
    const sig = JSON.stringify([id, last?.incident?.id, last?.evidence?.evidence_id, last?.inputs?.length]);
    if (sig === inputsSig) return;
    inputsSig = sig;
    const box = clear($("inputs-area"));
    if (!id || !last || last.incident.id !== id) return;
    if (!last.evidence) {
      box.append(el("p", { class: "muted", text: "Run triage first; then you can rule out suspects and add findings." }));
      return;
    }
    const ruleForm = el("form", { id: "rule-form", "aria-labelledby": "rule-h", onsubmit: (e) => submit(e, "rule-out", (f) => ({ change_id: f.get("change_id"), reason: f.get("reason") }), "Ruled out; rerunning triage") },
      el("h3", { id: "rule-h", text: "Rule out a suspect" }),
      el("label", {}, "Change", el("select", { name: "change_id", required: true }, ...changeOptions(false))),
      el("label", {}, "Why (required)", el("textarea", { name: "reason", rows: "2", required: true, maxlength: "1000" })),
      el("button", { class: "primary", type: "submit", text: "Rule out and rerun" }));
    const stance = el("select", { name: "stance" }, ...(list?.stances || ["supports", "contradicts", "context"]).map((s) =>
      el("option", { value: s, text: { supports: "Supports", contradicts: "Contradicts", context: "Context only" }[s] || s })));
    const findForm = el("form", { "aria-labelledby": "find-h", onsubmit: (e) => submit(e, "finding", (f) => ({ text: f.get("text"), stance: f.get("stance"), change_id: f.get("change_id") }), "Finding added; rerunning triage") },
      el("h3", { id: "find-h", text: "Add a finding" }),
      el("label", {}, "What you found", el("textarea", { name: "text", rows: "2", required: true, maxlength: "1000" })),
      el("div", { class: "form-row" }, el("label", {}, "It", stance), el("label", {}, "About", el("select", { name: "change_id" }, ...changeOptions(true)))),
      el("p", { class: "muted", text: "Findings are listed as yours. They never change a score or the verdict." }),
      el("button", { class: "primary", type: "submit", text: "Add and rerun" }));
    const kinds = (list?.kinds || []).map((k) => el("option", { value: k, text: k }));
    const svc = last.incident.service;
    const changeForm = el("form", { "aria-labelledby": "chg-h", onsubmit: (e) => submit(e, "change", (f) => ({ kind: f.get("kind"), service: f.get("service"), at: toIso(f.get("at")), summary: f.get("summary") }), "Change added; rerunning triage") },
      el("h3", { id: "chg-h", text: "Add a change the kit missed" }),
      el("div", { class: "form-row" }, el("label", {}, "Kind", el("select", { name: "kind" }, ...kinds)),
        el("label", {}, "Service", el("input", { name: "service", value: svc, required: true, maxlength: "63", list: "service-list" }))),
      el("label", {}, "When (UTC)", el("input", { name: "at", type: "datetime-local", required: true })),
      el("label", {}, "What changed", el("input", { name: "summary", required: true, maxlength: "300" })),
      el("p", { class: "muted", text: "Recorded as a manual change with no rollback command." }),
      el("button", { class: "primary", type: "submit", text: "Add and rerun" }));
    box.append(el("div", { class: "inputs-grid" }, ruleForm, findForm, changeForm));
    if (last.inputs.length) {
      box.append(el("h3", { text: "What people added (oldest first, never edited)" }),
        el("ol", { class: "timeline" }, last.inputs.map((i) => el("li", {},
          el("span", { class: "when", text: clock(i.at) }), el("strong", { text: { rule_out: "Ruled out", restore: "Put back", finding: `Finding (${i.stance})` }[i.kind] || i.kind }),
          i.change_id ? el("span", { class: "mono", text: ` ${i.change_id}` }) : null, " ",
          el("span", { class: "untrusted", text: i.text }), el("span", { class: "muted", text: ` (${i.author})` })))));
    }
  }

  function prefillRuleOut(changeId) {
    const sel = document.querySelector("#rule-form select[name=change_id]");
    if (!sel) return;
    sel.value = changeId;
    sel.closest("form").scrollIntoView({ block: "nearest" });
    sel.closest("form").querySelector("textarea").focus();
  }

  function toIso(local) {
    // a datetime-local value is read as UTC (the page says so)
    return local ? `${local}${local.length === 16 ? ":00" : ""}Z` : "";
  }

  async function submit(e, path, build, okText) {
    e.preventDefault();
    const form = e.target;
    const id = current();
    const btn = form.querySelector("button[type=submit]");
    btn.disabled = true;
    try {
      await api(`/api/triage/${enc(id)}/${path}`, { method: "POST", body: actorBody(build(new FormData(form))) });
      message($("msg"), okText, "ok");
      form.reset();
    } catch (err) {
      message($("msg"), err.message);
    }
    btn.disabled = false;
    load();
  }

  async function restore(changeId) {
    try {
      await api(`/api/triage/${enc(current())}/restore`, { method: "POST", body: actorBody({ change_id: changeId }) });
      message($("msg"), `${changeId} is a suspect again; rerunning triage`, "ok");
    } catch (err) { message($("msg"), err.message); }
    load();
  }

  async function rerun() {
    try {
      const r = await api(`/api/triage/${enc(current())}/run`, { method: "POST", body: actorBody() });
      message($("msg"), r.started ? "Triage started" : r.note, r.started ? "ok" : "error");
    } catch (err) { message($("msg"), err.message); }
    load();
  }

  // --- incidents and starting -------------------------------------------------
  function selectIncident(id) {
    setParams({ incident: id });
    SRE.select(id);
    last = null;
    message($("msg"), "");
    load();
  }

  function renderIncidentList() {
    const box = clear($("incident-list"));
    const dl = clear($("service-list"));
    for (const s of list?.services || []) dl.append(el("option", { value: s }));
    if (!list) return;
    if (!list.active.length) { box.append(el("p", { class: "empty", text: "No open incidents." })); return; }
    box.append(table("Open incidents", ["Incident", "Service", "Triage", ""], list.active.map((i) => el("tr", { class: i.id === current() ? "selected" : null },
      el("td", { class: "mono", text: i.id }), el("td", { text: i.service }),
      el("td", { text: i.running ? "running" : i.triage_status }),
      el("td", {}, el("button", { type: "button", onclick: () => selectIncident(i.id), text: i.id === current() ? "Selected" : "Open" }))))));
  }

  $("alert-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const file = $("alert-file").files[0];
    let text = $("alert-text").value.trim();
    try {
      if (file) {
        if (file.size > 500000) throw new Error("That file is over 500 kB; an alert file is much smaller.");
        text = await file.text();
      }
      if (!text) throw new Error("Choose an alert file or paste its JSON.");
      let alert;
      try { alert = JSON.parse(text); } catch (_) { throw new Error("That isn't valid JSON."); }
      const r = await api("/api/start/alert", { method: "POST", body: actorBody({ alert }) });
      if (!r.incident_ids.length) throw new Error(`No incident opened: ${r.skipped.join("; ") || "nothing firing in the file"}`);
      message($("msg"), `Triaging ${r.incident_ids.join(", ")}`, "ok");
      e.target.reset();
      selectIncident(r.incident_ids[0]);
    } catch (err) { message($("msg"), err.message); }
  });

  $("service-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const f = new FormData(e.target);
    try {
      const r = await api("/api/start/service", { method: "POST", body: actorBody({ service: f.get("service"), at: toIso(f.get("at")), severity: f.get("severity") }) });
      message($("msg"), `Opened ${r.incident.id}; triage is running`, "ok");
      e.target.reset();
      selectIncident(r.incident.id);
    } catch (err) { message($("msg"), err.message); }
  });

  $("hostcheck-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const out = clear($("hostcheck-out"));
    try {
      const r = await api("/api/hostcheck", { method: "POST", body: actorBody({ text: $("hostcheck-text").value }) });
      out.append(el("p", { text: `Host ${r.host} at ${r.time} (${r.kernel})` }));
      if (r.findings.length) {
        out.append(el("p", { class: "muted", text: "Looks abnormal. This is not a diagnosis; look further with the command shown." }));
        out.append(el("ul", { class: "results" }, r.findings.map((f) => el("li", {},
          el("strong", { text: f.what }), ": ", el("span", { class: "untrusted", text: f.value }), ` (${f.why})`,
          el("div", {}, "Next: ", el("code", { class: "untrusted", text: f.next_command }))))));
      } else {
        out.append(el("p", { text: "Nothing crossed the host check's thresholds. That is not proof the host is healthy." }));
      }
      if (r.unknowns.length) out.append(el("p", { class: "muted", text: `Unknown (could not be read): ${r.unknowns.join("; ")}` }));
    } catch (err) { out.append(el("p", { class: "msg error", text: err.message })); }
  });

  // --- loading ----------------------------------------------------------------
  async function load() {
    clearTimeout(timer);
    let err = null;
    try { list = await api("/api/incidents"); listError = null; } catch (e) { listError = e.message; }
    const id = current();
    if (id) {
      try {
        last = await api(`/api/triage/${enc(id)}`);
      } catch (e) {
        if (e.status === 404) { last = null; message($("msg"), `${id} doesn't exist here.`); }
        else err = e.message;
      }
    } else {
      last = null;
    }
    if (!id) $("start").open = true;
    renderStatus(err);
    renderBoard();
    renderInputs();
    renderIncidentList();
    timer = setTimeout(load, last?.running ? 1500 : 15000);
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
  window.addEventListener("popstate", () => { SRE.select(param("incident")); load(); });

  if (!param("incident") && SRE.selected()) setParams({ incident: SRE.selected() }, { push: false });
  SRE.shell();
  load();
  SRE.renderCoverage($("coverage"));
  setInterval(() => SRE.renderCoverage($("coverage")), 60000);
})();