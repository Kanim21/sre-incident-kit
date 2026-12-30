/* Response dashboard. Nine tiles; each expands in place (?tile=). Who is on call, every page
   attempt, gaps in cover and what is due are worked out on the server; this page lays them out
   and sends your requests. Incident text, chat messages, names and drafts are inserted with
   textContent only. A public update is approved only as the exact text the server checked. */
"use strict";
(() => {
  const { el, clear, api, stateLabel, clock, since, param, setParams, message, stack } = SRE;
  const demo = SRE.mode === "demo";
  const $ = (id) => document.getElementById(id);
  let last = null;        // last /api/response answer
  let timer = null;
  let dirty = false;      // something typed in a tile and not sent yet
  let preview = null;     // the server's check of a public update: {text, sha256, flags, removed, title, incident}

  const body = (extra = {}) => ({ actor: SRE.actor(), ...extra });
  const incident = () => SRE.selected();
  const plural = (n, w) => `${n} ${w}${n === 1 ? "" : "s"}`;

  function badge(cls, text) {
    return el("span", { class: `badge s-${cls}` }, el("span", { "aria-hidden": "true", text: SRE.ICONS[cls] || "?" }), text);
  }
  const ATTEMPT = { sent: "ready", delivered: "done", failed: "needs_attention", unknown: "unknown", sending: "unknown" };
  const attemptBadge = (a) => badge(ATTEMPT[a.status] || "unknown", a.status_text || "Unknown");

  function table(caption, heads, rows) {
    if (!rows.length) return el("p", { class: "empty", text: `${caption}: none.` });
    return el("div", { class: "table-wrap" }, stack(el("table", {},
      el("caption", { class: "sr-only", text: caption }),
      el("thead", {}, el("tr", {}, heads.map((h) => el("th", { scope: "col", text: h })))),
      el("tbody", {}, rows))));
  }
  const section = (title, ...children) => el("div", { class: "lbox" }, el("h4", { text: title }), ...children);
  const u = (text) => el("span", { class: "untrusted", text: text ?? "" });
  const when = (ts) => (ts ? `${clock(ts)} (${since(ts)})` : "never");

  async function post(path, payload, okText) {
    try {
      const r = await api(`/api/response/${path}`, { method: "POST", body: body(payload) });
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
  const button = (text, onclick, extra = {}) => el("button", { type: "button", text, onclick, ...extra });
  const options = (pairs, chosen) => pairs.map(([v, t]) => el("option", { value: v, text: t, selected: v === chosen }));
  const peopleOptions = () => last.oncall.people.map((p) => [p.key, p.name]);

  function needIncident(b, what) {
    b.append(el("p", { class: "empty", text: `Pick an incident (below the tiles, or in Active incidents) to ${what}.` }));
  }

  // --- status line ------------------------------------------------------------
  function renderStatus(err) {
    const s = clear($("status"));
    s.append(el("span", { class: `mode ${demo ? "demo" : "live"}`, text: demo ? "DEMO" : "LIVE" }));
    if (last && !last.error) {
      const w = last.worker;
      if (!w.enabled) s.append(el("span", { class: "problem", text: "Paging loop off in this copy" }));
      else if (w.error) s.append(el("span", { class: "bad", text: `Paging loop failed: ${w.error}` }));
      else if (w.last_tick) s.append(el("span", { text: `Paging loop checked ${since(w.last_tick)}${w.leader === false ? " (another copy is paging)" : ""}` }));
      else s.append(el("span", { class: "problem", text: "Paging loop not started yet" }));
      const waiting = last.active.filter((i) => i.escalation?.state === "paging").length;
      if (waiting) s.append(el("span", { class: "bad", text: `${plural(waiting, "incident")} not acknowledged` }));
      if (!last.delivery.heartbeat.configured) s.append(el("span", { class: "bad", text: "No heartbeat: nothing outside this tool will notice if it stops" }));
      const q = last.delivery.queued.length;
      if (q) s.append(el("span", { class: "problem", text: `${plural(q, "message")} queued` }));
      if (demo) s.append(el("span", { class: "muted", text: "Every page and message is simulated" }));
    } else if (last?.error) {
      s.append(el("span", { class: "bad", text: `Couldn't read: ${last.error}` }));
    }
    if (err) s.append(el("span", { class: "bad", text: `Can't refresh: ${err}${last ? " (showing the last result)" : ""}` }));
  }

  // --- tiles ------------------------------------------------------------------
  const TILE_NAMES = [["active", "Active incidents"], ["oncall", "On-call"], ["paging", "Paging"], ["chat", "Slack and Teams"],
    ["roles", "Roles and tasks"], ["updates", "Updates"], ["status", "Status page"], ["followups", "Follow-ups"],
    ["delivery", "Delivery health"]];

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
        if (!last || last.error) b.append(el("p", { class: "empty", text: last?.error || "Loading…" }));
        else BODIES[t.key](b);
      } catch (e) {
        b.append(el("p", { class: "msg error", text: `Couldn't show this tile: ${e.message}` }));
      }
      node.append(b);
    }
    return node;
  }

  function pickButton(id) {
    return button(incident() === id ? "Selected" : "Select", () => { SRE.select(id); setParams({ incident: id }); load(); },
      { disabled: incident() === id });
  }

  function incidentFacts(i) {
    return el("ul", { class: "results" },
      el("li", {}, el("strong", { text: "Severity: " }), i.severity, i.pages ? " (pages)" : " (does not page)"),
      el("li", {}, el("strong", { text: "State: " }), i.status),
      el("li", {}, el("strong", { text: "Lead: " }), i.lead || "not assigned"),
      el("li", {}, el("strong", { text: "Roles: " }), Object.entries(i.roles).map(([k, v]) => `${last.roles[k]}: ${v}`).join("; ") || "none assigned"),
      el("li", {}, el("strong", { text: "Next update due: " }), i.next_update_due ? `${clock(i.next_update_due)}${i.update_overdue ? " (overdue)" : ""}` : "none (resolved)"),
      el("li", {}, el("strong", { text: "Open for: " }), i.open_for));
  }

  const BODIES = {
    active(b) {
      b.append(table("Open incidents", ["Incident", "Severity", "State", "Lead", "Next update", "Open for", ""],
        last.active.map((i) => el("tr", { class: i.update_overdue ? "failed" : "" },
          el("td", {}, el("span", { class: "mono", text: i.id }), el("br"), u(i.title)),
          el("td", { text: i.severity }), el("td", { text: i.status + (i.escalation?.state === "paging" ? " (paging)" : "") }),
          el("td", { text: i.lead || "none" }),
          el("td", { text: i.next_update_due ? `${clock(i.next_update_due)}${i.update_overdue ? " overdue" : ""}` : "" }),
          el("td", { text: i.open_for }), el("td", {}, pickButton(i.id))))));
      const sel = last.selected;
      if (sel) {
        b.append(section(`Selected: ${sel.id}`, incidentFacts(sel),
          sel.status === "open" ? button("Acknowledge", () => post("ack", { incident_id: sel.id }, "Acknowledged: paging stopped")) : null));
      }
    },

    oncall(b) {
      const oc = last.oncall;
      if (!oc.rotations.length) {
        b.append(el("p", { class: "empty", text: "No rotations. Add response.people and response.rotations to the config (see config.example.yaml)." }));
        return;
      }
      b.append(table("Who is on call", ["Rotation", "Now", "Until", "Next", "From"], oc.rotations.map((r) => el("tr", {},
        el("td", {}, el("strong", { text: r.key }), el("br"), el("span", { class: "muted", text: `${r.timezone}${r.hours ? `, ${r.hours}` : ""}${r.days.length < 7 ? ` ${r.days.join(" ")}` : ""}` })),
        el("td", { text: r.now.person ? `${r.now.person.name}${r.now.source !== "rotation" ? ` (${r.now.source})` : ""}` : `nobody (${r.now.source})` }),
        el("td", { text: r.now.until_local || "" }),
        el("td", { text: r.next ? (r.next.person ? `${r.next.person.name}${r.next.source !== "rotation" ? ` (${r.next.source})` : ""}` : `nobody (${r.next.source})`) : "" }),
        el("td", { text: r.next?.since_local || "" })))));
      b.append(section("Gaps in cover (next 7 days)", oc.gaps.length
        ? el("ul", { class: "results" }, oc.gaps.map((g) => el("li", {}, g.planned ? badge("ready", "Planned") : badge("needs_attention", "Gap"), " ", g.text)))
        : el("p", { text: "None: every rotation and the first escalation step has someone reachable." })));
      b.append(section("People", el("ul", { class: "results" }, oc.people.map((p) => el("li", {},
        `${p.name} (${p.timezone}): `, p.channels.length ? p.channels.join(", ") : el("span", { class: "bad", text: "no channel reaches them" }))))));
      b.append(section("Overrides and swaps", table("Overrides", ["Rotation", "Person", "From (UTC)", "To (UTC)", "Reason", ""],
        oc.overrides.map((o) => el("tr", {}, el("td", { text: o.rotation }), el("td", { text: o.person }),
          el("td", { text: o.start.slice(0, 16).replace("T", " ") }), el("td", { text: o.end.slice(0, 16).replace("T", " ") }),
          el("td", {}, u(`${o.swap_id ? "swap: " : ""}${o.reason || ""}`)),
          el("td", {}, button("Cancel", () => post("override/cancel", { id: o.id }, o.swap_id ? "Swap cancelled (both halves)" : "Override cancelled"))))))));
      const rots = oc.rotations.map((r) => [r.key, r.key]);
      b.append(el("div", { class: "lgrid" },
        section("Add an override", form((f) => post("override", { rotation: f.get("rotation"), person: f.get("person"), start: f.get("start"), end: f.get("end"), reason: f.get("reason") }, "Override added"),
          el("div", { class: "row" }, el("label", {}, "Rotation", el("select", { name: "rotation" }, options(rots))),
            el("label", {}, "Covered by", el("select", { name: "person" }, options(peopleOptions())))),
          el("div", { class: "row" }, el("label", {}, "From (UTC)", el("input", { type: "datetime-local", name: "start", required: true })),
            el("label", {}, "To (UTC)", el("input", { type: "datetime-local", name: "end", required: true }))),
          el("label", {}, "Reason", el("input", { name: "reason", maxlength: "200" })),
          el("button", { type: "submit", text: "Add override" }))),
        section("Swap shifts", form((f) => post("swap", { rotation: f.get("rotation"), a: f.get("a"), a_start: f.get("a_start"), a_end: f.get("a_end"), b: f.get("b"), b_start: f.get("b_start"), b_end: f.get("b_end"), reason: f.get("reason") }, "Swap added"),
          el("label", {}, "Rotation", el("select", { name: "rotation" }, options(rots))),
          el("div", { class: "row" }, el("label", {}, "Person A covers", el("select", { name: "a" }, options(peopleOptions()))),
            el("input", { type: "datetime-local", name: "a_start", required: true, "aria-label": "A from (UTC)" }),
            el("input", { type: "datetime-local", name: "a_end", required: true, "aria-label": "A to (UTC)" })),
          el("div", { class: "row" }, el("label", {}, "Person B covers", el("select", { name: "b" }, options(peopleOptions()))),
            el("input", { type: "datetime-local", name: "b_start", required: true, "aria-label": "B from (UTC)" }),
            el("input", { type: "datetime-local", name: "b_end", required: true, "aria-label": "B to (UTC)" })),
          el("label", {}, "Reason", el("input", { name: "reason", maxlength: "200" })),
          el("button", { type: "submit", text: "Add swap" })))));
    },

    paging(b) {
      const sel = last.selected;
      if (!sel) {
        const live = last.active.filter((i) => i.escalation);
        b.append(table("Escalations", ["Incident", "State", "Note", ""], live.map((i) => el("tr", {},
          el("td", { class: "mono", text: i.id }), el("td", { text: i.escalation.state }), el("td", {}, u(i.escalation.note)), el("td", {}, pickButton(i.id))))));
        needIncident(b, "see each page attempt and acknowledge");
        return;
      }
      const esc = sel.escalation;
      b.append(el("p", {}, el("strong", { text: `${sel.id}: ` }),
        !esc ? (sel.pages ? "not paged yet (the loop starts it within a few seconds)" : `does not page: only ${sel.page_severities.join(", ")} incidents page by default`)
          : `${esc.state}, round ${esc.round}. ${esc.note || ""}${esc.state === "paging" && esc.next_at ? ` Next step ${clock(esc.next_at)}.` : ""}`));
      if (sel.handoff === "pagerduty") b.append(el("p", { class: "muted", text: "Hand-off mode: PagerDuty runs the escalation; acknowledgments here are forwarded to it." }));
      b.append(el("p", { class: "muted caveat", text: "Sent means the provider accepted it, not that a person saw it. Paging continues until someone acknowledges." }));
      const actions = el("div", { class: "row" });
      if (sel.status === "open") actions.append(button("Acknowledge", () => post("ack", { incident_id: sel.id }, "Acknowledged: paging stopped")));
      if (esc?.state === "paging") {
        actions.append(button("Escalate now", () => post("escalate", { incident_id: sel.id }, "Escalated to the next step")));
        actions.append(button("Page again from step 1", () => post("repage", { incident_id: sel.id }, "Paging again from the first step")));
      } else if (sel.status !== "resolved") {
        actions.append(button(sel.status === "acknowledged" ? "Page for more help" : "Page anyway", () => post("page-anyway", { incident_id: sel.id }, "Paging started")));
      }
      b.append(actions);
      b.append(section("Escalation policy (who it reaches now)", table("Steps", ["Step", "Targets", "Wait", "Now"], sel.steps.map((s) => el("tr", {},
        el("td", { text: String(s.index + 1) }), el("td", { text: s.targets.join(", ") }), el("td", { text: `${s.wait_minutes} min` }),
        el("td", { text: s.now.join(", ") || `nobody: ${s.empty.join("; ")}` }))))));
      b.append(section("Every attempt", table("Attempts", ["When", "Round", "Step", "Person", "Channel", "Result", "Detail", ""],
        sel.attempts.map((a) => el("tr", { class: a.status === "failed" ? "failed" : "" },
          el("td", { text: clock(a.created_at) }), el("td", { text: String(a.round ?? "") }), el("td", { text: a.step == null ? "" : String(a.step + 1) }),
          el("td", { text: a.person_name || "nobody" }), el("td", { text: a.channel || "" }), el("td", {}, attemptBadge(a)),
          el("td", {}, u(`${a.detail || ""}${a.simulated && !/simulated/i.test(a.detail || "") ? " (simulated)" : ""}`)),
          el("td", {}, a.status === "failed" && a.person && sel.status === "open" ? button("Retry", () => post("retry", { kind: "page", id: a.id }, "Retried")) : null))))));
    },

    chat(b) {
      b.append(el("ul", { class: "results" },
        el("li", {}, el("strong", { text: "Slack: " }), last.slack.ready ? last.slack.detail : el("span", { class: "problem", text: last.slack.detail }),
          last.worker.socket ? ` (commands: ${last.worker.socket})` : ""),
        el("li", {}, el("strong", { text: "Teams: " }), last.teams.ready ? `${last.teams.detail} (outgoing notifications only)` : el("span", { class: "problem", text: last.teams.detail }))));
      b.append(el("p", { class: "muted", text: "In Slack: /incident declare, ack, severity, lead, update, resolve. Fixes to live systems are never approved from chat: chat links to the Mitigation tool." }));
      const sel = last.selected;
      if (!sel) { needIncident(b, "create or link its channel"); return; }
      const ch = sel.channel;
      if (ch) {
        b.append(el("p", {}, `Incident channel: #${ch.name || ch.channel_id} (${ch.channel_id})${ch.simulated ? ", simulated" : ""}`));
        b.append(el("div", { class: "row" }, button("Invite responders", () => post("channel/invite", { incident_id: sel.id }, (r) => r.invited.length ? `Invited ${r.invited.join(", ")}` : "Nobody to invite (no Slack user set)"))));
      } else {
        b.append(el("div", { class: "lgrid" },
          section("Create a channel", button("Create incident channel", () => post("channel/create", { incident_id: sel.id }, (r) => `Created #${r.name}`))),
          section("Link an existing channel", form((f) => post("channel/link", { incident_id: sel.id, channel_id: f.get("channel_id") }, "Linked"),
            el("label", {}, "Channel id (C…)", el("input", { name: "channel_id", maxlength: "24", required: true, pattern: "[CG][A-Z0-9]{2,20}" })),
            el("button", { type: "submit", text: "Link" })))));
      }
      b.append(section("Record a message on the timeline", form((f, t) => post("message", { incident_id: sel.id, text: f.get("text") }, "Added to the timeline").then((r) => { if (r) t.reset(); }),
        el("label", {}, "Message (pasted from chat; in Slack use the message shortcut)", el("textarea", { name: "text", rows: "2", maxlength: "3000", required: true })),
        el("button", { type: "submit", text: "Add to timeline" }))));
      b.append(section("From chat on the timeline", sel.chat_timeline.length
        ? el("ul", { class: "results" }, sel.chat_timeline.map((e) => el("li", {}, `${clock(e.ts)} ${e.author || ""}: `, u(e.text))))
        : el("p", { class: "empty", text: "Nothing yet." })));
      b.append(section("Messages for this incident", table("Messages", ["When", "Where", "Kind", "State", "Text"], sel.outbox.map((o) => el("tr", { class: o.status === "failed" ? "failed" : "" },
        el("td", { text: clock(o.created_at) }), el("td", { text: o.platform }), el("td", { text: o.kind }),
        el("td", { text: o.status === "queued" ? `queued (try ${o.tries + 1})` : o.status + (o.simulated ? " (simulated)" : "") }),
        el("td", {}, u(o.text)))))));
    },

    roles(b) {
      const sel = last.selected;
      if (!sel) { needIncident(b, "assign roles"); return; }
      const roles = Object.entries(last.roles);
      b.append(el("div", { class: "lgrid" },
        section("Assign a role", form((f) => post("role", { incident_id: sel.id, role: f.get("role"), person: f.get("person_name") || f.get("person") }, "Role assigned"),
          el("div", { class: "row" }, el("label", {}, "Role", el("select", { name: "role" }, options(roles))),
            el("label", {}, "Person", el("select", { name: "person" }, options(peopleOptions())))),
          el("label", {}, "Or type a name", el("input", { name: "person_name", maxlength: "64" })),
          el("button", { type: "submit", text: "Assign" }))),
        section("Hand over a role", form((f, t) => post("handover", { incident_id: sel.id, role: f.get("role"), person: f.get("person"), note: f.get("note") }, "Handed over").then((r) => { if (r) t.reset(); }),
          el("div", { class: "row" }, el("label", {}, "Role", el("select", { name: "role" }, options(roles))),
            el("label", {}, "To", el("select", { name: "person" }, options(peopleOptions())))),
          el("label", {}, "Hand-over note: what is done, what is next, what to watch", el("textarea", { name: "note", rows: "2", maxlength: "2000", required: true })),
          el("button", { type: "submit", text: "Hand over" })))));
      b.append(el("div", { class: "lgrid" }, roles.map(([key, name]) => section(`${name}: ${sel.roles[key] || "not assigned"}`,
        el("ul", { class: "checklist" }, sel.checklists[key].map((c) => el("li", {}, el("label", {},
          el("input", { type: "checkbox", checked: c.done, onchange: (e) => post("task", { incident_id: sel.id, role: key, item: c.item, done: e.target.checked }) }),
          ` ${c.item}${c.by ? ` (${c.by})` : ""}`))))))));
      b.append(section("Hand-overs", sel.handovers.length
        ? el("ul", { class: "results" }, sel.handovers.map((h) => el("li", {}, `${clock(h.at)} ${last.roles[h.role]}: ${h.from_person || "nobody"} → ${h.to_person}: `, u(h.note))))
        : el("p", { class: "empty", text: "None yet." })));
    },

    updates(b) {
      const sel = last.selected;
      if (!sel) { needIncident(b, "post an update"); return; }
      b.append(el("p", {}, `Next update due ${sel.next_update_due ? clock(sel.next_update_due) : "never (resolved)"}${sel.update_overdue ? " (overdue)" : ""}. Each update sets the next one ${last.update_interval_minutes} minutes later.`));
      const where = { responders: "the incident channel and the internal status page", managers: "the Slack announcements channel and Teams" };
      b.append(el("div", { class: "lgrid" }, ["responders", "managers"].map((a) => section(`For ${a}`,
        form((f) => post("update", { incident_id: sel.id, audience: a, text: f.get("text") }, (r) => `Posted to ${r.sent_to.join(", ") || "the timeline only"}`),
          el("label", {}, `Draft (goes to ${where[a]}); edit it before posting`, el("textarea", { name: "text", rows: "4", maxlength: "4000", required: true, text: sel.drafts[a] })),
          el("button", { type: "submit", text: `Post ${a} update` }))))));
      b.append(section("For customers", el("p", { text: "Customer updates go on the public status page only after you approve the exact text. Open the Status page tile to check and approve it." }),
        button("Open the Status page tile", () => { setParams({ tile: "status" }); renderBoard(); })));
      b.append(section("Posted", table("Updates", ["When", "For", "By", "Text"], sel.updates.map((x) => el("tr", {},
        el("td", { text: clock(x.created_at) }), el("td", { text: x.audience + (x.auto ? " (automatic)" : "") }),
        el("td", { text: x.approved_by ? `${x.created_by} (approved)` : x.created_by || "" }), el("td", {}, u(x.text)))))));
    },

    status(b) {
      const st = last.status;
      const comps = (m) => table("Components", ["Component", "Now"], m.components.map((c) => el("tr", {},
        el("td", { text: c.name }), el("td", {}, badge(c.impact === "none" ? "done" : "needs_attention", st.impacts[c.impact] || c.impact)))));
      b.append(el("div", { class: "lgrid" }, section("Public page", comps(st.public)), section("Internal page", comps(st.internal))));
      b.append(el("p", { class: "muted", text: `The site is static files you host somewhere else (such as GitHub Pages), so it stays up when your systems are down. ${st.output_dir ? `It is written to ${st.output_dir}.` : "Set response.status_page.output_dir to build it."} ${st.built_at ? `Last built ${clock(st.built_at)}.` : "Not built yet."} Internal updates are ${st.internal_auto ? "automatic" : "posted by a person"}.` }));
      if (st.output_dir) b.append(button("Build the site now", () => post("status/build", {}, (r) => `Wrote ${r.written} files`)));
      const sel = last.selected;
      if (sel) b.append(publicForm(sel));
      else needIncident(b, "draft a public update");
      b.append(maintenanceForm());
      const hist = st.public.history || [];
      b.append(section("Public history", table("History", ["When", "Title", "State"], hist.slice(0, 20).map((h) => el("tr", {},
        el("td", { text: clock(h.created_at) }), el("td", {}, u(h.title)), el("td", { text: h.state }))))));
    },

    followups(b) {
      b.append(table("Open actions from Learning", ["Action", "Owner", "Due", "State", "From"], last.followups.map((f) => el("tr", { class: f.overdue ? "failed" : "" },
        el("td", {}, u(f.title)), el("td", { text: f.owner || "no owner" }), el("td", { text: f.due ? `${f.due}${f.overdue ? " (overdue)" : ""}` : "no date" }),
        el("td", { text: f.status }),
        el("td", {}, last.learning_url ? el("a", { href: `${last.learning_url}?doc=${encodeURIComponent(f.doc_key)}&tile=actions`, text: f.doc_key }) : f.doc_key)))));
    },

    delivery(b) {
      const d = last.delivery;
      if (!d.heartbeat.configured) {
        b.append(el("p", { class: "msg error", text: `No heartbeat is set up. If this tool stops, nothing outside it will notice and pages will be missed. ${d.heartbeat.detail}.` }));
      } else {
        b.append(el("p", { text: `Heartbeat every ${d.heartbeat.interval_seconds} s${d.heartbeat.url ? ` to ${d.heartbeat.url}` : ""}. Last: ${when(d.heartbeat.last?.last_ok_at)}.` }));
      }
      b.append(table("Channels", ["Channel", "Set up", "Last success", "Last failure", "Last test"], d.channels.map((c) => el("tr", {},
        el("td", { text: c.channel }), el("td", {}, c.ready ? badge("ready", "Ready") : badge("not_connected", "Not connected"), " ", el("span", { class: "muted", text: c.ready_detail })),
        el("td", { text: when(c.last_ok_at) }),
        el("td", {}, c.last_fail_at ? `${clock(c.last_fail_at)}: ` : "never", c.last_fail_at ? u(c.last_fail_detail) : null),
        el("td", { text: c.last_test_at ? `${clock(c.last_test_at)} (${c.last_test_ok ? "worked" : "failed"})` : "never tested" })))));
      b.append(el("p", { class: "muted" }, "Send one clearly labeled test only when you choose: ", el("code", { text: d.test_command })));
      b.append(section("Failed pages", table("Failed pages", ["When", "Incident", "Person", "Channel", "Detail", ""], d.failed_pages.map((a) => el("tr", {},
        el("td", { text: clock(a.created_at) }), el("td", { class: "mono", text: a.incident_id || "test" }), el("td", { text: a.person }),
        el("td", { text: a.channel }), el("td", {}, u(a.detail)),
        el("td", {}, a.incident_id && !a.test ? button("Retry", () => post("retry", { kind: "page", id: a.id }, "Retried")) : null))))));
      b.append(section("Failed messages", table("Failed messages", ["When", "Where", "Error", "Text", ""], d.failed_messages.map((o) => el("tr", {},
        el("td", { text: clock(o.created_at) }), el("td", { text: o.platform }), el("td", {}, u(o.last_error)), el("td", {}, u(o.text)),
        el("td", {}, button("Retry", () => post("retry", { kind: "message", id: o.id }, (r) => r.status === "sent" ? "Sent" : "Still failing: it stays queued")) ))))));
      b.append(section("Queued (the chat service is down or slow)", table("Queued", ["When", "Where", "Tries", "Error"], d.queued.map((o) => el("tr", {},
        el("td", { text: clock(o.created_at) }), el("td", { text: o.platform }), el("td", { text: String(o.tries) }), el("td", {}, u(o.last_error || "")))))));
    },
  };

  // --- public updates: check the exact text, then approve exactly that ----------
  function flagsList(p) {
    return el("div", {},
      p.removed.length ? el("div", {}, el("strong", { text: "Removed:" }), el("ul", { class: "results" }, p.removed.map((r) => el("li", {}, `${r.reason}: `, u(r.text))))) : null,
      p.flags.length ? el("div", {}, el("strong", { class: "regress", text: "Check these:" }), el("ul", { class: "results" }, p.flags.map((r) => el("li", {}, badge("needs_attention", "Check"), ` ${r.reason}: `, u(r.text))))) : el("p", { text: "Nothing flagged." }));
  }

  function publicForm(sel) {
    const st = last.status;
    const box = section(`Public update for ${sel.id}`);
    const draftForm = form((f) => {
      api("/api/response/public/preview", { method: "POST", body: body({ text: f.get("text"), title: f.get("title") }) })
        .then((p) => {
          preview = { ...p, incident: sel.id, state: f.get("state"), impact: f.get("impact"), components: f.getAll("components") };
          dirty = true;
          renderBoard();
        })
        .catch((err) => message($("msg"), err.message));
    },
      el("label", {}, "Title", el("input", { name: "title", maxlength: "200", required: true, value: preview?.incident === sel.id ? preview.title : `${(sel.components[0] || "Service")} ${sel.impact === "partial_outage" ? "partial outage" : "degraded performance"}` })),
      el("label", {}, "Text (internal names, hosts, secrets and suspected causes are removed when checked)",
        el("textarea", { name: "text", rows: "3", maxlength: "4000", required: true, text: preview?.incident === sel.id ? preview.text : sel.drafts.customers })),
      el("div", { class: "row" },
        el("label", {}, "State", el("select", { name: "state" }, options(last.public_states.map((s) => [s, s]), preview?.state))),
        el("label", {}, "Impact", el("select", { name: "impact" }, options(last.impacts.map((s) => [s, st.impacts[s] || s]), preview?.state ? preview.impact : sel.impact)))),
      el("fieldset", {}, el("legend", { text: "Components" }), st.components.map((c) => el("label", { class: "inline" },
        el("input", { type: "checkbox", name: "components", value: c.key, checked: preview?.incident === sel.id ? preview.components.includes(c.key) : sel.components.includes(c.key) }), ` ${c.name}`))),
      el("button", { type: "submit", text: "Check the text" }));
    box.append(draftForm);
    if (preview && preview.incident === sel.id) {
      box.append(el("div", { class: "lbox approve" },
        el("h4", { text: "This exact text will be public" }),
        el("p", {}, el("strong", { text: "Title: " }), u(preview.title)),
        el("blockquote", { class: "exact" }, u(preview.text)),
        flagsList(preview),
        form(() => post("public/approve", { incident_id: sel.id, text: preview.text, sha256: preview.sha256, title: preview.title, state: preview.state,
          impact: preview.impact, components: preview.components, accept_flags: !!document.getElementById("accept-flags")?.checked },
        "Approved: it will be on the public page at the next build").then((r) => { if (r) preview = null; }),
          preview.flags.length ? el("label", { class: "inline" }, el("input", { type: "checkbox", id: "accept-flags", required: true }), ` I checked the ${plural(preview.flags.length, "flagged item")} and they can be public`) : null,
          el("p", { class: "muted", text: `Approved as ${SRE.actor() || "(enter your name above)"}.` }),
          el("div", { class: "row" }, el("button", { type: "submit", text: "Approve and publish this text" }),
            button("Discard", () => { preview = null; dirty = false; renderBoard(); })))));
    }
    return box;
  }

  function maintenanceForm() {
    const st = last.status;
    return section("Schedule maintenance", form((f) => {
      const payload = { title: f.get("title"), body: f.get("body"), components: f.getAll("components"), starts: f.get("starts"), ends: f.get("ends"), visibility: f.get("visibility") };
      if (payload.visibility === "internal") { post("maintenance", payload, "Maintenance added (internal)"); return; }
      api("/api/response/public/preview", { method: "POST", body: body({ text: payload.body, title: payload.title }) }).then((p) => {
        if (p.text !== payload.body || p.title !== payload.title.trim().replace(/\.$/, "")) {
          message($("msg"), `This can't be public as written. Suggested text: ${p.text}`);
          return;
        }
        const ok = !p.flags.length || window.confirm(`Flagged: ${p.flags.map((x) => `${x.reason}: ${x.text}`).join("; ")}. Publish anyway?`);
        if (ok) post("maintenance", { ...payload, sha256: p.sha256, accept_flags: p.flags.length > 0 }, "Maintenance added (public)");
      }).catch((err) => message($("msg"), err.message));
    },
      el("label", {}, "Title", el("input", { name: "title", maxlength: "200", required: true })),
      el("label", {}, "What customers will see", el("textarea", { name: "body", rows: "2", maxlength: "4000", required: true })),
      el("div", { class: "row" }, el("label", {}, "From (UTC)", el("input", { type: "datetime-local", name: "starts", required: true })),
        el("label", {}, "To (UTC)", el("input", { type: "datetime-local", name: "ends", required: true })),
        el("label", {}, "Page", el("select", { name: "visibility" }, options([["internal", "Internal"], ["public", "Public (checked first)"]])))),
      el("fieldset", {}, el("legend", { text: "Components" }), st.components.map((c) => el("label", { class: "inline" },
        el("input", { type: "checkbox", name: "components", value: c.key }), ` ${c.name}`))),
      el("button", { type: "submit", text: "Add maintenance" })));
  }

  // --- board, picker, loading ---------------------------------------------------
  function renderBoard() {
    const board = $("board");
    const focused = document.activeElement?.dataset?.key;
    const open = param("tile");
    clear(board);
    for (const t of last && !last.error ? last.tiles : (last?.tiles || emptyTiles())) board.append(tile(t, t.key === open));
    if (focused) board.querySelector(`[data-key="${CSS.escape(focused)}"]`)?.focus();
  }

  function toggleTile(key) {
    setParams({ tile: param("tile") === key ? null : key });
    dirty = false;
    renderBoard();
  }

  function renderPick() {
    const box = clear($("pick"));
    $("sim").textContent = demo ? "Demo mode: every page and message is simulated; nothing leaves this machine." : "";
    if (!last || last.error) return;
    if (!last.active.length && !last.selected) { box.append(el("p", { class: "empty", text: "No open incidents." })); return; }
    const sel = last.selected;
    if (sel) box.append(el("p", {}, el("strong", { text: `${sel.id}` }), " ", u(sel.title), ` — ${sel.status}, ${sel.severity}, lead ${sel.lead || "not assigned"}`));
    const others = last.active.filter((i) => !sel || i.id !== sel.id);
    if (others.length) box.append(el("div", { class: "row" }, el("span", { text: sel ? "Switch to:" : "Pick one:" }),
      others.slice(0, 6).map((i) => button(i.id, () => { SRE.select(i.id); setParams({ incident: i.id }); preview = null; load(); }))));
  }

  async function load() {
    clearTimeout(timer);
    let err = null;
    const id = incident();
    try { last = await api(`/api/response${id ? `?incident=${encodeURIComponent(id)}` : ""}`); } catch (e) { err = e.message; }
    renderStatus(err);
    renderPick();
    const active = document.activeElement;
    const typing = active && $("board").contains(active) && ["INPUT", "TEXTAREA", "SELECT"].includes(active.tagName);
    if (!typing && !dirty) renderBoard();
    timer = setTimeout(load, last?.active?.some((i) => i.escalation?.state === "paging") ? 5000 : 15000);
  }

  const actorInput = $("actor");
  actorInput.value = SRE.actor();
  actorInput.addEventListener("change", () => { SRE.setActor(actorInput.value.trim()); if (preview) renderBoard(); });

  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape" && param("tile")) {
      const k = param("tile");
      toggleTile(k);
      document.querySelector(`[data-key="${CSS.escape(k)}"]`)?.focus();
    }
  });
  window.addEventListener("popstate", () => { load(); });

  SRE.shell();
  load();
  SRE.renderCoverage($("coverage"));
  setInterval(() => SRE.renderCoverage($("coverage")), 60000);
})();
