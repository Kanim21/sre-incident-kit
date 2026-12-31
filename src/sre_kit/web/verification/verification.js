/* Verification dashboard. Ten tiles; each expands in place (?tile=). Every pass, fail,
   time, regression and drill score is computed on the server; this page lays it out and
   sends your requests (run replays, send one test alert, save a past incident, drills).
   Alert text, labels, change summaries and diagnoses are inserted with textContent only.
   Every row says where it came from: a replay, or the live lab. */
"use strict";
(() => {
  const { el, clear, api, stateLabel, clock, since, param, setParams, message, stack } = SRE;
  const demo = SRE.mode === "demo";
  const $ = (id) => document.getElementById(id);
  let last = null;        // last /api/verification response
  let timer = null;
  let dirty = false;      // something typed in a tile and not sent yet
  let scored = null;      // the score of the drill just answered (shown once, with the answer)

  const body = (extra = {}) => ({ actor: SRE.actor(), ...extra });

  function badge(cls, text) {
    return el("span", { class: `badge s-${cls}` }, el("span", { "aria-hidden": "true", text: SRE.ICONS[cls] || "?" }), text);
  }
  const passBadge = (ok) => badge(ok ? "done" : "needs_attention", ok ? "Pass" : "Fail");

  function table(caption, heads, rows) {
    if (!rows.length) return el("p", { class: "empty", text: `${caption}: none yet.` });
    return el("div", { class: "table-wrap" }, stack(el("table", {},
      el("caption", { class: "sr-only", text: caption }),
      el("thead", {}, el("tr", {}, heads.map((h) => el("th", { scope: "col", text: h })))),
      el("tbody", {}, rows))));
  }

  function section(title, ...children) { return el("div", { class: "lbox" }, el("h4", { text: title }), ...children); }

  async function post(path, payload, okText) {
    try {
      const r = await api(`/api/verification/${path}`, { method: "POST", body: body(payload) });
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

  const caveat = () => el("p", { class: "muted caveat", text: last.caveat });

  // --- status line ------------------------------------------------------------
  function renderStatus(err) {
    const s = clear($("status"));
    s.append(el("span", { class: `mode ${demo ? "demo" : "live"}`, text: demo ? "DEMO" : "LIVE" }));
    if (last && !last.error) {
      if (last.running) s.append(el("span", { text: `Running replays since ${clock(last.running_since)}…` }));
      if (last.run_error) s.append(el("span", { class: "bad", text: `Replay run failed: ${last.run_error}` }));
      const b = last.batches[0];
      if (b) s.append(el("span", { text: `Last run ${clock(b.ts)} (${since(b.ts)}), ${b.mode_text}: ${b.passed} passed, ${b.failed} failed` }));
      else if (!last.running) s.append(el("span", { class: "problem", text: "Not run yet" }));
      const regress = last.runs.filter((r) => r.regression).length;
      if (regress) s.append(el("span", { class: "bad", text: `${regress} regression${regress === 1 ? "" : "s"}` }));
      const lab = last.runs.some((r) => r.mode === "lab");
      s.append(el("span", { class: lab ? "muted" : "problem", text: lab ? "Includes live lab runs" : "Replay only: never run in the lab" }));
    } else if (last?.error) {
      s.append(el("span", { class: "bad", text: `Couldn't read results: ${last.error}` }));
    }
    if (err) s.append(el("span", { class: "bad", text: `Can't refresh: ${err}${last ? " (showing the last result)" : ""}` }));
    s.append(el("span", { class: "spacer" }));
    if (last?.next_url) s.append(el("a", { class: "button", href: SRE.withIncident(last.next_url), text: "Next" }));
  }

  // --- tiles ------------------------------------------------------------------
  const TILE_NAMES = [["replay", "Logic replay"], ["must-not-blame", "Must not blame"], ["tool-failures", "Tool failures"],
    ["live-detection", "Live detection"], ["recovery", "Recovery"], ["alert-path", "Alert path"],
    ["past", "Past incidents"], ["drills", "Drills"], ["practice", "Practice targets"], ["scorecard", "Scorecard"]];

  function emptyTiles() {
    return TILE_NAMES.map(([key, title]) => ({ key, title, state: "unknown", state_text: "Unknown", line: "Loading…", reason: "", source: "" }));
  }

  function tile(t, expanded) {
    const headId = `tile-${t.key}-head`, bodyId = `tile-${t.key}-body`;
    const head = el("button", { class: "tile-head", type: "button", id: headId, "aria-expanded": expanded ? "true" : "false",
      "aria-controls": bodyId, "data-key": t.key, onclick: () => toggleTile(t.key) },
      el("span", { class: "tile-title", text: t.title }),
      stateLabel(t.state, t.state_text),
      el("span", { class: "line", text: t.line }),
      el("span", { class: "reason", text: t.reason || "" }),
      t.source ? el("span", { class: "source", text: `Source: ${t.source}` }) : null);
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

  function checks(r) {
    const cs = r.data?.checks || [];
    if (r.hidden) return el("small", { class: "muted", text: r.detail });
    if (!cs.length) return el("span", { class: "untrusted", text: r.detail || "" });
    return el("ul", { class: "results" }, cs.map((c) => el("li", {}, passBadge(c.ok), " ", el("strong", { text: c.name }), ": ",
      el("span", { class: "untrusted", text: c.detail }))));
  }

  function previous(r) {
    if (!r.previous) return el("small", { class: "muted", text: "first run" });
    return el("span", {}, el("span", { text: `${r.previous.passed ? "Pass" : "Fail"}, ${r.previous.time}` }),
      r.regression ? el("div", { class: "regress", text: `Regression: ${r.regression}` }) : null);
  }

  function runRows(rows) {
    return rows.map((r) => el("tr", { class: r.regression ? "regression" : r.passed ? null : "failed" },
      el("td", {}, el("span", { class: "untrusted", text: r.title })),
      el("td", { text: r.mode_text }),
      el("td", {}, passBadge(r.passed)),
      el("td", { class: "mono", text: r.time }),
      el("td", {}, previous(r)),
      el("td", {}, checks(r))));
  }

  function suiteBody(b, key) {
    const rows = (last.latest[key] || []).slice().sort((a, b2) => a.title.localeCompare(b2.title));
    const running = last.running && last.running_suites.includes(key);
    b.append(el("div", { class: "row" },
      el("button", { type: "button", disabled: last.running, onclick: () => post("run", { suites: [key] }, (r) => r.started ? "Running…" : "A run is already in progress"),
        text: running ? "Running…" : `Run ${last.suites[key]} again` })));
    b.append(caveat());
    b.append(table(`${last.suites[key]} results`, ["Case", "Source", "Result", "Time", "Last time", "Checks"], runRows(rows)));
  }

  function labBody(b, key) {
    const rows = (last.latest[key] || []).filter((r) => r.mode === "lab");
    const cmd = last.lab.commands[key];
    b.append(section("How to run it (you, not this page)",
      el("p", { text: "Only against the kind cluster sre-kit-lab; the command refuses any other context. Results are recorded here as Live lab." }),
      el("pre", {}, el("code", { text: `sre-kit lab up\n${cmd}${key === "recovery" ? "   # one of: " + last.lab.rollout_signals.join(", ") : ""}\nsre-kit lab down` })),
      key === "recovery" ? el("p", { class: "muted", text: "Recovery breaks the signal with a bad rollout, waits for Detection to fire, shows Stage 3's rollback command, and runs it only after you type 'roll back'. Then it waits until the signal is healthy again." })
        : el("p", { class: "muted", text: "Live detection breaks each signal for real and measures how long until Detection fires, then restores the lab." })));
    if (demo) b.append(el("p", { class: "empty", text: "Demo mode never touches a cluster, so there are no lab results here." }));
    b.append(table(`${key} lab runs`, ["Signal", "Source", "Result", key === "live-detection" ? "Time to fire" : "Time to recover", "Last time", "Detail"], runRows(rows)));
  }

  function practiceBody(b) {
    const pr = last.practice;
    b.append(section("How to run it (you, not this page)",
      el("p", { text: "check is read-only and runs first; up, run and down refuse a target that doesn't fit, and touch only clusters the kit made or that you confirm are disposable. Blind runs hide the fault until Triage has answered." }),
      el("pre", {}, el("code", { text: "sre-kit practice list\nsre-kit practice check <target>\nsre-kit practice up <target>\nsre-kit practice run <target> --blind\nsre-kit practice down <target>" }))));
    for (const g of pr.groups) {
      const n = g.passed + g.missed;
      const head = g.impractical ? "impractical here" : n ? `${g.passed} passed, ${g.missed} missed` + (g.better || g.worse ? ` (${g.better} better, ${g.worse} worse than the previous run)` : "") : "not tried yet";
      const box = section(`${g.target}: ${head}`, el("p", { class: "muted", text: `${g.where}. Planned tools: ${g.tools}` }));
      if (g.impractical) box.append(el("p", { class: "untrusted", text: g.impractical }));
      if (g.runs.length) {
        box.append(table(`${g.target} practice runs`, ["When", "Version", "Fault", "Result", "Time to detect", "Triage said", "True cause", "Recovered", "Vs previous", "Why"],
          g.runs.map((r) => el("tr", { class: r.passed ? null : "failed" },
            el("td", { class: "mono", text: r.ts.slice(0, 16).replace("T", " ") }),
            el("td", {}, el("span", { class: "untrusted", text: r.version })),
            el("td", {}, el("span", { class: "untrusted", text: r.fault }), r.blind ? el("small", { class: "muted", text: " (blind)" }) : null,
              r.with_change === null ? null : el("small", { class: "muted", text: r.with_change ? " change recorded" : " no change recorded" })),
            el("td", {}, badge(r.passed ? "done" : "needs_attention", r.passed ? "Pass" : "Miss")),
            el("td", { class: "mono", text: r.detected_after_s === null ? "not detected" : `${Math.round(r.detected_after_s)}s` }),
            el("td", {}, el("span", { class: "untrusted", text: r.triage_said })),
            el("td", {}, el("span", { class: "untrusted", text: r.true_cause })),
            el("td", { text: r.recovered === null ? "not measured" : r.recovered ? "yes" : "no" }),
            el("td", { text: r.vs_previous ? `${r.vs_previous}${r.previous_version && r.previous_version !== r.version ? ` (was ${r.previous_version})` : ""}` : "first run" }),
            el("td", {}, el("span", { class: "untrusted", text: r.reasons.join("; ") }))))));
      }
      b.append(box);
    }
  }

  const BODIES = {
    replay: (b) => suiteBody(b, "replay"),
    "must-not-blame": (b) => suiteBody(b, "must-not-blame"),
    "tool-failures": (b) => suiteBody(b, "tool-failures"),
    "live-detection": (b) => labBody(b, "live-detection"),
    practice: practiceBody,
    recovery: (b) => labBody(b, "recovery"),

    "alert-path"(b) {
      const a = last.alert_path;
      b.append(el("p", { text: `Sends one alert labeled sre_kit_test through Alertmanager, waits up to ${a.timeout} s for it to become an incident here, then resolves the alert. The incident stays open with a note: incidents are never closed automatically.` }));
      if (a.simulated) b.append(el("p", { class: "muted", text: "Demo mode: simulated. Nothing is sent anywhere; the alert goes straight into the demo database." }));
      else if (!a.configured) { b.append(el("p", { class: "empty", text: "No Alertmanager configured. Set verification.alertmanager.url (and SRE_KIT_ALERTMANAGER_TOKEN if it needs one)." })); }
      else b.append(el("p", { class: "caveat", text: `Alertmanager: ${a.url}. Its routes decide where the alert goes: if they page people, this test pages them too.` }));
      if (!a.service) b.append(el("p", { class: "empty", text: "No service to label the test alert with: set verification.test_service or add a service." }));
      if (a.error) b.append(el("p", { class: "msg error", text: a.error }));
      if (a.configured && a.service) {
        b.append(form((d, f) => { post("alert-path", { confirm: d.get("confirm") }, (r) => r.started ? (r.simulated ? "Simulating the test alert…" : "Test alert sent; waiting for the incident…") : "A test is already running"); f.reset(); },
          el("label", {}, `Type '${a.phrase}' to confirm`, el("input", { name: "confirm", required: true, maxlength: "40", autocomplete: "off" })),
          el("button", { type: "submit", disabled: a.running, text: a.running ? "Waiting…" : "Send the test alert" })));
      }
      const rows = (last.latest["alert-path"] || []).slice().sort((x, y) => y.ts.localeCompare(x.ts));
      b.append(table("Alert path runs", ["Run", "Source", "Result", "Time", "Last time", "Detail"], runRows(rows)));
    },

    past(b) {
      const p = last.past;
      b.append(el("p", { class: "muted", text: "Saves a triaged incident's alert, changes and metrics as a scenario that replays the same way every time. You name the change that really caused it (or none); the replay checks the kit names it too." }));
      if (p.error) b.append(el("p", { class: "msg error", text: `Couldn't list incidents: ${p.error}` }));
      if (p.candidates.length) {
        const byId = Object.fromEntries(p.candidates.map((c) => [c.id, c]));
        const expSel = el("select", { name: "expected", "aria-label": "The change that caused it" });
        const fill = (id) => {
          clear(expSel);
          const c = byId[id];
          expSel.append(el("option", { value: "", text: "No change caused this" }));
          for (const ch of c.changes) expSel.append(el("option", { value: ch.id, selected: ch.id === c.likely, text: ch.text }));
        };
        const incSel = el("select", { name: "incident_id", "aria-label": "Incident", onchange: (e) => fill(e.target.value) },
          p.candidates.map((c) => el("option", { value: c.id, text: `${c.title} (${c.status})` })));
        fill(p.candidates[0].id);
        b.append(section("Save an incident as a scenario", form((d) => post("past", { incident_id: d.get("incident_id"), expected: d.get("expected") }, (r) => `Saved as ${r.key}. Run Past incidents to replay it.`),
          el("label", {}, "Incident", incSel), el("label", {}, "What really caused it (the kit's pick is preselected; correct it if it was wrong)", expSel),
          el("button", { type: "submit", text: "Save scenario" }))));
      } else {
        b.append(el("p", { class: "empty", text: "No triaged incident left to save. An incident needs complete triage evidence first." }));
      }
      b.append(el("div", { class: "row" }, el("button", { type: "button", disabled: last.running || !p.saved.length,
        onclick: () => post("run", { suites: ["past"] }, "Replaying saved incidents…"), text: "Replay saved incidents" })));
      b.append(section(`Saved scenarios (${p.saved.length})`, table("Saved scenarios", ["Scenario", "Expected cause", "Saved", "Postmortem"], p.saved.map((s) => el("tr", {},
        el("td", {}, el("span", { class: "untrusted", text: s.title }), el("br"), el("small", { class: "muted mono", text: s.key })),
        el("td", {}, last.hidden.includes(s.key) ? el("small", { class: "muted", text: "hidden during a drill" }) : el("span", { class: "untrusted", text: s.expected || "no change" })),
        el("td", { class: "mono", text: `${clock(s.created_at)} by ${s.created_by || "?"}` }),
        el("td", {}, el("a", { href: s.postmortem_url, text: s.has_postmortem ? "Open postmortem" : "Start postmortem" })))))));
      suiteResults(b, "past");
    },

    drills(b) {
      const d = last.drills;
      b.append(el("p", { class: "muted", text: `A timed practice run for one person. You see the alert, the changes in time order and the metrics, never the answer or the kit's ranking. Score: cause 50, failure class 30, time 20 (full under ${d.full_s / 60} min, half under ${d.half_s / 60} min). One answer per drill.` }));
      if (scored) {
        const s = scored;
        b.append(section("Your score", el("p", { class: "score-total", text: `${s.total} of ${s.of}` }),
          el("ul", { class: "results" }, s.parts.map((p) => el("li", {}, el("strong", { text: `${p.name}: ${p.points}/${p.of}` }), " ", el("span", { class: "untrusted", text: p.detail })))),
          el("p", {}, el("strong", { text: "Answer: " }), el("span", { class: "untrusted", text: `${s.answer.title}. Cause: ${s.answer.change || "no change"}` }),
            s.answer.command ? el("span", {}, ". Fix: ", el("code", { class: "untrusted", text: s.answer.command })) : null)));
      }
      b.append(section("Start a drill", form((f) => {
        if (!SRE.actor()) { message($("msg"), "Enter your name first: a drill is scored for a person"); return; }
        scored = null; post("drills", { choice: f.get("choice") }, "Drill started: the clock is running");
      },
      el("div", { class: "row" }, el("select", { name: "choice", "aria-label": "Scenario" }, el("option", { value: "random", text: "Random scenario" }),
        d.choices.map((c) => el("option", { value: c.value, text: c.label }))), el("button", { type: "submit", text: "Start" })))));
      for (const o of d.open) b.append(drillCard(o));
      b.append(section("Scored drills", table("Scored drills", ["Person", "Started", "Took", "Score", "Diagnosis"], d.done.map((x) => el("tr", {},
        el("td", { text: x.person }), el("td", { class: "mono", text: clock(x.started_at) }),
        el("td", { class: "mono", text: `${Math.round(x.score.elapsed_s / 60)} min` }),
        el("td", { text: `${x.score.total} of ${x.score.of}` }),
        el("td", {}, el("span", { class: "untrusted", text: x.diagnosis })))))));
    },

    scorecard(b) {
      b.append(caveat());
      b.append(section("Runs", table("Batches", ["When", "Source", "Suites", "Passed", "Failed", "Regressions"], last.batches.slice(0, 15).map((x) => el("tr", { class: x.regressions ? "regression" : null },
        el("td", { class: "mono", text: clock(x.ts) }), el("td", { text: x.mode_text }),
        el("td", { text: x.categories.map((c) => last.categories[c] || c).join(", ") }),
        el("td", { text: String(x.passed) }), el("td", { text: String(x.failed) }),
        el("td", {}, x.regressions ? el("span", { class: "regress", text: String(x.regressions) }) : el("span", { text: "0" })))))));
      const rows = last.runs.slice(0, 80);
      b.append(section("Every case, newest first", table("Case runs", ["Case", "Source", "Result", "Time", "Last time", "Checks"], runRows(rows))));
    },
  };

  function suiteResults(b, key) {
    const rows = (last.latest[key] || []).slice().sort((a, b2) => a.title.localeCompare(b2.title));
    if (rows.length) {
      b.append(caveat());
      b.append(table("Past incident replays", ["Case", "Source", "Result", "Time", "Last time", "Checks"], runRows(rows)));
    }
  }

  function drillCard(o) {
    if (o.error) return section(o.title, el("p", { class: "msg error", text: o.error }));
    const a = o.alert;
    return section(`${o.title} (${o.person}, started ${clock(o.started_at)}, ${since(o.started_at)})`,
      el("h4", { text: "Alert" }),
      el("ul", { class: "results" },
        Object.entries(a.labels).map(([k, v]) => el("li", {}, el("code", { text: k }), " = ", el("span", { class: "untrusted", text: v }))),
        Object.entries(a.annotations).map(([k, v]) => el("li", {}, el("code", { text: k }), ": ", el("span", { class: "untrusted", text: v })))),
      el("h4", { text: "Changes (time order, not ranked)" }),
      table("Changes", ["Change", "Before the alert", "Source", "Service", "Kind", "Diff"], o.changes.map((c) => el("tr", {},
        el("td", { class: "mono" }, el("span", { class: "untrusted", text: c.id })), el("td", { text: `${c.minutes_before_alert} min` }),
        el("td", {}, el("span", { class: "untrusted", text: c.source })), el("td", {}, el("span", { class: "untrusted", text: c.service })),
        el("td", { text: c.kind }), el("td", {}, el("span", { class: "untrusted", text: c.diff }))))),
      el("h4", { text: "Metrics (mean: baseline vs. the 15 minutes before the alert)" }),
      table("Metrics", ["Series", "Before", "At the alert"], o.metrics.map((m) => el("tr", {},
        el("td", { class: "mono", text: m.series }), el("td", { text: m.before ?? "no data" }), el("td", { text: m.at_alert ?? "no data" })))),
      form((f) => post(`drills/${o.id}/answer`, { change_id: f.get("change_id"), failure_class: f.get("failure_class"), diagnosis: f.get("diagnosis") }).then((r) => { if (r) scored = r; renderBoard(); }),
        el("label", {}, "The change that caused it", el("select", { name: "change_id" }, el("option", { value: "", text: "No change caused this" }),
          o.changes.map((c) => el("option", { value: c.id, text: c.id })))),
        el("label", {}, "Failure class", el("select", { name: "failure_class" }, el("option", { value: "", text: "None" }), o.classes.map((c) => el("option", { value: c, text: c })))),
        el("label", {}, "Your diagnosis (what happened and why)", el("textarea", { name: "diagnosis", required: true, maxlength: "4000", rows: "3" })),
        el("button", { type: "submit", text: "Submit and score" })));
  }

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
    if (!last || last.error) return;
    $("caveat").textContent = last.caveat;
    const box = clear($("batch"));
    const lb = last.last_batch;
    $("run-all").disabled = last.running;
    if (!lb) return;
    const failed = lb.results.filter((r) => !r.passed);
    box.append(el("p", { text: `This session's last run (Replay): ${lb.passed} of ${lb.total} passed.` }));
    if (failed.length) box.append(el("ul", { class: "results" }, failed.map((r) => el("li", {}, passBadge(false), " ", el("span", { class: "untrusted", text: `${r.title}: ${r.detail}` })))));
  }

  // --- loading -------------------------------------------------------------------
  async function load() {
    clearTimeout(timer);
    let err = null;
    try { last = await api("/api/verification"); } catch (e) { err = e.message; }
    renderStatus(err);
    renderDetail();
    const active = document.activeElement;
    const typing = active && $("board").contains(active) && ["INPUT", "TEXTAREA", "SELECT"].includes(active.tagName);
    if (!typing && !dirty) renderBoard();
    timer = setTimeout(load, last?.running || last?.alert_path?.running ? 2000 : 20000);
  }

  $("run-all").addEventListener("click", () => post("run", { suites: ["all"] }, (r) => r.started ? "Running every replay…" : "A run is already in progress"));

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
