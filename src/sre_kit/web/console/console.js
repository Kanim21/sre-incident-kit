/* Incident Console overview: six numbered cards in order, Response, then open incidents. */
"use strict";
(() => {
  const { el, clear, api, stateBadge, stateLabel, clock, since, stack } = SRE;
  const $ = (id) => document.getElementById(id);
  const demo = SRE.mode === "demo";

  function card(c, extraClass = "") {
    const state = c.built ? c.state : "not_built";
    const text = c.built ? c.state_text : "Not built yet";
    const node = el("div", { class: `card s-${state} ${c.built ? "clickable" : ""} ${extraClass}` },
      el("h2", {},
        c.built ? el("a", { class: "open", href: SRE.withIncident(c.url), text: c.label })
                : el("span", { "aria-disabled": "true", text: c.label }),
        stateLabel(state, text)),
      el("p", { class: "q", text: c.question }),
      el("p", { class: "needs" }, el("strong", { text: "Needs attention: " }),
        c.built ? (c.needs || "Nothing") : "Nothing yet. This tool is not built yet."),
      c.error ? el("p", { class: "msg error", text: `Error: ${c.error}` }) : null,
      c.built && c.next_action
        ? el("p", { class: "next" }, el("strong", { text: "Next: " }), el("a", { href: c.next_action.url, text: c.next_action.text }))
        : null);
    if (c.built) {
      // the whole card opens the tool; the heading link carries it for keyboards and screen readers
      node.addEventListener("click", (ev) => {
        if (ev.target.closest("a, button")) return;
        node.querySelector("a.open")?.click();
      });
    }
    return node;
  }

  function incidentsTable(list) {
    if (!list.length) return el("p", { class: "empty", text: "No open incidents." });
    const chosen = SRE.selected();
    const rows = list.map((i) => el("tr", { class: chosen === i.id ? "selected" : null },
      el("td", { class: "mono", text: i.id }),
      el("td", { text: i.service }),
      el("td", {}, el("span", { class: `badge sev-${i.severity}`, text: i.severity })),
      el("td", { text: i.acknowledged_at ? `Acknowledged by ${i.acknowledged_by || "someone"}` : "Not acknowledged" }),
      el("td", { text: `${clock(i.started_at)} (${since(i.started_at)})` }),
      el("td", { class: "untrusted", text: i.summary || "" }),
      el("td", {},
        el("button", { type: "button", "aria-pressed": String(chosen === i.id),
          onclick: () => { SRE.select(chosen === i.id ? null : i.id); load(); },
          text: chosen === i.id ? "Selected" : "Select" }), " ",
        el("a", { href: `/detection/?incident=${encodeURIComponent(i.id)}`, text: "Open in 1 Detection" }))));
    return stack(el("table", {},
      el("thead", {}, el("tr", {}, ...["Incident", "Service", "Severity", "Status", "Started", "Alert text (from the alert)", "Actions"].map((h) => el("th", { scope: "col", text: h })))),
      el("tbody", {}, rows)));
  }

  async function load() {
    let data;
    try { data = await api("/api/overview", { top: true }); }
    catch (e) {
      clear($("status")).append(el("span", { class: "bad", text: `Can't load the overview: ${e.message}` }));
      return;
    }
    const unacked = data.incidents.filter((i) => !i.acknowledged_at).length;
    const built = data.cards.filter((c) => c.built).length + (data.response.built ? 1 : 0);
    const det = data.cards.find((c) => c.key === "detection");
    clear($("status")).append(
      el("span", { class: `mode ${data.mode}`, text: data.mode === "demo" ? "DEMO" : "LIVE" }),
      el("span", { text: `${data.incidents.length} open incident${data.incidents.length === 1 ? "" : "s"}` + (unacked ? `, ${unacked} not acknowledged` : "") }),
      det && det.built && det.evaluated_at ? el("span", { text: `Last check ${clock(det.evaluated_at)} (${since(det.evaluated_at)})` }) : null,
      el("span", { class: "spacer" }),
      el("span", { class: "muted", text: `${built} of 7 tools built` }));
    clear($("cards")).append(...data.cards.map((c) => el("li", {}, card(c))));
    clear($("response-card")).append(card(data.response, "response"));
    clear($("incident-list")).append(incidentsTable(data.incidents));
  }

  SRE.shell();
  load();
  setInterval(load, demo ? 5000 : 15000);
})();
