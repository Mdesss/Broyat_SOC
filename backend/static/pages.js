(() => {
  "use strict";
  Object.assign(T.en, {
    nav_overview: "Overview", nav_alerts: "Alerts", nav_machines: "Machines",
    pg_alerts: "Alerts", pg_machines: "Machines", search: "Search alerts...",
    status: "Status", os: "System", d_rule: "Rule", d_check: "Check", d_result: "Result",
    d_event: "Windows event", d_ip: "Source IP", d_logon: "Logon type",
    d_mean: "What this means", d_msg: "Details",
    hint_low: "Informational. No action needed unless it keeps repeating.",
    hint_med: "Worth a look when you have time. Check whether the activity was expected.",
    hint_high: "Review soon. Confirm with the machine's owner whether this was expected.",
    hint_crit: "Act now: treat this as a possible incident and escalate.",
  });
  Object.assign(T.km, {
    nav_overview: "ទិដ្ឋភាពទូទៅ", nav_alerts: "ការជូនដំណឹង", nav_machines: "ម៉ាស៊ីន",
    pg_alerts: "ការជូនដំណឹង", pg_machines: "ម៉ាស៊ីន", search: "ស្វែងរកការជូនដំណឹង...",
    status: "ស្ថានភាព", os: "ប្រព័ន្ធ", d_rule: "ច្បាប់", d_check: "ការត្រួតពិនិត្យ",
    d_result: "លទ្ធផល", d_event: "ព្រឹត្តិការណ៍ Windows", d_ip: "IP ប្រភព",
    d_logon: "ប្រភេទចូលប្រើ", d_mean: "អត្ថន័យ", d_msg: "ព័ត៌មានលម្អិត",
  });
  const tx = (k) => T[lang][k] || T.en[k] || k;

  // Plain-language notes for techniques we have seen so far (my wording, not MITRE's).
  const MEANING = {
    T1098: "Account manipulation: an account's permissions or attributes were changed.",
    T1484: "Policy modification: privileges or group policy settings were changed.",
    "T1562.001": "Defense evasion: a security tool was disabled or changed.",
  };

  const PAGES = ["overview", "alerts", "machines", "admin"];
  let acat = "threats", alist = [], current = "overview";

  function route() {
    const h = location.hash.slice(1);
    current = PAGES.includes(h) ? h : "overview";
    PAGES.forEach((p) => $("page-" + p).classList.toggle("on", p === current));
    document.querySelectorAll(".side-nav a").forEach((a) => a.classList.toggle("on", a.dataset.page === current));
    load();
  }

  function load() {
    if (!token || !$("client").value) return;
    if (current === "alerts") loadAlertsPage();
    if (current === "machines") loadMachinesPage();
  }

  async function loadAlertsPage() {
    const e = encodeURIComponent($("client").value);
    const q = new URLSearchParams({ limit: "100", min_level: $("a-lvl").value, category: acat });
    try {
      const r = await api("/clients/" + e + "/alerts?" + q);
      if (!r.ok) return;
      alist = await r.json();
      renderAlerts();
    } catch (x) { /* session expired: logout() already ran */ }
  }

  function renderAlerts() {
    const q = $("a-q").value.trim().toLowerCase();
    const rows = $("a-rows");
    rows.replaceChildren();
    const list = q
      ? alist.filter((a) => [a.description, a.agent, a.win_subject_user, a.win_target_user, a.check_title]
          .filter(Boolean).join(" ").toLowerCase().includes(q))
      : alist;
    $("a-empty").classList.toggle("hide", list.length > 0);
    $("a-count").textContent = list.length + " " + t("alerts");
    list.forEach((a) => {
      const tr = el("tr", "click");
      tr.tabIndex = 0;
      tr.appendChild(el("td", "t", fixTime(a.time)));
      const lv = el("td");
      lv.appendChild(el("span", "pill " + levelClass(a.level), a.level));
      tr.appendChild(lv);
      tr.appendChild(el("td", "", a.agent));
      const d = el("td", "", a.description || "");
      if (a.check_result) d.appendChild(el("span", "tag", a.check_result));
      tr.appendChild(d);
      tr.appendChild(el("td", "col-who", [a.win_subject_user, a.win_target_user].filter(Boolean).join(" → ")));
      tr.addEventListener("click", () => openDrawer(a));
      tr.addEventListener("keydown", (ev) => { if (ev.key === "Enter") openDrawer(a); });
      rows.appendChild(tr);
    });
  }

  Object.assign(T.en, {
    m_alerts: "Alerts (24h)", m_posture: "Posture", m_added: "Added", m_ip: "IP address",
    m_agent: "Agent version", m_pass: "Passed", m_fail: "Failed", m_scan: "Last scan",
    m_policy: "Policy", m_sev: "Alerts in the last 24 hours",
  });
  Object.assign(T.km, {
    m_alerts: "ការជូនដំណឹង (២៤ ម៉ោង)", m_posture: "សុវត្ថិភាព", m_added: "បានបន្ថែម",
    m_ip: "អាសយដ្ឋាន IP", m_agent: "កំណែភ្នាក់ងារ", m_pass: "ជាប់", m_fail: "ធ្លាក់",
    m_scan: "ការស្កេនចុងក្រោយ", m_policy: "គោលការណ៍", m_sev: "ការជូនដំណឹងក្នុង ២៤ ម៉ោងចុងក្រោយ",
  });
  let mlist = [];

  async function loadMachinesPage() {
    const e = encodeURIComponent($("client").value);
    try {
      const r = await api("/clients/" + e + "/machines");
      if (!r.ok) return;
      mlist = await r.json();
      renderMachines();
    } catch (x) { /* session expired */ }
  }

  function postureBar(p) {
    if (!p || p.score == null) return el("span", "muted", "—");
    const wrap = el("div", "pbar");
    const m = el("div", "meter " + (p.score < 30 ? "bad" : p.score < 70 ? "mid" : "good"));
    const i = el("i");
    i.style.width = Math.max(0, Math.min(100, p.score)) + "%";
    m.appendChild(i);
    wrap.appendChild(m);
    wrap.appendChild(el("span", "", p.score + "%"));
    return wrap;
  }

  function renderMachines() {
    const body = $("m-rows");
    body.replaceChildren();
    $("m-empty").classList.toggle("hide", mlist.length > 0);
    mlist.forEach((m) => {
      const tr = el("tr", "click");
      tr.tabIndex = 0;
      const nm = el("td");
      nm.appendChild(el("span", "dot " + (m.status === "active" ? "up" : "down")));
      nm.appendChild(document.createTextNode(m.name));
      tr.appendChild(nm);
      tr.appendChild(el("td", "", T[lang]["st_" + m.status] || m.status));
      tr.appendChild(el("td", "", m.os || ""));
      const al = el("td");
      const c = m.alerts || {};
      [["critical", "crit"], ["high", "high"], ["medium", "med"], ["low", "low"]].forEach((pair) => {
        if (c[pair[0]]) al.appendChild(el("span", "pill " + pair[1] + " mini", c[pair[0]]));
      });
      if (!al.children.length) al.textContent = "—";
      tr.appendChild(al);
      const po = el("td");
      po.appendChild(postureBar(m.posture));
      tr.appendChild(po);
      tr.appendChild(el("td", "t", m.last_seen ? fixTime(m.last_seen) : ""));
      tr.addEventListener("click", () => openMachine(m));
      tr.addEventListener("keydown", (ev) => { if (ev.key === "Enter") openMachine(m); });
      body.appendChild(tr);
    });
  }

  function openMachine(m) {
    $("d-title").textContent = m.name || "";
    const pill = $("d-pill");
    pill.className = "pill " + (m.status === "active" ? "low" : "crit");
    pill.textContent = T[lang]["st_" + m.status] || m.status;
    const body = $("d-body");
    body.replaceChildren();

    const facts = el("dl", "facts");
    const add = (box, k, v) => {
      if (v == null || v === "") return;
      box.appendChild(el("dt", "", tx(k)));
      box.appendChild(el("dd", "", v));
    };
    add(facts, "os", [m.os, m.os_version].filter(Boolean).join(" "));
    add(facts, "m_ip", m.ip);
    add(facts, "m_agent", m.agent_version);
    add(facts, "m_added", m.date_added ? fixTime(m.date_added) : null);
    add(facts, "seen", m.last_seen ? fixTime(m.last_seen) : null);
    body.appendChild(facts);

    body.appendChild(el("b", "", tx("m_sev")));
    const chips = el("div", "tags");
    ["critical", "high", "medium", "low"].forEach((k) => {
      chips.appendChild(el("span", "tag", t(k) + ": " + ((m.alerts || {})[k] || 0)));
    });
    body.appendChild(chips);

    if (m.posture && m.posture.score != null) {
      body.appendChild(el("b", "", tx("m_posture")));
      body.appendChild(postureBar(m.posture));
      const pf = el("dl", "facts");
      add(pf, "m_policy", m.posture.policy);
      add(pf, "m_pass", m.posture.passed);
      add(pf, "m_fail", m.posture.failed);
      add(pf, "m_scan", m.posture.last_scan ? fixTime(m.posture.last_scan) : null);
      body.appendChild(pf);
    }
    $("scrim").classList.remove("hide");
    $("drawer").classList.remove("hide");
    $("d-close").focus();
  }

  function levelHint(n) { return n >= 12 ? "hint_crit" : n >= 9 ? "hint_high" : n >= 7 ? "hint_med" : "hint_low"; }

  function openDrawer(a) {
    $("d-title").textContent = a.description || "";
    const pill = $("d-pill");
    pill.className = "pill " + levelClass(a.level);
    pill.textContent = a.level;
    const body = $("d-body");
    body.replaceChildren();

    const hint = el("div", "hint");
    hint.appendChild(el("b", "", tx("d_mean")));
    hint.appendChild(el("div", "", tx(levelHint(a.level))));
    (a.mitre || []).forEach((id) => { if (MEANING[id]) hint.appendChild(el("div", "muted", id + ": " + MEANING[id])); });
    body.appendChild(hint);

    const facts = el("dl", "facts");
    const add = (k, v) => {
      if (v == null || v === "") return;
      facts.appendChild(el("dt", "", tx(k)));
      facts.appendChild(el("dd", "", v));
    };
    add("time", fixTime(a.time));
    add("agent", a.agent);
    add("d_rule", a.rule_id);
    add("d_check", a.check_title);
    add("d_result", a.check_result);
    add("d_event", a.win_event_id);
    add("who2", [a.win_subject_user, a.win_target_user].filter(Boolean).join(" → "));
    add("d_ip", a.win_source_ip);
    add("d_logon", a.win_logon_type);
    body.appendChild(facts);

    const tags = el("div", "tags");
    (a.groups || []).forEach((g) => tags.appendChild(el("span", "tag", String(g).trim())));
    (a.mitre || []).forEach((id) => {
      if (!/^T\d{4}(\.\d{3})?$/.test(id)) return;
      const link = el("a", "tag", id);
      link.href = "https://attack.mitre.org/techniques/" + id.replace(".", "/") + "/";
      link.target = "_blank";
      link.rel = "noopener noreferrer";
      tags.appendChild(link);
    });
    if (tags.children.length) body.appendChild(tags);

    const msg = a.win_message || a.log;
    if (msg) {
      body.appendChild(el("b", "", tx("d_msg")));
      body.appendChild(el("div", "msgbox", msg));
    }
    $("scrim").classList.remove("hide");
    $("drawer").classList.remove("hide");
    $("d-close").focus();
  }

  function closeDrawer() {
    $("scrim").classList.add("hide");
    $("drawer").classList.add("hide");
  }

  function setPlaceholder() { $("a-q").placeholder = t("search"); }

  window.addEventListener("hashchange", route);
  document.addEventListener("keydown", (ev) => { if (ev.key === "Escape") closeDrawer(); });
  $("d-close").addEventListener("click", closeDrawer);
  $("scrim").addEventListener("click", closeDrawer);
  $("nav-toggle").addEventListener("click", () => document.body.classList.toggle("nav-collapsed"));
  $("client").addEventListener("change", load);
  $("a-lvl").addEventListener("change", loadAlertsPage);
  $("a-refresh").addEventListener("click", load);
  $("a-q").addEventListener("input", renderAlerts);
  document.querySelectorAll(".tabs button").forEach((b) => b.addEventListener("click", () => {
    acat = b.dataset.acat;
    document.querySelectorAll(".tabs button").forEach((x) => x.classList.toggle("on", x === b));
    loadAlertsPage();
  }));
  $("lang").addEventListener("click", () => {
    setPlaceholder();
    if (token) { renderAlerts(); if (current === "machines") loadMachinesPage(); }
  });
  new MutationObserver(() => {
    if ($("app-view").classList.contains("hide")) closeDrawer(); else route();
  }).observe($("app-view"), { attributes: true, attributeFilter: ["class"] });

  applyLang();
  setPlaceholder();
})();
