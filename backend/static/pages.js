"use strict";
/* Broyat SOC — pages: Overview, Alerts, Incidents, Response, Attack story, Machines, Admin health.
   Every widget has 4 states (loading skeleton, friendly empty, upstream error, data). */
(() => {
  const C = () => "/clients/" + encClient();

  // One fetch per path per page load (KPI tiles and widgets share data).
  let memo = {};
  const get = (path) => (memo[path] = memo[path] || getJSON(path));
  const resetMemo = () => { memo = {}; };

  function td(content, cls) {
    const c = el("td", cls || "");
    if (content instanceof Node) c.appendChild(content);
    else if (content != null) { c.textContent = content; c.title = content; }
    return c;
  }
  // Header with a fixed width: with table-layout:fixed the columns never depend on text length.
  function th(label, cls, w) {
    const h = el("th", cls || "", label);
    h.scope = "col";
    h.title = label;
    if (w) h.style.width = w + "px";
    return h;
  }
  function table(heads, rows, opts) {
    const wrap = el("div", "table-wrap");
    if (opts && opts.height) wrap.style.setProperty("--table-h", opts.height);
    const tb = el("table", "t");
    const thead = el("thead"), tr = el("tr");
    heads.forEach((h) => tr.appendChild(h instanceof Node ? h : th(h)));
    thead.appendChild(tr);
    const tbody = el("tbody");
    rows.forEach((r) => tbody.appendChild(r));
    tb.append(thead, tbody);
    wrap.appendChild(tb);
    return wrap;
  }
  function clickRow(tr, fn, label) {
    tr.classList.add("click");
    tr.tabIndex = 0;
    if (label) tr.setAttribute("aria-label", label);
    tr.addEventListener("click", (ev) => { if (!ev.target.closest("a,button")) fn(); });
    tr.addEventListener("keydown", (ev) => { if (ev.key === "Enter" || ev.key === " ") { ev.preventDefault(); fn(); } });
    return tr;
  }
  function mono(text) { return el("span", "mono", text); }
  function timeCell(s) { const c = td(relTime(s), "time"); c.title = fixTime(s); return c; }
  function storyLink(ip) {
    const b = el("button", "link-btn", ip);
    b.type = "button";
    b.setAttribute("aria-label", t("nav_story_from") + ": " + ip);
    b.addEventListener("click", () => { location.hash = "#story/" + encodeURIComponent(ip); });
    return b;
  }
  function resultBadge(result) {
    const map = { success: ["ok", "check-circle"], failed: ["bad", "alert-octagon"], running: ["warn", "clock"] };
    const [cls, ic] = map[result] || ["neutral", "info"];
    const b = el("span", "badge res " + cls);
    b.append(icon(ic), el("span", "", t(result) || result));
    return b;
  }
  function blockedBadge(yes) {
    const b = el("span", "badge res " + (yes ? "ok" : "warn"));
    b.append(icon(yes ? "lock" : "unlock"), el("span", "", t(yes ? "blocked" : "not_blocked")));
    return b;
  }




  // ================================================================ OVERVIEW
  LOADERS.overview = () => {
    resetMemo();
    const staff = isStaff();
    const sel = $("client").selectedOptions[0];
    $("ov-sub").textContent = (sel ? sel.textContent : "") + " · " + t("last24");
    $("mitre-title").textContent = t(staff ? "top_mitre" : "top_mitre_c");
    $("mitre-sub").textContent = t(staff ? "mitre_sub" : "mitre_sub_c");
    pipeline(staff);
    machinesLink();
    hourly($("w-hourly"));
    sevMix($("w-sev"));
    mitre($("w-mitre"), staff);
    if (staff) { attackers($("w-attackers")); latestHigh($("w-latest")); soarMini($("w-soar-mini")); }
    else plain($("w-plain"));
  };

  // ---- the response pipeline band: Detected -> Escalated -> Auto-blocked -> Case opened -> Client notified
  const STAGES = [
    { k: "detected", ic: "radar", href: "#alerts" },
    { k: "escalated", ic: "alert-triangle", href: "#alerts" },
    { k: "blocked", ic: "workflow", href: "#response", soar: true },
    { k: "case", ic: "briefcase", href: "#incidents" },
    { k: "notified", ic: "send", href: "#response" },
  ];
  function stageEl(st, staff) {
    const li = el("li", "stage" + (st.soar ? " soar" : ""));
    li.dataset.k = st.k;
    const inner = el(staff || st.k === "detected" || st.k === "escalated" ? "a" : "div", "stage-in");
    if (inner.tagName === "A") inner.href = st.href;
    const top = el("div", "stage-top");
    const ico = el("span", "stage-ico"); ico.appendChild(icon(st.ic));
    top.append(ico, el("span", "stage-label", t("st_" + st.k + "_l")));
    if (st.soar) top.appendChild(el("span", "badge soar stage-tag", "SOAR"));
    const n = el("div", "stage-n tnum"); n.appendChild(el("span", "skel-n"));
    inner.append(top, n, el("div", "stage-ctx", "\u00a0"));
    li.appendChild(inner);
    return li;
  }
  function setStage(k, value, ctx, opts) {
    const li = document.querySelector(`#pipe .stage[data-k="${k}"]`);
    if (!li) return;
    const n = li.querySelector(".stage-n"), c = li.querySelector(".stage-ctx");
    n.replaceChildren();
    if (opts && opts.icon) { n.appendChild(icon(opts.icon)); n.appendChild(el("span", "stage-word", value)); }
    else n.textContent = value;
    c.textContent = ctx;
    c.title = ctx;
    li.classList.toggle("zero", value === "0");
    li.classList.toggle("failed", !!(opts && opts.error));
  }
  async function pipeline(staff) {
    const ol = $("pipe");
    if (!ol.dataset.built || ol.dataset.role !== String(staff) || ol.dataset.lang !== lang) {
      ol.replaceChildren(...STAGES.map((st) => stageEl(st, staff)));
      ol.dataset.built = "1"; ol.dataset.role = String(staff); ol.dataset.lang = lang;
    }
    const status = $("pipe-status");
    const fail = (k, e) => setStage(k, "—", errText(e), { error: true });
    const [sum, blk, inc] = await Promise.all([
      get(C() + "/summary?hours=24").catch((e) => { fail("detected", e); fail("escalated", e); return null; }),
      get(C() + "/blocked").catch((e) => { fail("blocked", e); return null; }),
      get(C() + "/incidents/summary").catch((e) => { fail("case", e); return null; }),
    ]);
    let detected = 0, escalated = 0;
    if (sum) {
      detected = staff ? sum.critical + sum.high + sum.medium + sum.low : sum.critical + sum.high + sum.medium;
      escalated = sum.critical + sum.high;
      setStage("detected", nf(detected), t(staff ? "st_detected_c" : "st_detected_cc"));
      setStage("escalated", nf(escalated), tf("st_escalated_c", { n: nf(sum.critical) }));
    }
    if (blk) setStage("blocked", blk.configured ? nf(blk.count) : "—",
      blk.configured ? tf("st_blocked_c", { fw: blk.firewall }) : t("k_blocked_none"));
    if (inc) setStage("case", nf(inc.alerts_24h + inc.cases_24h), tf("st_case_c", { n: nf(inc.cases_open) }));
    if (staff) {
      try {
        const runs = await get("/soar/executions?limit=50");
        const day = Date.now() - 86400000;
        const sent = runs.filter((r) => r.result === "success" && r.notified && (parseTs(r.started_at) || 0) >= day).length;
        setStage("notified", nf(sent), t("st_notified_c"));
      } catch (e) { fail("notified", e); }
    } else {
      setStage("notified", t("st_on"), t("st_notified_cc"), { icon: "check-circle" });
    }
    // the answer to "Am I safe?" first
    const blocked = blk && blk.configured ? blk.count : 0;
    const open = inc ? inc.cases_open : 0;
    let key = "safe_quiet", cls = "ok", ic = "shield-check";
    if (!sum) { key = null; }
    else if (escalated > 0 && blocked > 0) key = "safe_handled";
    else if (escalated > 0) { key = "safe_watch"; cls = "warn"; ic = "alert-triangle"; }
    status.className = "pipe-status " + cls;
    status.replaceChildren();
    if (!key) { status.append(icon("alert-triangle"), el("span", "", errText({ detail: "Can't reach Wazuh indexer" }))); return; }
    status.append(icon(ic), el("span", "", tf(key, { b: nf(blocked), o: nf(open), e: nf(escalated) })));
  }
  async function machinesLink() {
    const a = $("ov-machines");
    try {
      const list = await get(C() + "/status");
      const up = list.filter((m) => m.status === "active").length, down = list.length - up;
      a.replaceChildren(el("span", "dot " + (down ? "down" : "up")),
        el("span", "", tf("m_count", { up, n: list.length }) + (down ? " · " + tf("k_machines_ctx", { n: down }) : "")));
      a.title = a.textContent;
    } catch (e) { a.replaceChildren(icon("alert-triangle", "sm"), el("span", "", errText(e))); }
  }

  // ---- alerts per hour: hand-made SVG bars, keyboard + hover tooltips, peak marked with shape + text
  async function hourly(box) {
    W.loading(box, "chart");
    let list;
    try { list = await getJSON(C() + "/timeline?hours=24"); } catch (e) { W.error(box, e); return; }
    const total = list.reduce((a, x) => a + x.n, 0);
    if (!total) { W.empty(box, "none_alerts_ok"); return; }
    const Wd = Math.max(300, Math.round(box.clientWidth || 720)), H = 220, L = 36, R = 8, Tp = 28, B = 26;
    const every = Wd < 480 ? 8 : 6;
    const max = Math.max(...list.map((x) => x.n));
    const nice = max <= 5 ? 5 : Math.ceil(max / 5) * 5;
    const pw = (Wd - L - R) / list.length, ph = H - Tp - B;
    const peakI = list.findIndex((x) => x.n === max);
    const wrap = el("div", "chart");
    const s = svg("svg", { viewBox: `0 0 ${Wd} ${H}`, role: "img", tabindex: "0",
      "aria-label": `${t("perhour")}: ${t("total")} ${total}, ${t("peak")} ${max} ${t("at")} ${hhmm(list[peakI].t)}. ←/→` });
    [0, nice / 2, nice].forEach((v) => {
      const y = Tp + ph - (v / nice) * ph;
      svg("line", { x1: L, x2: Wd - R, y1: y, y2: y, class: "gridline" }, s);
      svg("text", { x: L - 8, y: y + 4, "text-anchor": "end", class: "axis" }, s).textContent = v;
    });
    const bars = [];
    list.forEach((x, i) => {
      const h = x.n ? Math.max(2, (x.n / nice) * ph) : 2;
      const bx = L + i * pw + 2, by = Tp + ph - h;
      const r = svg("rect", { x: bx, y: by, width: Math.max(2, pw - 4), height: h, rx: 2, class: "bar" + (x.n ? "" : " zero") }, s);
      bars.push(r);
      if (i % every === 0 || (i === list.length - 1 && Wd >= 480)) {
        svg("text", { x: bx + (pw - 4) / 2, y: H - 6, "text-anchor": "middle", class: "axis" }, s).textContent =
          hhmm(x.t);
      }
      const hit = svg("rect", { x: L + i * pw, y: Tp, width: pw, height: ph, class: "hit" }, s);
      hit.addEventListener("mouseenter", () => show(i));
      hit.addEventListener("mouseleave", hide);
    });
    // peak: triangle marker + label (not colour alone)
    const px = L + peakI * pw + pw / 2, py = Tp + ph - (max / nice) * ph - 6;
    svg("path", { d: `M${px - 5} ${py - 8} L${px + 5} ${py - 8} L${px} ${py} Z`, class: "peak-mark" }, s);
    svg("text", { x: px, y: py - 12, "text-anchor": peakI > list.length - 3 ? "end" : "middle", class: "peak-label" }, s)
      .textContent = `${t("peak")} ${max}`;
    const tip = el("div", "tooltip hide");
    function show(i) {
      bars.forEach((b, j) => b.classList.toggle("on", j === i));
      const x = list[i];
      tip.textContent = `${hhmm(x.t)} – ${hhmm(x.t + 3600000)} · ${nf(x.n)} ${t("alerts")}`;
      tip.classList.remove("hide");
      const rect = s.getBoundingClientRect(), scale = rect.width / Wd;
      tip.style.left = (L + i * pw + pw / 2) * scale + "px";
      tip.style.top = (Tp + ph - (x.n / nice) * ph - 8) * scale + "px";
      cur = i;
    }
    function hide() { tip.classList.add("hide"); bars.forEach((b) => b.classList.remove("on")); }
    let cur = list.length - 1;
    s.addEventListener("keydown", (ev) => {
      if (ev.key === "ArrowRight") { ev.preventDefault(); show(Math.min(list.length - 1, cur + 1)); }
      if (ev.key === "ArrowLeft") { ev.preventDefault(); show(Math.max(0, cur - 1)); }
    });
    s.addEventListener("focus", () => show(cur));
    s.addEventListener("blur", hide);
    wrap.append(s, tip);
    const sum = el("div", "chart-summary");
    const item = (k, v) => { const sp = el("span", "", t(k) + " "); sp.appendChild(el("b", "tnum", v)); return sp; };
    sum.append(item("peak", `${nf(max)} ${t("at")} ${hhmm(list[peakI].t)}`),
      item("per_hour_avg", (total / list.length).toFixed(1)));
    W.data(box, wrap, sum);
  }

  async function sevMix(box) {
    W.loading(box);
    let s;
    try { s = await get(C() + "/summary?hours=24"); } catch (e) { W.error(box, e); return; }
    const keys = isStaff() ? ["critical", "high", "medium", "low"] : ["critical", "high", "medium"];
    const total = keys.reduce((a, k) => a + s[k], 0);
    if (!total) { W.empty(box, "none_alerts_ok"); return; }
    const bar = el("div", "stack");
    bar.setAttribute("role", "img");
    bar.setAttribute("aria-label", keys.map((k) => `${t(k)} ${s[k]}`).join(", "));
    keys.forEach((k) => { if (s[k]) { const i = el("i", "s-" + k); i.style.width = (s[k] / total) * 100 + "%"; bar.appendChild(i); } });
    const legend = el("div", "legend");
    keys.forEach((k) => {
      const row = el("div", "legend-row");
      const left = el("span", "bar-cell");
      left.append(sevBadge(k, { noLevel: true }), el("span", "muted", t((isStaff() ? "sev_hint_" : "sev_plain_") + k)));
      const right = el("span", "bar-cell");
      const pct = (s[k] / total) * 100;
      right.append(el("span", "num tnum", nf(s[k])), el("span", "pct tnum", s[k] && pct < 1 ? "<1%" : Math.round(pct) + "%"));
      row.append(left, right);
      legend.appendChild(row);
    });
    W.data(box, bar, legend);
  }

  async function attackers(box) {
    W.loading(box);
    let list, blocked = null;
    try {
      [list, blocked] = await Promise.all([get(C() + "/top-attackers?hours=24"), get(C() + "/blocked").catch(() => null)]);
    } catch (e) { W.error(box, e); return; }
    if (!list.length) { W.empty(box, "none_attackers"); return; }
    const set = blocked && blocked.configured ? new Set(blocked.items.map((i) => i.ip)) : null;
    const max = Math.max(...list.map((x) => x.count));
    const rows = list.map((a) => {
      const tr = el("tr");
      tr.appendChild(td(mono(a.ip)));
      const bc = el("div", "bar-cell");
      const mb = el("div", "minibar"), fill = el("i");
      fill.style.width = (a.count / max) * 100 + "%";
      mb.appendChild(fill);
      bc.append(el("span", "tnum", nf(a.count)), mb);
      tr.appendChild(td(bc));
      tr.appendChild(td(sevBadge(a.max_level)));
      tr.appendChild(td(set ? blockedBadge(set.has(a.ip)) : el("span", "muted", "—"), "col-opt"));
      tr.appendChild(timeCell(a.last_seen));
      return clickRow(tr, () => { location.hash = "#story/" + encodeURIComponent(a.ip); }, t("nav_story_from") + ": " + a.ip);
    });
    W.data(box, table([th(t("ip"), "", 140), th(t("count"), "", 112), th(t("max_level"), "", 136), th(t("blocked"), "col-opt", 152), th(t("last_seen"))], rows));
  }

  async function mitre(box, staff) {
    W.loading(box);
    let list;
    try { list = await getJSON(C() + "/mitre?hours=24"); } catch (e) { W.error(box, e); return; }
    if (!list.length) { W.empty(box, "none_mitre"); return; }
    const top = list.slice(0, 7), max = Math.max(...top.map((x) => x.count));
    const rows = top.map((m) => {
      const tr = el("tr");
      if (staff) {
        const c = el("div");
        c.append(mono(m.id), el("div", "muted", m.name || ""));
        tr.appendChild(td(c));
      }
      tr.appendChild(td(meaning(m.id) || m.name || m.id));
      const bc = el("div", "bar-cell");
      const mb = el("div", "minibar"), fill = el("i");
      fill.style.width = (m.count / max) * 100 + "%";
      mb.appendChild(fill);
      bc.append(el("span", "tnum", nf(m.count)), mb);
      tr.appendChild(td(bc));
      return tr;
    });
    W.data(box, table(staff ? [th(t("technique"), "", 176), th(t("meaning")), th(t("count"), "", 120)] : [th(t("meaning")), th(t("count"), "", 120)], rows));
  }

  async function latestHigh(box) {
    W.loading(box);
    let list;
    try { list = await getJSON(C() + "/alerts?limit=60&min_level=10&category=threats"); } catch (e) { W.error(box, e); return; }
    if (!list.length) { W.empty(box, "none_high"); return; }
    // distill: one row per rule + attacker, with a count, newest first
    const groups = new Map();
    list.forEach((a) => {
      const key = (a.rule_id || a.description) + "|" + (a.srcip || "") + "|" + (a.agent || "");
      const g = groups.get(key);
      if (g) g.n++; else groups.set(key, { a, n: 1 });
    });
    const ul = el("ul", "list");
    [...groups.values()].slice(0, 5).forEach(({ a, n }) => {
      const li = el("li", "click");
      const body = el("div", "grow");
      body.appendChild(el("div", "title", a.description || ""));
      const meta = el("div", "meta");
      meta.append(document.createTextNode((a.agent || "") + " · " + relTime(a.time)));
      if (a.srcip) { meta.append(document.createTextNode(" · ")); meta.appendChild(storyLink(a.srcip)); }
      body.appendChild(meta);
      li.append(sevBadge(a.level), body, el("span", "x", n > 1 ? tf("times", { n: nf(n) }) : ""));
      li.tabIndex = 0;
      li.addEventListener("click", (ev) => { if (!ev.target.closest("button")) openAlert(a); });
      li.addEventListener("keydown", (ev) => { if (ev.key === "Enter") openAlert(a); });
      ul.appendChild(li);
    });
    W.data(box, ul);
  }

  async function soarMini(box) {
    W.loading(box);
    let list;
    try { list = await getJSON("/soar/executions?limit=5"); } catch (e) { W.error(box, e); return; }
    if (!list.length) { W.empty(box, "none_soar"); return; }
    const ul = el("ul", "list");
    list.forEach((x) => {
      const li = el("li");
      const body = el("div", "grow");
      body.appendChild(el("div", "title", x.workflow || ""));
      const meta = el("div", "meta");
      meta.append(document.createTextNode(relTime(x.started_at)));
      if (x.ip) { meta.append(document.createTextNode(" · ")); meta.appendChild(storyLink(x.ip)); }
      body.appendChild(meta);
      li.append(resultBadge(x.result), body);
      ul.appendChild(li);
    });
    W.data(box, ul);
  }

  // ---- client view: plain language
  const KIND_ICON = { password_guessing: "key", web_attack: "globe", web_scan: "search", login_failed: "user",
    file_changed: "file", account_changed: "users", posture: "shield", other: "info" };
  function plainSentence(a) {
    const k = T.en["plain_" + a.kind] ? a.kind : "other";
    return tf("plain_" + k, { agent: a.agent || "", desc: a.description || "" });
  }
  async function plain(box) {
    W.loading(box);
    let list, blocked = null;
    try {
      [list, blocked] = await Promise.all([getJSON(C() + "/alerts?limit=100&min_level=7&category=threats"),
        get(C() + "/blocked").catch(() => null)]);
    } catch (e) { W.error(box, e); return; }
    const groups = new Map();
    list.forEach((a) => {
      const key = (a.kind || "other") + "|" + (a.agent || "");
      const g = groups.get(key) || { a, n: 0, last: a.time, max: 0 };
      g.n++; g.max = Math.max(g.max, a.level || 0);
      groups.set(key, g);
    });
    const ul = el("ul", "list plain");
    [...groups.values()].sort((x, y) => y.max - x.max || y.n - x.n).slice(0, 6).forEach((g) => {
      const li = el("li");
      const ic = el("span", "ico " + (g.max >= 9 ? "warn" : ""));
      ic.appendChild(icon(KIND_ICON[g.a.kind] || "info"));
      const body = el("div", "grow");
      body.appendChild(el("div", "say", plainSentence(g.a)));
      body.appendChild(el("div", "meta", (g.n === 1 ? t("plain_count_1") : tf("plain_count", { n: g.n })) + " · " + relTime(g.last)));
      li.append(ic, body, sevBadge(sevKey(g.max), { noLevel: true }));
      ul.appendChild(li);
    });
    if (blocked && blocked.count) {
      const li = el("li");
      const ic = el("span", "ico ok");
      ic.appendChild(icon("shield-check"));
      const body = el("div", "grow");
      body.appendChild(el("div", "say", tf("plain_blocked", { n: blocked.count })));
      li.append(ic, body);
      ul.appendChild(li);
    }
    if (!ul.children.length) { W.empty(box, "none_plain"); return; }
    W.data(box, ul);
  }

  // ================================================================ ALERTS
  let acat = "threats", alist = [], sort = { key: "time", dir: "desc" }, agroup = true, avisible = [];
  LOADERS.alerts = async () => {
    const box = $("w-alerts");
    W.loading(box);
    const q = new URLSearchParams({ limit: "100", min_level: $("a-lvl").value, category: acat });
    try { alist = await getJSON(C() + "/alerts?" + q); } catch (e) { W.error(box, e); $("a-count").textContent = ""; return; }
    renderAlerts();
  };
  function sortHead(label, key, w) {
    const h = el("th", "sortable");
    if (w) h.style.width = w + "px";
    h.scope = "col";
    const b = el("button");
    b.type = "button";
    b.append(el("span", "", label));
    const on = sort.key === key;
    b.appendChild(icon(on ? (sort.dir === "asc" ? "arrow-up" : "arrow-down") : "arrow-updown", "sm arrow"));
    if (on) h.setAttribute("aria-sort", sort.dir === "asc" ? "ascending" : "descending");
    b.addEventListener("click", () => {
      sort = { key, dir: sort.key === key && sort.dir === "desc" ? "asc" : "desc" };
      renderAlerts();
      const again = document.querySelector(`#w-alerts th[data-k="${key}"] button`);
      if (again) again.focus();
    });
    h.dataset.k = key;
    h.appendChild(b);
    return h;
  }
  function renderAlerts() {
    const box = $("w-alerts");
    const q = $("a-q").value.trim().toLowerCase();
    let list = q ? alist.filter((a) => [a.description, a.agent, a.srcip, a.check_title, (a.mitre || []).join(" "),
      a.win_subject_user, a.win_target_user].filter(Boolean).join(" ").toLowerCase().includes(q)) : alist.slice();
    const dir = sort.dir === "asc" ? 1 : -1;
    list.sort((x, y) => (sort.key === "level" ? (x.level - y.level) || (parseTs(x.time) - parseTs(y.time))
      : (parseTs(x.time) - parseTs(y.time))) * dir);
    if (agroup) {  // distill: one row per rule + machine + source IP, with a repeat count
      const g = new Map();
      list.forEach((a) => {
        const k = (a.rule_id || a.description) + "|" + (a.agent || "") + "|" + (a.srcip || "");
        if (g.has(k)) g.get(k).n++; else g.set(k, { ...a, n: 1 });
      });
      list = [...g.values()];
    }
    avisible = list;
    $("a-count").textContent = nf(list.length) + " " + t("alerts");
    if (!list.length) { W.empty(box, q || $("a-lvl").value !== "0" ? "none_alerts" : "none_alerts_ok"); return; }
    const staff = isStaff();
    const rows = list.map((a) => {
      const tr = el("tr");
      tr.appendChild(td(sevBadge(a.level)));
      tr.appendChild(timeCell(a.time));
      tr.appendChild(td(a.agent || "", "col-opt"));
      const d = el("span", "", a.check_title ? `${a.check_title}` : (a.description || ""));
      d.title = a.check_title ? `${a.description} — ${a.check_title}` : (a.description || "");
      const dc = td(d, "trunc");
      tr.appendChild(dc);
      if (acat === "posture") {
        tr.appendChild(td(a.check_result ? el("span", "badge " + (a.check_result === "passed" ? "ok" : "bad"), a.check_result) : "—"));
      }
      if (agroup) tr.appendChild(td(el("span", "x", tf("times", { n: nf(a.n) }))));
      if (staff && acat === "threats") {
        tr.appendChild(td(a.srcip ? storyLink(a.srcip) : el("span", "muted", "—")));
        const m = el("div", "chips");
        (a.mitre || []).slice(0, 2).forEach((id) => m.appendChild(el("span", "chip mono", id)));
        tr.appendChild(td(m.children.length ? m : el("span", "muted", "—"), "col-opt"));
      }
      return clickRow(tr, () => openAlert(a), `${t(sevKey(a.level))} ${a.level}: ${a.description || ""}`);
    });
    const heads = [sortHead(t("severity"), "level", 152), sortHead(t("time"), "time", 136), th(t("machine"), "col-opt", 170), th(t("desc"))];
    if (acat === "posture") heads.push(th(t("result"), "", 120));
    if (agroup) heads.push(th(t("repeats"), "", 88));
    if (staff && acat === "threats") heads.push(th(t("srcip"), "", 150), th(t("mitre"), "col-opt", 180));
    W.data(box, table(heads, rows, { height: "68vh" }));
  }

  function levelHint(n) { return n >= 12 ? "hint_crit" : n >= 9 ? "hint_high" : n >= 7 ? "hint_med" : "hint_low"; }
  function facts(pairs) {
    const dl = el("dl", "facts");
    pairs.forEach(([k, v]) => {
      if (v == null || v === "" || (Array.isArray(v) && !v.length)) return;
      dl.appendChild(el("dt", "", t(k)));
      const dd = el("dd");
      if (v instanceof Node) dd.appendChild(v); else dd.textContent = v;
      dl.appendChild(dd);
    });
    return dl;
  }
  function section(titleKey, ...nodes) {
    const s = el("section");
    s.appendChild(el("h3", "section-title", t(titleKey)));
    nodes.forEach((n) => n && s.appendChild(n));
    return s;
  }
  function openAlert(a) {
    const staff = isStaff();
    const callout = el("div", "callout");
    callout.appendChild(el("b", "", plainSentence(a)));
    callout.appendChild(el("span", "muted", t(levelHint(a.level))));
    (a.mitre || []).forEach((id) => { const m = meaning(id); if (m) callout.appendChild(el("span", "muted", (staff ? id + ": " : "") + m)); });
    const mitreChips = el("div", "chips");
    (a.mitre || []).forEach((id, i) => {
      if (!/^T\d{4}(\.\d{3})?$/.test(id)) return;
      const link = el("a", "chip mono", id + ((a.mitre_names || [])[i] ? " · " + a.mitre_names[i] : ""));
      link.href = "https://attack.mitre.org/techniques/" + id.replace(".", "/") + "/";
      link.target = "_blank";
      link.rel = "noopener noreferrer";
      mitreChips.appendChild(link);
    });
    const body = [section("d_happened", callout, facts([
      ["time", fixTime(a.time)], ["machine", a.agent], ["rule", staff ? a.rule_id : null],
      ["srcip", staff && a.srcip ? storyLink(a.srcip) : null],
      ["mitre", mitreChips.children.length ? mitreChips : null],
      ["d_details", a.check_title], ["result", a.check_result],
      ["user", staff ? [a.win_subject_user, a.win_target_user].filter(Boolean).join(" → ") : null],
      ["ip", staff ? a.win_source_ip : null],
    ]))];
    if (staff) {
      const did = el("div");
      body.push(section("d_did", did));
      if (a.srcip) whatWeDid(did, a.srcip); else did.appendChild(el("p", "muted", t("d_no_ip")));
      const msg = a.win_message || a.log;
      if (msg) body.push(section("d_log_utc", el("div", "logbox", msg)));
    }
    openDrawer({ pill: sevBadge(a.level), title: staff ? (a.description || "") : plainSentence(a), body });
    alertNav(a);
  }
  // Previous / next alert inside the drawer, following the rows currently shown on the Alerts page.
  function alertNav(a) {
    const i = avisible.indexOf(a);
    const prev = $("d-prev"), next = $("d-next");
    const on = current === "alerts" && i >= 0;
    prev.classList.toggle("hide", !on); next.classList.toggle("hide", !on);
    if (!on) return;
    prev.disabled = i === 0; next.disabled = i === avisible.length - 1;
    prev.onclick = () => { if (i > 0) { openAlert(avisible[i - 1]); prev.focus(); } };
    next.onclick = () => { if (i < avisible.length - 1) { openAlert(avisible[i + 1]); next.focus(); } };
  }
  async function whatWeDid(box, ip) {
    box.replaceChildren(el("p", "muted", t("d_loading")));
    let s;
    try { s = await getJSON("/story/" + encodeURIComponent(ip) + "?hours=72"); } catch (e) { W.error(box, e); return; }
    const ul = el("ul", "steps");
    const row = (ic, cls, text, extra) => {
      const li = el("li");
      const b = el("span", "badge " + cls);
      b.appendChild(icon(ic));
      li.append(b, el("span", "", text));
      if (extra) li.appendChild(extra);
      ul.appendChild(li);
    };
    if (s.blocked != null) row(s.blocked ? "lock" : "unlock", s.blocked ? "ok" : "warn",
      s.blocked ? tf("d_blocked_yes", { fw: s.firewall }) : t("d_blocked_no"));
    const runs = s.events.filter((e) => e.type === "automation");
    if (runs.length) runs.slice(-2).forEach((r) => row(r.result === "success" ? "check" : "alert-octagon",
      r.result === "success" ? "ok" : "bad", tf(r.result === "success" ? "d_auto_yes" : "d_auto_fail", { wf: r.workflow })));
    else row("info", "neutral", t("d_auto_no"));
    const hive = s.events.filter((e) => e.type === "thehive_alert" || e.type === "thehive_case");
    if (hive.length) hive.forEach((h) => {
      const a = el("a", "", t("open_th"));
      a.href = h.link; a.target = "_blank"; a.rel = "noopener noreferrer";
      row("briefcase", "ok", (h.type === "thehive_case" ? t("st_case") : t("st_alert")) + ": " + h.title, a);
    });
    else row("info", "neutral", t("d_th_none"));
    const go = el("button", "btn primary", t("nav_story_from"));
    go.type = "button";
    go.prepend(icon("route"));
    go.addEventListener("click", () => { closeDrawer(); location.hash = "#story/" + encodeURIComponent(ip); });
    Object.entries(s.errors || {}).forEach(([, v]) => row("alert-triangle", "warn", errText({ detail: v })));
    box.replaceChildren(ul, go);
  }

  // ================================================================ INCIDENTS
  let itype = "alert", ipage = 0;
  const ISIZE = 25;
  LOADERS.incidents = async () => {
    const box = $("w-incidents");
    W.loading(box);
    $("i-page").textContent = tf("page_n", { n: ipage + 1 });
    $("i-prev").disabled = ipage === 0;
    let d;
    try { d = await getJSON(`${C()}/incidents?type=${itype}&page=${ipage}&size=${ISIZE}`); }
    catch (e) { W.error(box, e); $("i-next").disabled = true; return; }
    $("i-next").disabled = d.items.length < ISIZE;
    if (!d.items.length) { W.empty(box, "none_incidents"); return; }
    const rows = d.items.map((it) => {
      const tr = el("tr");
      tr.appendChild(td(sevBadge(thSev(it.severity), { noLevel: true })));
      tr.appendChild(td(mono(it.number != null ? "#" + it.number : it.id), "col-opt"));
      const ti = el("span", "", it.title); ti.title = it.title;
      tr.appendChild(td(ti, "trunc"));
      const open = (it.stage || it.status || "").toLowerCase() !== "closed";
      tr.appendChild(td(el("span", "badge res " + (open ? "warn" : "neutral"), it.status || "—")));
      const tags = el("div", "chips");
      it.tags.slice(0, 4).forEach((g) => tags.appendChild(el("span", "chip" + (/^T\d{4}/.test(g) ? " mono" : ""), g)));
      tr.appendChild(td(tags, "col-opt"));
      tr.appendChild(timeCell(it.created_at));
      const a = el("a", "btn sm th-link", t("open_th"));
      a.href = it.link; a.target = "_blank"; a.rel = "noopener noreferrer";
      a.appendChild(icon("external", "sm"));
      tr.appendChild(td(a, "actions"));
      return clickRow(tr, () => openIncident(it), it.title);
    });
    W.data(box, table([th(t("severity"), "", 124), th(t("number"), "col-opt", 120), th(t("title")), th(t("status"), "", 120), th(t("tags"), "col-opt", 230), th(t("age"), "", 130), th("", "", 190)], rows, { height: "68vh" }));
  };
  function openIncident(it) {
    const tags = el("div", "chips");
    it.tags.forEach((g) => tags.appendChild(el("span", "chip", g)));
    const a = el("a", "btn primary th-link", t("open_th"));
    a.href = it.link; a.target = "_blank"; a.rel = "noopener noreferrer";
    a.appendChild(icon("external", "sm"));
    openDrawer({
      pill: sevBadge(thSev(it.severity), { noLevel: true }), title: it.title,
      body: [
        it.description ? el("div", "logbox", it.description) : null,
        facts([["number", it.number != null ? "#" + it.number : it.id], ["status", it.status], ["time", fixTime(it.created_at)],
          ["observables", it.observables], ["assignee", it.assignee], ["tags", tags]]),
        a,
      ].filter(Boolean),
    });
  }

  // ================================================================ RESPONSE
  LOADERS.response = () => { resetMemo(); soarTable($("w-soar")); blockedTable($("w-blocked")); };
  async function soarTable(box) {
    W.loading(box);
    let list;
    try { list = await getJSON("/soar/executions?limit=30"); } catch (e) { W.error(box, e); return; }
    if (!list.length) { W.empty(box, "none_soar"); return; }
    const rows = list.map((x) => {
      const tr = el("tr");
      tr.appendChild(td(resultBadge(x.result)));
      const wf = el("span", "wf"); wf.append(icon("workflow", "sm"), el("span", "", x.workflow || x.workflow_id));
      wf.title = (x.workflow || x.workflow_id) + " · SOAR";
      tr.appendChild(td(wf));
      tr.appendChild(td(x.ip ? storyLink(x.ip) : el("span", "muted", "—")));
      tr.appendChild(timeCell(x.started_at));
      const steps = x.steps || [];
      const okN = steps.filter((s) => s.status === "SUCCESS").length;
      const bad = steps.find((s) => s.status === "FAILURE");
      const st = el("span", "steps-sum" + (bad ? " bad" : ""));
      st.appendChild(icon(bad ? "x" : "check", "sm"));
      st.appendChild(document.createTextNode(`${okN}/${steps.length}` + (bad ? " · " + t("failed") + ": " + bad.label : "")));
      st.title = steps.map((s) => `${s.status === "SUCCESS" ? "✓" : s.status === "FAILURE" ? "✗" : "…"} ${s.label}`).join("\n");
      tr.appendChild(td(st, "col-opt"));
      return tr;
    });
    W.data(box, table([th(t("result"), "", 152), th(t("workflow")), th(t("attacker_ip"), "", 144), th(t("started"), "", 100), th(t("steps"), "col-opt", 168)], rows));
  }
  async function blockedTable(box) {
    W.loading(box);
    let b;
    try { b = await getJSON(C() + "/blocked"); } catch (e) { W.error(box, e); $("blocked-sub").textContent = ""; return; }
    $("blocked-sub").textContent = b.configured ? `${b.firewall} · wazuh_blocklist` : t("k_blocked_none");
    if (!b.configured || !b.items.length) { W.empty(box, b.configured ? "none_blocked" : "k_blocked_none"); return; }
    const rows = b.items.map((i) => {
      const tr = el("tr");
      tr.appendChild(td(storyLink(i.ip)));
      const act = td(null, "actions");
      if (b.can_unblock) {
        const u = el("button", "btn sm danger fixed-act");
        u.type = "button";
        u.append(icon("unlock", "sm"), el("span", "", t("unblock")));
        u.setAttribute("aria-label", t("unblock") + " " + i.ip);
        u.addEventListener("click", () => unblock(i.ip, b.firewall, u));
        act.appendChild(u);
      }
      tr.appendChild(act);
      return tr;
    });
    W.data(box, table([th(t("ip")), th("", "", 148)], rows));
  }
  async function unblock(ip, fw, btn) {
    const text = el("p", "muted", tf("unblock_text", { ip, fw, table: "wazuh_blocklist" }));
    const ok = await confirmModal({ title: tf("unblock_q", { ip }), text, ok: t("unblock"), danger: true });
    if (!ok) return;
    btn.disabled = true;
    try {
      const r = await api(`${C()}/blocked/${encodeURIComponent(ip)}`, { method: "DELETE" });
      let d = null; try { d = await r.json(); } catch (e) { /* none */ }
      if (!r.ok) { toast((d && d.detail) || "HTTP " + r.status, "bad"); btn.disabled = false; return; }
      toast(tf("unblocked", { ip: d.unblocked }));
      resetMemo();
      blockedTable($("w-blocked"));
    } catch (e) { if (e.message !== "expired") toast(t("neterr"), "bad"); btn.disabled = false; }
  }

  // ---- IP reputation lookup (kept from Yeam Ops)
  function countryName(code) {
    if (!code) return null;
    try { return new Intl.DisplayNames([lang === "km" ? "km" : "en"], { type: "region" }).of(code) + " (" + code + ")"; }
    catch (e) { return code; }
  }
  async function lookupIp() {
    const out = $("lookup-out"), ip = $("ip").value.trim(), c = clientName();
    const say = (k, bad) => out.replaceChildren(el("p", bad ? "form-error" : "muted", t(k)));
    if (!ip || !c) { say("lookup_invalid", true); return; }
    say("checking");
    $("lookup-go").disabled = true;
    try {
      const r = await api("/respond/lookup", { method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ client: c, ip }) });
      if (r.status === 422) { say("lookup_invalid", true); return; }
      if (!r.ok) { say("lookup_fail", true); return; }
      const id = (await r.json()).request_id;
      for (let i = 0; i < 12; i++) {
        await new Promise((res) => setTimeout(res, 2000));
        const s = await api("/respond/lookup/" + encodeURIComponent(id));
        if (!s.ok) break;
        const d = await s.json();
        if (d.status === "done") { verdict(out, ip, d); return; }
      }
      say("lookup_slow");
    } catch (err) { if (err.message !== "expired") say("lookup_fail", true); }
    finally { $("lookup-go").disabled = false; }
  }
  function verdict(out, ip, d) {
    const k = d.score >= 75 ? "risk_bad" : d.score >= 25 ? "risk_sus" : "risk_low";
    const cls = d.score >= 75 ? "bad" : d.score >= 25 ? "warn" : "ok";
    const meter = el("div", "meter " + (d.score >= 75 ? "bad" : d.score >= 25 ? "mid" : ""));
    const bar = el("i"); bar.style.width = d.score + "%"; meter.appendChild(bar);
    const head = el("div", "bar-cell");
    head.append(mono(ip), el("span", "badge " + cls, t(k)));
    const v = el("div", "verdict");
    v.append(head, meter, el("p", "muted tnum", d.score + "/100 · " + d.reports + " " + t("reports")),
      facts([["f_isp", d.isp], ["f_usage", d.usage_type], ["f_domain", d.domain], ["f_country", countryName(d.country)],
        ["f_reporters", d.reporters], ["f_last", d.last_reported ? fixTime(d.last_reported) : null], ["f_tor", d.is_tor ? t("yes") : null]]));
    out.replaceChildren(v);
  }

  // ================================================================ ATTACK STORY
  LOADERS.story = async (arg) => {
    const ip = arg || $("story-ip").value.trim();
    suggestions();
    const box = $("w-story");
    if (!ip) {
      const s = el("div", "card");
      const st = el("div", "state"); st.append(icon("route"), el("p", "", t("story_empty")));
      s.appendChild(st);
      W.data(box, s);
      return;
    }
    $("story-ip").value = ip;
    const holder = el("div", "card");
    const body = el("div", "card-body");
    holder.appendChild(body);
    if (!box.dataset.loaded || box.dataset.ip !== ip) { box.replaceChildren(holder); W.loading(body); delete box.dataset.loaded; }
    let s;
    try { s = await getJSON("/story/" + encodeURIComponent(ip) + "?hours=72"); }
    catch (e) {
      const errCard = el("div", "card"), eb = el("div", "card-body");
      errCard.appendChild(eb);
      box.replaceChildren(errCard);
      if (e.status === 422) eb.appendChild(el("p", "form-error", t("lookup_invalid")));
      else W.error(eb, e);
      return;
    }
    box.dataset.ip = ip;
    renderStory(box, s);
  };
  async function suggestions() {
    const box = $("story-suggest");
    if (box.dataset.loaded === clientName()) return;
    try {
      const list = await get(C() + "/top-attackers?hours=72");
      box.replaceChildren();
      if (!list.length) return;
      box.appendChild(el("span", "muted", t("try_ip")));
      list.slice(0, 5).forEach((a) => {
        const b = el("button", "chip mono", a.ip);
        b.type = "button";
        b.addEventListener("click", () => { location.hash = "#story/" + encodeURIComponent(a.ip); });
        box.appendChild(b);
      });
      box.dataset.loaded = clientName();
    } catch (e) { box.replaceChildren(); }
  }
  function stat(labelKey, value, cls) {
    const s = el("div", "stat" + (cls ? " " + cls : ""));
    s.append(el("span", "label", t(labelKey)));
    const v = el("span", "value tnum");
    if (value instanceof Node) v.appendChild(value); else v.textContent = value == null ? "—" : value;
    s.appendChild(v);
    return s;
  }
  function secs(a, b) {
    const x = parseTs(a), y = parseTs(b);
    return x && y ? Math.max(0, Math.round((y - x) / 1000)) : null;
  }
  function human(sec) {
    if (sec == null) return null;
    if (sec < 60) return tf("dur_s", { s: sec });
    if (sec < 3600) return tf("dur_m", { m: Math.floor(sec / 60), s: sec % 60 });
    return tf("dur_h", { h: Math.floor(sec / 3600), m: Math.round((sec % 3600) / 60) });
  }
  // A timeline step: the sentence first, then time and system as metadata (no label above the title).
  function tlItem(nodeCls, ic, time, title, metaNodes, detail) {
    const li = el("li");
    const node = el("div", "tl-node " + nodeCls);
    node.appendChild(icon(ic));
    const body = el("div", "tl-body");
    const h = el("h3", "tl-title", title);
    h.title = title;
    body.appendChild(h);
    const m = el("div", "tl-meta");
    if (time) { const tm = el("time", "tnum", fixTime(time)); tm.dateTime = String(time); m.appendChild(tm); }
    (metaNodes || []).forEach((n) => m.appendChild(typeof n === "string" ? el("span", "", n) : n));
    body.appendChild(m);
    if (detail) body.appendChild(detail);
    li.append(node, body);
    return li;
  }
  function renderStory(box, s) {
    const out = [];
    const errs = Object.entries(s.errors || {});
    if (errs.length) {
      const b = el("div", "banner warn");
      b.setAttribute("role", "status");
      b.appendChild(icon("alert-triangle"));
      const txt = el("div");
      txt.appendChild(el("b", "", t("partial") + " "));
      txt.appendChild(document.createTextNode(errs.map(([, v]) => errText({ detail: v })).join(" · ")));
      b.appendChild(txt);
      out.push(b);
    }
    // summary: who, outcome, and how fast we responded
    const sm = s.summary;
    const block = s.events.find((e) => e.type === "block");
    const ttb = block ? human(secs(sm.first_seen, block.time)) : null;
    const head = el("section", "card story-sum");
    head.appendChild(el("h2", "sr-only", t("story_summary")));
    const top = el("div", "story-head");
    const left = el("div", "story-who");
    left.append(el("span", "label", t("attacker_ip")), el("div", "story-ip", s.ip));
    let status;
    if (s.blocked == null) status = el("span", "badge neutral status-badge", "—");
    else {
      status = el("span", "badge status-badge " + (s.blocked ? "ok" : "bad"));
      status.append(icon(s.blocked ? "lock" : "unlock"),
        el("span", "", s.blocked ? tf("st_status_blocked", { fw: s.firewall }) : t("st_status_open")));
    }
    top.append(left, status);
    const stats = el("div", "story-stats");
    stats.append(
      stat("st_detections", nf(sm.detections)),
      stat("st_level", sm.max_level != null ? sevBadge(sm.max_level) : null),
      stat("st_first", sm.first_seen ? fixTime(sm.first_seen) : null),
      stat("ttb", ttb || (s.blocked ? "—" : t("not_blocked")), ttb ? "good" : ""),
      stat("st_machines", sm.agents.join(", ") || null));
    head.append(top, stats);
    out.push(head);
    if (!s.events.length) {
      const c = el("div", "card"), st = el("div", "state empty");
      st.append(icon("check-circle"), el("p", "", tf("story_none", { h: s.hours })));
      c.appendChild(st);
      out.push(c);
      W.data(box, ...out);
      return;
    }
    if (s.blocked === false && s.events.some((e) => e.type === "detection" && e.level >= 10)) {
      const b = el("div", "banner bad");
      b.append(icon("alert-octagon"), el("div", "", t("not_blocked_warn")));
      out.push(b);
    }
    // timeline: consecutive detections become one step with one aligned row per rule
    const ol = el("ol", "timeline");
    ol.setAttribute("aria-label", t("story"));
    let group = null;
    const flush = () => {
      if (!group) return;
      const max = Math.max(...group.map((d) => d.level || 0));
      const total = group.reduce((a, d) => a + d.count, 0);
      const detail = el("div", "tl-rules");
      group.forEach((d) => {
        const r = el("div", "tl-row");
        r.appendChild(sevBadge(d.level));
        const rl = mono(t("rule") + " " + d.rule_id);
        rl.className = "mono tl-rule";
        r.appendChild(rl);
        const ds = el("span", "tl-desc", d.description || ""); ds.title = d.description || "";
        r.appendChild(ds);
        r.appendChild(el("span", "tl-count tnum", tf("times", { n: nf(d.count) })));
        r.appendChild(el("span", "tl-when tnum", d.count > 1 ? `${hhmm(d.time)}–${hhmm(d.time_last)}` : hhmm(d.time)));
        const m = el("span", "tl-mitre");
        (d.mitre || []).slice(0, 2).forEach((id) => { const c = el("span", "chip mono", id); c.title = meaning(id) || ""; m.appendChild(c); });
        r.appendChild(m);
        detail.appendChild(r);
      });
      const mitres = [...new Set(group.flatMap((d) => d.mitre || []))];
      const plainM = mitres.map(meaning).filter(Boolean)[0];
      const li = tlItem("detect", "radar", group[0].time, tf("tl_detect", { n: nf(total), agent: group[0].agent || "" }),
        ["Wazuh"].concat(plainM ? [el("span", "tl-mean", plainM)] : []), detail);
      li.querySelector(".tl-node").classList.add("sev-" + sevKey(max));
      ol.appendChild(li);
      group = null;
    };
    s.events.forEach((e) => {
      if (e.type === "detection") { (group = group || []).push(e); return; }
      flush();
      if (e.type === "automation") {
        const st = el("div", "chips tl-steps");
        (e.steps || []).forEach((x) => {
          const c = el("span", "chip" + (x.status === "FAILURE" ? " bad" : ""));
          c.prepend(icon(x.status === "SUCCESS" ? "check" : x.status === "FAILURE" ? "x" : "clock", "sm"));
          c.appendChild(el("span", "", x.label));
          st.appendChild(c);
        });
        const tag = el("span", "badge soar"); tag.append(icon("workflow"), el("span", "", "SOAR"));
        ol.appendChild(tlItem(e.result === "failed" ? "fail" : "auto", "workflow", e.time, tf("tl_auto", { wf: e.workflow || "" }),
          [tag, resultBadge(e.result), human(secs(e.time, e.time_end)) || ""], st));
      } else if (e.type === "block") {
        ol.appendChild(tlItem("block", "lock", e.time, tf("st_block_title", { ip: s.ip, fw: e.firewall }),
          ["pfSense", tf("st_block_meta", { table: e.table })]));
      } else if (e.type === "thehive_alert" || e.type === "thehive_case") {
        const a = el("a", "btn sm th-link", t("open_th"));
        a.href = e.link; a.target = "_blank"; a.rel = "noopener noreferrer";
        a.appendChild(icon("external", "sm"));
        const meta = ["TheHive · " + t(e.type === "thehive_case" ? "th_case_lbl" : "th_alert_lbl"),
          el("span", "", tf("th_sev", { s: t(thSev(e.severity)) })), el("span", "", e.status || "—")];
        if (e.number != null) meta.push(mono("#" + e.number));
        const linkRow = el("div", "tl-link"); linkRow.appendChild(a);
        ol.appendChild(tlItem("hive", "briefcase", e.time, e.title, meta, linkRow));
      } else if (e.type === "notify") {
        ol.appendChild(tlItem("notify", "send", e.time, t("tl_notify"),
          ["Telegram", t("st_notify_via_short"), e.confirmed ? t("st_notify_confirmed") : t("st_notify_inferred")]));
      }
    });
    flush();
    const tl = el("section", "card");
    tl.appendChild(el("h2", "sr-only", t("story_timeline")));
    tl.appendChild(ol);
    out.push(tl);
    W.data(box, ...out);
  }

  // ================================================================ MACHINES
  LOADERS.machines = async () => {
    const box = $("w-machines");
    W.loading(box);
    let list;
    try { list = await getJSON(C() + "/machines"); } catch (e) { W.error(box, e); $("m-count").textContent = ""; return; }
    const up = list.filter((m) => m.status === "active").length;
    $("m-count").textContent = list.length ? tf("m_count", { up, n: list.length }) : "";
    if (!list.length) { W.empty(box, "none_machines"); return; }
    const rows = list.map((m) => {
      const tr = el("tr");
      const nm = el("span", "bar-cell");
      nm.append(el("span", "dot " + (m.status === "active" ? "up" : m.status === "disconnected" ? "down" : "idle")), el("b", "", m.name || ""));
      tr.appendChild(td(nm));
      tr.appendChild(td(t("st_" + m.status) || m.status));
      tr.appendChild(td(m.os || "—", "col-opt"));
      const al = el("div", "chips"), c = m.alerts || {};
      ["critical", "high", "medium", "low"].forEach((k) => {
        if (c[k]) { const b = el("span", "badge sev-" + k + " count"); b.title = t(k); b.append(icon(SEV_ICON[k]), el("span", "lvl", nf(c[k]))); al.appendChild(b); }
      });
      tr.appendChild(td(al.children.length ? al : el("span", "muted", "—")));
      tr.appendChild(td(posture(m.posture), "col-opt"));
      tr.appendChild(timeCell(m.last_seen));
      return clickRow(tr, () => openMachine(m), m.name);
    });
    W.data(box, table([th(t("machine")), th(t("m_status"), "", 150), th(t("os"), "col-opt", 210), th(t("m_alerts"), "", 220), th(t("m_posture"), "col-opt", 160), th(t("m_seen"), "", 140)], rows));
  };
  function posture(p) {
    if (!p || p.score == null) return el("span", "muted", "—");
    const wrap = el("div", "bar-cell");
    const mb = el("div", "minibar"), i = el("i");
    i.style.width = Math.max(0, Math.min(100, p.score)) + "%";
    mb.appendChild(i);
    wrap.append(mb, el("span", "tnum", p.score + "%"));
    return wrap;
  }
  function openMachine(m) {
    const chips = el("div", "chips");
    ["critical", "high", "medium", "low"].forEach((k) => {
      const b = sevBadge(k, { noLevel: true, count: true }); b.appendChild(el("span", "lvl", nf((m.alerts || {})[k] || 0))); chips.appendChild(b);
    });
    const p = m.posture || {};
    const pill = el("span", "badge " + (m.status === "active" ? "ok" : "bad"), t("st_" + m.status) || m.status);
    openDrawer({
      pill, title: m.name || "",
      body: [
        facts([["os", [m.os, m.os_version].filter(Boolean).join(" ")], ["m_ip", m.ip ? mono(m.ip) : null],
          ["m_agent", m.agent_version], ["m_added", m.date_added ? fixTime(m.date_added) : null],
          ["m_seen", m.last_seen ? fixTime(m.last_seen) : null]]),
        section("m_sev", chips),
        p.score != null ? section("m_posture", posture(p), facts([["m_policy", p.policy], ["m_pass", p.passed],
          ["m_fail", p.failed], ["m_scan", p.last_scan ? fixTime(p.last_scan) : null]])) : null,
      ].filter(Boolean),
    });
  }

  // ================================================================ ADMIN: upstream health (rest is in admin.js)
  LOADERS.admin = async () => {
    const box = $("w-health");
    W.loading(box);
    let h;
    try { h = await getJSON("/health/upstreams"); } catch (e) { W.error(box, e); return; }
    const grid = el("div", "health");
    Object.entries(h.systems).forEach(([name, v]) => {
      const ok = v === "ok" || v === "demo";
      const c = el("div", "h");
      const badge = el("span", "badge res " + (ok ? "ok" : "bad"));
      badge.append(icon(ok ? "check-circle" : "alert-triangle"), el("span", "", v === "demo" ? t("h_demo") : ok ? t("h_ok") : t("h_fail")));
      c.append(el("b", "", name), badge);
      if (!ok) c.appendChild(el("span", "muted", errText({ detail: v.replace(/^demo: /, "") })));
      grid.appendChild(c);
    });
    W.data(box, grid);
  };

  // ================================================================ wiring
  document.addEventListener("DOMContentLoaded", () => {
    document.querySelectorAll("[data-acat]").forEach((b) => b.addEventListener("click", () => {
      acat = b.dataset.acat;
      document.querySelectorAll("[data-acat]").forEach((x) => x.setAttribute("aria-pressed", String(x === b)));
      $("a-lvl").value = acat === "posture" ? "0" : "7";
      LOADERS.alerts();
    }));
    $("a-lvl").addEventListener("change", () => LOADERS.alerts());
    $("a-q").addEventListener("input", () => { if (alist.length) renderAlerts(); });
    $("a-group").addEventListener("click", () => {
      agroup = !agroup;
      $("a-group").setAttribute("aria-pressed", String(agroup));
      if (alist.length) renderAlerts();
    });
    document.querySelectorAll("[data-itype]").forEach((b) => b.addEventListener("click", () => {
      itype = b.dataset.itype; ipage = 0;
      document.querySelectorAll("[data-itype]").forEach((x) => x.setAttribute("aria-selected", String(x === b)));
      LOADERS.incidents();
    }));
    $("i-prev").addEventListener("click", () => { if (ipage > 0) { ipage--; LOADERS.incidents(); } });
    $("i-next").addEventListener("click", () => { ipage++; LOADERS.incidents(); });
    $("story-form").addEventListener("submit", (ev) => {
      ev.preventDefault();
      const ip = $("story-ip").value.trim();
      if (ip) location.hash = "#story/" + encodeURIComponent(ip);
    });
    $("lookup-go").addEventListener("click", lookupIp);
    $("ip").addEventListener("keydown", (ev) => { if (ev.key === "Enter") lookupIp(); });
    $("client").addEventListener("change", () => { $("story-suggest").dataset.loaded = ""; ipage = 0; });
  });
})();
