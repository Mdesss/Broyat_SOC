"use strict";

const T = {
  en: { signin:"Sign in", user:"Username", pass:"Password", go:"Sign in", logout:"Sign out",
    client:"Client", cat:"View", threats:"Threats", posture:"Security posture", lvl:"Min level",
    all:"All", time:"Time", level:"Level", agent:"Agent", desc:"Description", who2:"Account",
    refresh:"Refresh", none:"No alerts", bad:"Incorrect username or password",
    locked:"Too many attempts. Try again later.", loadfail:"Could not load alerts",
    noclient:"No clients available", updated:"Updated",
    last24:"Last 24 hours", critical:"Critical (12+)", high:"High (9-11)", medium:"Medium (7-8)",
    low:"Low (under 7)", machines:"Machines", status:"Status", seen:"Last seen", os:"System",
    nomachines:"No machines", st_active:"Online", st_disconnected:"Offline",
    st_never_connected:"Never connected", st_pending:"Pending" },
  km: { signin:"ចូលប្រើប្រាស់", user:"ឈ្មោះអ្នកប្រើប្រាស់", pass:"ពាក្យសម្ងាត់", go:"ចូល",
    logout:"ចាកចេញ", client:"អតិថិជន", cat:"ទិដ្ឋភាព", threats:"ការគំរាមកំហែង",
    posture:"ស្ថានភាពសុវត្ថិភាព", lvl:"កម្រិតអប្បបរមា", all:"ទាំងអស់", time:"ពេលវេលា",
    level:"កម្រិត", agent:"ភ្នាក់ងារ", desc:"ពិពណ៌នា", who2:"គណនី", refresh:"ផ្ទុកឡើងវិញ",
    none:"គ្មានការជូនដំណឹង", bad:"ឈ្មោះអ្នកប្រើប្រាស់ ឬពាក្យសម្ងាត់មិនត្រឹមត្រូវ",
    locked:"ព្យាយាមច្រើនពេក សូមព្យាយាមម្តងទៀតពេលក្រោយ",
    loadfail:"មិនអាចផ្ទុកការជូនដំណឹងបានទេ", noclient:"មិនមានអតិថិជនទេ", updated:"ធ្វើបច្ចុប្បន្នភាព",
    last24:"២៤ ម៉ោងចុងក្រោយ", critical:"ធ្ងន់ធ្ងរខ្លាំង (12+)", high:"ខ្ពស់ (9-11)", medium:"មធ្យម (7-8)",
    low:"ទាប (ក្រោម 7)", machines:"ម៉ាស៊ីន", status:"ស្ថានភាព", seen:"ឃើញចុងក្រោយ", os:"ប្រព័ន្ធ",
    nomachines:"គ្មានម៉ាស៊ីន", st_active:"តភ្ជាប់", st_disconnected:"ដាច់ការតភ្ជាប់",
    st_never_connected:"មិនទាន់តភ្ជាប់", st_pending:"កំពុងរង់ចាំ" },
};

let lang = "en", token = null, timer = null, lastStatus = null;
const $ = (id) => document.getElementById(id);
const t = (k) => T[lang][k];

function applyLang() {
  document.documentElement.lang = lang;
  document.querySelectorAll("[data-i]").forEach((e) => { e.textContent = t(e.dataset.i); });
  $("lang").textContent = lang === "en" ? "ខ្មែរ" : "English";
  if (lastStatus) $("status").textContent = t(lastStatus.key) + (lastStatus.extra || "");
}

function setStatus(key, extra) {
  lastStatus = { key, extra };
  $("status").textContent = t(key) + (extra || "");
}

async function api(path) {
  const r = await fetch(path, { headers: { Authorization: "Bearer " + token } });
  if (r.status === 401) { logout(); throw new Error("expired"); }
  return r;
}

async function login(ev) {
  ev.preventDefault();
  $("err").textContent = "";
  const body = new URLSearchParams({ username: $("u").value.trim(), password: $("p").value });
  const r = await fetch("/login", { method: "POST", body });
  if (r.status === 429) { $("err").textContent = t("locked"); return; }
  if (!r.ok) { $("err").textContent = t("bad"); return; }
  token = (await r.json()).access_token;
  $("p").value = "";
  await start();
}

function logout() {
  token = null;
  clearInterval(timer);
  $("rows").replaceChildren();
  $("app-view").classList.add("hide");
  $("out").classList.add("hide");
  $("who").textContent = "";
  $("login-view").classList.remove("hide");
}

async function start() {
  const me = await (await api("/me")).json();
  const clients = await (await api("/clients")).json();
  const sel = $("client");
  sel.replaceChildren();
  clients.filter((c) => c.name !== "default").forEach((c) => {
    const o = document.createElement("option");
    o.value = c.name;
    o.textContent = c.name;
    sel.appendChild(o);
  });
  $("who").textContent = me.username + " (" + me.role + ")";
  document.body.classList.toggle("is-client", me.role === "client");
  $("login-view").classList.add("hide");
  $("app-view").classList.remove("hide");
  $("out").classList.remove("hide");
  await loadAlerts();
  clearInterval(timer);
  timer = setInterval(loadAlerts, 30000);
}

function fixTime(s) {
  return new Date(String(s).replace(/([+-]\d{2})(\d{2})$/, "$1:$2")).toLocaleString();
}

function levelClass(n) { return n >= 12 ? "crit" : n >= 9 ? "high" : n >= 7 ? "med" : "low"; }

function cell(text, cls) {
  const td = document.createElement("td");
  if (cls) td.className = cls;
  td.textContent = text == null ? "" : String(text);
  return td;
}

function render(alerts) {
  const rows = $("rows");
  rows.replaceChildren();
  $("empty").classList.toggle("hide", alerts.length > 0);
  alerts.forEach((a) => {
    const tr = document.createElement("tr");
    tr.appendChild(cell(fixTime(a.time), "t"));
    const lv = document.createElement("td");
    const b = document.createElement("span");
    b.className = "lv " + levelClass(a.level);
    b.textContent = a.level;
    lv.appendChild(b);
    tr.appendChild(lv);
    tr.appendChild(cell(a.agent));
    tr.appendChild(cell(a.description));
    const who = [a.win_subject_user, a.win_target_user].filter(Boolean).join(" → ");
    tr.appendChild(cell(who, "col-who"));
    rows.appendChild(tr);
  });
}

async function loadAlerts() {
  const c = $("client").value;
  if (!c) { render([]); setStatus("noclient"); return; }
  loadSummary(c);
  loadAgents(c);
  const q = new URLSearchParams({ limit: "50", min_level: $("lvl").value, category: $("cat").value });
  try {
    const r = await api("/clients/" + encodeURIComponent(c) + "/alerts?" + q);
    if (!r.ok) { setStatus("loadfail"); return; }
    render(await r.json());
    setStatus("updated", ": " + new Date().toLocaleTimeString());
  } catch (e) { /* session expired: logout() already ran */ }
}

async function loadSummary(c) {
  try {
    const r = await api("/clients/" + encodeURIComponent(c) + "/summary?hours=24");
    if (!r.ok) return;
    const s = await r.json();
    ["critical", "high", "medium", "low"].forEach((k) => { $("n-" + k).textContent = s[k]; });
  } catch (e) { /* session expired: logout() already ran */ }
}

async function loadAgents(c) {
  try {
    const r = await api("/clients/" + encodeURIComponent(c) + "/status");
    if (!r.ok) return;
    const list = await r.json();
    const body = $("agents");
    body.replaceChildren();
    $("no-agents").classList.toggle("hide", list.length > 0);
    list.forEach((a) => {
      const tr = document.createElement("tr");
      tr.appendChild(cell(a.name));
      const st = document.createElement("td");
      const dot = document.createElement("span");
      dot.className = "dot " + (a.status === "active" ? "up" : "down");
      st.appendChild(dot);
      st.appendChild(document.createTextNode(" " + (t("st_" + a.status) || a.status)));
      tr.appendChild(st);
      tr.appendChild(cell(a.last_seen ? fixTime(a.last_seen) : "", "t"));
      tr.appendChild(cell(a.os));
      body.appendChild(tr);
    });
  } catch (e) { /* session expired: logout() already ran */ }
}

$("login-form").addEventListener("submit", login);
$("out").addEventListener("click", logout);
$("refresh").addEventListener("click", loadAlerts);
["client", "cat", "lvl"].forEach((id) => $(id).addEventListener("change", loadAlerts));
$("lang").addEventListener("click", () => {
  lang = lang === "en" ? "km" : "en";
  applyLang();
  if (token) loadAlerts();
});
applyLang();
