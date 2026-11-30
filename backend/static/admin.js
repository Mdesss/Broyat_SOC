(() => {
  "use strict";
  Object.assign(T.en, { nav_admin: "Admin" });
  Object.assign(T.km, { nav_admin: "គ្រប់គ្រង" });
  let isAdmin = false, names = [], users = [];

  const call = (method, path, body) => api(path, {
    method,
    headers: body ? { "Content-Type": "application/json" } : {},
    body: body ? JSON.stringify(body) : undefined,
  });

  const msg = (text) => { $("au-msg").textContent = text || ""; };

  async function act(method, path, body) {
    try {
      const r = await call(method, path, body);
      let d = null;
      try { d = await r.json(); } catch (e) { /* no body */ }
      if (!r.ok) {
        msg(d && typeof d.detail === "string" ? d.detail : "Request failed (" + r.status + ")");
        return null;
      }
      msg("");
      return d === null ? {} : d;
    } catch (e) { return null; }
  }

  function checkboxes(box, selected) {
    box.replaceChildren();
    names.forEach((n) => {
      const lab = el("label", "chk");
      const cb = document.createElement("input");
      cb.type = "checkbox";
      cb.value = n;
      cb.checked = selected.includes(n);
      lab.appendChild(cb);
      lab.appendChild(document.createTextNode(" " + n));
      box.appendChild(lab);
    });
  }
  const picked = (box) => Array.from(box.querySelectorAll("input:checked")).map((c) => c.value);

  function showSecret(box, label, value) {
    const s = el("div", "secret");
    s.appendChild(el("div", "muted", label));
    s.appendChild(el("code", "", value));
    box.replaceChildren(s);
  }

  async function loadAdmin() {
    const cl = await act("GET", "/clients");
    names = (Array.isArray(cl) ? cl : []).map((c) => c.name).filter((n) => n !== "default");
    checkboxes($("nu-clients"), []);
    const u = await act("GET", "/admin/users");
    users = Array.isArray(u) ? u : [];
    renderUsers();
  }

  function renderUsers() {
    const body = $("au-rows");
    body.replaceChildren();
    users.forEach((u) => {
      const tr = el("tr", "click");
      tr.tabIndex = 0;
      tr.appendChild(el("td", "", u.username));
      tr.appendChild(el("td", "", u.role));
      const st = el("td");
      st.appendChild(el("span", "dot " + (u.active ? "up" : "down")));
      st.appendChild(document.createTextNode(u.active ? "Active" : "Disabled"));
      tr.appendChild(st);
      tr.appendChild(el("td", "", u.role === "admin" ? "all" : u.clients.join(", ")));
      tr.appendChild(el("td", "", u.telegram ? "linked" : "—"));
      tr.addEventListener("click", () => openUser(u));
      tr.addEventListener("keydown", (ev) => { if (ev.key === "Enter") openUser(u); });
      body.appendChild(tr);
    });
  }

  async function createUser() {
    const role = $("nu-role").value;
    const d = await act("POST", "/admin/users", {
      username: $("nu-name").value.trim(),
      role: role,
      clients: role === "admin" ? [] : picked($("nu-clients")),
    });
    if (!d || !d.password) return;
    $("nu-name").value = "";
    showSecret($("nu-secret"), "Password for " + d.username + " (shown once, share it privately):", d.password);
    loadAdmin();
  }

  function openUser(u) {
    const enc = "/admin/users/" + encodeURIComponent(u.username);
    const body = el("div", "grid");

    const facts = el("dl", "facts");
    [["Status", u.active ? "Active" : "Disabled"],
     ["Clients", u.role === "admin" ? "all" : (u.clients.join(", ") || "none")],
     ["Telegram", u.telegram ? "linked" : "not linked"]].forEach((p) => {
      facts.appendChild(el("dt", "", p[0]));
      facts.appendChild(el("dd", "", p[1]));
    });
    body.appendChild(facts);

    const out = el("div");
    const row = el("div", "wiz-row");
    const btn = (label, fn) => {
      const b = el("button", "btn", label);
      b.type = "button";
      b.addEventListener("click", fn);
      row.appendChild(b);
    };
    btn(u.active ? "Disable" : "Enable", async () => {
      const d = await act("PATCH", enc, { active: !u.active });
      if (d && d.username) { await loadAdmin(); openUser(d); }
    });
    btn("Reset password", async () => {
      const ok = await confirmModal({ title: "Reset the password for " + u.username + "?",
        text: "The old password stops working immediately. The new one is shown once.", ok: "Reset password" });
      if (!ok) return;
      const d = await act("POST", enc + "/reset-password");
      if (d && d.password) showSecret(out, "New password (shown once):", d.password);
    });
    if (u.active) {
      btn("Telegram code", async () => {
        const d = await act("POST", enc + "/telegram-code");
        if (d && d.code) showSecret(out, "Valid 15 minutes, one use. In Telegram, send this to the bot:", "/start " + d.code);
      });
    }
    body.appendChild(row);
    body.appendChild(out);

    if (u.role !== "admin") {
      body.appendChild(el("b", "", "Clients"));
      const box = el("div", "chips");
      checkboxes(box, u.clients);
      body.appendChild(box);
      const save = el("button", "btn primary", "Save clients");
      save.type = "button";
      save.addEventListener("click", async () => {
        const d = await act("PATCH", enc, { clients: picked(box) });
        if (d && d.username) { await loadAdmin(); openUser(d); }
      });
      body.appendChild(save);
    }
    openDrawer({ pill: el("span", "badge outline", u.role), title: u.username, body: [body] });
  }

  async function loadAudit() {
    const d = await act("GET", "/admin/audit?limit=200");
    const body = $("ad-rows");
    body.replaceChildren();
    (Array.isArray(d) ? d : []).forEach((r) => {
      const tr = el("tr");
      tr.appendChild(el("td", "time", new Date(r.time * 1000).toLocaleString()));
      tr.appendChild(el("td", "", r.actor));
      tr.appendChild(el("td", "", r.action));
      tr.appendChild(el("td", "", r.target));
      tr.appendChild(el("td", "", r.detail));
      body.appendChild(tr);
    });
  }

  async function whoami() {
    try {
      const me = await (await api("/me")).json();
      isAdmin = me.role === "admin";
    } catch (e) { isAdmin = false; }
    document.body.classList.toggle("is-admin", isAdmin);
    if (!isAdmin && location.hash === "#admin") location.hash = "#overview";
    if (isAdmin && location.hash === "#admin") loadAdmin();
  }

  document.querySelectorAll(".tabs2 button").forEach((b) => b.addEventListener("click", () => {
    document.querySelectorAll(".tabs2 button").forEach((x) => { x.classList.toggle("on", x === b); x.setAttribute("aria-selected", String(x === b)); });
    const audit = b.dataset.atab === "audit";
    $("au-users").classList.toggle("hide", audit);
    $("au-audit").classList.toggle("hide", !audit);
    if (audit) loadAudit(); else loadAdmin();
  }));
  $("nu-go").addEventListener("click", createUser);
  $("nu-role").addEventListener("change", () => {
    $("nu-clients").classList.toggle("hide", $("nu-role").value === "admin");
  });
  window.addEventListener("hashchange", () => { if (isAdmin && location.hash === "#admin") loadAdmin(); });
  new MutationObserver(() => {
    if ($("app-view").classList.contains("hide")) {
      isAdmin = false;
      document.body.classList.remove("is-admin");
      $("nu-secret").replaceChildren();
    } else {
      whoami();
    }
  }).observe($("app-view"), { attributes: true, attributeFilter: ["class"] });
  applyLang();
})();
