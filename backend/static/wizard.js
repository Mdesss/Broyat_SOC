(() => {
  "use strict";
  let cid = "", os = "windows", cmds = null, timer = null, idTouched = false;

  const msg = (text) => { $("wiz-msg").textContent = text || ""; };

  async function act(method, path, body) {
    try {
      const r = await api(path, {
        method,
        headers: body ? { "Content-Type": "application/json" } : {},
        body: body ? JSON.stringify(body) : undefined,
      });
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

  const slug = (s) => s.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 40);
  const enc = encodeURIComponent;

  function show(n) {
    [1, 2, 3, 4].forEach((i) => {
      $("wiz-" + i).classList.toggle("hide", i !== n);
      document.querySelector('.stepper [data-s="' + i + '"]').classList.toggle("on", i === n);
    });
    clearInterval(timer);
    if (n === 3) { pollPending(); timer = setInterval(pollPending, 5000); }
  }

  function openWiz() {
    cid = "";
    cmds = null;
    idTouched = false;
    ["wiz-name", "wiz-id", "wiz-agent", "wiz-login"].forEach((i) => { $(i).value = ""; });
    $("wiz-secret").replaceChildren();
    $("wiz-cmds").replaceChildren();
    msg("");
    $("wiz-card").classList.remove("hide");
    show(1);
    $("wiz-name").focus();
  }

  function closeWiz() {
    clearInterval(timer);
    cmds = null;
    $("wiz-card").classList.add("hide");
    $("wiz-secret").replaceChildren();
    $("wiz-cmds").replaceChildren();
    window.dispatchEvent(new Event("hashchange"));   // lets the Admin page reload its lists
  }

  async function createClient() {
    const d = await act("POST", "/admin/clients", {
      name: $("wiz-id").value.trim().toLowerCase(),
      display_name: $("wiz-name").value.trim() || null,
    });
    if (!d || !d.name) return;
    cid = d.name;
    $("wiz-login").value = cid + "-it";
    await loadCommands();
    show(2);
  }

  async function loadCommands() {
    const an = $("wiz-agent").value.trim();
    const d = await act("GET", "/admin/clients/" + enc(cid) + "/install" + (an ? "?agent_name=" + enc(an) : ""));
    if (!d || !d.windows) return;
    cmds = d;
    renderCmds();
  }

  function copy(node, btn) {
    const done = () => { btn.textContent = "Copied"; setTimeout(() => { btn.textContent = "Copy"; }, 1500); };
    if (navigator.clipboard && window.isSecureContext) {
      navigator.clipboard.writeText(node.textContent).then(done);
      return;
    }
    const range = document.createRange();
    range.selectNodeContents(node);
    const sel = window.getSelection();
    sel.removeAllRanges();
    sel.addRange(range);
    try { if (document.execCommand("copy")) done(); } catch (e) { /* select-and-copy by hand */ }
  }

  function renderCmds() {
    const box = $("wiz-cmds");
    box.replaceChildren();
    if (!cmds) return;
    (cmds[os] || []).forEach((c, i) => {
      const row = el("div");
      row.appendChild(el("div", "muted", (os === "windows" ? "PowerShell as Administrator" : "Terminal") + " · step " + (i + 1)));
      const code = el("div", "codebox", c);
      row.appendChild(code);
      const b = el("button", "btn sm", "Copy");
      b.type = "button";
      b.addEventListener("click", () => copy(code, b));
      row.appendChild(b);
      box.appendChild(row);
    });
  }

  async function pollPending() {
    const d = await act("GET", "/admin/pending");
    const body = $("wiz-rows");
    body.replaceChildren();
    const mine = (Array.isArray(d) ? d : []).filter((m) => m.client === cid);
    $("wiz-wait").classList.toggle("hide", mine.length > 0);
    mine.forEach((m) => {
      const tr = el("tr");
      tr.appendChild(el("td", "", m.name));
      tr.appendChild(el("td", "", m.ip || ""));
      const td = el("td");
      const b = el("button", "btn primary sm", "Approve");
      b.type = "button";
      b.addEventListener("click", async () => {
        b.disabled = true;
        const r = await act("POST", "/admin/pending/" + enc(cid) + "/" + enc(m.agent_id) + "/approve");
        if (r) show(4); else b.disabled = false;
      });
      td.appendChild(b);
      tr.appendChild(td);
      body.appendChild(tr);
    });
  }

  async function createLogin() {
    const d = await act("POST", "/admin/users", {
      username: $("wiz-login").value.trim(), role: "client", clients: [cid],
    });
    if (!d || !d.password) return;
    const s = el("div", "secret");
    s.appendChild(el("div", "muted", "Password for " + d.username + " (shown once, share it privately):"));
    s.appendChild(el("code", "", d.password));
    $("wiz-secret").replaceChildren(s);
  }

  $("wiz-open").addEventListener("click", openWiz);
  $("wiz-close").addEventListener("click", closeWiz);
  $("wiz-done").addEventListener("click", closeWiz);
  $("wiz-create").addEventListener("click", createClient);
  $("wiz-regen").addEventListener("click", loadCommands);
  $("wiz-next2").addEventListener("click", () => show(3));
  $("wiz-user").addEventListener("click", createLogin);
  $("wiz-name").addEventListener("input", () => { if (!idTouched) $("wiz-id").value = slug($("wiz-name").value); });
  $("wiz-id").addEventListener("input", () => { idTouched = true; });
  document.querySelectorAll(".tabs3 button").forEach((b) => b.addEventListener("click", () => {
    os = b.dataset.os;
    document.querySelectorAll(".tabs3 button").forEach((x) => { x.classList.toggle("on", x === b); x.setAttribute("aria-pressed", String(x === b)); });
    renderCmds();
  }));
  new MutationObserver(() => {
    if ($("app-view").classList.contains("hide")) {
      clearInterval(timer);
      cmds = null;
      $("wiz-card").classList.add("hide");
      $("wiz-secret").replaceChildren();
      $("wiz-cmds").replaceChildren();
    }
  }).observe($("app-view"), { attributes: true, attributeFilter: ["class"] });
})();
