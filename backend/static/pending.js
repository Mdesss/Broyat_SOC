(() => {
  "use strict";

  async function load() {
    if (!token || location.hash !== "#admin" || !document.body.classList.contains("is-admin")) return;
    try {
      const r = await api("/admin/pending");
      if (!r.ok) return;
      render(await r.json());
    } catch (e) { /* session expired */ }
  }

  function render(list) {
    const body = $("pend-rows");
    body.replaceChildren();
    $("pend-card").classList.toggle("hide", list.length === 0);
    list.forEach((m) => {
      const tr = el("tr");
      tr.appendChild(el("td", "", m.name));
      tr.appendChild(el("td", "", m.client));
      tr.appendChild(el("td", "", m.ip || ""));
      tr.appendChild(el("td", "time", m.added ? fixTime(m.added) : ""));
      const td = el("td");
      const b = el("button", "btn primary sm", "Approve");
      b.type = "button";
      b.addEventListener("click", async () => {
        const ok = await confirmModal({ title: "Approve " + m.name + " for client " + m.client + "?",
          text: "Its alerts will count for this client and its users will see it.", ok: "Approve", danger: false });
        if (!ok) return;
        b.disabled = true;
        try {
          await api("/admin/pending/" + encodeURIComponent(m.client) + "/" + encodeURIComponent(m.agent_id) + "/approve", { method: "POST" });
        } catch (e) { return; }
        load();
      });
      td.appendChild(b);
      tr.appendChild(td);
      body.appendChild(tr);
    });
  }

  window.addEventListener("hashchange", () => setTimeout(load, 400));
  setInterval(load, 15000);
  new MutationObserver(() => setTimeout(load, 800))
    .observe($("app-view"), { attributes: true, attributeFilter: ["class"] });
})();
