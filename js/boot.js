/* Start-up and event wiring. */
{
  const A = window.A;
  A.loadLocal(); A.applyTheme();
  window.addEventListener("hashchange", A.route);

  // clicks: data-act
  document.addEventListener("click", ev => {
    const el = ev.target.closest("[data-act]"); if (!el || el.tagName === "SELECT") return;
    if (el.type === "radio" || el.type === "checkbox") return;
    const f = A.acts[el.dataset.act]; if (f) { ev.preventDefault(); f(el, ev); }
  });
  document.addEventListener("keydown", ev => {
    if (ev.key === "Enter" && ev.target.id === "qin") { ev.preventDefault(); A.acts.qrun(); }
    if ((ev.key === "Enter" || ev.key === " ") && ev.target.matches(".ln[data-act]")) { ev.preventDefault(); A.acts.pin(ev.target); }
  });

  // inputs: data-bind writes into progress; data-rr re-renders after a change
  const bind = (el, final) => {
    const p = el.dataset.bind; let v = A.val(el);
    if (el.type === "radio") { if (!el.checked) return; v = el.dataset.num !== undefined ? Number(el.value) : el.value; }
    else if (el.type === "checkbox" && el.value === "1" && !el.checked) v = false;
    A.setPath(p, v); A.save();
    if (final && el.dataset.rr !== undefined) A.render();
  };
  document.addEventListener("input", ev => {
    const el = ev.target;
    if (el.dataset.bind && !["checkbox", "radio"].includes(el.type) && el.tagName !== "SELECT") return bind(el, false);
    if (el.id === "q") { A.sq = el.value; if (A.cur.v !== "search") location.hash = "#search"; else A.render(); return; }
    if (el.id === "vf") { A.labUI.f = el.value; const l = A.lab(A.labUI.id), d = A.d.drafts[l.id]; const box = A.$("#vw"); const pos = el.selectionStart; box.innerHTML = A.viewer(l, d); const ni = A.$("#vf"); ni.focus(); ni.setSelectionRange(pos, pos); return; }
    if (el.id === "nq") { A.nq = el.value; const pos = el.selectionStart; A.render(); const ni = A.$("#nq"); ni.focus(); ni.setSelectionRange(pos, pos); return; }
    if (el.dataset.note) { const n = A.d.notes.find(x => x.id === el.dataset.note); if (n) { n[el.dataset.f] = el.value; n.updated = Date.now(); A.save(); } return; }
    if (el.dataset.draft) { const r = A.d.ex[el.dataset.draft] = A.d.ex[el.dataset.draft] || {}; r.draft = el.value; A.save(); }
  });
  document.addEventListener("change", ev => {
    const el = ev.target;
    if (el.dataset.bind) return bind(el, true);
    if (el.dataset.actChange && A.acts[el.dataset.actChange]) A.acts[el.dataset.actChange](el, ev);
    else if (el.dataset.act && el.type === "radio") A.acts[el.dataset.act](el, ev);
  });

  A.$("#menu").addEventListener("click", () => A.$("#side").classList.toggle("open"));
  A.$("#main").addEventListener("click", () => A.$("#side").classList.remove("open"));
  A.P.mode = "loading";
  A.route();
  A.cloud();
}
