/* Core: state, persistence, status logic, planning helpers, routing. */
window.A = {};
{
  const S = window.SOC, A = window.A;
  A.S = S;
  A.esc = s => String(s ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  A.$ = (s, r = document) => r.querySelector(s);
  A.$$ = (s, r = document) => [...r.querySelectorAll(s)];
  const p2 = n => String(n).padStart(2, "0");
  A.iso = d => d.getFullYear() + "-" + p2(d.getMonth() + 1) + "-" + p2(d.getDate());
  A.today = () => A.iso(new Date());
  A.parse = s => { const [y, m, d] = String(s).split("-").map(Number); return new Date(y, (m || 1) - 1, d || 1); };
  A.days = (a, b) => Math.round((A.parse(b) - A.parse(a)) / 864e5);
  A.addDays = (s, n) => { const d = A.parse(s); d.setDate(d.getDate() + n); return A.iso(d); };
  A.nice = s => s ? A.parse(s).toLocaleDateString(undefined, { day: "numeric", month: "short", year: "numeric" }) : "—";
  A.mmss = sec => { sec = Math.max(0, Math.round(sec)); return p2(Math.floor(sec / 60)) + ":" + p2(sec % 60); };
  A.ST = { ns: "Not started", ip: "In progress", done: "Completed", rev: "Needs revision", demo: "Demonstrated competency" };
  A.badge = (s, txt) => `<span class="bd s-${s}">${A.esc(txt || A.ST[s])}</span>`;
  A.costLabel = { free: "Free", tier: "Free tier", trial: "Free trial", account: "Free, sign-up", paid: "Paid" };
  A.costBadge = c => `<span class="bd ${c === "paid" ? "pay" : c}">${A.costLabel[c] || c}</span>`;
  A.hashOf = id => String(id).replace(/\./g, "-");

  // ---------- curriculum lookups
  A.course = id => S.courses.find(c => c.id === id);
  S.courses.forEach(c => c.mods.forEach(m => (m.course = c.id)));
  A.mods = S.courses.flatMap(c => c.mods);
  A.mod = id => A.mods.find(m => m.id === id);
  A.lessonsOf = mid => (S.lessons && S.lessons[mid]) || [];
  A.lessons = A.mods.flatMap(m => A.lessonsOf(m.id).map(l => (l.mod = m.id, l)));
  A.lesson = id => A.lessons.find(l => l.id === id);
  A.labs = S.labs.filter(l => !l.exam);
  A.lab = id => S.labs.find(l => l.id === id);
  A.developed = cid => A.course(cid).mods.some(m => A.lessonsOf(m.id).length);

  // ---------- state
  const KEY = "soc-academy-v1";
  A.def = () => ({ v: 1, updatedAt: 0, settings: { start: A.today(), hpd: 3.5, dpw: 6, maint: false, override: false },
    lessons: {}, crit: {}, ex: {}, quiz: {}, exam: {}, run: {}, mods: {}, labs: {}, drafts: {}, skills: {}, projects: {}, ready: {},
    daily: {}, studylog: {}, notes: [], interview: {}, profile: {} });
  A.norm = o => { const d = A.def(); for (const k in d) if (o[k] === undefined || o[k] === null) o[k] = d[k]; o.settings = Object.assign(d.settings, o.settings); return o; };
  A.d = A.def();

  // ---------- persistence: account storage (db) when available, this browser (localStorage) as cache/fallback
  const P = A.P = { mode: "loading", local: false, refs: null, last: {}, busy: false, again: false, t: null, note: "", savedAt: 0 };
  const PARTS = { progress: d => ({ settings: d.settings, lessons: d.lessons, crit: d.crit, quiz: d.quiz, exam: d.exam, run: d.run, mods: d.mods, skills: d.skills, projects: d.projects, ready: d.ready, daily: d.daily, studylog: d.studylog, profile: d.profile }),
    work: d => ({ ex: d.ex, labs: d.labs, drafts: d.drafts, interview: d.interview }), notes: d => ({ notes: d.notes }) };
  A.loadLocal = () => { try { const r = localStorage.getItem(KEY); P.local = true; if (r) A.d = A.norm(JSON.parse(r)); } catch (e) { P.local = false; } };
  const saveLocal = () => { try { localStorage.setItem(KEY, JSON.stringify(A.d)); P.local = true; } catch (e) { P.local = false; } };
  A.save = () => {
    A.d.updatedAt = Date.now();
    const cut = A.addDays(A.today(), -60); for (const k in A.d.daily) if (k < cut) delete A.d.daily[k];
    saveLocal(); clearTimeout(P.t); P.t = setTimeout(flush, 1200); A.chip();
  };
  async function flush() {
    if (P.mode !== "cloud" || !P.refs) { A.chip(); return; }
    if (P.busy) { P.again = true; return; }
    P.busy = true;
    try {
      for (const k in PARTS) {
        const data = PARTS[k](A.d), s = JSON.stringify(data);
        if (s === P.last[k]) continue;
        if (s.length > 250000) { P.note = `The ${k} record is close to the 256 KB account-storage limit; export a backup and remove old lab attempts.`; continue; }
        try { await P.refs[k].set({ updatedAt: A.d.updatedAt, data }); P.last[k] = s; }
        catch (e) {
          if (e && e.code === "unavailable") { await new Promise(r => setTimeout(r, 1500 + Math.random() * 1000)); await P.refs[k].set({ updatedAt: A.d.updatedAt, data }); P.last[k] = s; }
          else { P.mode = "local"; P.note = e && e.code === "quota_exceeded" ? "Account storage is full." : "Account storage refused the write (view-only access?)."; break; }
        }
      }
      P.savedAt = Date.now();
    } catch (e) { P.mode = "local"; P.note = "Account storage stopped answering."; }
    P.busy = false; A.chip();
    if (P.again) { P.again = false; flush(); }
  }
  A.flush = flush;
  A.cloud = async () => {
    let settled = false;
    const tm = setTimeout(() => { if (!settled) { P.note = "Account storage is not reachable yet."; A.chip(); } }, 10000);
    try {
      if (!window.claude || !window.claude.use) throw 0;
      const [db, user] = await Promise.all([window.claude.use("db"), window.claude.use("user")]);
      if (!db || !user) throw 0;
      const uid = await user.id();
      if (!uid) throw 0;
      P.refs = {}; for (const k in PARTS) P.refs[k] = db.doc("data/users/" + uid + "/" + k);
      const keys = Object.keys(PARTS), snaps = await Promise.all(keys.map(k => P.refs[k].get()));
      settled = true; clearTimeout(tm);
      let remote = null, at = 0;
      snaps.forEach((sn, i) => { if (sn.exists) { const b = sn.data() || {}; remote = Object.assign(remote || {}, b.data || {}); at = Math.max(at, b.updatedAt || 0); P.last[keys[i]] = JSON.stringify(b.data); } });
      P.mode = "cloud"; P.note = "";
      if (remote && at > (A.d.updatedAt || 0)) { A.d = A.norm(Object.assign(A.def(), remote)); A.d.updatedAt = at; saveLocal(); A.render(); }
      else if ((A.d.updatedAt || 0) > at) flush();
    } catch (e) { settled = true; clearTimeout(tm); P.mode = P.local ? "local" : "none"; }
    A.chip(); A.renderNav();
  };
  A.syncText = () => {
    if (P.mode === "loading") return ["Checking storage…", "Progress is held in this browser while account storage is checked."];
    if (P.mode === "cloud") return ["Saved to your Claude account", "Progress is stored in this artifact's private per-user storage and follows you to any device where you open it signed in. Only you can read it." + (P.savedAt ? " Last write " + new Date(P.savedAt).toLocaleTimeString() + "." : "")];
    if (P.mode === "local") return ["Saved in this browser only", (P.note ? P.note + " " : "") + "Progress survives reloads in this browser on this device, but clearing site data erases it and other devices will not see it. Export a backup regularly."];
    return ["Not being saved", "This browser blocks storage. Progress lasts only until you close the page. Use Export to keep a copy."];
  };
  A.chip = () => { const el = A.$("#sync"); if (!el) return; const [h, d] = A.syncText(); el.innerHTML = `<b>${A.esc(h)}</b><br>${A.esc(d)}<br><a href="#setup" style="color:#9fb0d6">Backup and storage</a>`; };

  // ---------- statuses
  A.lessonSt = id => (A.d.lessons[id] && A.d.lessons[id].s) || "ns";
  A.quizAtt = mid => A.d.quiz[mid] || [];
  A.quizPass = mid => A.quizAtt(mid).some(a => a.pass);
  A.quizBest = mid => A.quizAtt(mid).reduce((m, a) => Math.max(m, a.pct), -1);
  A.examAtt = cid => A.d.exam[cid] || [];
  A.examLast = cid => { const a = A.examAtt(cid); return a[a.length - 1]; };
  A.examPassed = cid => A.examAtt(cid).some(a => a.pass);
  A.modSt = mid => {
    const m = A.mod(mid), ls = A.lessonsOf(mid), man = A.d.mods[mid] && A.d.mods[mid].s;
    if (man === "rev") return "rev";
    const el = A.examLast(m.course);
    if (el && el.pass) return "demo";
    if (!ls.length) return man || "ns";
    const sts = ls.map(l => A.lessonSt(l.id)), qa = A.quizAtt(mid), ql = qa[qa.length - 1];
    if (sts.includes("rev") || (ql && !ql.pass)) return "rev";
    if (sts.every(s => s === "done") && A.quizPass(mid)) return "done";
    if (sts.some(s => s !== "ns") || qa.length) return "ip";
    return "ns";
  };
  A.courseSt = cid => {
    const el = A.examLast(cid);
    if (el) return el.pass ? "demo" : "rev";
    const ms = A.course(cid).mods.map(m => A.modSt(m.id));
    if (ms.every(s => s === "done")) return "done";
    if (ms.includes("rev")) return "rev";
    if (ms.some(s => s !== "ns")) return "ip";
    return "ns";
  };
  A.modFrac = mid => {
    const s = A.modSt(mid); if (s === "done" || s === "demo") return 1;
    const ls = A.lessonsOf(mid);
    if (!ls.length) return s === "rev" ? .8 : s === "ip" ? .4 : 0;
    return (ls.filter(l => A.lessonSt(l.id) === "done").length + (A.quizPass(mid) ? 1 : 0)) / (ls.length + 1);
  };
  A.courseFrac = cid => A.examPassed(cid) ? 1 : A.course(cid).mods.reduce((s, m) => s + A.modFrac(m.id), 0) / A.course(cid).mods.length * .85;
  A.totalH = () => S.courses.reduce((s, c) => s + c.h, 0);
  A.overall = () => S.courses.reduce((s, c) => s + c.h * A.courseFrac(c.id), 0) / A.totalH();
  A.remainH = () => S.courses.reduce((s, c) => s + c.h * (1 - A.courseFrac(c.id)), 0);
  A.labSt = id => { const a = A.d.labs[id] || []; if (a.length) return a.some(x => x.pass) ? "done" : "rev"; return A.d.drafts[id] && A.d.drafts[id].t0 ? "ip" : "ns"; };
  A.projSt = p => {
    const r = A.d.projects[p.id] || {}, del = r.del || {}, rub = r.rub || {}, gh = r.gh || {};
    const dn = p.del.filter((_, i) => del[i]).length;
    if (dn === p.del.length && p.rub.every((_, i) => rub[i] === 2) && r.cold && /^https:\/\//.test(r.repo || "") && S.repoRules.every((_, i) => gh[i])) return "demo";
    if (dn === p.del.length) return r.revise ? "rev" : "done";
    if (dn || r.repo || Object.keys(rub).length) return "ip";
    return "ns";
  };
  A.preMet = p => p.includes(".") ? ["done", "demo"].includes(A.modSt(p)) : A.examPassed(p);
  A.gateOpen = () => ["c1", "c2", "c3", "c4"].every(A.examPassed) || A.d.settings.override;
  A.locked = cid => A.course(cid).phase >= 4 && !A.gateOpen();

  // ---------- position and planning
  A.current = () => {
    for (const c of S.courses) {
      if (A.examPassed(c.id)) continue;
      for (const m of c.mods) {
        const s = A.modSt(m.id); if (s === "done" || s === "demo") continue;
        const ls = A.lessonsOf(m.id), l = ls.find(x => A.lessonSt(x.id) !== "done");
        return { c, m, l };
      }
      return { c, m: null, l: null, examDue: true };
    }
    return null;
  };
  A.touch = cid => {
    let t = "";
    const up = x => { if (x && x > t) t = x; };
    A.course(cid).mods.forEach(m => { A.lessonsOf(m.id).forEach(l => up(A.d.lessons[l.id] && A.d.lessons[l.id].d)); A.quizAtt(m.id).forEach(a => up(a.date)); up(A.d.mods[m.id] && A.d.mods[m.id].d); });
    A.examAtt(cid).forEach(a => up(a.date));
    return t;
  };
  A.revisionDue = () => {
    const out = [], td = A.today();
    S.courses.forEach(c => {
      const st = A.courseSt(c.id), t = A.touch(c.id);
      if ((st === "done" || st === "demo") && t && A.days(t, td) >= 42) out.push({ c, why: `Untouched for ${A.days(t, td)} days — re-work one old assessment question or alert`, href: "#course-" + c.id });
      const el = A.examLast(c.id);
      if (el && el.pass && A.days(el.date, td) >= 30) out.push({ c, why: `Monthly cold re-test due (last attempt ${A.nice(el.date)})`, href: "#exam-" + c.id });
      if (el && !el.pass) out.push({ c, why: "Assessment not yet passed — review the gap, then re-sit with fresh material", href: "#exam-" + c.id });
      c.mods.forEach(m => { const q = A.quizAtt(m.id), l = q[q.length - 1]; if (l && !l.pass) out.push({ c, why: `Checkpoint ${m.id.slice(1)} failed (${l.pct}%) — revise and retake`, href: "#quiz-" + A.hashOf(m.id) }); });
    });
    if (A.examPassed("c10")) ["c3", "c6", "c10"].forEach(id => { const l = A.examLast(id); if (!l || A.days(l.date, td) > 21) out.push({ c: A.course(id), why: "Before applying: re-test within the last three weeks", href: "#exam-" + id }); });
    return out;
  };
  A.upcoming = () => {
    const out = [], cur = A.current(); if (!cur) return out;
    const c = cur.c;
    const cps = c.mods.filter(m => A.lessonsOf(m.id).length && !A.quizPass(m.id)).map(m => ({ t: `Checkpoint ${m.id.slice(1)} · ${m.t}`, d: "4-5 questions, ~15 min", href: "#quiz-" + A.hashOf(m.id) }));
    if (cps.length) out.push(cps.shift());
    if (!A.examPassed(c.id)) out.push({ t: `C${c.n} course assessment`, d: c.examMins ? `Timed, ${c.examMins} min · level-4 gate` : "Capstone rubric", href: "#exam-" + c.id });
    cps.slice(0, 2).forEach(x => out.push(x));
    const nx = S.courses[S.courses.indexOf(c) + 1];
    if (nx && !A.examPassed(nx.id)) out.push({ t: `Next: C${nx.n} assessment`, d: `${nx.examMins || "—"} min`, href: "#exam-" + nx.id });
    return out.slice(0, 6);
  };
  A.suggestLab = () => {
    const cur = A.current(); const done = id => (A.d.labs[id] || []).some(a => a.pass);
    const avail = A.labs.filter(l => !done(l.id));
    if (!avail.length) return null;
    if (cur) { const n = cur.c.n; const fit = avail.filter(l => +String(l.after).slice(1) <= n); if (fit.length) return fit[0]; }
    return avail[0];
  };
  A.activeProject = () => S.projects.find(p => A.projSt(p) !== "demo" && A.projSt(p) !== "done");
  A.plan = () => {
    const s = A.d.settings, sc = s.hpd / 3.5, dow = new Date().getDay(), cur = A.current(), m = v => Math.round(v * sc / 5) * 5;
    if (s.maint) return { name: "Maintenance mode", tasks: [{ k: "maint", t: "Revision only — one hour", d: "Take a revision quiz from completed modules, then re-read one old write-up and correct it. No new modules.", href: "#revise", min: 60 }] };
    const lessonLink = cur && cur.l ? { t: cur.l.t, href: "#lesson-" + cur.l.id } : cur && cur.m ? { t: `C${cur.m.id.slice(1)} ${cur.m.t} — work through the anchor resources`, href: "#module-" + A.hashOf(cur.m.id) } : cur ? { t: `C${cur.c.n} assessment`, href: "#exam-" + cur.c.id } : null;
    const lab = A.suggestLab();
    if (dow >= 1 && dow <= 4) return { name: "Module day", tasks: [
      { k: "ins", t: "Instruction", d: lessonLink ? "Study: " + lessonLink.t : "All courses complete — capstone revision", href: lessonLink && lessonLink.href, min: m(45) },
      { k: "lab", t: "Hands-on", d: cur && cur.l ? "Do the lesson's practical and exercise — the block that produces the skill" : "Course lab work: " + (cur ? cur.c.labs.slice(0, 110) + "…" : ""), href: lessonLink && lessonLink.href, min: m(90) },
      { k: "doc", t: "Documentation", d: "Write up today's hands-on in Notes as if handing it to a colleague", href: "#notes", min: m(45) },
      { k: "rev", t: "Review", d: "Re-read yesterday's notes, update the skills tracker, plan tomorrow", href: "#skills", min: m(20) }] };
    if (dow === 5) return { name: "Consolidation Friday", tasks: [
      { k: "con", t: "Consolidation scenario", d: lab ? "Investigate " + lab.title + " — no new material" : "Re-work an earlier lab from a different angle", href: lab ? "#lab-" + lab.id : "#labs", min: m(150) },
      { k: "doc", t: "Write it up", d: "Incident-report form, not Q&A", href: "#notes", min: m(45) },
      { k: "rev", t: "Review", d: "Skills tracker and next week's plan", href: "#skills", min: m(15) }] };
    if (dow === 6) { const up = A.upcoming()[0], pj = A.activeProject(), rd = A.revisionDue()[0]; return { name: "Assessment and portfolio Saturday", tasks: [
      { k: "ass", t: "Assessment", d: up ? up.t : "No assessment due — do a revision quiz", href: up ? up.href : "#revise", min: m(75) },
      { k: "pf", t: "Portfolio", d: pj ? `Project: ${pj.t}` : "Polish READMEs", href: pj ? "#project-" + pj.id : "#portfolio", min: m(75) },
      { k: "rv", t: "Revision hour (not optional)", d: rd ? rd.why + " — C" + rd.c.n : "Revision quiz from completed modules", href: rd ? rd.href : "#revise", min: 60 }] }; }
    return { name: "Sunday", tasks: [{ k: "sun", t: "Off — or 30 minutes on the tracker and next week's plan", d: "Rest is part of the plan.", href: "#schedule", min: 30 }] };
  };
  A.weekGoals = () => {
    const budget = A.d.settings.hpd * A.d.settings.dpw * 0.75; let left = budget; const out = [];
    for (const c of S.courses) {
      if (A.examPassed(c.id)) continue;
      const per = c.h * .85 / c.mods.length;
      for (const m of c.mods) { if (left <= 0) break; const f = A.modFrac(m.id); if (f >= 1) continue; out.push({ m, c }); left -= per * (1 - f); }
      if (left <= 0) break;
      out.push({ exam: c }); left -= c.h * .15; if (left <= 0) break;
    }
    return out;
  };
  A.projection = () => {
    const s = A.d.settings, rh = A.remainH(), perWeek = s.maint ? 6 : s.hpd * s.dpw;
    const weeks = rh / perWeek;
    return { rh, weeks, date: A.addDays(A.today(), Math.ceil(weeks * 7)), perWeek };
  };
  A.planWeek = () => Math.max(1, Math.floor(A.days(A.d.settings.start, A.today()) / 7) + 1);

  // ---------- small UI helpers
  A.toast = msg => { const t = document.createElement("div"); t.className = "toast"; t.textContent = msg; document.body.appendChild(t); setTimeout(() => t.remove(), 2600); };
  A.confirm = (title, body, okText) => new Promise(res => {
    const m = document.createElement("div"); m.className = "modal";
    m.innerHTML = `<div class="card" role="dialog" aria-modal="true"><h3>${A.esc(title)}</h3><p>${body}</p><div class="btns"><button class="btn pri" data-y>${A.esc(okText || "Confirm")}</button><button class="btn" data-n>Cancel</button></div></div>`;
    document.body.appendChild(m); m.querySelector("[data-y]").focus();
    m.addEventListener("click", e => { if (e.target.closest("[data-y]")) { m.remove(); res(true); } else if (e.target.closest("[data-n]") || e.target === m) { m.remove(); res(false); } });
  });
  A.copy = async (text) => { try { await navigator.clipboard.writeText(text); A.toast("Copied"); } catch (e) { A.toast("Copy was blocked — select the text and copy it manually"); } };
  A.bar = (f, cls) => `<div class="bar ${cls || ""}" role="progressbar" aria-valuenow="${Math.round(f * 100)}" aria-valuemin="0" aria-valuemax="100"><i style="width:${Math.round(Math.min(1, Math.max(0, f)) * 100)}%"></i></div>`;
  A.resLink = id => { const r = S.res[id]; if (!r) return ""; return `<li><a href="${A.esc(r.u)}" target="_blank" rel="noopener">${A.esc(r.n)}</a> ${A.costBadge(r.cost)} <small>${A.esc(r.kind)} · ${A.esc(r.for)}</small></li>`; };

  // ---------- AI helpers (optional capabilities)
  A.cap = async name => { try { return window.claude && window.claude.use ? await window.claude.use(name) : null; } catch (e) { return null; } };

  // ---------- routing
  A.views = {}; A.acts = {}; A.after = null;
  A.route = () => {
    const h = decodeURIComponent(location.hash.slice(1)) || "dashboard", i = h.indexOf("-");
    const v = i < 0 ? h : h.slice(0, i), id = i < 0 ? "" : h.slice(i + 1);
    A.cur = { v: A.views[v] ? v : "dashboard", id };
    A.draw(); window.scrollTo(0, 0);
    A.$("#side").classList.remove("open");
  };
  A.draw = () => {
    A.after = null; clearInterval(A.tick);
    let html;
    try { html = A.views[A.cur.v](A.cur.id); } catch (e) { console.error(e); html = `<h1>Something went wrong</h1><p>${A.esc(e.message)}</p><p><a href="#dashboard">Back to dashboard</a></p>`; }
    A.$("#main").innerHTML = html;
    if (A.after) try { A.after(); } catch (e) { console.error(e); }
    A.renderNav();
  };
  A.render = () => { const y = window.scrollY; A.draw(); window.scrollTo(0, y); };
}
