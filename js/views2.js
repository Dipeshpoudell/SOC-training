/* Tracking views: skills, portfolio, schedule, notes, resources, job readiness, setup, search. */
{
  const A = window.A, S = A.S, V = A.views, X = A.acts, e = A.esc;
  const LV = ["Not learned", "Exposed", "Guided", "Practised", "Demonstrated"];

  // ---------- skills
  V.skills = () => {
    const doms = [...new Set(S.skills.map(s => s.d))];
    const lvCount = LV.map((_, i) => S.skills.filter(s => A.skillLv(s) === i).length);
    return `<h1>Skills tracker</h1><p class="lead">Your 32 skills, starting from the levels in your curriculum. Level 4 (Demonstrated) can only be set once the linked course assessment is passed — or where you had already demonstrated it at the start.</p>
<div class="grid g4">${LV.map((l, i) => `<div class="card kpi"><span class="l">${i} · ${l}</span><span class="n">${lvCount[i]}</span></div>`).slice(1).join("")}</div>
<details style="margin-top:12px"><summary>What the levels mean</summary><table class="t stack"><thead><tr><th>Level</th><th>Means</th><th>Claim</th><th>Job-ready</th></tr></thead><tbody>${S.ladder.map((r, i) => `<tr><td data-l="Level">${i + 1} · ${e(r[0])}</td><td data-l="Means">${e(r[1])}</td><td data-l="Claim">${e(r[2])}</td><td data-l="Job-ready">${e(r[3])}</td></tr>`).join("")}</tbody></table></details>
${doms.map(d => `<h2>${e(d)}</h2><table class="t stack"><thead><tr><th>Skill</th><th>Course</th><th>At start</th><th>Level now</th><th>Evidence</th></tr></thead><tbody>${S.skills.filter(s => s.d === d).map(s => { const r = A.d.skills[s.id] || {}, can4 = s.start === 4 || !s.c || A.examPassed(s.c), lv = A.skillLv(s); return `<tr><td data-l="Skill"><b>${e(s.t)}</b>${s.opt ? ' <span class="bd">optional</span>' : ""}</td><td data-l="Course">${s.c ? `<a href="#course-${s.c}">C${A.course(s.c).n}</a>` : "outside the plan"}</td><td data-l="At start">${e(s.gap)}<br><small>${e(s.ev)}</small></td>
<td data-l="Level now"><select aria-label="Level for ${e(s.t)}" data-act-change="skilllv" data-id="${s.id}">${LV.map((l, i) => `<option value="${i}" ${lv === i ? "selected" : ""} ${i === 4 && !can4 ? "disabled" : ""}>${i} ${l}${i === 4 && !can4 ? " (needs C" + A.course(s.c).n + " pass)" : ""}</option>`).join("")}</select>${r.d ? `<br><small>${A.nice(r.d)}</small>` : ""}</td>
<td data-l="Evidence"><input aria-label="Evidence for ${e(s.t)}" style="width:100%" data-bind="skills|${s.id}|ev" value="${e(r.ev || "")}" placeholder="lab, write-up, link"></td></tr>`; }).join("")}</tbody></table>`).join("")}
<h2>The ten skills employers screen for</h2><table class="t stack"><thead><tr><th>Skill</th><th>Why it matters</th><th>Where</th></tr></thead><tbody>${S.essentials.map(r => `<tr><td data-l="Skill"><b>${e(r[0])}</b></td><td data-l="Why">${e(r[1])}</td><td data-l="Where">${e(r[2])}</td></tr>`).join("")}</tbody></table>`;
  };
  X.skilllv = el => { const s = S.skills.find(x => x.id === el.dataset.id), v = +el.value; if (v === 4 && !(s.start === 4 || !s.c || A.examPassed(s.c))) return A.render(); A.d.skills[s.id] = Object.assign(A.d.skills[s.id] || {}, { lv: v, d: A.today() }); A.save(); A.render(); };

  // ---------- portfolio
  V.portfolio = () => `<h1>Portfolio</h1><p class="lead">Six repositories that prove the work. A project reaches <i>Demonstrated</i> only when every deliverable is done, every rubric line meets the standard, the GitHub requirements are met, the repo is public and a cold review is done.</p>
<div class="grid g2">${S.projects.map(p => { const r = A.d.projects[p.id] || {}, dn = p.del.filter((_, i) => (r.del || {})[i]).length; return `<a class="card" href="#project-${p.id}" style="text-decoration:none;color:inherit"><div style="display:flex;justify-content:space-between;gap:8px"><h3>${e(p.t)}</h3>${A.badge(A.projSt(p))}</div><p class="why">Week ${p.wk} · ${p.c.map(c => "C" + A.course(c).n).join(", ")} · repo <code>${e(p.repo)}</code></p>${A.bar(dn / p.del.length, A.projSt(p) === "demo" ? "acc" : "")}<p class="why">${dn}/${p.del.length} deliverables</p></a>`; }).join("")}</div>
<h2>Every repository</h2><ul class="list">${S.repoRules.map(r => `<li>${e(r)}</li>`).join("")}</ul>
<h2>GitHub profile</h2>${S.profileRules.map((r, i) => `<label class="opt"><input type="checkbox" data-bind="profile|${i}" ${A.d.profile[i] ? "checked" : ""}><span>${e(r)}</span></label>`).join("")}`;

  V.project = id => {
    const p = S.projects.find(x => x.id === id); if (!p) return "<h1>Project not found</h1>";
    const r = A.d.projects[id] || {}, b = k => `projects|${id}|${k}`;
    const RS = ["Not yet", "Partly", "Meets"];
    return `<div class="crumb"><a href="#portfolio">Portfolio</a> / ${e(p.t)}</div><h1>${e(p.t)}</h1>
<div class="btns">${A.badge(A.projSt(p))}<span class="bd">Week ${p.wk}</span>${p.c.map(c => `<a class="bd" href="#course-${c}">C${A.course(c).n}</a>`).join("")}</div>
<p class="lead">${e(p.obj)}</p>${p.warn ? `<div class="callout warn">${e(p.warn)}</div>` : ""}
<div class="grid g2"><div class="card soft"><h3>Skills shown</h3><ul>${p.skills.map(s => `<li>${e(s)}</li>`).join("")}</ul></div><div class="card soft"><h3>Tools</h3><p>${e(p.tools)}</p><p class="why">Suggested repository name: <code>${e(p.repo)}</code></p></div></div>
<h2>Instructions</h2><p>${e(p.instr)}</p>
<h2>Deliverables</h2><div class="card">${p.del.map((d, i) => `<label class="opt"><input type="checkbox" data-bind="${b("del")}|${i}" data-rr ${(r.del || {})[i] ? "checked" : ""}><span>${e(d)}</span></label>`).join("")}</div>
<h2>Rubric — score yourself honestly</h2><table class="t stack"><thead><tr><th>Criterion</th><th>Your score</th></tr></thead><tbody>${p.rub.map((c, i) => `<tr><td data-l="Criterion">${e(c)}</td><td data-l="Score"><div class="seg">${RS.map((s, k) => `<label><input type="radio" name="rb${i}" value="${k}" data-bind="${b("rub")}|${i}" data-num data-rr ${(r.rub || {})[i] === k ? "checked" : ""}>${s}</label>`).join("")}</div></td></tr>`).join("")}</tbody></table>
<h2>GitHub documentation requirements</h2><div class="card">${S.repoRules.map((t, i) => `<label class="opt"><input type="checkbox" data-bind="${b("gh")}|${i}" data-rr ${(r.gh || {})[i] ? "checked" : ""}><span>${e(t)}</span></label>`).join("")}
<label>Public repository URL<br><input type="url" style="width:100%" data-bind="${b("repo")}" data-rr value="${e(r.repo || "")}" placeholder="https://github.com/you/${e(p.repo)}"></label>
<label class="opt"><input type="checkbox" data-bind="${b("cold")}" data-rr ${r.cold ? "checked" : ""}><span>Cold review done: someone else (or you, after a week away) read it and could follow it unaided</span></label>
<label class="opt"><input type="checkbox" data-bind="${b("revise")}" data-rr ${r.revise ? "checked" : ""}><span>Flag as needing revision</span></label></div>
<h2>CV relevance</h2><div class="card soft"><p id="cvline">${e(p.cv)}</p><button class="btn sm" data-act="copy" data-src="cvline">Copy CV line</button><p class="why">Label it as lab or simulation work. Never imply it was done in employment.</p></div>
<h2>Working notes</h2><textarea data-bind="${b("notes")}" placeholder="Decisions, blockers, what testing changed…">${e(r.notes || "")}</textarea>`;
  };
  X.copy = el => A.copy(A.$("#" + el.dataset.src).textContent);

  // ---------- schedule
  V.schedule = () => {
    const s = A.d.settings, pj = A.projection(), wk = A.planWeek(), log = A.d.studylog, td = A.today();
    const last = Array.from({ length: 14 }, (_, i) => A.addDays(td, -i));
    const tot = Object.values(log).reduce((a, b) => a + (+b || 0), 0);
    const cur = A.current();
    return `<h1>Schedule</h1><p class="lead">A flexible plan for about ${s.hpd} hours a day. No deadlines: the dates below are projections that move with your pace.</p>
<div class="grid g2"><div class="card"><h3>Your pace</h3>
<label>Plan start date<br><input type="date" data-bind="settings|start" data-rr value="${e(s.start)}"></label>
<p><label>Hours per study day: <b>${s.hpd}</b><br><input type="range" min="1" max="6" step="0.5" style="width:100%" data-bind="settings|hpd" data-rr value="${s.hpd}"></label></p>
<p><label>Study days per week: <b>${s.dpw}</b><br><input type="range" min="3" max="7" step="1" style="width:100%" data-bind="settings|dpw" data-rr value="${s.dpw}"></label></p>
<label class="opt"><input type="checkbox" data-bind="settings|maint" data-rr ${s.maint ? "checked" : ""}><span><b>Maintenance mode</b> — for busy or ill weeks: one hour of revision a day, no new modules. Projection assumes 6 h/week.</span></label></div>
<div class="card"><h3>Projection</h3><p class="kpi"><span class="n">${A.nice(pj.date)}</span><span class="l">estimated finish · ${Math.round(pj.rh)} h of ${A.totalH()} h remaining · ${Math.ceil(pj.weeks)} weeks at ${pj.perWeek} h/week</span></p>
<p>You are in <b>plan week ${wk}</b>${cur ? ` and working on <b>C${cur.c.n}</b>, which the original plan puts in weeks ${cur.c.wk[0]}–${cur.c.wk[1]}${wk > cur.c.wk[1] ? " — behind the original plan, which is fine: depth beats pace" : wk < cur.c.wk[0] ? " — ahead of the original plan" : " — on the original plan"}` : ""}.</p>
<p class="why">The original curriculum assumes 28 weeks at 3–4 h/day. Falling behind is normal; skipping assessments to catch up is not.</p></div></div>
<h2>Today · ${e(A.plan().name)}</h2><div class="card">${A.plan().tasks.map(t => `<div class="task"><div><b>${e(t.t)}</b><br><small>${t.href ? `<a href="${t.href}">${e(t.d)}</a>` : e(t.d)}</small></div><span class="tm">${t.min} min</span></div>`).join("")}</div>
<h2>This week's objectives</h2><ul class="list">${A.weekGoals().map(w => w.exam ? `<li><div class="grow"><a href="#exam-${w.exam.id}">C${w.exam.n} assessment</a></div></li>` : `<li><div class="grow"><a href="#module-${A.hashOf(w.m.id)}">${e(w.m.id.slice(1))} ${e(w.m.t)}</a> <small>C${w.c.n}</small></div>${A.badge(A.modSt(w.m.id))}</li>`).join("")}</ul>
<h2>Weekly rhythm</h2><table class="t stack"><thead><tr><th>Day</th><th>What happens</th></tr></thead><tbody>${S.rhythm.map(r => `<tr><td data-l="Day"><b>${e(r[0])}</b></td><td data-l="What">${e(r[1])}</td></tr>`).join("")}</tbody></table>
<h2>The daily session</h2><table class="t stack"><thead><tr><th>Block</th><th class="num">Minutes at ${s.hpd} h</th><th>Purpose</th></tr></thead><tbody>${S.blocks.map(b => `<tr><td data-l="Block"><b>${e(b[0])}</b></td><td data-l="Minutes" class="num">${Math.round(b[1] * s.hpd / 3.5 / 5) * 5}</td><td data-l="Purpose">${e(b[2])}</td></tr>`).join("")}</tbody></table>
<h3>When a day is short, cut in this order</h3><ol>${S.cutOrder.map(c => `<li><b>${e(c[0])}</b> — ${e(c[1])}</li>`).join("")}</ol>
<h2>28-week roadmap</h2><table class="t stack"><thead><tr><th>Weeks</th><th>Phase</th><th>Course</th><th class="num">Hours</th><th>Status</th></tr></thead><tbody>${S.courses.map(c => `<tr ${cur && cur.c.id === c.id ? 'style="background:var(--soft)"' : ""}><td data-l="Weeks">${c.wk[0]}–${c.wk[1]}</td><td data-l="Phase">${c.phase} · ${e(S.phases[c.phase - 1].t)}</td><td data-l="Course"><a href="#course-${c.id}">C${c.n} ${e(c.t)}</a></td><td data-l="Hours" class="num">${c.h}</td><td data-l="Status">${A.badge(A.courseSt(c.id))}</td></tr>`).join("")}</tbody></table>
<p class="why">Natural pause points are the ends of phases: after weeks 3, 8, 12, 19 and 24. Take breaks there, and do a revision quiz when you return.</p>
<h2>Study log</h2><div class="card"><p>Total logged: <b>${tot.toFixed(1)} h</b> · last 14 days: <b>${last.reduce((a, d) => a + (+log[d] || 0), 0).toFixed(1)} h</b></p>
<table class="t"><thead><tr><th>Date</th><th>Hours</th></tr></thead><tbody>${last.map(d => `<tr><td>${A.nice(d)}${d === td ? " (today)" : ""}</td><td><input type="number" min="0" max="16" step="0.25" style="width:90px" aria-label="Hours on ${A.nice(d)}" data-bind="studylog|${d}" value="${log[d] ?? ""}"></td></tr>`).join("")}</tbody></table></div>`;
  };

  // ---------- notes
  A.nq = "";
  V.notes = () => {
    const q = A.nq.toLowerCase(), list = A.d.notes.filter(n => !q || (n.t + " " + n.tags + " " + n.body).toLowerCase().includes(q));
    const refLink = r => { if (!r) return ""; const [v, ...rest] = r.split("-"); const id = rest.join("-"); const t = v === "lesson" ? (A.lesson(id) || {}).t : v === "module" ? "Module " + id.replace("-", ".").slice(1) : v === "lab" ? (A.lab(id) || {}).title : id; return ` · <a href="#${e(r)}">${e(t || r)}</a>`; };
    return `<h1>Notes</h1><p class="lead">Your write-ups and study notes. Notes made inside a lesson, module or lab are linked back to it.</p>
<div class="card"><h3>New note</h3><label>Title<br><input id="nt" style="width:100%"></label><label>Tags (comma separated)<br><input id="ng" style="width:100%" placeholder="windows, 4625, write-up"></label><label>Note<br><textarea id="nb" class="code"></textarea></label><div class="btns"><button class="btn pri" data-act="nadd">Save note</button></div></div>
<div class="qbar" style="margin-top:16px"><input id="nq" type="search" placeholder="Filter notes" value="${e(A.nq)}" aria-label="Filter notes"></div>
${list.length ? list.map(n => `<div class="card" style="margin-bottom:10px" id="note-${n.id}"><input style="width:100%;font-weight:700" aria-label="Title" data-note="${n.id}" data-f="t" value="${e(n.t)}"><input style="width:100%;margin-top:6px;font-size:14px" aria-label="Tags" data-note="${n.id}" data-f="tags" value="${e(n.tags)}" placeholder="tags"><textarea class="code" style="margin-top:6px" aria-label="Body" data-note="${n.id}" data-f="body">${e(n.body)}</textarea><div class="btns" style="align-items:center"><small class="why">Updated ${new Date(n.updated).toLocaleString()}${refLink(n.ref)}</small><button class="btn sm" data-act="ndel" data-id="${n.id}" style="margin-left:auto">Delete</button></div></div>`).join("") : `<p>${A.d.notes.length ? "No notes match." : "No notes yet."}</p>`}`;
  };
  X.nadd = () => { const t = A.$("#nt").value.trim(), b = A.$("#nb").value.trim(); if (!t && !b) return A.toast("Write something first"); A.d.notes.unshift({ id: "n" + Date.now(), t: t || "Untitled", tags: A.$("#ng").value.trim(), body: b, ref: "", created: Date.now(), updated: Date.now() }); A.save(); A.render(); };
  X.ndel = async el => { if (!(await A.confirm("Delete this note?", "It will be removed from your saved progress.", "Delete"))) return; A.d.notes = A.d.notes.filter(n => n.id !== el.dataset.id); A.save(); A.render(); };

  // ---------- resources
  A.rf = { c: "", cost: "" };
  V.resources = () => {
    const ks = Object.keys(S.res).filter(k => (!A.rf.c || S.res[k].c.includes(A.rf.c)) && (!A.rf.cost || S.res[k].cost === A.rf.cost));
    return `<h1>Resources</h1><p class="lead">Free and English-language first. Every link was opened and checked on ${e(S.linkCheck.date)}; ${S.linkCheck.moved.length} that had moved were updated to their current address.</p>
<div class="legend" style="margin-bottom:12px">${Object.keys(A.costLabel).map(c => `<span>${A.costBadge(c)} ${{ free: "no account needed", tier: "free plan with paid upgrades", trial: "time-limited free trial", account: "free but needs registration", paid: "costs money" }[c]}</span>`).join("")}</div>
<div class="btns"><select data-act-change="rfc" aria-label="Filter by course"><option value="">All courses</option>${S.courses.map(c => `<option value="${c.id}" ${A.rf.c === c.id ? "selected" : ""}>C${c.n} ${e(c.t)}</option>`).join("")}</select><select data-act-change="rfk" aria-label="Filter by cost"><option value="">Any cost</option>${Object.keys(A.costLabel).map(c => `<option value="${c}" ${A.rf.cost === c ? "selected" : ""}>${A.costLabel[c]}</option>`).join("")}</select><span class="why">${ks.length} resources</span></div>
<table class="t stack"><thead><tr><th>Resource</th><th>Access</th><th>Type</th><th>Use it for</th><th>Courses</th></tr></thead><tbody>${ks.map(k => { const r = S.res[k]; return `<tr><td data-l="Resource"><a href="${e(r.u)}" target="_blank" rel="noopener"><b>${e(r.n)}</b></a>${S.linkCheck.moved.includes(k) ? ' <span class="bd">link updated</span>' : ""}</td><td data-l="Access">${A.costBadge(r.cost)}</td><td data-l="Type">${e(r.kind)}</td><td data-l="Use">${e(r.for)}</td><td data-l="Courses">${r.c.map(c => `<a href="#course-${c}">C${A.course(c).n}</a>`).join(" ")}</td></tr>`; }).join("")}</tbody></table>`;
  };
  X.rfc = el => { A.rf.c = el.value; A.render(); };
  X.rfk = el => { A.rf.cost = el.value; A.render(); };

  // ---------- job readiness
  V.ready = () => {
    const passed = S.courses.filter(c => A.examPassed(c.id)).length, repos = S.projects.filter(p => /^https:\/\//.test((A.d.projects[p.id] || {}).repo || "")).length;
    const auto = [`${passed}/11 assessments passed`, A.examPassed("c11") ? "capstone passed" : "capstone not yet passed", `${repos}/6 repository URLs recorded`];
    const done = S.readiness.filter((_, i) => A.d.ready[i]).length;
    return `<h1>Job readiness</h1><p class="lead">Apply when every line is true. ${done}/${S.readiness.length} ticked.</p>${A.bar(done / S.readiness.length, "acc")}
<div class="card" style="margin-top:12px">${S.readiness.map((r, i) => `<label class="opt"><input type="checkbox" data-bind="ready|${i}" data-rr ${A.d.ready[i] ? "checked" : ""}><span>${e(r)}${auto[i] ? `<br><small class="why">Tracker says: ${e(auto[i])}</small>` : ""}</span></label>`).join("")}</div>
<h2>Interview drill</h2><p>Answer out loud first, then write the answer you would give. Re-draft after each course.</p>
${S.interview.map((cat, ci) => `<h3>${e(cat[0])}</h3>${cat[1].map((q, qi) => { const k = ci + "-" + qi, r = A.d.interview[k] || {}; return `<details ${r.a ? "" : ""}><summary>${e(q)} ${r.ok ? A.badge("done", "Practised") : ""}</summary><textarea data-bind="interview|${k}|a" placeholder="Your answer">${e(r.a || "")}</textarea><label class="opt"><input type="checkbox" data-bind="interview|${k}|ok" ${r.ok ? "checked" : ""}><span>I can give this answer in under two minutes without notes</span></label></details>`; }).join("")}`).join("")}`;
  };

  // ---------- setup: storage, backup, gate, theme, AI
  V.setup = () => {
    const [h, d] = A.syncText(), s = A.d.settings;
    return `<h1>Backup and settings</h1>
<div class="card"><h3>Where your progress is stored</h3><p><b>${e(h)}.</b> ${e(d)}</p>
<ul><li><b>Account storage</b> (when available): progress, lab work and notes are kept in this artifact's private per-user storage, readable only by you, on any device where you open the academy signed in.</li><li><b>This browser</b>: a copy is also kept in this browser's local storage as a cache and fallback.</li><li>Nothing is sent anywhere else. Optional AI reviews send only the answer being reviewed, when you press the button.</li></ul>
<p class="why">No storage is permanent: account storage depends on the artifact remaining available, and browser storage can be cleared. Export a backup at the end of each week.</p></div>
<div class="card" style="margin-top:12px"><h3>Backup</h3><div class="btns"><button class="btn pri" data-act="export">Export backup (JSON)</button><button class="btn" data-act="copyjson">Copy backup to clipboard</button></div>
<h4>Restore</h4><p>Choose a backup file or paste its contents. Restoring replaces everything currently saved.</p><input type="file" id="impf" accept="application/json,.json"><textarea id="impt" class="code" placeholder="…or paste backup JSON here" style="margin-top:8px;min-height:80px"></textarea><div class="btns"><button class="btn" data-act="import">Restore from backup</button></div></div>
<div class="card" style="margin-top:12px"><h3>Appearance</h3><div class="seg">${[["", "Follow system"], ["light", "Light"], ["dark", "Dark"]].map(t => `<label><input type="radio" name="th" value="${t[0]}" data-act-change="theme" ${(s.theme || "") === t[0] ? "checked" : ""}>${t[1]}</label>`).join("")}</div></div>
<div class="card" style="margin-top:12px"><h3>Phase 4 gate</h3><p>Courses C6–C11 cannot record progress until C1–C4 assessments are passed. The curriculum calls this a hard gate. Override only if you have demonstrated C1–C4 elsewhere.</p><label class="opt"><input type="checkbox" data-bind="settings|override" data-rr ${s.override ? "checked" : ""}><span>Override the gate</span></label></div>
<div class="card" style="margin-top:12px"><h3>Start over</h3><p>Erase all progress, lab attempts and notes. Export a backup first.</p><button class="btn" data-act="reset" style="border-color:var(--red);color:var(--red)">Erase all progress</button></div>
<div class="card soft" style="margin-top:12px"><h3>What this academy can and cannot do</h3><ul>
<li>Labs are <b>simulations</b> built from fictional data inside this page. The query box is a small SPL-like filter, not Splunk; the "EDR" views are static timelines, not an agent. Real SIEM/EDR practice happens in the free platforms listed in Resources.</li>
<li>External tools (Splunk Free, Microsoft Sentinel, LimaCharlie, Wireshark, sandboxes, your VMs) are used outside the academy; record those results in the assessments and skills tracker.</li>
<li>Written answers are checked by keyword matching and your own comparison with model answers. Optional AI review is advisory and can be wrong.</li>
<li>Assessments for C3–C11 are self-recorded against stated conditions — honesty is the control.</li></ul></div>`;
  };
  A.backup = () => JSON.stringify({ app: "soc-academy", exported: new Date().toISOString(), data: A.d }, null, 1);
  X.export = async () => {
    const name = "soc-academy-backup-" + A.today() + ".json", dl = await A.cap("downloads");
    if (dl && dl.save) { try { await dl.save({ filename: name, data: A.backup() }); A.toast("Backup saved"); return; } catch (err) { if (err && err.code === "cancelled") return; } }
    try { const a = document.createElement("a"); a.href = URL.createObjectURL(new Blob([A.backup()], { type: "application/json" })); a.download = name; a.click(); A.toast("Download started — if nothing appears, use Copy backup"); } catch (err) { A.toast("Download blocked — use Copy backup"); }
  };
  X.copyjson = () => A.copy(A.backup());
  X.import = async () => {
    let txt = A.$("#impt").value.trim(); const f = A.$("#impf").files[0];
    if (!txt && f) txt = await f.text();
    if (!txt) return A.toast("Choose a file or paste a backup first");
    let o; try { o = JSON.parse(txt); o = o.data || o; if (!o.settings || !o.lessons) throw 0; } catch (err) { return A.toast("That is not an academy backup"); }
    if (!(await A.confirm("Restore this backup?", "Everything currently saved will be replaced.", "Restore"))) return;
    A.d = A.norm(Object.assign(A.def(), o)); A.save(); A.flush(); A.toast("Backup restored"); A.render();
  };
  X.reset = async () => { if (!(await A.confirm("Erase all progress?", "Lessons, assessments, lab attempts, notes and settings will be deleted. This cannot be undone.", "Erase"))) return; A.d = A.def(); A.save(); A.flush(); A.toast("Progress erased"); location.hash = "#dashboard"; A.render(); };
  X.theme = el => { A.d.settings.theme = el.value; A.applyTheme(); A.save(); };
  A.applyTheme = () => { const t = A.d.settings.theme; if (t) document.documentElement.dataset.theme = t; else delete document.documentElement.dataset.theme; };

  // ---------- search
  A.sq = "";
  A.searchIndex = () => {
    const ix = [], strip = h => String(h || "").replace(/<[^>]+>/g, " ");
    S.courses.forEach(c => { ix.push({ k: "Course", t: `C${c.n} ${c.t}`, h: "#course-" + c.id, x: c.why + " " + c.labs + " " + c.assessment }); c.mods.forEach(m => ix.push({ k: "Module", t: `${m.id.slice(1)} ${m.t}`, h: "#module-" + A.hashOf(m.id), x: m.covers })); });
    A.lessons.forEach(l => ix.push({ k: "Lesson", t: l.t, h: "#lesson-" + l.id, x: l.obj.join(" ") + " " + strip(l.body) + " " + strip(l.practice) }));
    A.labs.forEach(l => ix.push({ k: "Lab", t: l.title, h: "#lab-" + l.id, x: S.areas.find(a => a[0] === l.area)[1] + " " + strip(l.brief) }));
    Object.keys(S.res).forEach(k => { const r = S.res[k]; ix.push({ k: "Resource", t: r.n, h: r.u, ext: 1, x: r.kind + " " + r.for }); });
    S.projects.forEach(p => ix.push({ k: "Project", t: p.t, h: "#project-" + p.id, x: p.obj + " " + p.instr }));
    A.d.notes.forEach(n => ix.push({ k: "Note", t: n.t, h: "#notes", x: n.tags + " " + n.body }));
    S.skills.forEach(s => ix.push({ k: "Skill", t: s.t, h: "#skills", x: s.d }));
    return ix;
  };
  V.search = () => {
    const q = A.sq.trim().toLowerCase();
    if (!q) return `<h1>Search</h1><p>Type in the search box to find lessons, modules, labs, resources, projects and notes.</p>`;
    const terms = q.split(/\s+/), res = A.searchIndex().map(r => { const t = r.t.toLowerCase(), x = r.x.toLowerCase(); if (!terms.every(w => t.includes(w) || x.includes(w))) return null; let sc = terms.filter(w => t.includes(w)).length * 5; terms.forEach(w => { sc += Math.min(5, x.split(w).length - 1); }); const i = x.indexOf(terms[0]); return Object.assign({ sc, snip: i >= 0 ? r.x.slice(Math.max(0, i - 60), i + 120) : "" }, r); }).filter(Boolean).sort((a, b) => b.sc - a.sc).slice(0, 60);
    const hl = s => { let o = e(s); terms.forEach(w => { o = o.replace(new RegExp("(" + w.replace(/[.*+?^${}()|[\]\\]/g, "\\$&") + ")", "ig"), "<mark>$1</mark>"); }); return o; };
    return `<h1>Search</h1><p class="lead">${res.length} result${res.length === 1 ? "" : "s"} for “${e(A.sq)}”</p><ul class="list">${res.map(r => `<li><span class="bd">${r.k}</span><div class="grow"><a href="${e(r.h)}" ${r.ext ? 'target="_blank" rel="noopener"' : ""}>${hl(r.t)}</a>${r.snip ? `<br><small>…${hl(r.snip)}…</small>` : ""}</div></li>`).join("")}</ul>`;
  };
}
