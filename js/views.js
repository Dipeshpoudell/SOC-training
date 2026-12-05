/* Learning views: navigation, dashboard, curriculum, course, module, lesson, checkpoints, revision, assessments. */
{
  const A = window.A, S = A.S, V = A.views, X = A.acts, e = A.esc;
  const today = () => A.today();
  const stDot = s => `<i class="dot s-${s}"></i>`;
  const crumb = parts => `<div class="crumb">${parts.map(p => p[1] ? `<a href="${p[1]}">${e(p[0])}</a>` : e(p[0])).join(" / ")}</div>`;
  const mh = mid => "#module-" + A.hashOf(mid);
  const pct = f => Math.round(f * 100) + "%";
  A.setLesson = (id, s) => { A.d.lessons[id] = { s, d: today() }; A.save(); };

  // ---------- generic binding: data-bind="a|b|c" writes into A.d; data-rr re-renders on change
  A.setPath = (path, val) => { const ks = path.split("|"); let o = A.d; ks.slice(0, -1).forEach(k => { if (typeof o[k] !== "object" || o[k] === null) o[k] = {}; o = o[k]; }); o[ks[ks.length - 1]] = val; };
  A.getPath = path => path.split("|").reduce((o, k) => (o == null ? undefined : o[k]), A.d);
  A.val = el => el.type === "checkbox" ? el.checked : (el.type === "number" || el.type === "range") ? Number(el.value) : el.value;

  // ---------- navigation
  A.renderNav = () => {
    const nav = A.$("#nav"); if (!nav || !A.cur) return;
    const v = A.cur.v, cid = v === "course" || v === "exam" ? A.cur.id : v === "module" || v === "quiz" || v === "lesson" ? "c" + A.cur.id.split("-")[0].slice(1) : "";
    const it = (href, label, on, extra) => `<a href="${href}" class="${on ? "on" : ""}">${label}${extra || ""}</a>`;
    const passed = S.courses.filter(c => A.examPassed(c.id)).length, labsP = A.labs.filter(l => A.labSt(l.id) === "done").length;
    nav.innerHTML = it("#dashboard", "Dashboard", v === "dashboard") +
      it("#curriculum", "Curriculum", v === "curriculum", `<span class="ct">${passed}/11</span>`) +
      `<div class="sub">${S.courses.map(c => it("#course-" + c.id, `${stDot(A.courseSt(c.id))}C${c.n} ${e(c.t)}`, cid === c.id)).join("")}</div>` +
      it("#labs", "Lab workspace", v === "labs" || v === "lab", `<span class="ct">${labsP}/${A.labs.length}</span>`) +
      it("#assess", "Assessments", v === "assess" || v === "revise") +
      it("#skills", "Skills tracker", v === "skills") +
      it("#portfolio", "Portfolio", v === "portfolio" || v === "project") +
      it("#schedule", "Schedule", v === "schedule") +
      it("#notes", "Notes", v === "notes", `<span class="ct">${A.d.notes.length}</span>`) +
      it("#resources", "Resources", v === "resources") +
      it("#ready", "Job readiness", v === "ready") +
      it("#setup", "Backup and settings", v === "setup");
    A.chip();
  };

  // ---------- dashboard
  V.dashboard = () => {
    const ov = A.overall(), pj = A.projection(), cur = A.current(), plan = A.plan(), td = today(), dl = A.d.daily[td] || {};
    const cDone = S.courses.filter(c => ["done", "demo"].includes(A.courseSt(c.id))).length;
    const labsP = A.labs.filter(l => A.labSt(l.id) === "done").length;
    const prDone = S.projects.filter(p => ["done", "demo"].includes(A.projSt(p))).length;
    const passed = S.courses.filter(c => A.examPassed(c.id)).length;
    const minsDone = plan.tasks.filter(t => dl[t.k]).reduce((s, t) => s + t.min, 0), minsAll = plan.tasks.reduce((s, t) => s + t.min, 0);
    const rev = A.revisionDue(), up = A.upcoming(), wk = A.weekGoals();
    const lessonsDone = A.lessons.filter(l => A.lessonSt(l.id) === "done").length;
    const fresh = !Object.keys(A.d.lessons).length && !Object.keys(A.d.quiz).length && !Object.keys(A.d.exam).length;
    A.after = null;
    return `<h1>Dashboard</h1>
<p class="lead">Week ${A.planWeek()} of your plan · ${cur ? `now in <b>C${cur.c.n} ${e(cur.c.t)}</b>${cur.m ? ` — module ${e(cur.m.id.slice(1))} ${e(cur.m.t)}` : " — course assessment due"}` : "all courses complete"}.</p>
${fresh ? `<div class="callout"><b>Start here.</b> Open <a href="#lesson-c1-1-a">C1 · lesson 1.1a</a>. Check <a href="#schedule">Schedule</a> for your start date and pace, and <a href="#setup">Backup and settings</a> to see where progress is stored.</div>` : ""}
<div class="grid g4">
 <div class="card kpi"><span class="l">Overall progress</span><span class="n">${pct(ov)}</span>${A.bar(ov)}<span class="l">weighted by course hours (${A.totalH()} h total)</span></div>
 <div class="card kpi"><span class="l">Courses complete</span><span class="n">${cDone} / 11</span><span class="l">${11 - cDone} remaining · ${passed} assessed at level 4</span></div>
 <div class="card kpi"><span class="l">Estimated time remaining</span><span class="n">${Math.round(pj.rh)} h</span><span class="l">≈ ${Math.ceil(pj.weeks)} weeks at ${pj.perWeek} h/week · around ${A.nice(pj.date)}</span></div>
 <div class="card kpi"><span class="l">Labs and portfolio</span><span class="n">${labsP}/${A.labs.length} · ${prDone}/6</span><span class="l">simulated labs passed · projects complete</span></div>
</div>
<h2>28-week roadmap</h2>
<div class="road" role="list">${S.courses.map(c => `<a role="listitem" href="#course-${c.id}" class="s-${A.courseSt(c.id)} ${cur && cur.c.id === c.id ? "cur" : ""}" style="flex:${c.h} 1 0" title="C${c.n} ${e(c.t)} — ${A.ST[A.courseSt(c.id)]}">C${c.n}<i style="width:${pct(A.courseFrac(c.id))}"></i></a>`).join("")}</div>
<div class="legend">${["ns", "ip", "done", "rev", "demo"].map(s => `<span>${stDot(s)}${A.ST[s]}</span>`).join("")}<span>segment width = course hours · outline = where you are</span></div>
<div class="grid g2" style="margin-top:18px;align-items:start">
 <div class="card"><h3>Today · ${e(plan.name)}</h3><p class="why">${minsDone} of ${minsAll} min ticked. Tick blocks as you finish them; adjust hours in <a href="#schedule">Schedule</a>.</p>
  ${plan.tasks.map(t => `<div class="task ${dl[t.k] ? "dn" : ""}"><input type="checkbox" aria-label="Done: ${e(t.t)}" data-bind="daily|${td}|${t.k}" data-rr ${dl[t.k] ? "checked" : ""}><div><div class="tt"><b>${e(t.t)}</b></div><small>${t.href ? `<a href="${t.href}">${e(t.d)}</a>` : e(t.d)}</small></div><span class="tm">${t.min} min</span></div>`).join("")}</div>
 <div class="card"><h3>Current position</h3>${cur ? `<p><b>C${cur.c.n} ${e(cur.c.t)}</b> ${A.badge(A.courseSt(cur.c.id))}</p>${A.bar(A.courseFrac(cur.c.id))}
  ${cur.m ? `<p>Module <a href="${mh(cur.m.id)}">${e(cur.m.id.slice(1))} ${e(cur.m.t)}</a> ${A.badge(A.modSt(cur.m.id))}</p><p class="why">${e(cur.m.covers)}</p>` : `<p>All modules done — <a href="#exam-${cur.c.id}">sit the C${cur.c.n} assessment</a>.</p>`}
  ${cur.l ? `<a class="btn pri" href="#lesson-${cur.l.id}">Continue: ${e(cur.l.t)}</a>` : cur.m ? `<a class="btn pri" href="${mh(cur.m.id)}">Open module</a>` : ""}` : "<p>Everything is complete. Keep the monthly cold re-tests going.</p>"}
  <p class="why">${lessonsDone} of ${A.lessons.length} written lessons completed.</p></div>
 <div class="card"><h3>Upcoming assessments</h3>${up.length ? `<ul class="list">${up.map(u => `<li><div class="grow"><a href="${u.href}">${e(u.t)}</a><br><small>${e(u.d)}</small></div></li>`).join("")}</ul>` : "<p>None pending.</p>"}</div>
 <div class="card"><h3>Revision due</h3>${rev.length ? `<ul class="list">${rev.slice(0, 6).map(r => `<li><div class="grow"><a href="${r.href}">C${r.c.n} ${e(r.c.t)}</a><br><small>${e(r.why)}</small></div></li>`).join("")}</ul>` : `<p>Nothing overdue. The Saturday revision hour still happens: <a href="#revise">take a revision quiz</a>.</p>`}</div>
 <div class="card"><h3>This week's objectives</h3><p class="why">What fits in about ${Math.round(A.d.settings.hpd * A.d.settings.dpw * .75)} h of study (75% of your weekly hours; the rest is review and slack).</p><ul class="list">${wk.map(w => w.exam ? `<li><div class="grow"><a href="#exam-${w.exam.id}">C${w.exam.n} assessment</a></div>${A.badge(A.examPassed(w.exam.id) ? "demo" : "ns", A.examPassed(w.exam.id) ? "Passed" : "Not passed")}</li>` : `<li><div class="grow"><a href="${mh(w.m.id)}">${e(w.m.id.slice(1))} ${e(w.m.t)}</a></div>${A.badge(A.modSt(w.m.id))}</li>`).join("") || "<li>Nothing left to schedule.</li>"}</ul></div>
 <div class="card"><h3>Lab progress</h3><ul class="list">${A.labs.map(l => `<li>${stDot(A.labSt(l.id))}<div class="grow"><a href="#lab-${l.id}">${e(l.title)}</a><br><small>${e(S.areas.find(a => a[0] === l.area)[1])} · after C${String(l.after).slice(1)}</small></div>${A.badge(A.labSt(l.id), A.labSt(l.id) === "done" ? "Passed" : A.labSt(l.id) === "rev" ? "Retry" : undefined)}</li>`).join("")}</ul></div>
 <div class="card"><h3>Portfolio progress</h3><ul class="list">${S.projects.map(p => { const r = A.d.projects[p.id] || {}, dn = p.del.filter((_, i) => (r.del || {})[i]).length; return `<li><div class="grow"><a href="#project-${p.id}">${e(p.t)}</a><br><small>Week ${p.wk} · ${dn}/${p.del.length} deliverables</small>${A.bar(dn / p.del.length)}</div>${A.badge(A.projSt(p))}</li>`; }).join("")}</ul></div>
</div>`;
  };

  // ---------- curriculum
  V.curriculum = () => `<h1>Curriculum</h1>
<p class="lead">Eleven courses in six phases, in the original order. Prerequisites are shown on each course; Phase 4 onward is gated on the C1–C4 assessments.</p>
<div class="card soft"><h3>How a status is earned</h3><table class="t stack"><thead><tr><th>Level</th><th>What it means</th><th>Claim</th><th>Counts as job-ready</th></tr></thead><tbody>${S.ladder.map(r => `<tr><td data-l="Level"><b>${e(r[0])}</b></td><td data-l="Meaning">${e(r[1])}</td><td data-l="Claim">${e(r[2])}</td><td data-l="Job-ready">${e(r[3])}</td></tr>`).join("")}</tbody></table>
<p class="why">Completing lessons makes a module <b>Completed</b>, not mastered. <b>Demonstrated competency</b> appears only after a timed, unseen course assessment is passed. Labs can at most make you <i>Practised</i>.</p></div>
${S.phases.map(ph => `<h2>Phase ${ph.n} · ${e(ph.t)} <small class="dim" style="font:500 14px var(--mono);color:var(--muted)">weeks ${e(ph.w)}</small></h2><p class="why">Exit capability: ${e(ph.end)}</p>
<div class="grid g2">${ph.c.map(cid => { const c = A.course(cid), st = A.courseSt(cid); return `<a class="card" href="#course-${cid}" style="text-decoration:none;color:inherit"><div style="display:flex;justify-content:space-between;gap:8px;align-items:start"><h3>C${c.n} · ${e(c.t)}</h3>${A.badge(st)}</div>
<p class="why">Weeks ${c.wk[0]}–${c.wk[1]} · ${c.h} h · ${c.mods.length} modules${A.developed(cid) ? " · full lessons" : " · module specs and anchors"}${A.locked(cid) ? " · <b>gated</b>" : ""}</p>${A.bar(A.courseFrac(cid))}<p class="why">Prerequisites: ${e(c.preText)}</p></a>`; }).join("")}</div>`).join("")}`;

  // ---------- course
  V.course = id => {
    const c = A.course(id); if (!c) return "<h1>Course not found</h1>";
    const labs = A.labs.filter(l => l.after === id), projs = S.projects.filter(p => p.c.includes(id)), skills = S.skills.filter(s => s.c === id);
    const preTag = p => { const ok = A.preMet(p), isMod = p.includes("."), href = isMod ? mh(p) : "#course-" + p; return `<li><a href="${href}">${isMod ? "Module " + e(p.slice(1)) + " " + e(A.mod(p).t) : "C" + A.course(p).n + " assessment passed"}</a> ${ok ? A.badge("done", "Met") : A.badge("ns", "Not yet")}</li>`; };
    return `${crumb([["Curriculum", "#curriculum"], ["C" + c.n]])}
<h1>C${c.n} · ${e(c.t)}</h1>
<div class="btns">${A.badge(A.courseSt(id))}<span class="bd">Weeks ${c.wk[0]}–${c.wk[1]}</span><span class="bd">${c.h} hours</span><span class="bd">Phase ${c.phase}</span></div>
${A.bar(A.courseFrac(id))}
${A.locked(id) ? `<div class="callout warn"><b>Gated.</b> Phase 4 onward opens when the C1, C2, C3 and C4 assessments are all passed. You can read everything here; statuses, checkpoints and assessment results cannot be recorded yet. (An override exists in <a href="#setup">settings</a>.)</div>` : ""}
${c.hardGate ? `<div class="callout bad"><b>Hard gate.</b> Do not start this course until C1–C4 are passed at level 4. The SIEM is where every earlier skill is used at once; starting it early produces query-copying without understanding.</div>` : ""}
<div class="grid g2"><div class="card soft"><h3>Why this course</h3><p>${e(c.why)}</p></div><div class="card soft"><h3>Deliberately skipped</h3><p>${e(c.skipped)}</p></div></div>
<h2>Prerequisites</h2>${c.pre.length ? `<ul class="list">${c.pre.map(preTag).join("")}</ul>` : "<p>None.</p>"}
<h2>Modules</h2><ul class="list">${c.mods.map(m => { const ls = A.lessonsOf(m.id); return `<li>${stDot(A.modSt(m.id))}<div class="grow"><a href="${mh(m.id)}"><b>${e(m.id.slice(1))}</b> ${e(m.t)}</a><br><small>${e(m.covers)}</small>${ls.length ? A.bar(A.modFrac(m.id)) : ""}</div><small>${ls.length ? ls.length + " lesson" + (ls.length > 1 ? "s" : "") + " + checkpoint" : "self-study"}</small>${A.badge(A.modSt(m.id))}</li>`; }).join("")}</ul>
${A.developed(id) ? "" : `<div class="callout">This course's lessons are written in a later build stage. For now each module gives you its scope, the anchor resources and a manual status, so the course is fully usable with the free materials below.</div>`}
<h2>Labs</h2><p>${e(c.labs)}</p>${c.labNote ? `<div class="callout warn">${e(c.labNote)}</div>` : ""}${c.warn ? `<div class="callout warn">${e(c.warn)}</div>` : ""}${c.fallback ? `<div class="callout">${e(c.fallback)}</div>` : ""}${c.extra ? `<div class="callout">${e(c.extra)}</div>` : ""}
${labs.length ? `<h3>Simulated labs in this academy</h3><ul class="list">${labs.map(l => `<li>${stDot(A.labSt(l.id))}<div class="grow"><a href="#lab-${l.id}">${e(l.title)}</a> <span class="bd sim">Simulation</span></div>${A.badge(A.labSt(l.id))}</li>`).join("")}</ul>` : ""}
<h2>Assignment</h2><p>${e(c.assignment)}</p>
<h2>Assessment</h2><p>${e(c.assessment)}</p>${c.failNote ? `<div class="callout warn">${e(c.failNote)}</div>` : ""}
<div class="btns"><a class="btn ${A.examPassed(id) ? "" : "pri"}" href="#exam-${id}">${A.examPassed(id) ? "Assessment passed — view attempts" : "Go to the assessment"}</a></div>
${c.capstone ? `<h3>Capstone rubric</h3><table class="t stack"><thead><tr><th>Criterion</th><th>Standard</th><th>Why</th></tr></thead><tbody>${c.capstone.map(r => `<tr><td data-l="Criterion"><b>${e(r[0])}</b></td><td data-l="Standard">${e(r[1])}</td><td data-l="Why">${e(r[2])}</td></tr>`).join("")}</tbody></table>` : ""}
<h2>Anchor resources</h2><ul class="res list">${c.anchors.map(A.resLink).join("")}</ul>
${Object.values(S.res).filter(r => r.c.includes(id) && !c.anchors.some(a => S.res[a] === r)).length ? `<details><summary>More resources for this course</summary><ul class="res list">${Object.keys(S.res).filter(k => S.res[k].c.includes(id) && !c.anchors.includes(k)).map(A.resLink).join("")}</ul></details>` : ""}
${skills.length ? `<h2>Skills this course moves</h2><ul class="list">${skills.map(s => `<li><div class="grow">${e(s.t)}<br><small>${e(s.d)} · start: ${e(s.gap)}</small></div><span class="bd">Level ${A.skillLv(s)}</span></li>`).join("")}</ul>` : ""}
${projs.length ? `<h2>Portfolio projects</h2><ul class="list">${projs.map(p => `<li><div class="grow"><a href="#project-${p.id}">${e(p.t)}</a></div>${A.badge(A.projSt(p))}</li>`).join("")}</ul>` : ""}`;
  };
  A.skillLv = s => { const r = A.d.skills[s.id]; return r && r.lv !== undefined ? r.lv : s.start; };

  // ---------- module
  V.module = hid => {
    const mid = hid.replace("-", "."), m = A.mod(mid); if (!m) return "<h1>Module not found</h1>";
    const c = A.course(m.course), ls = A.lessonsOf(mid), st = A.modSt(mid), qa = A.quizAtt(mid), man = (A.d.mods[mid] || {}).s, lock = A.locked(c.id);
    const notes = A.d.notes.filter(n => n.ref === "module-" + hid);
    return `${crumb([["Curriculum", "#curriculum"], ["C" + c.n + " " + c.t, "#course-" + c.id], ["Module " + mid.slice(1)]])}
<h1>${e(mid.slice(1))} · ${e(m.t)}</h1><div class="btns">${A.badge(st)}</div>
<p class="lead">${e(m.covers)}</p>
${ls.length ? `<h2>Lessons</h2><ul class="list">${ls.map(l => `<li>${stDot(A.lessonSt(l.id))}<div class="grow"><a href="#lesson-${l.id}">${e(l.t)}</a><br><small>${l.mins} min · ${l.obj.length} objectives · exercise: ${l.ex.type === "mcq" ? "scenario question" : "written analysis"}</small></div>${A.badge(A.lessonSt(l.id))}</li>`).join("")}</ul>
<h2>Knowledge checkpoint</h2><p>${(S.quizzes[mid] || []).length} questions. Pass mark ${Math.ceil((S.quizzes[mid] || []).length * .75)}. Answers are revealed only after you submit.</p>
<p>${qa.length ? `Attempts: ${qa.length} · best ${A.quizBest(mid)}% · last ${qa[qa.length - 1].pct}% ${qa[qa.length - 1].pass ? A.badge("done", "Passed") : A.badge("rev", "Not passed")}` : "Not attempted."}</p>
<div class="btns"><a class="btn pri" href="#quiz-${hid}">${qa.length ? "Retake checkpoint" : "Take checkpoint"}</a></div>
<div class="btns">${man === "rev" ? `<button class="btn" data-act="modrev" data-id="${mid}" data-v="">Clear “needs revision”</button>` : `<button class="btn" data-act="modrev" data-id="${mid}" data-v="rev">Flag module as needing revision</button>`}</div>` :
`<div class="card soft"><h3>Self-study module</h3><p>Full lessons for this course arrive in a later stage. Work through the module scope above using the course's anchor resources, do the related part of the course labs, write it up in Notes, then set the status honestly.</p>
<ul class="res list">${c.anchors.map(A.resLink).join("")}</ul>
<fieldset class="fs"><legend>Module status (self-reported)</legend><div class="seg">${["ns", "ip", "done", "rev"].map(s => `<label><input type="radio" name="ms" ${lock ? "disabled" : ""} data-act="modset" data-id="${mid}" data-v="${s}" ${(man || "ns") === s ? "checked" : ""}>${A.ST[s]}</label>`).join("")}</div>
<p class="why">Demonstrated competency is set only by passing the C${c.n} assessment.${lock ? " Recording is disabled while the Phase 4 gate is closed." : ""}</p></fieldset></div>`}
<h2>Module notes</h2>${notes.map(n => `<div class="card soft" style="margin-bottom:8px"><b>${e(n.t)}</b><p style="white-space:pre-wrap">${e(n.body)}</p><small><a href="#notes">Edit in Notes</a></small></div>`).join("")}
<textarea id="qnote" placeholder="Quick note for this module…"></textarea><div class="btns"><button class="btn" data-act="qnote" data-ref="module-${hid}" data-t="${e(mid.slice(1) + " " + m.t)}">Save note</button></div>`;
  };
  X.modrev = el => { const mid = el.dataset.id; A.d.mods[mid] = { s: el.dataset.v, d: today() }; A.save(); A.render(); };
  X.modset = el => { const mid = el.dataset.id; A.d.mods[mid] = { s: el.dataset.v, d: today() }; A.save(); A.render(); };
  X.qnote = el => { const ta = A.$("#qnote"), body = ta.value.trim(); if (!body) return A.toast("Write something first"); A.d.notes.unshift({ id: "n" + Date.now(), t: el.dataset.t, tags: "", body, ref: el.dataset.ref, created: Date.now(), updated: Date.now() }); A.save(); A.toast("Note saved"); A.render(); };

  // ---------- lesson
  V.lesson = id => {
    const l = A.lesson(id); if (!l) return "<h1>Lesson not found</h1>";
    const m = A.mod(l.mod), c = A.course(m.course), ls = A.lessonsOf(m.id), i = ls.indexOf(l), st = A.lessonSt(id);
    const ex = A.d.ex[id] || {}, crit = A.d.crit[id] || {}, allCrit = l.done.every((_, k) => crit[k]), sub = !!ex.sub;
    const notes = A.d.notes.filter(n => n.ref === "lesson-" + id);
    const prev = i > 0 ? ls[i - 1] : null, next = ls[i + 1];
    let exHtml;
    if (l.ex.type === "mcq") {
      exHtml = `${l.ex.prompt.startsWith("<") ? l.ex.prompt : `<p>${l.ex.prompt}</p>`}<div>${l.ex.o.map((o, k) => `<label class="opt ${sub ? (k === l.ex.a ? "ok" : k === ex.ans ? "bad" : "") : ""}"><input type="radio" name="exq" value="${k}" ${ex.ans === k ? "checked" : ""} ${sub ? "disabled" : ""}><span>${o}</span></label>`).join("")}</div>`;
    } else {
      exHtml = `${l.ex.prompt.startsWith("<") ? l.ex.prompt : `<p>${l.ex.prompt}</p>`}<textarea id="exans" ${sub ? "readonly" : ""} data-draft="${id}" placeholder="Write your analysis here before looking at anything else.">${e(ex.ans || ex.draft || "")}</textarea>`;
    }
    const fb = !sub ? "" : l.ex.type === "mcq" ? `<div class="callout ${ex.ans === l.ex.a ? "good" : "bad"}"><b>${ex.ans === l.ex.a ? "Correct." : "Not this one."}</b></div><h4>Model answer</h4><div>${l.ex.model}</div>` :
      `<h4>Your answer covered</h4><ul class="kchk">${l.ex.keys.map((k, j) => `<li class="${ex.hits.includes(j) ? "y" : "n"}">${ex.hits.includes(j) ? "✓" : "✗"} ${e(k[1])}</li>`).join("")}</ul><p class="why">${ex.hits.length}/${l.ex.keys.length} key points detected by keyword matching. Matching is rough: compare against the model answer and judge your reasoning yourself.</p><h4>Model answer</h4><div>${l.ex.model}</div>`;
    return `${crumb([["C" + c.n + " " + c.t, "#course-" + c.id], ["Module " + m.id.slice(1) + " " + m.t, mh(m.id)], ["Lesson " + (i + 1) + " of " + ls.length]])}
<article class="lesson"><h1>${e(l.t)}</h1><div class="btns">${A.badge(st)}<span class="bd">${l.mins} min</span>${A.locked(c.id) ? '<span class="bd">gated</span>' : ""}</div>
<div class="obj"><h4>Objectives — by the end you can</h4><ul>${l.obj.map(o => `<li>${e(o)}</li>`).join("")}</ul></div>
${l.body}
<h2>Resources</h2><ul class="res list">${l.res.map(A.resLink).join("")}</ul>
<h2>Practical</h2><div class="card soft">${l.practice}</div>
<h2>Exercise</h2><div class="card">${exHtml}
<div class="btns">${sub ? `<button class="btn" data-act="exretry" data-id="${id}">Try again</button>` : `<button class="btn pri" data-act="exsub" data-id="${id}">Submit answer</button><span class="why">The model answer appears only after you submit.</span>`}</div>${fb}</div>
<h2>Completion criteria</h2><div class="card">${l.done.map((d, k) => `<label class="opt"><input type="checkbox" data-bind="crit|${id}|${k}" data-rr ${crit[k] ? "checked" : ""}><span>${e(d)}</span></label>`).join("")}
<p class="why">“Completed” unlocks when the exercise is submitted and every criterion is honestly ticked. It does not mean mastered: the module checkpoint and course assessment test that.</p>
<div class="btns"><button class="btn" data-act="lst" data-id="${id}" data-v="ip" ${A.locked(c.id) ? "disabled" : ""}>In progress</button><button class="btn pri" data-act="lst" data-id="${id}" data-v="done" ${sub && allCrit && !A.locked(c.id) ? "" : "disabled"}>Mark completed</button><button class="btn" data-act="lst" data-id="${id}" data-v="rev" ${A.locked(c.id) ? "disabled" : ""}>Needs revision</button></div></div>
<h2>Your notes on this lesson</h2>${notes.map(n => `<div class="card soft" style="margin-bottom:8px"><p style="white-space:pre-wrap">${e(n.body)}</p><small>${new Date(n.updated).toLocaleString()} · <a href="#notes">Edit in Notes</a></small></div>`).join("")}
<textarea id="qnote" placeholder="What did you learn, what confused you, what will you check tomorrow?"></textarea><div class="btns"><button class="btn" data-act="qnote" data-ref="lesson-${id}" data-t="${e(l.t)}">Save note</button></div>
<div class="btns" style="justify-content:space-between;margin-top:24px">${prev ? `<a class="btn" href="#lesson-${prev.id}">← ${e(prev.t)}</a>` : `<a class="btn" href="${mh(m.id)}">← Module</a>`}${next ? `<a class="btn pri" href="#lesson-${next.id}">Next: ${e(next.t)} →</a>` : `<a class="btn pri" href="#quiz-${A.hashOf(m.id)}">Module checkpoint →</a>`}</div></article>`;
  };
  X.exsub = el => {
    const id = el.dataset.id, l = A.lesson(id), r = A.d.ex[id] = A.d.ex[id] || {};
    if (l.ex.type === "mcq") { const ch = A.$('input[name="exq"]:checked'); if (!ch) return A.toast("Choose an answer first"); r.ans = +ch.value; }
    else { const v = A.$("#exans").value.trim(); if (v.length < 15) return A.toast("Write a fuller answer before submitting"); r.ans = v; r.hits = l.ex.keys.map((k, j) => new RegExp(k[0], "i").test(v) ? j : -1).filter(j => j >= 0); }
    r.sub = true; r.date = today(); r.n = (r.n || 0) + 1;
    if (A.lessonSt(id) === "ns" && !A.locked(A.mod(l.mod).course)) A.d.lessons[id] = { s: "ip", d: today() };
    A.save(); A.render();
  };
  X.exretry = el => { const r = A.d.ex[el.dataset.id]; r.sub = false; r.draft = typeof r.ans === "string" ? r.ans : ""; delete r.ans; A.save(); A.render(); };
  X.lst = el => { A.setLesson(el.dataset.id, el.dataset.v); A.toast(A.ST[el.dataset.v]); A.render(); };

  // ---------- quiz (module checkpoint) and revision quiz
  const quizForm = (qs, name, res) => qs.map((q, i) => { const r = res && res.ans[i]; return `<div class="qa"><p><b>${i + 1}.</b> ${q.q}</p>${q.o.map((o, k) => `<label class="opt ${res ? (k === q.a ? "ok" : k === r ? "bad" : "") : ""}"><input type="radio" name="${name}${i}" value="${k}" ${r === k ? "checked" : ""} ${res ? "disabled" : ""}><span>${o}</span></label>`).join("")}${res ? `<p class="why">${r === q.a ? "✓ " : "✗ "}${q.why}</p>` : ""}</div>`; }).join("");
  const collect = (qs, name) => { const ans = qs.map((_, i) => { const c = A.$(`input[name="${name}${i}"]:checked`); return c ? +c.value : null; }); return ans.includes(null) ? null : ans; };
  A.quizRes = {};
  V.quiz = hid => {
    const mid = hid.replace("-", "."), m = A.mod(mid), qs = S.quizzes[mid]; if (!m || !qs) return "<h1>No checkpoint for this module</h1>";
    const c = A.course(m.course), res = A.quizRes[mid], need = Math.ceil(qs.length * .75);
    return `${crumb([["C" + c.n + " " + c.t, "#course-" + c.id], ["Module " + mid.slice(1), mh(mid)], ["Checkpoint"]])}
<h1>Checkpoint · ${e(mid.slice(1))} ${e(m.t)}</h1><p class="lead">${qs.length} questions · pass ${need}/${qs.length}. Explanations appear after you submit.</p>
${res ? `<div class="card"><span class="stamp ${res.pass ? "pass" : "fail"}">${res.pass ? "PASSED" : "NOT YET"}</span> <b style="margin-left:12px">${res.score}/${qs.length} (${res.pct}%)</b>${res.pass ? "" : `<p>Re-read the lessons for the questions you missed, then retake. A failed checkpoint flags the module as <i>Needs revision</i> until you pass.</p>`}</div>` : ""}
${quizForm(qs, "q", res)}
<div class="btns">${res ? `<button class="btn pri" data-act="qretake" data-id="${mid}">Retake</button><a class="btn" href="${mh(mid)}">Back to module</a>` : `<button class="btn pri" data-act="qsub" data-id="${mid}" ${A.locked(c.id) ? "disabled" : ""}>Submit checkpoint</button>`}</div>`;
  };
  X.qsub = el => {
    const mid = el.dataset.id, qs = S.quizzes[mid], ans = collect(qs, "q"); if (!ans) return A.toast("Answer every question first");
    const score = ans.filter((a, i) => a === qs[i].a).length, pct = Math.round(score / qs.length * 100), pass = score >= Math.ceil(qs.length * .75);
    (A.d.quiz[mid] = A.d.quiz[mid] || []).push({ date: today(), pct, pass, ans });
    A.quizRes[mid] = { ans, score, pct, pass }; A.save(); A.draw(); window.scrollTo(0, 0);
  };
  X.qretake = el => { delete A.quizRes[el.dataset.id]; A.render(); };

  A.revSet = null;
  V.revise = () => {
    const pool = [];
    A.mods.forEach(m => { const st = A.modSt(m.id); if ((S.quizzes[m.id] || []).length && (st !== "ns" || A.quizAtt(m.id).length)) S.quizzes[m.id].forEach(q => pool.push(Object.assign({ m: m.id }, q))); });
    if (S.exams.c1 && A.examAtt("c1").length) S.exams.c1.lines.forEach(l => pool.push({ m: "c1 exam", q: `<code>${e(l.l)}</code><br>What happened?`, o: l.o, a: l.a, why: l.why }));
    const hist = (A.d.run.revise || []).slice(-8).reverse();
    if (!A.revSet) {
      return `<h1>Revision quiz</h1><p class="lead">Eight questions drawn at random from modules you have started. Use it for the Saturday revision hour and after any break.</p>
${pool.length < 4 ? `<div class="callout">Start a module first — there are only ${pool.length} questions in your pool yet.</div>` : `<p>${pool.length} questions in your pool.</p><div class="btns"><button class="btn pri" data-act="revstart">Start revision quiz</button></div>`}
${hist.length ? `<h2>Recent revision scores</h2><table class="t"><tr><th>Date</th><th class="num">Score</th></tr>${hist.map(h => `<tr><td>${A.nice(h.date)}</td><td class="num">${h.pct}%</td></tr>`).join("")}</table>` : ""}`;
    }
    const { qs, res } = A.revSet;
    return `<h1>Revision quiz</h1>${res ? `<div class="card"><span class="stamp ${res.pct >= 75 ? "pass" : "fail"}">${res.pct}%</span></div>` : ""}${quizForm(qs, "r", res)}
<div class="btns">${res ? `<button class="btn pri" data-act="revstart">New set</button><button class="btn" data-act="revend">Done</button>` : `<button class="btn pri" data-act="revsub">Submit</button>`}</div>
<p class="why">Sources: ${[...new Set(qs.map(q => q.m))].map(e).join(", ")}</p>`;
  };
  X.revstart = () => {
    const pool = []; A.mods.forEach(m => { const st = A.modSt(m.id); if ((S.quizzes[m.id] || []).length && (st !== "ns" || A.quizAtt(m.id).length)) S.quizzes[m.id].forEach(q => pool.push(Object.assign({ m: m.id }, q))); });
    if (A.examAtt("c1").length) S.exams.c1.lines.forEach(l => pool.push({ m: "c1 exam", q: `<code>${e(l.l)}</code><br>What happened?`, o: l.o, a: l.a, why: l.why }));
    for (let i = pool.length - 1; i > 0; i--) { const j = Math.floor(Math.random() * (i + 1)); [pool[i], pool[j]] = [pool[j], pool[i]]; }
    A.revSet = { qs: pool.slice(0, 8), res: null }; A.render();
  };
  X.revsub = () => { const qs = A.revSet.qs, ans = collect(qs, "r"); if (!ans) return A.toast("Answer every question first"); const sc = ans.filter((a, i) => a === qs[i].a).length; A.revSet.res = { ans, pct: Math.round(sc / qs.length * 100) }; (A.d.run.revise = A.d.run.revise || []).push({ date: today(), pct: A.revSet.res.pct }); A.save(); A.render(); };
  X.revend = () => { A.revSet = null; A.render(); };

  // ---------- assessments overview
  V.assess = () => `<h1>Assessments</h1><p class="lead">Course assessments are the only route to <i>Demonstrated competency</i>. Conditions for every one: unseen material, a visible clock, no hints, written up.</p>
<table class="t stack"><thead><tr><th>Course</th><th>Format</th><th>Time</th><th>Status</th><th>Last attempt</th><th></th></tr></thead><tbody>${S.courses.map(c => { const l = A.examLast(c.id), x = S.exams[c.id]; return `<tr><td data-l="Course"><b>C${c.n}</b> ${e(c.t)}</td><td data-l="Format">${x && x.kind !== "record" ? (x.kind === "lines" ? "In-app timed exam" : "In-app timed lab investigation") : c.capstone ? "Capstone rubric (self-recorded)" : "External task, self-recorded"}</td><td data-l="Time">${c.examMins ? c.examMins + " min" : "—"}</td><td data-l="Status">${l && l.pass ? A.badge("demo", "Passed") : A.examPassed(c.id) ? A.badge("rev", "Passed before · last attempt not passed") : l ? A.badge("rev", "Not passed") : A.badge("ns", "Not attempted")}</td><td data-l="Last">${l ? A.nice(l.date) + " · " + e(l.score) : "—"}</td><td><a href="#exam-${c.id}">Open</a></td></tr>`; }).join("")}</tbody></table>
<div class="grid g2"><div class="card"><h3>Module checkpoints</h3><ul class="list">${A.mods.filter(m => S.quizzes[m.id]).map(m => `<li><div class="grow"><a href="#quiz-${A.hashOf(m.id)}">${e(m.id.slice(1))} ${e(m.t)}</a></div>${A.quizPass(m.id) ? A.badge("done", "Passed") : A.quizAtt(m.id).length ? A.badge("rev", "Best " + A.quizBest(m.id) + "%") : A.badge("ns")}</li>`).join("")}</ul></div>
<div class="card"><h3>Revision and practical challenges</h3><p><a class="btn" href="#revise">Revision quiz</a></p><p>Practical challenges and scenario investigations live in the <a href="#labs">lab workspace</a>. Every lab is graded on evidence, reasoning, methodology, verdict, severity, escalation and documentation.</p></div></div>`;

  // ---------- course assessment
  V.exam = cid => {
    const c = A.course(cid); if (!c) return "<h1>Assessment not found</h1>";
    const att = A.examAtt(cid), x = S.exams[cid], lock = A.locked(cid);
    const twoFails = att.length >= 2 && !att[att.length - 1].pass && !att[att.length - 2].pass;
    const hist = att.length ? `<h2>Attempts</h2><table class="t stack"><thead><tr><th>Date</th><th>Result</th><th>Score</th><th>Minutes</th><th>What went wrong / evidence</th></tr></thead><tbody>${att.slice().reverse().map(a => `<tr><td data-l="Date">${A.nice(a.date)}</td><td data-l="Result">${a.pass ? A.badge("demo", "Passed") : A.badge("rev", "Not passed")}</td><td data-l="Score">${e(a.score)}</td><td data-l="Minutes">${e(a.mins ?? "—")}</td><td data-l="Notes">${e(a.wrong || "")}${a.link ? ` <a href="${e(a.link)}" target="_blank" rel="noopener">evidence</a>` : ""}</td></tr>`).join("")}</tbody></table>` : "";
    const head = `${crumb([["Assessments", "#assess"], ["C" + c.n + " " + c.t, "#course-" + cid]])}<h1>C${c.n} assessment</h1><div class="btns">${att.length && att[att.length - 1].pass ? A.badge("demo", "Passed — level 4") : A.examPassed(cid) ? A.badge("rev", "Passed before · last attempt not passed — re-sit") : att.length ? A.badge("rev", "Not passed yet") : A.badge("ns", "Not attempted")}${c.examMins ? `<span class="bd">${c.examMins} min</span>` : ""}</div>
<p class="lead">${e(c.assessment)}</p>${twoFails ? `<div class="callout bad"><b>Two consecutive fails.</b> Go back a module rather than re-sitting immediately. Find the gap in your notes, re-do one lab in that area, then re-sit with fresh material.</div>` : ""}${c.failNote ? `<div class="callout warn">${e(c.failNote)}</div>` : ""}
${lock ? `<div class="callout warn"><b>Gated.</b> Results for Phase 4 onward can be recorded once C1–C4 are passed.</div>` : ""}`;
    if (x && x.kind === "lines") return head + A.linesExam(cid, x, lock) + hist;
    if (x && x.kind === "lab") { const run = A.d.drafts[x.lab]; return head + `<div class="card"><p>${x.intro}</p><div class="callout warn">Simulation: the host data is fictional and displayed inside this page. It is not a live system.</div><div class="btns"><a class="btn pri" href="#lab-${x.lab}">${run && run.t0 ? "Return to the running investigation" : "Open the timed investigation"}</a></div></div>` + hist; }
    const prac = x && x.practice ? `<div class="card soft"><h3>In-app practice before you record</h3><p>${x.intro || ""}</p><div class="callout warn">Simulation: these practice labs use fictional data inside this page. They prepare you for the real assessment; they do not replace it, and passing them does not mark this assessment as passed.</div><ul>${x.practice.map(id => { const pl = A.lab(id); return pl ? `<li><a href="#lab-${id}">${e(pl.title)}</a> ${A.badge(A.labSt(id), A.labSt(id) === "done" ? "Passed" : undefined)}</li>` : ""; }).join("")}</ul></div>` : "";
    return head + prac + A.recordForm(c, lock) + hist;
  };

  A.recordForm = (c, lock) => {
    const cap = !!c.capstone, f = A.d.run["rec-" + c.id] || {};
    return `<div class="card"><h3>${cap ? "Record a capstone evaluation" : "Record an attempt"}</h3>
<p>This assessment is done outside the academy (${c.phase >= 4 ? "in your Splunk/Sentinel/LimaCharlie labs" : "in your own lab environment"}). Record it honestly here; only a pass that meets all four conditions earns <i>Demonstrated competency</i>.</p>
<div class="grid g3"><label>Date<br><input type="date" data-bind="run|rec-${c.id}|date" value="${e(f.date || today())}"></label><label>Score or result<br><input data-bind="run|rec-${c.id}|score" value="${e(f.score || "")}" placeholder="e.g. 8/10, all three correct"></label><label>Minutes taken<br><input type="number" min="0" data-bind="run|rec-${c.id}|mins" value="${e(f.mins || "")}"></label></div>
${cap ? `<h4>Rubric</h4>${c.capstone.map((r, i) => `<label class="opt"><input type="checkbox" data-bind="run|rec-${c.id}|r${i}" ${f["r" + i] ? "checked" : ""}><span><b>${e(r[0])}</b> — ${e(r[1])}</span></label>`).join("")}` : ""}
<h4>Conditions (all required for a pass)</h4>${["Unseen material", "Timed, with a visible clock", "No hints or walkthroughs", "Written up"].map((t, i) => `<label class="opt"><input type="checkbox" data-bind="run|rec-${c.id}|k${i}" ${f["k" + i] ? "checked" : ""}><span>${t}</span></label>`).join("")}
<label class="opt"><input type="checkbox" data-bind="run|rec-${c.id}|passed" ${f.passed ? "checked" : ""}><span>I met the pass standard stated above</span></label>
<label>What went wrong or nearly went wrong<br><textarea data-bind="run|rec-${c.id}|wrong">${e(f.wrong || "")}</textarea></label>
<label>Link to the write-up (repository or file)<br><input type="url" style="width:100%" data-bind="run|rec-${c.id}|link" value="${e(f.link || "")}" placeholder="https://github.com/…"></label>
<div class="btns"><button class="btn pri" data-act="recsave" data-id="${c.id}" ${lock ? "disabled" : ""}>Record attempt</button></div></div>`;
  };
  X.recsave = el => {
    const c = A.course(el.dataset.id), f = A.d.run["rec-" + c.id] || {};
    const conds = [0, 1, 2, 3].every(i => f["k" + i]), rub = !c.capstone || c.capstone.every((_, i) => f["r" + i]);
    if (!f.score) return A.toast("Enter the score or result");
    const pass = !!(f.passed && conds && rub);
    (A.d.exam[c.id] = A.d.exam[c.id] || []).push({ date: f.date || today(), score: f.score, mins: f.mins || null, pass, wrong: f.wrong || "", link: f.link || "", self: true });
    delete A.d.run["rec-" + c.id]; A.save();
    A.toast(pass ? "Recorded: passed" : f.passed ? "Recorded as not passed — a condition or rubric line was not met" : "Recorded: not passed"); A.render();
  };

  // ---------- C1 timed exam (ten log lines)
  A.linesExam = (cid, x, lock) => {
    const r = A.d.run[cid];
    if (!r) return `<div class="card"><p>${x.intro}</p><p>Protocols to choose from: ${x.protos.map(p => `<code>${e(p)}</code>`).join(" ")}</p><div class="callout warn">The ten lines are fictional, built for this exam. The clock keeps running if you leave the page.</div><div class="btns"><button class="btn pri" data-act="lxstart" data-id="${cid}" ${lock ? "disabled" : ""}>Start the ${x.mins}-minute clock</button></div></div>`;
    if (r.stage === "review") return A.linesReview(cid, x, r);
    const left = x.mins * 60 - (Date.now() - r.t0) / 1000;
    A.after = () => { A.tick = setInterval(() => { const t = A.$("#xtimer"); if (!t) return clearInterval(A.tick); const lf = x.mins * 60 - (Date.now() - r.t0) / 1000; t.textContent = A.mmss(lf); t.classList.toggle("low", lf < 300); if (lf <= 0) { clearInterval(A.tick); A.toast("Time is up — submitted"); A.lxSubmit(cid); } }, 1000); };
    return `<div class="labhead" style="position:sticky;top:0;background:var(--bg);padding:8px 0;z-index:5"><span class="timer ${left < 300 ? "low" : ""}" id="xtimer">${A.mmss(left)}</span><span class="why">Answers save as you go.</span><button class="btn pri" data-act="lxsub" data-id="${cid}">Submit</button></div>
${x.lines.map((ln, i) => { const a = r.ans[i] || {}; return `<div class="card" style="margin-bottom:12px"><b>Line ${i + 1}</b><pre class="log">${e(ln.l)}</pre>
<div class="grid g2"><label>Protocol<br><select data-bind="run|${cid}|ans|${i}|p"><option value="">— choose —</option>${x.protos.map(p => `<option ${a.p === p ? "selected" : ""}>${e(p)}</option>`).join("")}</select></label>
<fieldset class="fs"><legend>Warrants a look?</legend><div class="seg"><label><input type="radio" name="lk${i}" data-bind="run|${cid}|ans|${i}|k" value="y" ${a.k === "y" ? "checked" : ""}>Yes</label><label><input type="radio" name="lk${i}" data-bind="run|${cid}|ans|${i}|k" value="n" ${a.k === "n" ? "checked" : ""}>No</label></div></fieldset></div>
<fieldset class="fs"><legend>What happened</legend>${ln.o.map((o, k) => `<label class="opt"><input type="radio" name="lo${i}" data-bind="run|${cid}|ans|${i}|o" value="${k}" ${a.o === String(k) ? "checked" : ""}><span>${e(o)}</span></label>`).join("")}</fieldset>
<label>Reasoning (one sentence)<br><textarea style="min-height:60px" data-bind="run|${cid}|ans|${i}|w">${e(a.w || "")}</textarea></label></div>`; }).join("")}
<div class="btns"><button class="btn pri" data-act="lxsub" data-id="${cid}">Submit exam</button></div>`;
  };
  X.lxstart = el => { A.d.run[el.dataset.id] = { t0: Date.now(), ans: {}, stage: "run" }; A.save(); A.render(); };
  X.lxsub = async el => { if (await A.confirm("Submit the exam?", "You cannot change answers after submitting.", "Submit")) A.lxSubmit(el.dataset.id); };
  A.lxSubmit = cid => { const r = A.d.run[cid]; if (!r || r.stage !== "run") return; r.stage = "review"; r.mins = Math.round((Date.now() - r.t0) / 60000); r.conf = {}; A.save(); A.render(); };
  A.linesReview = (cid, x, r) => {
    const auto = x.lines.map((ln, i) => { const a = r.ans[i] || {}; return { p: a.p === ln.p, o: a.o === String(ln.a), k: (a.k === "y") === ln.look && !!a.k, w: (a.w || "").trim().length >= 10 }; });
    return `<div class="card"><h3>Review your reasoning</h3><p>Choices are marked automatically. A line counts only if all three choices are right <b>and</b> your reasoning holds up: for each line that is auto-correct, compare your sentence with the explanation and tick it only if it makes the same point. Be strict — this is the level-4 gate.</p><div class="btns"><button class="btn" data-act="aiexam" data-id="${cid}">Ask Claude to review my reasoning (optional)</button></div><div id="aiout"></div></div>
${x.lines.map((ln, i) => { const a = r.ans[i] || {}, u = auto[i], ok3 = u.p && u.o && u.k; return `<div class="card" style="margin-top:12px"><b>Line ${i + 1}</b> ${ok3 ? A.badge("done", "Choices correct") : A.badge("rev", "Choice error")}<pre class="log">${e(ln.l)}</pre>
<table class="t"><tr><th></th><th>You</th><th>Expected</th></tr><tr><td>Protocol</td><td>${e(a.p || "—")} ${u.p ? "✓" : "✗"}</td><td>${e(ln.p)}</td></tr><tr><td>What happened</td><td>${a.o !== undefined ? e(ln.o[+a.o]) : "—"} ${u.o ? "✓" : "✗"}</td><td>${e(ln.o[ln.a])}</td></tr><tr><td>Look?</td><td>${a.k === "y" ? "Yes" : a.k === "n" ? "No" : "—"} ${u.k ? "✓" : "✗"}</td><td>${ln.look ? "Yes" : "No"}</td></tr></table>
<p><b>Your reasoning:</b> ${e(a.w || "(none)")}</p><p class="why"><b>Explanation:</b> ${e(ln.why)}</p>
${ok3 ? `<label class="opt"><input type="checkbox" data-bind="run|${cid}|conf|${i}" data-rr ${r.conf[i] ? "checked" : ""} ${u.w ? "" : "disabled"}><span>My reasoning makes the same point${u.w ? "" : " (no reasoning written — cannot count)"}</span></label>` : ""}</div>`; }).join("")}
<div class="card" style="margin-top:12px"><p>Lines counted so far: <b>${x.lines.filter((_, i) => auto[i].p && auto[i].o && auto[i].k && auto[i].w && r.conf[i]).length}/10</b> (pass ${x.pass}). Time used: ${r.mins} min.</p><div class="btns"><button class="btn pri" data-act="lxfinal" data-id="${cid}">Finalise result</button></div></div>`;
  };
  X.lxfinal = el => {
    const cid = el.dataset.id, x = S.exams[cid], r = A.d.run[cid];
    const ok = x.lines.map((ln, i) => { const a = r.ans[i] || {}; return !!(a.p === ln.p && a.o === String(ln.a) && (a.k === "y") === ln.look && a.k && (a.w || "").trim().length >= 10 && r.conf[i]); });
    const n = ok.filter(Boolean).length, wrong = ok.map((v, i) => v ? "" : "L" + (i + 1)).filter(Boolean);
    (A.d.exam[cid] = A.d.exam[cid] || []).push({ date: today(), score: n + "/10", pass: n >= x.pass, mins: r.mins, wrong: "Lines not counted: " + (wrong.join(", ") || "none") });
    delete A.d.run[cid]; A.save(); A.toast(n >= x.pass ? "Passed — C" + A.course(cid).n + " demonstrated" : "Not passed: " + n + "/10"); A.render();
  };
  X.aiexam = async el => {
    const cid = el.dataset.id, x = S.exams[cid], r = A.d.run[cid], out = A.$("#aiout");
    const sample = await A.cap("sample"); if (!sample) { out.innerHTML = `<p class="why">AI review is not available here. Judge each line against the explanation yourself.</p>`; return; }
    out.innerHTML = `<p class="why">Asking Claude…</p>`;
    try {
      const items = x.lines.map((ln, i) => ({ line: i + 1, log: ln.l, expected: ln.why, student: (r.ans[i] || {}).w || "" }));
      const v = await sample.json(`You are marking a SOC analyst trainee's one-sentence reasoning for log lines. For each item, decide whether the student's reasoning makes the same essential point as the expected explanation (lenient on wording, strict on substance). Return JSON: {"items":[{"line":n,"ok":true|false,"note":"max 20 words"}]}. Items: ${JSON.stringify(items)}`);
      out.innerHTML = `<div class="ai"><b>Claude's view (advisory — you decide)</b><ul>${(v.items || []).map(it => `<li>Line ${e(it.line)}: ${it.ok ? "✓ holds up" : "✗ misses the point"} — ${e(it.note)}</li>`).join("")}</ul><p class="why">AI marking can be wrong. Tick only the lines you agree with.</p></div>`;
    } catch (err) { out.innerHTML = `<p class="why">${err && err.code === "not_granted" ? "Permission to ask Claude was not given." : err && err.code === "rate_limited" ? "Too many requests — try again in a minute." : "AI review failed: " + e(err && err.message)}</p>`; }
  };
}
