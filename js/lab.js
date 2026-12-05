/* Lab workspace: simulated investigations, SPL-like query sandbox, evidence pinning, grading, alert queue, timed exam mode, optional AI review. */
{
  const A = window.A, S = A.S, V = A.views, X = A.acts, e = A.esc;
  const areaName = k => (S.areas.find(a => a[0] === k) || [k, k])[1];
  const SEV = ["low", "medium", "high", "critical"];
  const VER = { tp: "True positive", btp: "Benign true positive", fp: "False positive" };
  A.labUI = { tab: null, f: "", rows: null, err: "", show: null };
  S.labs.forEach(l => { l.artifacts = l.artifacts || []; l.qs = l.qs || []; l.key = l.key || [];
    if (l.exam) { l.examFor = l.examFor || l.id.replace("exam-", ""); l.groups = l.groups || [{ n: "Entry point", q: "entry", k: "entry" }, { n: "Persistence", q: "persist", k: "persist" }, { n: "Execution", q: "exec", k: "exec" }]; } });
  const D = id => (A.d.drafts[id] = A.d.drafts[id] || { pins: [], opened: [], searches: 0, ans: {}, acts: {} });

  // ---------- list
  V.labs = () => `<h1>Lab workspace</h1>
<div class="callout warn"><b>These are simulations.</b> Every log, alert, email and enrichment result here is fictional and generated inside this page. The search box is a small SPL-like filter, not Splunk; the endpoint views are static timelines, not an EDR console. They train the reasoning — evidence, verdict, severity, escalation, write-up. The tools themselves are practised in the free platforms on each course page.</div>
<p class="lead">Each lab: read the brief, open the evidence, pin the lines that prove your case, answer, decide, write it up. Nothing is revealed until you submit. Passing makes a lab <i>Completed</i>; competency is shown only in timed course assessments.</p>
${S.areas.map(([k, n]) => { const ls = A.labs.filter(l => l.area === k); return ls.length ? `<h2>${e(n)}</h2><div class="grid g2">${ls.map(l => { const at = A.d.labs[l.id] || [], best = at.reduce((m, a) => Math.max(m, a.score), -1); return `<a class="card" href="#lab-${l.id}" style="text-decoration:none;color:inherit"><div style="display:flex;justify-content:space-between;gap:8px"><h3>${e(l.title)}</h3>${A.badge(A.labSt(l.id), A.labSt(l.id) === "done" ? "Passed" : A.labSt(l.id) === "rev" ? "Needs revision" : undefined)}</div><p class="why">${l.kind === "queue" ? "Alert queue · " : ""}after C${String(l.after).slice(1)} · about ${l.mins} min${at.length ? ` · ${at.length} attempt${at.length > 1 ? "s" : ""}, best ${best}%` : ""}</p><span class="bd sim">Simulation</span></a>`; }).join("")}</div>` : ""; }).join("")}
<h2>Real practice platforms</h2><ul class="res list">${Object.keys(S.res).filter(k => /lab|range|platform|room|challenge/i.test(S.res[k].kind)).map(A.resLink).join("")}</ul>`;

  // ---------- lab view
  V.lab = id => {
    const l = A.lab(id); if (!l) return "<h1>Lab not found</h1>";
    const d = A.d.drafts[id], at = A.d.labs[id] || [], ui = A.labUI;
    if (ui.id !== id) Object.assign(ui, { id, tab: null, f: "", rows: null, err: "", show: null });
    const head = `<div class="crumb"><a href="${l.exam ? "#exam-" + l.examFor : "#labs"}">${l.exam ? "C" + l.examFor.slice(1) + " assessment" : "Lab workspace"}</a> / ${e(areaName(l.area))}</div>
<h1>${e(l.title)}</h1><div class="labhead"><span class="bd sim">Simulation · fictional data</span><span class="bd">${e(areaName(l.area))}</span>${l.exam ? `<span class="bd s-demo">Timed assessment · ${l.mins} min</span>` : `<span class="bd">after C${String(l.after).slice(1)} · ~${l.mins} min</span>`}${A.badge(A.labSt(id))}${d && d.t0 ? `<span class="timer" id="ltimer"></span>` : ""}</div>`;
    if (ui.show !== null && at[ui.show]) return head + A.labResult(l, at[ui.show], ui.show);
    if ((!d || !d.t0) && l.exam && A.locked(l.examFor)) return head + `<div class="card"><div>${l.brief}</div><div class="callout warn"><b>Gated.</b> Phase 4 onward opens when the C1, C2, C3 and C4 assessments are all passed, so this timed assessment cannot be started or recorded yet. You can read the brief now; the course's practice labs are open. (An override exists in <a href="#setup">settings</a> if your situation differs from the plan.)</div></div>`;
    if (!d || !d.t0) {
      return head + `<div class="card"><div>${l.brief}</div>${l.exam ? `<div class="callout warn">Starting begins a ${l.mins}-minute countdown that keeps running if you leave. At zero your answers are submitted automatically. No hints are available.</div>` : `<p class="why">Suggested time ${l.mins} min. The clock is for your own pacing; it measures time-to-verdict, as a real queue would.</p>`}
<div class="btns"><button class="btn pri" data-act="labstart" data-id="${id}">${at.length ? "Start a new attempt" : "Start investigation"}</button></div></div>
${at.length ? `<h2>Previous attempts</h2><table class="t"><thead><tr><th>Date</th><th class="num">Score</th><th>Result</th><th></th></tr></thead><tbody>${at.map((a, i) => `<tr><td>${A.nice(a.date)}</td><td class="num">${a.score}%</td><td>${a.pass ? A.badge("done", "Passed") : A.badge("rev", "Not passed")}</td><td><button class="btn sm" data-act="labshow" data-i="${i}">Review</button></td></tr>`).join("")}</tbody></table>` : ""}`;
    }
    A.after = () => A.labTimer(l);
    if (l.kind === "queue") return head + A.queueWork(l, d);
    if (!ui.tab) ui.tab = l.events ? "__q" : l.artifacts[0].n;
    return head + `<div class="lab">
<div class="card"><details ${d.briefClosed ? "" : "open"}><summary>Brief</summary><div style="font-size:14.5px">${l.brief}</div></details>
<h4>Evidence</h4><div class="atabs" role="tablist">${l.events ? `<button role="tab" data-act="tab" data-t="__q" class="${ui.tab === "__q" ? "on" : ""}">Search events (${l.events.length})${d.searches ? `<span class="seen">${d.searches} run</span>` : ""}</button>` : ""}${l.artifacts.map(a => `<button role="tab" data-act="tab" data-t="${e(a.n)}" class="${ui.tab === a.n ? "on" : ""}">${e(a.n)}${d.opened.includes(a.n) ? '<span class="seen">seen</span>' : ""}</button>`).join("")}</div>
<h4>Pinned evidence <span class="why">(click a line to pin)</span></h4><ul class="pins list" id="pins">${A.pinList(l, d)}</ul>
<h4>Scratch notes</h4><textarea data-bind="drafts|${id}|notes" style="min-height:90px">${e(d.notes || "")}</textarea></div>
<div class="card" id="vw">${A.viewer(l, d)}</div>
<div class="card apane">${A.answerForm(l, d)}</div></div>`;
  };
  A.labTimer = l => {
    const d = A.d.drafts[l.id]; if (!d || !d.t0) return;
    const f = () => { const t = A.$("#ltimer"); if (!t) return clearInterval(A.tick); const el = (Date.now() - d.t0) / 1000;
      if (l.exam) { const left = l.mins * 60 - el; t.textContent = A.mmss(left) + " left"; t.classList.toggle("low", left < 300); if (left <= 0) { clearInterval(A.tick); A.toast("Time is up — submitted"); A.labSubmit(l.id, true); } }
      else { t.textContent = A.mmss(el) + " elapsed"; t.classList.toggle("low", el > l.mins * 90); } };
    f(); A.tick = setInterval(f, 1000);
  };
  X.labstart = el => { const id = el.dataset.id, lb = A.lab(id); if (lb && lb.exam && A.locked(lb.examFor)) { A.toast("Gated: pass C1–C4 first (or use the override in settings)."); return; } A.d.drafts[id] = { t0: Date.now(), pins: [], opened: [], searches: 0, ans: {}, acts: {} }; A.labUI.show = null; A.labUI.tab = null; A.labUI.rows = null; A.save(); A.render(); };
  X.labshow = el => { A.labUI.show = +el.dataset.i; A.render(); };
  X.labback = () => { A.labUI.show = null; A.render(); };
  X.tab = el => { const l = A.lab(A.labUI.id), d = D(l.id); A.labUI.tab = el.dataset.t; A.labUI.f = ""; if (el.dataset.t !== "__q" && !d.opened.includes(el.dataset.t)) { d.opened.push(el.dataset.t); A.save(); } A.render(); };

  // ---------- viewer (artifact lines or query sandbox)
  const pinText = (l, k) => { const [a, i] = k.split("::"); if (a === "events") { const ev = l.events.find(x => String(x._id) === i); return ev ? `${ev._time} ${l.fields.filter(f => f !== "_time" && ev[f] !== undefined && ev[f] !== "").map(f => f + "=" + ev[f]).join(" ")}` : k; } const art = l.artifacts.find(x => x.n === a); return art ? art.lines[+i] : k; };
  A.pinList = (l, d) => d.pins.length ? d.pins.map(k => `<li><span><b>${e(k.split("::")[0])}</b> ${e(pinText(l, k))}</span><button aria-label="Unpin" data-act="unpin" data-k="${e(k)}">×</button></li>`).join("") : `<li><span class="why" style="font-family:inherit">Nothing pinned yet. A verdict without cited evidence is an opinion.</span></li>`;
  const hl = (s, f) => {
    if (!f) return e(s);
    let re; try { re = /^\/.+\/$/.test(f) ? new RegExp(f.slice(1, -1), "ig") : new RegExp(f.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"), "ig"); } catch (err) { return e(s); }
    let out = "", last = 0; s.replace(re, (m, ...r) => { const i = r[r.length - 2]; out += e(s.slice(last, i)) + "<mark>" + e(m) + "</mark>"; last = i + m.length; return m; }); return out + e(s.slice(last));
  };
  const lineMatch = (s, f) => { if (!f) return true; try { return /^\/.+\/$/.test(f) ? new RegExp(f.slice(1, -1), "i").test(s) : s.toLowerCase().includes(f.toLowerCase()); } catch (err) { return true; } };
  A.viewer = (l, d) => {
    const ui = A.labUI;
    if (ui.tab === "__q") return A.queryPane(l, d);
    const art = l.artifacts.find(a => a.n === ui.tab); if (!art) return "";
    if (!d.opened.includes(art.n)) { d.opened.push(art.n); A.save(); }
    const rows = art.lines.map((s, i) => [s, i]).filter(([s]) => lineMatch(s, ui.f));
    return `<div class="qbar"><input id="vf" type="search" placeholder="Filter lines — text or /regex/" value="${e(ui.f)}" aria-label="Filter lines"></div><p class="why" style="margin-top:0">${e(art.n)} · ${rows.length} of ${art.lines.length} lines</p>
<div class="viewer" id="vlines">${rows.map(([s, i]) => { const k = art.n + "::" + i; return `<div class="ln ${d.pins.includes(k) ? "pin" : ""}" data-act="pin" data-k="${e(k)}" role="button" tabindex="0"><span class="no">${i + 1}</span><span>${hl(s, ui.f)}</span></div>`; }).join("") || '<p class="why" style="padding:8px">No lines match.</p>'}</div>`;
  };
  A.queryPane = (l, d) => {
    const ui = A.labUI, rows = ui.rows;
    let tbl = "";
    if (ui.err) tbl = `<div class="callout bad">${e(ui.err)}</div>`;
    else if (rows) {
      const cols = rows.cols, list = rows.list.slice(0, 200);
      tbl = `<p class="why">${rows.list.length} result${rows.list.length === 1 ? "" : "s"}${rows.list.length > 200 ? " (first 200 shown)" : ""}${rows.raw ? " · click a row to pin it as evidence" : ""}</p><div class="qres"><table><thead><tr>${cols.map(c => `<th>${e(c)}</th>`).join("")}</tr></thead><tbody>${list.map(r => { const k = r._id !== undefined && rows.raw ? "events::" + r._id : ""; return `<tr ${k ? `data-act="pin" data-k="${k}" style="cursor:pointer" class="${d.pins.includes(k) ? "pin" : ""}"` : ""}>${cols.map(c => `<td>${e(r[c] ?? "")}</td>`).join("")}</tr>`; }).join("")}</tbody></table></div>`;
    }
    return `<div class="callout warn" style="margin-top:0">Practice search over ${l.events.length} simulated events. Supports <code>field=value</code> (with <code>*</code>), <code>field!=value</code>, <code>NOT</code>, bare words, and <code>| stats count, dc(f) by f</code> · <code>| table</code> · <code>| sort -f</code> · <code>| head N</code> · <code>| where f&gt;N</code> · <code>| dedup f</code>. It imitates SPL; it is not Splunk.</div>
<div class="qbar"><input id="qin" value="${e(d.q || "")}" placeholder="EventCode=4625 | stats count by src_ip" aria-label="Search query"><button class="btn sm pri" data-act="qrun">Search</button></div>
<p class="why">Fields: ${l.fields.map(f => `<code>${e(f)}</code>`).join(" ")}</p>
${l.exam ? "" : `<details ${d.hint ? "open" : ""}><summary>Stuck? Example searches (using them is recorded)</summary><div class="chips">${(l.hints || []).map(h => `<button data-act="qhint" data-q="${e(h)}">${e(h)}</button>`).join("")}</div></details>`}
${tbl}`;
  };
  A.redrawLab = () => { const l = A.lab(A.labUI.id), d = A.d.drafts[l.id]; const vw = A.$("#vw"); if (vw) { const y = (A.$("#vlines") || A.$(".qres") || {}).scrollTop; vw.innerHTML = A.viewer(l, d); const sc = A.$("#vlines") || A.$(".qres"); if (sc && y) sc.scrollTop = y; } const p = A.$("#pins"); if (p) p.innerHTML = A.pinList(l, d); };
  X.pin = el => { const l = A.lab(A.labUI.id), d = D(l.id), k = el.dataset.k, i = d.pins.indexOf(k); if (i >= 0) d.pins.splice(i, 1); else d.pins.push(k); A.save(); A.redrawLab(); };
  X.unpin = el => { const d = D(A.labUI.id), i = d.pins.indexOf(el.dataset.k); if (i >= 0) d.pins.splice(i, 1); A.save(); A.redrawLab(); };
  X.qrun = () => { const l = A.lab(A.labUI.id), d = D(l.id), q = A.$("#qin").value; d.q = q; d.searches = (d.searches || 0) + 1; try { A.labUI.rows = A.runQuery(l, q); A.labUI.err = ""; } catch (err) { A.labUI.err = String(err.message || err); A.labUI.rows = null; } A.save(); A.redrawLab(); const qi = A.$("#qin"); if (qi) { qi.focus(); qi.setSelectionRange(qi.value.length, qi.value.length); } };
  X.qhint = el => { const d = D(A.labUI.id); d.hint = true; A.$("#qin").value = el.dataset.q; X.qrun(); };

  // ---------- query engine (SPL-like subset)
  A.runQuery = (l, q) => {
    const parts = []; let cur = "", qt = false; for (const ch of q) { if (ch === '"') qt = !qt; if (ch === "|" && !qt) { parts.push(cur); cur = ""; } else cur += ch; } parts.push(cur);
    const tok = s => (s.match(/"[^"]*"|\S+/g) || []);
    const unq = s => s.replace(/^"|"$/g, "");
    const wild = v => new RegExp("^" + unq(v).replace(/[.+?^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*") + "$", "i");
    let search = parts[0].trim().replace(/^search\s+/i, "");
    const terms = tok(search); if (terms.some(t => t === "OR")) throw new Error("OR is not supported by this practice engine. Run two searches, or use field=value* wildcards.");
    const conds = []; let neg = false;
    terms.forEach(t => {
      if (t === "AND") return; if (t === "NOT") { neg = true; return; }
      let m;
      if ((m = t.match(/^([\w.]+)!=(.+)$/))) { const re = wild(m[2]), f = m[1]; conds.push(ev => !re.test(String(ev[f] ?? ""))); }
      else if ((m = t.match(/^([\w.]+)=(.+)$/))) { const re = wild(m[2]), f = m[1], n = neg; conds.push(ev => re.test(String(ev[f] ?? "")) !== n); }
      else if (t !== "*") { const w = unq(t).toLowerCase().replace(/\*/g, ""), n = neg; conds.push(ev => Object.values(ev).some(v => String(v).toLowerCase().includes(w)) !== n); }
      neg = false;
    });
    let list = l.events.filter(ev => conds.every(c => c(ev))), cols = null, raw = true;
    for (const p of parts.slice(1)) {
      const t = p.trim(), cmd = t.split(/\s+/)[0].toLowerCase(), rest = t.slice(cmd.length).trim();
      if (cmd === "head") list = list.slice(0, parseInt(rest) || 10);
      else if (cmd === "table") { cols = rest.split(/[\s,]+/).filter(Boolean); }
      else if (cmd === "sort") { const fs = rest.split(/[\s,]+/).filter(Boolean).filter(f => !/^\d+$/.test(f)); list = list.slice().sort((a, b) => { for (const f0 of fs) { const dsc = f0[0] === "-", f = f0.replace(/^[-+]/, ""); const x = a[f], y = b[f]; const c = (typeof x === "number" && typeof y === "number") ? x - y : String(x ?? "").localeCompare(String(y ?? ""), undefined, { numeric: true }); if (c) return dsc ? -c : c; } return 0; }); }
      else if (cmd === "dedup") { const fs = rest.split(/[\s,]+/).filter(Boolean), seen = new Set(); list = list.filter(r => { const k = fs.map(f => r[f]).join("\u0001"); if (seen.has(k)) return false; seen.add(k); return true; }); }
      else if (cmd === "where") { const m = rest.match(/^(\w+)\s*(>=|<=|!=|=|>|<)\s*"?([^"]*)"?$/); if (!m) throw new Error("where: use the form  where field > 5"); const [, f, op, v] = m; const num = !isNaN(+v); list = list.filter(r => { const x = num ? +r[f] : String(r[f] ?? ""); const y = num ? +v : v; return op === "=" ? x == y : op === "!=" ? x != y : op === ">" ? x > y : op === "<" ? x < y : op === ">=" ? x >= y : x <= y; }); }
      else if (cmd === "stats") {
        const m = rest.match(/^(.*?)(?:\s+by\s+(.+))?$/i), aggs = m[1].split(",").map(s => s.trim()).filter(Boolean), by = m[2] ? m[2].split(/[\s,]+/).filter(Boolean) : [];
        const aggTxt = aggs.join(" "), re = /(count|dc|values)(?:\((\w+)\))?(?:\s+as\s+(\w+))?/gi, spec = []; let mm;
        if (aggTxt.replace(re, "").replace(/[\s,]/g, "")) throw new Error("stats supports count, dc(field) and values(field), optionally 'as name'");
        while ((mm = re.exec(aggTxt))) spec.push({ fn: mm[1].toLowerCase(), f: mm[2], as: mm[3] || (mm[2] ? `${mm[1].toLowerCase()}(${mm[2]})` : "count") });
        if (!spec.length) throw new Error("stats needs count, dc(field) or values(field)");
        const g = new Map(); list.forEach(r => { if (by.some(b => r[b] === undefined || r[b] === "")) return; const k = by.map(b => r[b]).join("\u0001"); if (!g.has(k)) g.set(k, []); g.get(k).push(r); });
        list = [...g.values()].map(rs => { const o = {}; by.forEach(b => (o[b] = rs[0][b])); spec.forEach(s => { o[s.as] = s.fn === "count" ? rs.length : s.fn === "dc" ? new Set(rs.map(r => r[s.f]).filter(v => v !== undefined)).size : [...new Set(rs.map(r => r[s.f]).filter(v => v !== undefined))].join(", "); }); return o; });
        cols = [...by, ...spec.map(s => s.as)]; raw = false;
      }
      else if (cmd === "") continue;
      else throw new Error(`'${cmd}' is not supported here. Supported: stats, table, sort, head, where, dedup.`);
    }
    if (!cols) cols = ["_time", ...l.fields.filter(f => f !== "_time" && list.some(r => r[f] !== undefined && r[f] !== ""))];
    if (raw && cols && !list.every(r => r._id !== undefined)) raw = false;
    return { list, cols, raw };
  };

  // ---------- answer form
  const opt = (type, name, bind, val, label, checked) => `<label class="opt"><input type="${type}" name="${name}" value="${e(val)}" data-bind="${bind}" ${checked ? "checked" : ""}><span>${label}</span></label>`;
  A.answerForm = (l, d) => {
    const id = l.id, b = k => `drafts|${id}|${k}`, ans = d.ans || {};
    const qs = l.qs.map(q => {
      let inp = "";
      if (q.type === "mcq") inp = q.o.map((o, k) => opt("radio", id + q.id, b("ans|" + q.id), k, e(o), String(ans[q.id]) === String(k))).join("");
      else if (q.type === "multi") inp = q.o.map((o, k) => opt("checkbox", id + q.id + k, b("ans|" + q.id + "|" + k), "1", e(o), (ans[q.id] || {})[k])).join("");
      else if (q.type === "code") inp = `<textarea class="code" style="min-height:110px" spellcheck="false" data-bind="${b("ans|" + q.id)}" placeholder="Get-WinEvent …">${e(ans[q.id] || "")}</textarea>`;
      else if (q.type === "spl") inp = `<textarea class="code" id="spl-${q.id}" style="min-height:70px" spellcheck="false" data-bind="${b("ans|" + q.id)}" placeholder="EventCode=4625 | stats count by src_ip">${e(ans[q.id] || "")}</textarea><div class="btns"><button class="btn sm" data-act="splrun" data-id="${id}" data-q="${q.id}">Run against the practice data</button></div><div id="splout-${q.id}"></div>`;
      else if (q.type === "text") inp = `<input style="width:100%" data-bind="${b("ans|" + q.id)}" value="${e(ans[q.id] || "")}">`;
      else if (q.type === "order") inp = q.o.map((o, k) => `<label style="display:flex;gap:8px;align-items:center;margin:5px 0"><select data-bind="${b("ans|" + q.id + "|" + k)}" aria-label="Position of: ${e(o)}"><option value="">#</option>${q.o.map((_, n) => `<option ${String((ans[q.id] || {})[k]) === String(n + 1) ? "selected" : ""}>${n + 1}</option>`).join("")}</select><span>${e(o)}</span></label>`).join("");
      return `<fieldset class="fs"><legend>${e(q.q)}</legend>${inp}</fieldset>`;
    }).join("");
    const dec = l.noVerdict ? "" : `<h4>Decision</h4>
<fieldset class="fs"><legend>Verdict</legend><div class="seg">${Object.keys(VER).map(v => `<label><input type="radio" name="${id}v" value="${v}" data-bind="${b("verdict")}" ${d.verdict === v ? "checked" : ""}>${VER[v]}</label>`).join("")}</div></fieldset>
<fieldset class="fs"><legend>Severity</legend><div class="seg">${SEV.map(v => `<label><input type="radio" name="${id}s" value="${v}" data-bind="${b("sev")}" ${d.sev === v ? "checked" : ""}>${v}</label>`).join("")}</div></fieldset>
<fieldset class="fs"><legend>Escalation</legend><div class="seg"><label><input type="radio" name="${id}e" value="y" data-bind="${b("esc")}" ${d.esc === "y" ? "checked" : ""}>Escalate to Tier 2</label><label><input type="radio" name="${id}e" value="n" data-bind="${b("esc")}" ${d.esc === "n" ? "checked" : ""}>Handle and close at L1</label></div></fieldset>
${l.actions ? `<fieldset class="fs"><legend>Actions (select all you would take)</legend>${l.actions.o.map((o, k) => opt("checkbox", id + "a" + k, b("acts|" + k), "1", e(o), (d.acts || {})[k])).join("")}</fieldset>` : ""}
<label>Indicators of compromise — one per line (defanged is fine)<br><textarea class="code" style="min-height:90px" data-bind="${b("iocs")}">${e(d.iocs || "")}</textarea></label>
<label>ATT&amp;CK techniques (optional)<br><input style="width:100%" data-bind="${b("attack")}" value="${e(d.attack || "")}" placeholder="T1110.003, T1078"></label>`;
    return `<h3>Findings</h3>${qs}${dec}
<h4>Write-up</h4><p class="why">Write it for the Tier 2 analyst who picks this up: what happened, when, the evidence, your verdict and why, what you did and recommend.</p>
<div class="btns"><button class="btn sm" data-act="tpl" data-id="${id}">Insert template</button></div><textarea class="code" id="wr" style="min-height:220px" data-bind="${b("wr")}">${e(d.wr || "")}</textarea>
<div class="btns"><button class="btn pri" data-act="labsub" data-id="${id}">Submit for grading</button></div><p class="why">${d.pins.length} lines pinned · ${d.opened.length}/${l.artifacts.length} artifacts opened${l.events ? ` · ${d.searches || 0} searches` : ""}</p>`;
  };
  X.tpl = el => { const ta = A.$("#wr"); if (ta.value.trim() && !ta.value.includes("Summary:")) ta.value += "\n\n"; if (!ta.value.includes("Summary:")) ta.value += "Summary:\n\nTimeline (UTC):\n- \n\nEvidence (cite the lines):\n- \n\nVerdict, severity and why:\n\nAffected entities / scope:\n\nActions taken / recommended:\n\nEscalation:\n\nIOCs:\n"; D(el.dataset.id).wr = ta.value; A.save(); ta.focus(); };
  X.labsub = async el => {
    const l = A.lab(el.dataset.id), d = D(l.id);
    const miss = [];
    if (l.kind === "queue") { if (l.alerts.some(a => !(d.ans[a.id] || {}).v || !(d.ans[a.id] || {}).s || !(d.ans[a.id] || {}).e)) miss.push("a verdict, severity and escalation for every alert"); if (l.first && d.first === undefined) miss.push("which alert you take first"); if ((l.escWrite || []).some(w => !((d.esw || {})[w.id] || "").trim())) miss.push("the escalation write-ups"); }
    else { if (l.qs.some(q => d.ans[q.id] === undefined || d.ans[q.id] === "")) miss.push("every question"); if (!l.noVerdict && (!d.verdict || !d.sev || !d.esc)) miss.push("verdict, severity and escalation"); }
    const body = (miss.length ? `<b>Still missing:</b> ${miss.join("; ")}. Unanswered parts score zero.<br><br>` : "") + "Answers lock and the model answer is revealed.";
    if (await A.confirm(l.exam ? "Submit the assessment?" : "Submit for grading?", body, "Submit")) A.labSubmit(l.id, false);
  };

  X.splrun = el => {
    const l = A.lab(el.dataset.id), qid = el.dataset.q, ta = A.$("#spl-" + qid), out = A.$("#splout-" + qid); if (!ta || !out) return;
    D(l.id).ans[qid] = ta.value; A.save();
    try { const r = A.runQuery(l, ta.value), rows = r.list.slice(0, 15);
      out.innerHTML = `<p class="why">${r.list.length} result${r.list.length === 1 ? "" : "s"}${r.list.length > 15 ? " (first 15 shown)" : ""}</p><div class="qres" style="max-height:260px"><table><thead><tr>${r.cols.map(c => `<th>${e(c)}</th>`).join("")}</tr></thead><tbody>${rows.map(x => `<tr>${r.cols.map(c => `<td>${e(x[c] ?? "")}</td>`).join("")}</tr>`).join("")}</tbody></table></div>`;
    } catch (err) { out.innerHTML = `<div class="callout bad">${e(String(err.message || err))}</div>`; }
  };
  // SPL answers are executed, not pattern-matched: same events (raw) or the same aggregate rows (values compared, order and column names ignored; extra columns allowed).
  A.splScore = (l, q, v) => {
    if (!v || !String(v).trim()) return 0;
    let u, m; try { u = A.runQuery(l, v); m = A.runQuery(l, q.model); } catch (err) { return 0; }
    if (m.raw) { if (!u.raw) return 0; const a = u.list.map(x => x._id).sort().join(), b = m.list.map(x => x._id).sort().join(); return a === b ? 1 : 0; }
    if (u.list.length !== m.list.length) return 0;
    const vals = (r, row) => r.cols.map(c => String(row[c] ?? ""));
    const pool = u.list.map(row => vals(u, row));
    return m.list.every(row => { const need = vals(m, row); const i = pool.findIndex(have => { const h = have.slice(); return need.every(x => { const k = h.indexOf(x); if (k < 0) return false; h.splice(k, 1); return true; }); }); if (i < 0) return false; pool.splice(i, 1); return true; }) ? 1 : 0;
  };
  // ---------- grading
  const refang = s => s.toLowerCase().replace(/hxxp/g, "http").replace(/\[\.\]|\(\.\)|\{\.\}/g, ".").replace(/\[:\]/g, ":").replace(/\[@\]/g, "@");
  A.keyFound = (l, d, k) => d.pins.some(p => {
    const [a, i] = p.split("::");
    if (k.a === "events") { if (a !== "events") return false; const ev = l.events.find(x => String(x._id) === i); if (!ev) return false; return Object.keys(k.f || {}).every(f => String(ev[f]) === String(k.f[f])) && (!k.m || new RegExp(k.m, "i").test(JSON.stringify(ev))); }
    if (a !== k.a) return false; const art = l.artifacts.find(x => x.n === a); return art && new RegExp(k.m, "i").test(art.lines[+i]);
  });
  A.qScore = (q, v, l) => {
    if (q.type === "spl") return A.splScore(l, q, v);
    if (q.type === "mcq") return String(v) === String(q.a) ? 1 : 0;
    if (q.type === "code") return v ? q.checks.filter(c => new RegExp(c[0], "i").test(v)).length / q.checks.length : 0;
    if (q.type === "text") return v && q.accept.some(r => new RegExp(r, "i").test(v)) ? 1 : 0;
    if (q.type === "multi") { const sel = Object.keys(v || {}).filter(k => v[k]).map(Number), a = q.a; const inter = sel.filter(x => a.includes(x)).length, uni = new Set([...sel, ...a]).size; return uni ? inter / uni : 0; }
    if (q.type === "order") { const pos = q.a.map((oi, rank) => String((v || {})[oi]) === String(rank + 1)); return pos.filter(Boolean).length / q.a.length; }
    return 0;
  };
  A.grade = (l, d, mins) => {
    if (l.kind === "queue") return A.gradeQueue(l, d, mins);
    const dims = [], crit = [], fb = [];
    const qsc = l.qs.map(q => A.qScore(q, d.ans[q.id], l));
    const keyRes = l.key.map(k => A.keyFound(l, d, k));
    const wr = d.wr || "";
    const docChecks = [
      [wr.length >= 400, "Substantial write-up (400+ characters)"],
      [/true positive|false positive|benign|malicious|verdict/i.test(wr), "States a verdict"],
      [(l.ents || []).filter(x => wr.toLowerCase().includes(String(x).toLowerCase())).length >= Math.min(2, (l.ents || []).length), "Names the key entities (hosts, users, addresses)"],
      [/\d{1,2}:\d{2}/.test(wr), "Gives times (a timeline)"],
      [/escalat|recommend|block|isolat|reset|close|purge|contain/i.test(wr), "States actions or recommendations"],
      [/evidence|event|log|line|\b\d{4}\b|pinned|artifact|header/i.test(wr), "Refers to the evidence"]];
    const methChecks = [
      [l.events ? (d.searches || 0) >= 3 : d.opened.length >= Math.ceil(l.artifacts.length * .6), l.events ? "Ran at least three searches" : "Opened most of the evidence sources"],
      [l.events ? d.opened.length >= Math.ceil(l.artifacts.length * .5) || !l.artifacts.length : d.opened.length === l.artifacts.length, l.events ? "Also checked the other evidence" : "Opened every evidence source"],
      [d.pins.length >= 3, "Pinned at least three lines of evidence"],
      [!d.hint, "Worked without the example searches"]];
    const add = (k, n, w, v, notes) => dims.push({ k, n, w, v, notes });
    if (l.key.length) add("ev", "Evidence collection", 20, keyRes.filter(Boolean).length / l.key.length);
    add("rs", "Reasoning (questions)", l.noVerdict ? 60 : 25, qsc.reduce((a, b) => a + b, 0) / qsc.length);
    add("me", "Methodology", 10, methChecks.filter(c => c[0]).length / methChecks.length, methChecks);
    if (!l.noVerdict) {
      const vOk = d.verdict === l.verdict ? 1 : (d.verdict && ["tp", "btp"].includes(d.verdict) && ["tp", "btp"].includes(l.verdict)) || (["btp", "fp"].includes(d.verdict) && ["btp", "fp"].includes(l.verdict)) ? .5 : 0;
      add("vd", "Verdict (TP / FP)", 15, vOk);
      const si = SEV.indexOf(d.sev), ti = SEV.indexOf(l.sev); add("sv", "Severity", 7, si < 0 ? 0 : si === ti ? 1 : Math.abs(si - ti) === 1 ? .5 : 0);
      add("es", "Escalation", 8, d.esc ? ((d.esc === "y") === l.esc ? 1 : 0) : 0);
      if (l.actions) { const sel = Object.keys(d.acts || {}).filter(k => d.acts[k]).map(Number); const hit = l.actions.req.filter(r => sel.includes(r)).length, bad = l.actions.bad.filter(r => sel.includes(r)).length; add("ac", "Actions", 5, Math.max(0, hit / l.actions.req.length - .5 * bad)); }
      const io = refang(d.iocs || ""), g = l.iocs.good, bd = l.iocs.bad;
      const gh = g.filter(x => io.includes(x.toLowerCase())).length, bh = bd.filter(x => io.includes(x.toLowerCase()));
      add("io", "IOC extraction", 5, g.length ? Math.max(0, gh / g.length - .34 * bh.length) : (bh.length ? Math.max(0, 1 - .34 * bh.length) : 1));
      if (l.verdict === "tp" && d.verdict && d.verdict !== "tp") crit.push("Missed true positive — a real attack was dismissed");
      if (l.verdict !== "tp" && d.verdict === "tp") crit.push("Over-called benign activity as an attack");
      if (l.esc && d.esc !== "y") crit.push("Failed to escalate an incident that needed Tier 2");
    } else {
      const oc = Object.keys(l.overcall || {}).filter(qid => d.ans[qid] !== undefined && [].concat(l.overcall[qid]).map(String).includes(String(d.ans[qid])));
      if (oc.length) crit.push(`Harmful call on ${oc.map(q => "#" + q.slice(1)).join(", ")} — this verdict would block shared infrastructure, an internal asset or legitimate software, or dismiss a real threat`);
    }
    add("dc", "Documentation", l.noVerdict ? 25 : 10, docChecks.filter(c => c[0]).length / docChecks.length, docChecks);
    const tw = dims.reduce((s, x) => s + x.w, 0), score = Math.round(dims.reduce((s, x) => s + x.w * x.v, 0) / tw * 100);
    let pass = score >= 70 && !crit.length, examNote = "", parts = null;
    if (l.exam) {
      const qi = id => l.qs.findIndex(q => q.id === id);
      parts = l.groups.map(g => {
        if (g.nocrit) return { n: g.n, ok: !crit.length, why: crit.length ? "critical failure (see above)" : "no harmful or missed calls" };
        if (g.dec) { const sel = Object.keys(d.acts || {}).filter(k => d.acts[k]).map(Number); const okA = !l.actions || (l.actions.req.every(r => sel.includes(r)) && !l.actions.bad.some(r => sel.includes(r))); const ok = d.verdict === l.verdict && d.esc === (l.esc ? "y" : "n") && okA; return { n: g.n, ok, why: ok ? "verdict, escalation and response correct" : [d.verdict !== l.verdict && "verdict wrong", d.esc !== (l.esc ? "y" : "n") && "escalation wrong", !okA && "response actions wrong or harmful"].filter(Boolean).join(", ") }; }
        if (g.doc) { const ok = docChecks.filter(c => c[0]).length >= docChecks.length - 1; return { n: g.n, ok, why: ok ? "write-up meets the checks" : "write-up misses more than one documentation check" }; }
        const ids = g.qs || [g.q], hit = ids.filter(id => qsc[qi(id)] === 1).length, need = g.min ?? ids.length, qok = hit >= need;
        const ev = g.k ? l.key.some((k, i) => k.g === g.k && keyRes[i]) : null;
        return { n: g.n, ok: qok && ev !== false, why: (ids.length > 1 ? `${hit}/${ids.length} correct (need ${need})` : qok ? "answer correct" : "answer wrong") + (ev === null ? "" : ev ? ", evidence cited" : ", evidence not cited") };
      });
      if (l.noCrit && crit.length && !l.groups.some(g => g.nocrit)) parts.push({ n: "No critical failure", ok: false, why: "critical failure (see above)" });
      pass = parts.every(x => x.ok);
      examNote = parts.map(x => `${x.n}: ${x.why}`).join(" · ");
    }
    return { date: A.today(), score, pass, mins, dims, crit, qsc, keyRes, examNote, parts, d: JSON.parse(JSON.stringify(d)) };
  };
  A.gradeQueue = (l, d, mins) => {
    const per = l.alerts.map(a => { const u = d.ans[a.id] || {}; return { id: a.id, v: u.v === a.v, s: u.s === a.s, e: (u.e === "y") === a.e && !!u.e, over: u.e === "y" && !a.e, missCrit: (a.s === "critical" || a.s === "high") && a.v === "tp" && (u.v !== "tp" || u.e !== "y") && a.e }; });
    const acc = per.filter(p => p.v).length / per.length, over = per.filter(p => p.over).length, miss = per.filter(p => p.missCrit), first = !l.first || String(d.first) === String(l.first.a);
    const dims = [{ k: "vd", n: "Verdict accuracy", w: 50, v: acc }, { k: "es", n: "Escalation decisions", w: 20, v: per.filter(p => p.e).length / per.length }, { k: "sv", n: "Severity", w: 15, v: per.filter(p => p.s).length / per.length }, { k: "pr", n: "Prioritisation (first pick)", w: 15, v: first ? 1 : 0 }];
    const need = l.passAcc || .75, overMax = l.overMax ?? 1;
    const crit = []; if (miss.length) crit.push("Missed a high or critical true positive: " + miss.map(m => m.id).join(", ")); if (over > overMax) crit.push(`Over-escalated ${over} alerts (allowed: ${overMax})`); if (acc < need) crit.push(`Verdict accuracy ${Math.round(acc * 100)}% (needs ${Math.round(need * 100)}%)`); if (!first) crit.push("Picked the wrong alert first");
    const esw = (l.escWrite || []).map(w => { const t = (d.esw || {})[w.id] || ""; const ck = w.checks.map(c => [new RegExp(c[0], "i").test(t), c[1]]); return { id: w.id, ck, ok: t.length >= 300 && ck.filter(c => c[0]).length >= Math.ceil(ck.length * .7) }; });
    esw.forEach(w => { if (!w.ok) crit.push(`Escalation write-up for ${w.id} is not usable yet (needs 300+ characters and 70% of the checks)`); });
    if (esw.length) dims.push({ k: "ew", n: "Escalation write-ups", w: 0, v: esw.filter(w => w.ok).length / esw.length });
    const score = Math.round(dims.reduce((s, x) => s + x.w * x.v, 0));
    let parts = null, examNote = "";
    if (l.exam) { parts = [{ n: "Verdict accuracy", ok: acc >= need, why: `${Math.round(acc * 100)}% (need ${Math.round(need * 100)}%)` }, { n: "No missed high/critical TP", ok: !miss.length, why: miss.length ? "missed " + miss.map(m => m.id).join(", ") : "none missed" }, { n: "Over-escalation", ok: over <= overMax, why: `${over} (max ${overMax})` }];
      if (l.first) parts.push({ n: "First pick", ok: first, why: first ? "correct" : "wrong" });
      esw.forEach(w => parts.push({ n: "Escalation " + w.id, ok: w.ok, why: `${w.ck.filter(c => c[0]).length}/${w.ck.length} checks` }));
      examNote = parts.map(x => `${x.n}: ${x.why}`).join(" · "); }
    return { date: A.today(), score, pass: !crit.length, mins, dims, crit, per, esw, parts, examNote, queue: true, d: JSON.parse(JSON.stringify(d)) };
  };
  A.labSubmit = (id, auto) => {
    const l = A.lab(id), d = A.d.drafts[id]; if (!d || !d.t0) return;
    const mins = Math.round((Date.now() - d.t0) / 60000), r = A.grade(l, d, mins); if (auto) r.auto = true;
    const at = A.d.labs[id] = A.d.labs[id] || []; at.push(r); while (at.length > 5) at.shift();
    if (l.exam && !A.locked(l.examFor)) (A.d.exam[l.examFor] = A.d.exam[l.examFor] || []).push({ date: r.date, score: r.parts.filter(x => x.ok).length + "/" + r.parts.length + " parts met", pass: r.pass, mins, wrong: r.examNote });
    delete A.d.drafts[id]; A.labUI.show = at.length - 1; A.save(); A.draw(); window.scrollTo(0, 0);
  };

  // ---------- result view
  A.labResult = (l, r, idx) => {
    const d = r.d;
    const dim = x => `<div class="dim"><span>${e(x.n)}</span>${A.bar(x.v, x.v >= .7 ? "" : "acc")}<b>${Math.round(x.v * 100)}</b></div>${x.notes ? `<ul class="kchk" style="margin:0 0 6px 160px;font-size:13.5px">${x.notes.map(c => `<li class="${c[0] ? "y" : "n"}">${c[0] ? "✓" : "✗"} ${e(c[1])}</li>`).join("")}</ul>` : ""}`;
    let body = "";
    if (r.queue) {
      body = `<h2>Alert by alert</h2><table class="t stack"><thead><tr><th>Alert</th><th>You</th><th>Expected</th><th>Why</th></tr></thead><tbody>${l.alerts.map((a, i) => { const u = d.ans[a.id] || {}, p = r.per[i]; return `<tr><td data-l="Alert"><b>${a.id}</b> ${e(a.t)}</td><td data-l="You">${e(VER[u.v] || "—")} ${p.v ? "✓" : "✗"}<br>${e(u.s || "—")} ${p.s ? "✓" : "✗"} · ${u.e === "y" ? "escalate" : u.e === "n" ? "close" : "—"} ${p.e ? "✓" : "✗"}</td><td data-l="Expected">${VER[a.v]}<br>${a.s} · ${a.e ? "escalate" : "close"}</td><td data-l="Why">${e(a.why)}</td></tr>`; }).join("")}</tbody></table>
${l.first ? `<p><b>${e(l.first.q)}</b> You: ${e(l.first.o[d.first] || "—")} · Expected: ${e(l.first.o[l.first.a])}. ${e(l.first.why)}</p>` : ""}
${(r.esw || []).map((w, i) => { const sp = l.escWrite[i]; return `<h3>Escalation write-up · ${e(w.id)} ${w.ok ? A.badge("done", "Usable") : A.badge("rev", "Not yet")}</h3><ul class="kchk">${w.ck.map(c => `<li class="${c[0] ? "y" : "n"}">${c[0] ? "✓" : "✗"} ${e(c[1])}</li>`).join("")}</ul><pre class="log" style="white-space:pre-wrap">${e((d.esw || {})[w.id] || "(none)")}</pre><details><summary>Model escalation</summary><div class="card soft">${sp.model}</div></details>`; }).join("")}`;
    } else {
      body = `<h2>Questions</h2>${l.qs.map((q, i) => { const v = d.ans[q.id], sc = r.qsc[i]; let yours = "—", right = ""; if (q.type === "code") { yours = v || "—"; right = q.checks.map(c => (v && new RegExp(c[0], "i").test(v) ? "✓ " : "✗ ") + c[1]).join(" · ") + (q.model ? " — e.g. " + q.model : ""); } else if (q.type === "mcq") { yours = v !== undefined ? q.o[+v] : "—"; right = q.o[q.a]; } else if (q.type === "text") { yours = v || "—"; right = "matches: " + q.accept.map(a => a.replace(/\\/g, "")).join(" or "); } else if (q.type === "multi") { yours = q.o.filter((_, k) => (v || {})[k]).join("; ") || "—"; right = q.a.map(k => q.o[k]).join("; "); } else if (q.type === "order") { yours = q.o.map((o, k) => ((v || {})[k] || "?") + ". " + o).sort((a, b) => parseInt(a) - parseInt(b)).join(" → "); right = q.a.map(k => q.o[k]).join(" → "); }
        return `<div class="qa"><p><b>${e(q.q)}</b> ${sc === 1 ? A.badge("done", "Correct") : sc > 0 ? A.badge("rev", Math.round(sc * 100) + "%") : A.badge("rev", "Wrong")}</p><p>You: ${e(yours)}</p>${sc < 1 ? `<p>Expected: ${e(right)}</p>` : ""}<p class="why">${e(q.why)}</p></div>`; }).join("")}
${l.noVerdict ? "" : `<h2>Decision</h2><table class="t"><tr><th></th><th>You</th><th>Expected</th></tr><tr><td>Verdict</td><td>${e(VER[d.verdict] || "—")}</td><td>${VER[l.verdict]}</td></tr><tr><td>Severity</td><td>${e(d.sev || "—")}</td><td>${l.sev}</td></tr><tr><td>Escalate</td><td>${d.esc === "y" ? "Yes" : d.esc === "n" ? "No" : "—"}</td><td>${l.esc ? "Yes" : "No"}</td></tr></table>
${l.actions ? `<h3>Actions</h3><ul class="kchk">${l.actions.o.map((o, k) => { const s = (d.acts || {})[k], req = l.actions.req.includes(k), bad = l.actions.bad.includes(k); return `<li class="${(s && !bad) || (!s && !req) ? "y" : "n"}">${s ? "☑" : "☐"} ${e(o)} ${req ? "<small>(expected)</small>" : bad ? "<small>(harmful or wrong)</small>" : "<small>(optional)</small>"}</li>`; }).join("")}</ul>` : ""}
<h3>IOCs</h3><p>Expected: ${l.iocs.good.map(x => `<code>${e(x)}</code>`).join(" ") || "none — there is nothing malicious to extract"}</p>${l.iocs.bad.filter(x => refang(d.iocs || "").includes(x.toLowerCase())).length ? `<div class="callout bad">You listed as IOCs: ${l.iocs.bad.filter(x => refang(d.iocs || "").includes(x.toLowerCase())).map(x => `<code>${e(x)}</code>`).join(" ")} — these are internal, legitimate or shared infrastructure. Blocking them would cause harm.</div>` : ""}`}
${l.key.length ? `<h2>Key evidence</h2><ul class="kchk">${l.key.map((k, i) => `<li class="${r.keyRes[i] ? "y" : "n"}">${r.keyRes[i] ? "✓ pinned" : "✗ not pinned"} — ${e(k.why)} <small>(${e(k.a)})</small></li>`).join("")}</ul>` : ""}`;
    }
    return `<div class="card"><div class="labhead"><span class="stamp ${r.pass ? "pass" : "fail"}">${r.pass ? "PASSED" : "NOT YET"}</span><b style="font-size:20px">${r.score}%</b><span class="why">${A.nice(r.date)} · ${r.mins} min${r.auto ? " · auto-submitted at time-out" : ""}</span></div>
${r.parts ? `<h3>Assessment standard — every part must be met</h3><ul class="kchk">${r.parts.map(x => `<li class="${x.ok ? "y" : "n"}">${x.ok ? "✓" : "✗"} <b>${e(x.n)}</b> — ${e(x.why)}</li>`).join("")}</ul>` : r.examNote ? `<p><b>Assessment standard:</b> ${e(r.examNote)}</p>` : ""}
${r.crit.length ? `<div class="callout bad"><b>Critical ${r.crit.length > 1 ? "failures" : "failure"} (a pass needs none):</b><ul>${r.crit.map(c => `<li>${e(c)}</li>`).join("")}</ul></div>` : ""}
${r.dims.map(dim).join("")}<p class="why">${l.exam ? "The percentage is for feedback; the assessment is passed only when every part above is met." : "Pass: 70% overall and no critical failure."} Methodology and documentation are scored by simple checks; read the model write-up to judge the rest.</p>
<div class="btns"><button class="btn pri" data-act="labstart" data-id="${l.id}">New attempt</button><button class="btn" data-act="aireview" data-id="${l.id}" data-i="${idx}">${r.ai ? "Refresh" : "Get"} an AI review of my write-up</button>${l.exam ? `<a class="btn" href="#exam-${l.examFor}">Back to the assessment</a>` : `<a class="btn" href="#labs">All labs</a>`}</div>
<div id="aiout">${r.ai ? A.aiHtml(r.ai) : ""}</div></div>
${body}
<h2>Your write-up</h2><pre class="log" style="white-space:pre-wrap">${e(d.wr || "(none)")}</pre>
<h2>Model write-up</h2><div class="card soft">${l.model}</div>
<h2>Common pitfalls</h2><div class="callout warn">${e(l.pitfalls)}</div>
<div class="btns"><button class="btn" data-act="labnote" data-id="${l.id}" data-i="${idx}">Save my write-up to Notes</button></div>`;
  };
  A.aiHtml = a => `<div class="ai"><b>AI review (advisory — it can be wrong)</b><div style="margin:8px 0">${Object.entries(a.scores || {}).map(([k, v]) => `<span class="bd" style="margin:2px">${e(k)} ${e(v)}/4</span>`).join("")}</div>${(a.strengths || []).length ? `<p><b>Strengths</b></p><ul>${a.strengths.map(s => `<li>${e(s)}</li>`).join("")}</ul>` : ""}${(a.mistakes || []).length ? `<p><b>Mistakes and gaps</b></p><ul>${a.mistakes.map(s => `<li>${e(s)}</li>`).join("")}</ul>` : ""}${a.tip ? `<p><b>Next time:</b> ${e(a.tip)}</p>` : ""}</div>`;
  X.aireview = async el => {
    const l = A.lab(el.dataset.id), r = (A.d.labs[l.id] || [])[+el.dataset.i], out = A.$("#aiout"); if (!r) return;
    const sample = await A.cap("sample"); if (!sample) { out.innerHTML = `<p class="why">AI review is not available in this view. Compare your write-up with the model write-up below.</p>`; return; }
    out.innerHTML = `<p class="why">Asking Claude to review…</p>`;
    const strip = h => String(h).replace(/<[^>]+>/g, " ").replace(/\s+/g, " ");
    const d = r.d;
    try {
      const res = await sample.json(`You are a senior SOC analyst reviewing a trainee's write-up of a SIMULATED training investigation. Be direct and specific; do not invent facts beyond the reference.
Scenario brief: ${strip(l.brief)}
Reference (model) write-up: ${strip(l.model)}
Expected verdict: ${l.verdict || "n/a"}, severity: ${l.sev || "n/a"}, escalate: ${l.esc ?? "n/a"}
Trainee decision: verdict ${d.verdict || "—"}, severity ${d.sev || "—"}, escalate ${d.esc || "—"}
Trainee IOCs: ${(d.iocs || "").slice(0, 600)}
Trainee write-up: """${(d.wr || "").slice(0, 5000)}"""
Score 0-4 each: evidence (claims tied to specific log lines), reasoning (correct causal story, TP/FP logic), methodology (sensible investigation order and scoping), documentation (a Tier 2 analyst could act on it without asking). Return JSON only: {"scores":{"evidence":n,"reasoning":n,"methodology":n,"documentation":n},"strengths":[max 3 short strings],"mistakes":[max 4 short strings],"tip":"one sentence"}`);
      r.ai = { scores: res.scores || {}, strengths: (res.strengths || []).slice(0, 3).map(String), mistakes: (res.mistakes || []).slice(0, 4).map(String), tip: String(res.tip || "") };
      A.save(); out.innerHTML = A.aiHtml(r.ai);
    } catch (err) { out.innerHTML = `<p class="why">${err && err.code === "not_granted" ? "Permission to ask Claude was not given." : err && err.code === "rate_limited" ? "Too many requests — try again in a minute." : "AI review failed. Compare with the model write-up instead."}</p>`; }
  };
  X.labnote = el => { const l = A.lab(el.dataset.id), r = A.d.labs[l.id][+el.dataset.i]; A.d.notes.unshift({ id: "n" + Date.now(), t: "Write-up: " + l.title, tags: "write-up, " + areaName(l.area), body: r.d.wr || "", ref: "lab-" + l.id, created: Date.now(), updated: Date.now() }); A.save(); A.toast("Saved to Notes"); };

  // ---------- alert queue
  A.queueWork = (l, d) => {
    const id = l.id, b = k => `drafts|${id}|${k}`;
    return `<div class="card"><details open><summary>Brief</summary>${l.brief}</details></div>
<div class="grid" style="margin-top:12px">${l.alerts.map(a => { const u = d.ans[a.id] || {}; return `<div class="card"><h3>${a.id} · ${e(a.t)}</h3><ul style="font-family:var(--mono);font-size:13.5px">${a.ctx.map(c => `<li>${e(c)}</li>`).join("")}</ul>
<div class="grid g3"><fieldset class="fs"><legend>Verdict</legend><select data-bind="${b("ans|" + a.id + "|v")}" aria-label="Verdict ${a.id}"><option value="">—</option>${Object.keys(VER).map(v => `<option value="${v}" ${u.v === v ? "selected" : ""}>${VER[v]}</option>`).join("")}</select></fieldset>
<fieldset class="fs"><legend>Severity</legend><select data-bind="${b("ans|" + a.id + "|s")}" aria-label="Severity ${a.id}"><option value="">—</option>${SEV.map(v => `<option ${u.s === v ? "selected" : ""}>${v}</option>`).join("")}</select></fieldset>
<fieldset class="fs"><legend>Decision</legend><select data-bind="${b("ans|" + a.id + "|e")}" aria-label="Escalation ${a.id}"><option value="">—</option><option value="y" ${u.e === "y" ? "selected" : ""}>Escalate</option><option value="n" ${u.e === "n" ? "selected" : ""}>Close at L1</option></select></fieldset></div>
<input style="width:100%" placeholder="One-line justification" data-bind="${b("ans|" + a.id + "|n")}" value="${e(u.n || "")}"></div>`; }).join("")}</div>
<div class="card" style="margin-top:12px">${l.first ? `<fieldset class="fs"><legend>${e(l.first.q)}</legend><div class="seg">${l.first.o.map((o, k) => `<label><input type="radio" name="qf" value="${k}" data-bind="${b("first")}" ${String(d.first) === String(k) ? "checked" : ""}>${e(o)}</label>`).join("")}</div></fieldset>` : ""}
${(l.escWrite || []).map(w => `<label><b>Escalation write-up · ${e(w.id)}</b> — ${e(w.q)}<br><textarea class="code" style="min-height:180px" data-bind="${b("esw|" + w.id)}">${e((d.esw || {})[w.id] || "")}</textarea></label>`).join("")}
<label>Shift hand-off note<br><textarea class="code" data-bind="${b("wr")}">${e(d.wr || "")}</textarea></label>
<div class="btns"><button class="btn pri" data-act="labsub" data-id="${id}">Submit queue for grading</button></div></div>`;
  };
}
