/* Course 10 — Triage, correlation, escalation and documentation: lessons and module checkpoints */
window.SOC = window.SOC || {};
(function (S) {
  S.lessons = S.lessons || {}; S.quizzes = S.quizzes || {};
  const L = S.lessons, Q = S.quizzes;

  L["c10.1"] = [
    { id: "c10-1-a", t: "The alert queue: what you pick up first and why", mins: 60,
      obj: ["Order a queue by impact, likelihood and time-sensitivity, not arrival order", "Work to SLA timers without letting them decide quality", "Keep the queue clean"],
      body: `
<figure><svg class="dia" viewBox="0 0 640 150" role="img" aria-label="Queue priority matrix">
<rect class="d4" x="330" y="10" width="290" height="60" rx="6"/><text x="345" y="36" font-size="13">1st: likely real AND in progress / spreading</text><text x="345" y="56" font-size="11">ransomware, live C2, active account takeover</text>
<rect class="d3" x="20" y="10" width="290" height="60" rx="6"/><text x="35" y="36" font-size="13">2nd: high impact, unclear</text><text x="35" y="56" font-size="11">DC, admin account, payroll, exec</text>
<rect class="d2" x="330" y="80" width="290" height="60" rx="6"/><text x="345" y="106" font-size="13">3rd: likely real, contained/low impact</text><text x="345" y="126" font-size="11">quarantined malware, blocked phish</text>
<rect class="d1" x="20" y="80" width="290" height="60" rx="6"/><text x="35" y="106" font-size="13">4th: low impact, likely benign</text><text x="35" y="126" font-size="11">known scanners, informational</text></svg></figure>
<h4>Priority, in practice</h4><ul><li><b>Is something happening right now?</b> Encryption, live C2, an attacker signed in — minutes matter.</li><li><b>What is the blast radius?</b> Domain controllers, privileged accounts, crown-jewel data, many hosts.</li><li><b>Tool severity is an input, not the answer.</b> A “medium” for mass file renames on a file share outranks a “high” for a quarantined test file.</li><li><b>Group related alerts</b> on the same entity before working them separately (C10.4).</li></ul>
<h4>SLA timers</h4><p>Queues track time-to-acknowledge and time-to-resolve per severity. Acknowledge quickly; resolve correctly. If an investigation will exceed the SLA, update the ticket with what you know and what is next — silence is the breach, not the clock.</p>
<h4>Queue hygiene</h4><p>Every alert ends with a verdict and a note; duplicates are linked, not deleted; nothing sits “in progress” with nobody on it at handover.</p>`,
      res: ["letsdefend", "btlo"],
      practice: `<ol><li>Work a twenty-alert queue (LetsDefend free tier plus the academy's queue labs) against a 60-minute clock. Before starting, write the order you will take them in; afterwards, justify it.</li></ol>`,
      ex: { type: "text", prompt: "Order these four and justify in one line each: (A) High — quarantined EICAR test file on an IT laptop; (B) Medium — 3,000 files renamed to .lockd on a file share in 4 minutes; (C) Medium — sign-in to the CFO's account from a new country, MFA satisfied; (D) Low — port scan from the vulnerability scanner during its window.",
        keys: [["\\bB\\b.*(first|1)|(first|1)[^.]*\\bB\\b|^\\s*B", "takes B first"], ["ransom|encrypt|in progress|spread|active", "justifies B as active ransomware"], ["\\bC\\b", "places C second"], ["cfo|privileg|executive|takeover|high-value|vip", "justifies C by account impact"], ["eicar|test", "recognises A as a test file"], ["scanner|window|expected", "recognises D as expected"]],
        model: "B first — mass renames on a share is ransomware in progress; every minute adds encrypted files. C second — possible takeover of a high-value account (MFA satisfied by a stolen token is common); impact is large and the attacker may be acting now. A third — a test file already quarantined, quick to confirm and close despite its 'High'. D last — expected scanner activity within its approved window." },
      done: ["Exercise submitted", "Twenty-alert timed queue worked with ordering justified afterwards"] },
  ];

  L["c10.2"] = [
    { id: "c10-2-a", t: "The triage decision framework", mins: 70,
      obj: ["Use one repeatable question order for any alert", "Distinguish true positive, benign true positive and false positive precisely", "Close or escalate with the deciding evidence"],
      body: `
<ol><li><b>What does the alert claim?</b> Read the rule: what behaviour is it meant to detect?</li><li><b>Did that behaviour actually happen?</b> Check the raw evidence. No → <b>false positive</b> (rule logic or data wrong).</li><li><b>Is it authorised or expected?</b> Ticket, owner, known tool, documented process. Yes → <b>benign true positive</b>.</li><li><b>Otherwise: true positive.</b> How far did it get (attempted, executed, persisted, spread)?</li><li><b>Impact and severity</b> (C10.5).</li><li><b>Action</b>: close, contain per playbook, escalate.</li><li><b>Document</b> the deciding evidence.</li></ol>
<table class="t stack"><thead><tr><th>Verdict</th><th>Meaning</th><th>Example</th><th>Follow-up</th></tr></thead><tbody>
<tr><td data-l="Verdict"><b>True positive</b></td><td data-l="Meaning">The detected behaviour happened and is malicious / unauthorised</td><td data-l="Ex">Password spray followed by a successful logon</td><td data-l="Follow">Contain / escalate</td></tr>
<tr><td data-l="Verdict"><b>Benign true positive</b></td><td data-l="Meaning">The behaviour happened, the rule worked, but it is authorised</td><td data-l="Ex">The vulnerability scanner scanning in its window</td><td data-l="Follow">Close; maybe narrow tuning</td></tr>
<tr><td data-l="Verdict"><b>False positive</b></td><td data-l="Meaning">The behaviour the rule targets did not happen</td><td data-l="Ex">“Impossible travel” from a geo-IP error on an office IP</td><td data-l="Follow">Close; fix the rule or data</td></tr></tbody></table>
<div class="callout">Why the distinction matters: BTPs tell you the rule works and maybe needs scoping; FPs tell you the rule or data is broken. Mixing them hides broken detections.</div>`,
      res: ["letsdefend"],
      practice: `<ol><li>Classify the last ten alerts you worked as TP / BTP / FP with the deciding evidence for each. Re-check any you labelled FP: did the behaviour really not happen?</li></ol>`,
      ex: { type: "text", prompt: "Classify each as TP, BTP or FP with the deciding fact: (1) “Mimikatz detected” — the match is the string “mimikatz” in a cached HTML page of a security blog the user read; (2) “New local admin” — added by IT under an approved change; (3) “Encoded PowerShell” — a scheduled task created yesterday by an unknown account runs it every hour, contacting a 3-day-old domain.",
        keys: [["(1|one)[^.;]*\\bfp\\b|(1|one)[^.;]*false positive", "classifies (1) as FP"], ["cache|html|blog|string|did not (run|happen)|never ran", "explains (1): the tool never ran"], ["(2|two)[^.;]*(btp|benign)", "classifies (2) as BTP"], ["change|approved|ticket", "cites the approval for (2)"], ["(3|three)[^.;]*(\\btp\\b|true positive)", "classifies (3) as TP"], ["unknown account|3-day|new domain|task", "cites the deciding facts for (3)"]],
        model: "(1) False positive — the behaviour (Mimikatz running) never happened; a string signature matched text in a browser cache; tune the rule to executable content. (2) Benign true positive — a real admin addition, correctly detected, authorised by the change. (3) True positive — persistence by an unknown account, hourly encoded PowerShell to a 3-day-old domain: unauthorised, executing, with probable C2; escalate." },
      done: ["Exercise submitted", "Ten past alerts reclassified with deciding evidence"] },
  ];

  L["c10.3"] = [
    { id: "c10-3-a", t: "False-positive discipline", mins: 60,
      obj: ["Use base rates to set expectations for an alert type", "Explain the cost of over-escalation", "Close confidently with evidence rather than escalating doubt"],
      body: `
<h4>Base rates</h4><p>If a rule has fired 300 times this quarter and 297 were benign, the next one is probably benign too — but “probably” is not a verdict. Base rates tell you <i>how hard to look</i> and what the usual benign explanation is; the evidence in front of you decides.</p>
<h4>Cost of over-escalation</h4><ul><li>Tier 2 time spent on your doubt is not spent on real incidents.</li><li>Escalations that come back as noise teach Tier 2 to deprioritise yours.</li><li>The capstone fails at 10% over-escalation; the C10 exam allows at most one.</li></ul>
<h4>Closing confidently</h4><p>A good close states the benign explanation <b>and the evidence that rules out the malicious one</b>: “Backup upload of 2 GB to backup.cv-corp-cloud.example — sanctioned service (asset register), scheduled job on CV-ADM-WS01 at its usual 22:00 time, same volume as the last 30 nights.”</p>
<h4>When you genuinely cannot tell</h4><p>Escalate with what you checked and what is missing — that is a valid escalation (C10.6). Escalating <i>without</i> having checked is the failure.</p>`,
      res: ["letsdefend"],
      practice: `<ol><li>Re-read your C5 and C6 write-ups and mark every escalation: would it survive this module's standard?</li></ol>`,
      ex: { type: "mcq", prompt: "A “Large upload” alert: 2.1 GB from CV-ADM-WS01 to backup.cv-corp-cloud.example at 22:00. The asset register lists the service as sanctioned; the same upload happens nightly with similar volume. Best action?",
        o: ["Escalate — 2 GB is a lot", "Close as benign true positive, citing the sanctioned service, the schedule and the 30-night volume baseline", "Block the backup service", "Ask the user to stop backing up"],
        a: 1, model: "Option 2. The rule worked (a large upload happened) but it is expected, and you can show why with three independent facts. Escalating would be over-escalation." },
      done: ["Exercise submitted", "Your earlier escalations marked against this module's standard"] },
  ];

  L["c10.4"] = [
    { id: "c10-4-a", t: "Correlation: one story from many sources", mins: 90,
      obj: ["Pivot on entities (user, host, IP, hash, domain) across sources", "Build a timeline where no single log tells the whole story", "Recognise when separate alerts are one incident"],
      body: `
<figure><svg class="dia" viewBox="0 0 640 170" role="img" aria-label="Correlation across sources">
<rect class="d1" x="10" y="10" width="140" height="40" rx="6"/><text x="20" y="35" font-size="12">Email: link to a.lee</text>
<rect class="d2" x="170" y="10" width="140" height="40" rx="6"/><text x="180" y="35" font-size="12">Proxy: POST from a.lee</text>
<rect class="d3" x="330" y="10" width="140" height="40" rx="6"/><text x="340" y="35" font-size="12">Identity: sign-in, new IP</text>
<rect class="d4" x="490" y="10" width="140" height="40" rx="6"/><text x="500" y="35" font-size="12">Mailbox: forward rule</text>
<path class="dl" d="M150 30h20M310 30h20M470 30h20"/>
<text x="10" y="80" font-size="12">Pivot keys: a.lee (user) → 203.0.113.90 (IP used for sign-in and for rule creation) → other users signed in from that IP?</text>
<text x="10" y="105" font-size="12">Each source alone is low or medium. Joined on user and IP within 40 minutes, it is an account takeover.</text></svg></figure>
<h4>Method</h4><ol><li>List the entities in the alert.</li><li>For each, ask every source within a time window (±1 h, then widen).</li><li>Note new entities found; repeat.</li><li>Put every event on one timeline with its source; look for cause → effect.</li><li>Merge the alerts into one incident ticket and link the duplicates.</li></ol>
<h4>Pitfalls</h4><ul><li>Time zones: normalise everything to UTC first.</li><li>NAT and shared IPs: an IP shared by many users is a weak join key.</li><li>Coincidence: two unrelated events close in time are not causation without a shared entity.</li></ul>`,
      res: ["cyberdef", "btlo"],
      practice: `<ol><li>Work one multi-source CyberDefenders or BTLO investigation and build the timeline with a source column.</li></ol>`,
      ex: { type: "text", prompt: "Three separate medium alerts arrive within an hour: (1) proxy — a.lee POSTed to docs-view.example at 09:12; (2) identity — a.lee signed in from 203.0.113.90 at 09:20; (3) Exchange — a rule forwarding all of a.lee's mail to an external address was created at 09:24 from 203.0.113.90. Write the correlated story and the pivot you would make next.",
        keys: [["phish|credential|post", "links (1) as credential submission"], ["203\\.0\\.113\\.90", "uses the shared IP as the join key"], ["takeover|compromis", "concludes account compromise"], ["forward|rule|persist|exfil", "explains the rule as persistence/exfiltration"], ["other users|who else|same ip|other (accounts|sign)", "pivots on the IP to other users"], ["one incident|merge|link|single", "merges into one incident"]],
        model: "a.lee submitted credentials to a phishing page (09:12); the attacker signed in with them from 203.0.113.90 eight minutes later (09:20) and, from the same IP, created a forwarding rule (09:24) to keep receiving a.lee's mail — an account takeover with persistence and ongoing mail exfiltration. One incident, high severity, escalate. Next pivots: which other accounts signed in from 203.0.113.90; who else received or clicked the docs-view.example email; what the forwarded mail contained since 09:24." },
      done: ["Exercise submitted", "One multi-source investigation timeline built with a source column"] },
  ];

  L["c10.5"] = [
    { id: "c10-5-a", t: "Severity and impact rating that means something", mins: 60,
      obj: ["Rate severity from impact and stage, consistently", "Separate alert severity (tool) from incident severity (yours)", "Explain a rating in one sentence"],
      body: `
<table class="t stack"><thead><tr><th>Severity</th><th>Typical evidence</th><th>Examples</th></tr></thead><tbody>
<tr><td data-l="Severity"><b>Critical</b></td><td data-l="Evidence">Active, spreading or business-stopping; privileged/domain-wide compromise; confirmed theft of sensitive data</td><td data-l="Ex">Ransomware encrypting a share; LSASS dump on a DC; domain admin created by an unknown account</td></tr>
<tr><td data-l="Severity"><b>High</b></td><td data-l="Evidence">Confirmed compromise of a host or account, contained to it so far</td><td data-l="Ex">Malware executed with C2 on one workstation; account takeover with forwarding rule</td></tr>
<tr><td data-l="Severity"><b>Medium</b></td><td data-l="Evidence">Malicious activity attempted or delivered, not (yet) successful</td><td data-l="Ex">Phish clicked, nothing submitted; BEC attempt, no payment</td></tr>
<tr><td data-l="Severity"><b>Low</b></td><td data-l="Evidence">Malicious but blocked/contained with no interaction, or policy issues</td><td data-l="Ex">Phish delivered and purged, nobody clicked; malware quarantined on write</td></tr></tbody></table>
<p>Raise one level for crown-jewel assets, privileged accounts or regulated data; record why. Keep your own severity separate from the tool's: “Tool: High; incident: Low — EICAR test file”.</p>`,
      res: ["letsdefend"],
      practice: `<ol><li>Rate the severities of your last ten tickets with this table and compare with what you gave at the time.</li></ol>`,
      ex: { type: "mcq", prompt: "A malicious DLL executed on one finance workstation and is beaconing; no evidence yet of credential theft or spread. Severity?",
        o: ["Low", "Medium", "High", "Critical"], a: 2, model: "High: confirmed execution and C2 on one host, contained to it so far. Critical would need spread, privileged compromise, business stoppage or confirmed sensitive-data theft." },
      done: ["Exercise submitted", "Ten tickets re-rated"] },
  ];

  L["c10.6"] = [
    { id: "c10-6-a", t: "Escalation: what Tier 2 needs from you", mins: 70,
      obj: ["Write a hand-off Tier 2 can act on without asking you anything", "Escalate early without having solved it", "Separate known, suspected and unknown"],
      body: `
<pre class="log">ESCALATION — Ransomware activity on \\\\cv-fs01\\finance — CRITICAL — 2026-12-06 09:41 UTC
What: 4,212 files renamed to *.lockd in 3 min (09:37–09:40) on \\\\cv-fs01\\finance via SMB from CV-FIN-WS03 (10.20.4.63),
      session account m.okafor. Ransom note README_RESTORE.txt in each folder.
Evidence: file-server audit 4663 burst (09:37:12–09:40:05); EDR on CV-FIN-WS03: unsigned C:\\Users\\Public\\svc.exe started 09:36:58
          by powershell.exe (parent: winword.exe, 09:35).
Known: source host and account; start time; file share affected.
Suspected: initial access via a macro document opened 09:35 (Word → PowerShell).
Unknown: other hosts infected? backups touched? data exfiltrated before encryption?
Done (L1): isolated CV-FIN-WS03 via EDR 09:42 (playbook allows workstation isolation); collected investigation package.
Not done (needs Tier 2/IT): disabling m.okafor; protecting cv-fs01 (server — business decision); checking backups.
IOCs: svc.exe SHA-256 …, README_RESTORE.txt, extension .lockd.
Next suggested: hunt svc.exe hash and .lockd renames on all hosts; check backup server access logs.</pre>
<h4>Rules</h4><ul><li><b>Headline</b>: what, where, severity, time.</li><li><b>Evidence</b> with sources and times, not adjectives.</li><li><b>Known / suspected / unknown</b> — the most useful lines in any hand-off.</li><li><b>What you did and did not do</b>, so nobody repeats or assumes.</li><li><b>Escalate early</b> when impact is high: an incomplete hand-off at minute 5 beats a perfect one at minute 50.</li></ul>`,
      res: ["letsdefend"],
      practice: `<ol><li>Write three escalation hand-offs from your labs and mark each against the rules above (the course asks for each to be reviewed against the rubric).</li></ol>`,
      ex: { type: "text", prompt: "Write a short escalation hand-off (6–10 lines) for: an attacker signed in to s.mendes's account from 203.0.113.90 at 08:19 after s.mendes submitted credentials to a phishing page at 08:12; you have not yet checked mailbox rules.",
        keys: [["s\\.mendes", "names the account"], ["203\\.0\\.113\\.90", "names the attacker IP"], ["08:1[29]", "gives times"], ["high|critical", "gives severity"], ["unknown|not yet|not checked|pending", "states what is unknown / not done"], ["revok|reset|session|disable", "states containment done or requested"], ["phish|post|submitted", "states the cause"]],
        model: "ESCALATION — Account takeover: s.mendes — HIGH — 08:25 UTC. What: s.mendes submitted credentials to cv-corp-support[.]example at 08:12 (proxy POST); successful sign-in to s.mendes from 203.0.113.90 (unfamiliar location, MFA satisfied by token) at 08:19. Known: the account is in attacker hands since 08:19. Suspected: adversary-in-the-middle kit (token replay). Unknown: mailbox rules, MFA method changes, OAuth consents, mail sent as s.mendes, other victims. Done: none yet on the account — requesting session revocation and password reset now (IAM/Tier 2 per playbook). IOCs: cv-corp-support[.]example, 203.0.113.90." },
      done: ["Exercise submitted", "Three escalation hand-offs written and reviewed against the rubric"] },
  ];

  L["c10.7"] = [
    { id: "c10-7-a", t: "Documentation and ticket hygiene", mins: 60,
      obj: ["Take notes as you go, with times and sources", "Use one write-up structure for every case", "Write for analyst, manager and user audiences"],
      body: `
<h4>Notes as you go</h4><p>Time-stamped, terse, in the ticket: “09:44 searched proxy for docs-view.example 7d — 3 users (list)”. Your memory at the end of a shift is not evidence.</p>
<h4>The write-up structure</h4><ol><li>Summary (2–3 sentences: what, where, verdict, severity)</li><li>Timeline (UTC, cited)</li><li>Evidence</li><li>Verdict and reasoning</li><li>Scope (affected entities; what was checked and not)</li><li>Actions taken / recommended</li><li>IOCs and ATT&amp;CK</li></ol>
<h4>Three audiences</h4><table class="t stack"><tbody>
<tr><td><b>Analyst</b></td><td>Everything above, with queries and event IDs.</td></tr>
<tr><td><b>Manager</b></td><td>Impact, risk, decisions needed, time to resolve — no event IDs. “One finance laptop infected and isolated; no evidence of spread; decision needed on notifying the bank.”</td></tr>
<tr><td><b>User</b></td><td>What happened to them, what to do, reassurance, no blame, no IOCs. “The email you reported was a phishing attempt; we have removed it and reset your password — please sign in again and set up your authenticator.”</td></tr></tbody></table>`,
      res: ["letsdefend"],
      practice: `<ol><li>Rewrite one of your case write-ups in all three versions. Use the analyst version for your 01-Live-SOC-Monitoring project.</li></ol>`,
      ex: { type: "text", prompt: "Write the two-sentence manager version of: malware executed on CV-SAL-WS02 at 09:15, beaconed to C2, swept SMB, uploaded 61 MB to a file host at 11:20; host isolated at 12:05; Tier 2 investigating the file server.",
        keys: [["one|single|sales (laptop|workstation|pc)", "names the scope in plain words"], ["isolat|contain", "says it is contained"], ["data|61 ?mb|upload|information", "states possible data loss"], ["decision|need|notify|legal|privacy|investigat", "states the next decision or status"], ["^(?![\\s\\S]*(T1\\d{3}|4688|sha-?256))", "avoids event IDs, hashes and technique IDs"]],
        model: "A sales workstation was infected with malware this morning and has been isolated; about 61 MB of data was sent to an external file-sharing site before containment, and the team is now establishing what that data was and whether the file server was accessed. We will confirm by end of day whether any customer or personal data is involved, which would trigger the privacy notification process." },
      done: ["Exercise submitted", "One case written for analyst, manager and user"] },
  ];

  L["c10.8"] = [
    { id: "c10-8-a", t: "Communication under pressure", mins: 50,
      obj: ["Question a user without tipping off an attacker", "Give status updates on a predictable rhythm", "Hand over a shift so nothing is lost"],
      body: `
<h4>Talking to users</h4><ul><li>Use a channel the attacker cannot see: if the mailbox may be compromised, phone the user on a known number or speak in person — not by email or chat on the suspect account.</li><li>Ask open, neutral questions: “Did you open any attachments this morning?” not “Did you click the phishing link?”.</li><li>Do not reveal what you know in a way that could warn an insider or an attacker reading along.</li><li>No blame: users who feel blamed stop reporting.</li></ul>
<h4>Status updates</h4><p>During an incident, update on a rhythm (e.g. every 30 minutes) even when nothing changed: “No change — still scoping the file server, next update 10:30.” Predictability reduces interruptions.</p>
<h4>Shift handover</h4><pre class="log">Open: INC-1042 ransomware cv-fs01 — Tier 2 owns; my part done; IOC hunt query saved as "INC-1042 svc.exe"
Watch: CV-SAL-LT09 24 h watch after quarantined downloader (ends 10:02 tomorrow)
Waiting: user callback from p.nair re BEC (asked to call SOC line)
Noise: scanner window 02:00–06:00 Sunday — expect port-scan alerts</pre>`,
      res: ["letsdefend"],
      practice: `<ol><li>Write your own handover template and use it at the end of every study session for a week.</li></ol>`,
      ex: { type: "mcq", prompt: "You suspect a.lee's mailbox is attacker-controlled. How do you ask a.lee whether they entered their password anywhere?",
        o: ["Email a.lee", "Message a.lee on Teams from your account to theirs", "Phone a.lee on the number in the HR directory (or speak in person) and ask neutral questions", "Wait for a.lee to contact you"],
        a: 2, model: "Option 3. Email and chat tied to the compromised account may be read by the attacker; an out-of-band channel with a known number avoids tipping them off." },
      done: ["Exercise submitted", "Handover template written and used for a week"] },
  ];

  Q["c10.1"] = [
    { q: "What decides queue order most?", o: ["Arrival time", "Whether harm is happening now and the blast radius", "Tool severity alone", "Alert name"], a: 1, why: "Impact and time-sensitivity." },
    { q: "An investigation will exceed SLA. You:", o: ["Stay silent", "Update the ticket with what you know and what is next", "Close it", "Lower the severity"], a: 1, why: "Silence is the breach." },
    { q: "A “Medium” for mass renames on a share vs a “High” for a quarantined test file:", o: ["High first", "Medium first — ransomware in progress", "Equal", "Neither"], a: 1, why: "Severity is an input." },
    { q: "Duplicates should be:", o: ["Deleted", "Linked to the main ticket", "Ignored", "Escalated separately"], a: 1, why: "Hygiene and traceability." },
  ];
  Q["c10.2"] = [
    { q: "The rule's behaviour did not happen. Verdict?", o: ["TP", "False positive", "BTP", "Undetermined"], a: 1, why: "Rule logic or data was wrong." },
    { q: "Approved scanner triggers a scan rule. Verdict?", o: ["FP", "Benign true positive", "TP", "Critical"], a: 1, why: "Real, detected, authorised." },
    { q: "Why keep FP and BTP separate?", o: ["Reporting style", "FPs reveal broken rules or data; BTPs reveal scoping needs", "No reason", "Compliance only"], a: 1, why: "Different fixes." },
    { q: "Step after “did it happen?” in the framework:", o: ["Severity", "Is it authorised or expected?", "Write IOCs", "Close"], a: 1, why: "Decides BTP vs TP." },
  ];
  Q["c10.3"] = [
    { q: "Base rates tell you:", o: ["The verdict", "How hard to look and the usual benign explanation", "The severity", "Nothing"], a: 1, why: "Prior, not proof." },
    { q: "Main cost of over-escalation?", o: ["None", "Tier 2 time and trust in your escalations", "Licence", "Disk"], a: 1, why: "Noise degrades the system." },
    { q: "A confident close includes:", o: ["“Looks fine”", "The benign explanation and evidence ruling out the malicious one", "A screenshot", "Nothing"], a: 1, why: "Evidence either way." },
    { q: "Escalating when you genuinely cannot tell is fine if:", o: ["Never", "You state what you checked and what is missing", "It is Friday", "The user insists"], a: 1, why: "Not checking is the failure." },
  ];
  Q["c10.4"] = [
    { q: "Best join key across sources?", o: ["Time alone", "Shared entities: user, host, IP, hash, domain", "Alert name", "Severity"], a: 1, why: "Entities connect evidence." },
    { q: "First thing to normalise in a multi-source timeline?", o: ["Colours", "Time zone (UTC)", "Field names", "Severity"], a: 1, why: "Order depends on it." },
    { q: "Weak join key:", o: ["Username", "A NAT/shared IP used by many users", "Hash", "Hostname"], a: 1, why: "Many unrelated users share it." },
    { q: "Three medium alerts on one account forming a chain should become:", o: ["Three tickets", "One incident with linked alerts", "Closed", "Low"], a: 1, why: "Correlated story." },
  ];
  Q["c10.5"] = [
    { q: "Ransomware encrypting a shared drive is:", o: ["Medium", "Critical", "Low", "High"], a: 1, why: "Active and business-impacting." },
    { q: "Phish delivered and purged, nobody clicked:", o: ["High", "Low", "Critical", "Medium"], a: 1, why: "Contained, no interaction." },
    { q: "Why record your own severity separately from the tool's?", o: ["Style", "Tool severity is generic; yours reflects evidence and impact", "Required by SIEM", "No reason"], a: 1, why: "Meaningful ratings." },
    { q: "Raise a level when:", o: ["The user is annoying", "Crown-jewel assets, privileged accounts or regulated data are involved", "It is late", "Always"], a: 1, why: "Impact modifiers." },
  ];
  Q["c10.6"] = [
    { q: "Most useful three lines in a hand-off?", o: ["Greeting, signature, date", "Known, suspected, unknown", "IOCs only", "Tool names"], a: 1, why: "They direct Tier 2's work." },
    { q: "When should a high-impact incident be escalated?", o: ["After you solve it", "Early, with what you have", "Next shift", "Never"], a: 1, why: "Minutes matter." },
    { q: "Why list what you did NOT do?", o: ["Blame", "So nobody assumes it was done", "Length", "Policy"], a: 1, why: "Avoids dangerous assumptions." },
    { q: "Evidence lines should contain:", o: ["Adjectives", "Sources, times and specifics", "Opinions", "Emojis"], a: 1, why: "Checkable claims." },
  ];
  Q["c10.7"] = [
    { q: "A manager update should avoid:", o: ["Impact", "Event IDs and hashes", "Decisions needed", "Time to resolve"], a: 1, why: "Different audience." },
    { q: "Notes should be taken:", o: ["At the end of the shift", "As you go, time-stamped, in the ticket", "Never", "Only for TPs"], a: 1, why: "Memory is not evidence." },
    { q: "A user message should include:", o: ["IOCs", "What happened to them and what to do, without blame", "Technique IDs", "Other users' names"], a: 1, why: "Clear and supportive." },
    { q: "Scope section states:", o: ["Feelings", "Affected entities and what was and was not checked", "The weather", "Tools used"], a: 1, why: "Prevents assumed coverage." },
  ];
  Q["c10.8"] = [
    { q: "Contacting a user whose mailbox may be compromised:", o: ["Email", "Out-of-band: phone on a known number or in person", "Chat on their account", "Don't"], a: 1, why: "Avoid tipping off the attacker." },
    { q: "Status updates during an incident should be:", o: ["Only when something changes", "On a predictable rhythm, even when nothing changed", "Never", "Hourly emails to all staff"], a: 1, why: "Reduces interruptions." },
    { q: "A shift handover lists:", o: ["Only closed tickets", "Open items with owners, watches, things awaited, expected noise", "Nothing", "Lunch orders"], a: 1, why: "Nothing falls through." },
    { q: "Good question to a user:", o: ["“Why did you click the phishing link?”", "“Did you open any attachments or links this morning?”", "“Are you the attacker?”", "None"], a: 1, why: "Neutral and non-blaming." },
  ];
})(window.SOC);
