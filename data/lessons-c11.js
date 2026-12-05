/* Course 11 — SOC L1 simulation (capstone): lessons and module checkpoints */
window.SOC = window.SOC || {};
(function (S) {
  S.lessons = S.lessons || {}; S.quizzes = S.quizzes || {};
  const L = S.lessons, Q = S.quizzes;

  L["c11.1"] = [
    { id: "c11-1-a", t: "Week 25: running a shift simulation honestly", mins: 60,
      obj: ["Build five unseen, shuffled shift queues of 10–15 alerts", "Run each shift under the rules: clock, no hints, no stopping half-way, a verdict for every alert", "Log time per alert and compute the capstone metrics"],
      body: `
<h4>Building the queues (before week 25)</h4><ol><li>Collect 60–75 alerts/scenarios you have <b>not</b> seen: LetsDefend free-tier alerts, CyberDefenders free labs, TryHackMe SOC L1 capstone challenges (paid subscription), Blue Team Labs Online free investigations, and the academy's capstone practice queue.</li><li>Write each on a card (title + link), shuffle, deal five piles of 10–15. Do not look at the piles' contents in advance.</li></ol>
<h4>Shift rules (from the curriculum)</h4><ul><li>Three hours, a visible clock.</li><li>No walkthroughs, no hints, no answer pages until the shift ends.</li><li>Never stop an alert half-finished: reach a documented verdict, even “escalated — unknown because …”.</li><li>Log start and end time for every alert.</li></ul>
<h4>The shift log</h4><pre class="log">shift | alert | source | start | end | mins | verdict | sev | escalated | evidence cited (Y/N) | correct? (after marking)</pre>
<h4>Marking (after the shift)</h4><p>Compare with the official answers. Compute: verdict accuracy, over-escalation rate (escalated but benign ÷ all escalations), missed critical TPs, median minutes for routine alerts, and the share of claims tied to evidence. These are the capstone rubric numbers (≥85%, &lt;10%, zero, &lt;15 min, every claim).</p>`,
      res: ["letsdefend", "cyberdef", "btlo", "thm"],
      practice: `<ol><li>Build the five shift piles.</li><li>Run shift 1 with the academy's capstone practice queue as a warm-up, then your own piles on the following days.</li><li>Fill in the shift log and compute the metrics after each shift.</li></ol>`,
      ex: { type: "text", prompt: "After shift 2 your log shows: 13 alerts, 10 verdicts correct, 5 escalations of which 2 were benign, 0 missed critical TPs, median routine triage 19 minutes. Compute the rubric numbers, say which criteria you failed, and which course the failures trace to.",
        keys: [["77|76\\.9|10/13", "computes verdict accuracy ≈ 77%"], ["40 ?%|2/5|0\\.4", "computes over-escalation 2/5 = 40%"], ["accuracy|85", "identifies the accuracy failure"], ["over-?escalat", "identifies the over-escalation failure"], ["19|median|time|15 min", "identifies the time failure"], ["c10|c3|c6|10\\.3", "traces failures to C10 (and C3/C6)"]],
        model: "Verdict accuracy 10/13 ≈ 77% (fails ≥85%); over-escalation 2/5 = 40% (fails <10%); missed critical TPs 0 (passes); median routine 19 min (fails <15). The curriculum's fail note traces verdict accuracy to C3 or C6 (depending on the alert types missed), over-escalation to C10 (especially C10.3), and slow routine triage usually to an unpractised question order (C10.2). Re-sit the relevant course assessment, then re-run with fresh alerts." },
      done: ["Exercise submitted", "Five shift piles built", "At least one shift run and marked with the log"] },
  ];

  L["c11.2"] = [
    { id: "c11-2-a", t: "Week 26: the full incident, alone", mins: 60,
      obj: ["Investigate a multi-stage intrusion end to end without help", "Produce timeline, ATT&CK mapping, IOC list, impact, hand-off and remediation", "Write the capstone incident report"],
      body: `
<figure><svg class="dia" viewBox="0 0 640 110" role="img" aria-label="Capstone incident stages">
<rect class="d1" x="5" y="35" width="115" height="44" rx="6"/><text x="13" y="62" font-size="12">Email (access)</text>
<rect class="d2" x="130" y="35" width="120" height="44" rx="6"/><text x="138" y="62" font-size="12">Endpoint (exec)</text>
<rect class="d3" x="260" y="35" width="120" height="44" rx="6"/><text x="268" y="62" font-size="12">Credentials</text>
<rect class="d4" x="390" y="35" width="120" height="44" rx="6"/><text x="398" y="62" font-size="12">Lateral movement</text>
<rect class="d1" x="520" y="35" width="115" height="44" rx="6"/><text x="528" y="62" font-size="12">Exfil (attempt)</text>
<path class="dl" d="M120 57h10M250 57h10M380 57h10M510 57h10"/></svg></figure>
<h4>Choosing the incident</h4><p>A multi-stage dataset you have not worked: a CyberDefenders or BTLO scenario with email, endpoint and network evidence, BOTS v2 attack-only if you did v3 in C6, or the academy's capstone practice incident as a rehearsal first.</p>
<h4>The report (repository <code>capstone-incident-investigation</code>)</h4><ol><li>Executive summary (manager audience)</li><li>Timeline with causation — each step cites a log line or artefact</li><li>ATT&amp;CK mapping per step</li><li>IOC list (defanged), with which are still useful</li><li>Impact assessment: hosts, accounts, data, business effect, what is unknown</li><li>Escalation hand-off as you would have sent it on day one</li><li>Remediation recommendations: immediate, short term, long term</li><li>Appendix: queries and evidence</li></ol>
<p>Rubric reminder: every claim cited; order and causation correct; a second person could act on it without asking you anything.</p>`,
      res: ["cyberdef", "btlo", "bots3", "attack"],
      practice: `<ol><li>Rehearse on the academy's capstone practice incident (timed, unseen if possible).</li><li>Then work your chosen external incident over several days and write the report.</li></ol>`,
      ex: { type: "mcq", prompt: "Your capstone timeline has every event right but places the lateral movement before the credential dump that provided the password used. What does the rubric say?",
        o: ["Minor — events are correct", "Fails timeline accuracy: correct events in the wrong order mean the causation is not understood", "Only affects the ATT&CK section", "Fine if the IOCs are right"],
        a: 1, model: "Option 2. The rubric requires correct order and causation; the credential dump caused the lateral movement." },
      done: ["Exercise submitted", "Capstone practice incident rehearsed", "Capstone incident report written and published"] },
  ];

  L["c11.3"] = [
    { id: "c11-3-a", t: "Week 27: portfolio consolidation", mins: 45,
      obj: ["Bring every project to the repository standard", "Sanitise evidence safely", "Write recruiter summaries and rewrite CV and LinkedIn around investigations"],
      body: `
<h4>Each repository</h4><ul><li>README: what it is, what you did, tools, key findings, one screenshot, what you would do differently.</li><li>A one-paragraph recruiter summary at the top, in plain language.</li><li>Sanitised evidence: no real personal data, no company names, internal IPs replaced if from a real environment, attacker infrastructure defanged; no live malware.</li><li>Clear structure: <code>/report</code>, <code>/evidence</code>, <code>/queries</code>.</li></ul>
<h4>CV and LinkedIn</h4><p>Lead with demonstrated investigations, not course names: “Investigated a simulated multi-stage intrusion (phishing → credential dumping → lateral movement); produced timeline, ATT&amp;CK mapping and Tier 2 hand-off — link.” Use the numbers from your capstone log honestly (alerts triaged, accuracy).</p>
<p>The academy's Portfolio and Job readiness pages hold the repository rules and profile checklist from your curriculum.</p>`,
      res: ["attack", "nav"],
      practice: `<ol><li>Go through each project in the Portfolio page and tick its rubric.</li><li>Rewrite your CV headline section and LinkedIn About around three investigations.</li></ol>`,
      ex: { type: "text", prompt: "Write a recruiter summary (3–4 sentences, no jargon beyond the essentials) for your phishing analysis project (ten samples analysed, one benign correctly identified, a reusable report template, checklist that improved between sample 5 and 15).",
        keys: [["ten|10", "states the number of samples"], ["benign|legitimate|false positive", "mentions the benign sample correctly identified"], ["template|report", "mentions the report template"], ["checklist|process|improv|matur", "mentions the improved process"], ["^(?![\\s\\S]*(T1\\d{3}|dkim=|sha-?256))", "avoids heavy jargon"]],
        model: "I analysed ten real phishing emails end to end — sender authentication, links, attachments and who was affected — and wrote each up in a standard report a security team could act on. One of the ten was a legitimate email, and I showed why rather than blocking it. My triage checklist changed noticeably between the fifth and fifteenth sample; both versions are included to show how my process matured." },
      done: ["Exercise submitted", "Every project meets the repository rubric", "CV and LinkedIn rewritten"] },
  ];

  L["c11.4"] = [
    { id: "c11-4-a", t: "Week 28: job-readiness evaluation and applications", mins: 45,
      obj: ["Complete the final readiness evaluation honestly", "Rehearse the technical interview task and the common questions", "Send your first applications in week 28"],
      body: `
<h4>The interview task</h4><p>Most L1 technical interviews give you a SIEM or a set of logs and say “find out what happened”, or walk you through an alert verbally. Practise thinking aloud with the C10.2 question order: claim → did it happen → authorised? → how far → impact → action → document.</p>
<h4>Questions to rehearse</h4><ul><li>Walk me through how you triage a phishing report.</li><li>What is the difference between a false positive and a benign true positive?</li><li>An alert says PowerShell ran with an encoded command — what do you do?</li><li>Tell me about an investigation you are proud of (your capstone).</li><li>When would you not isolate a host?</li></ul>
<h4>Applications</h4><p>The curriculum is explicit: you apply in week 28, not after it. Track applications, tailor the first lines to each job's tools (Splunk/Sentinel/EDR named in the advert), and link the capstone report.</p>
<p>The Job readiness page in this academy holds your curriculum's readiness checklist and interview list; work through it this week.</p>`,
      res: ["letsdefend", "thm"],
      practice: `<ol><li>Do two mock interviews (a friend, a mentor, or recorded alone) using the questions above and the Job readiness page.</li><li>Send your first applications this week and log them.</li></ol>`,
      ex: { type: "text", prompt: "Answer aloud, then write in 5–7 sentences: “An alert says PowerShell ran with an encoded command on a finance workstation. What do you do?”",
        keys: [["decode|base64|cyberchef|utf-16", "decodes the command"], ["parent|tree|who started|spawned", "checks the parent / process tree"], ["user|account", "checks the user"], ["network|connect|download|c2", "checks network activity"], ["approved|expected|ticket|admin|benign", "checks whether it is expected"], ["isolat|escalat|contain", "states containment/escalation conditions"], ["document|write|note|ticket", "documents"]],
        model: "First I read what the rule detected and open the process tree: which process started PowerShell and under which user — Word or a browser as the parent is very different from an IT management agent. I decode the base64 (UTF-16LE) in CyberChef to see what it actually does. Then I check what followed: network connections, files written, child processes, persistence such as tasks or Run keys. I check whether it is expected — a known deployment tool, a change ticket, prevalence across devices. If it downloaded or ran something and talked to an unknown host, it is a true positive: I isolate the workstation if the playbook allows and escalate with the evidence; if it is an approved script, I close it as a benign true positive with the deciding facts. Either way I document the decoded command and my reasoning in the ticket." },
      done: ["Exercise submitted", "Two mock interviews done", "First applications sent and logged"] },
  ];

  Q["c11.1"] = [
    { q: "Capstone over-escalation threshold?", o: ["Under 25%", "Under 10%", "Under 50%", "None"], a: 1, why: "From the capstone rubric." },
    { q: "During a shift, an alert is taking long. You:", o: ["Skip it and come back", "Reach a documented verdict, even “escalated — unknown because …”", "Look up the walkthrough", "Stop the clock"], a: 1, why: "No stopping half-way." },
    { q: "Why shuffle the queues in advance?", o: ["Fun", "So you do not know what is coming — like a real shift", "Faster", "Required by LetsDefend"], a: 1, why: "Unseen and mixed." },
    { q: "Median routine triage target?", o: ["Under 5 min", "Under 15 min", "Under 60 min", "No target"], a: 1, why: "Real queues have SLAs." },
  ];
  Q["c11.2"] = [
    { q: "The capstone incident runs from:", o: ["One alert", "Email initial access through endpoint execution, credential access, lateral movement and attempted exfiltration", "Only network logs", "A CTF answer sheet"], a: 1, why: "From the curriculum." },
    { q: "Which section is written for a manager?", o: ["Appendix", "Executive summary", "IOC list", "Queries"], a: 1, why: "Audience-specific." },
    { q: "Every claim in the report must be:", o: ["Short", "Tied to a log line or artefact", "In ATT&CK", "Bold"], a: 1, why: "An uncited claim is an opinion." },
    { q: "Remediation recommendations should cover:", o: ["Only today", "Immediate, short term and long term", "Only tools to buy", "Nothing"], a: 1, why: "Actionable horizons." },
  ];
  Q["c11.3"] = [
    { q: "What goes at the top of each README?", o: ["Licence", "A one-paragraph plain-language recruiter summary", "Raw logs", "A meme"], a: 1, why: "Recruiters skim." },
    { q: "Never publish:", o: ["Defanged attacker domains", "Real personal data or live malware", "Your methodology", "Screenshots of your own lab"], a: 1, why: "Sanitise." },
    { q: "CV bullets should lead with:", o: ["Course names", "Demonstrated investigations with links", "Hobbies", "Tool lists only"], a: 1, why: "Evidence over claims." },
    { q: "Week 27 includes new technical learning?", o: ["Yes", "No — consolidation only", "Only KQL", "Only Splunk"], a: 1, why: "From the curriculum." },
  ];
  Q["c11.4"] = [
    { q: "When do you apply?", o: ["After week 28", "In week 28", "After a certification", "Next year"], a: 1, why: "The curriculum is explicit." },
    { q: "Best way to answer an alert walk-through question?", o: ["Name tools", "Think aloud through a fixed question order", "Guess fast", "Say you would escalate"], a: 1, why: "Shows process." },
    { q: "When would you not isolate a host?", o: ["Never", "When evidence shows no execution, the activity is approved, or it is a server needing a business decision", "Always", "On Mondays"], a: 1, why: "C9.4." },
    { q: "Tailor each application by:", o: ["Changing your name", "Matching the tools named in the advert and linking relevant work", "Sending the same CV", "Adding emojis"], a: 1, why: "Relevance." },
  ];
})(window.SOC);
