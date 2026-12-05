/* Course 8 — Threat intelligence, IOCs and ATT&CK: lessons and module checkpoints */
window.SOC = window.SOC || {};
(function (S) {
  S.lessons = S.lessons || {}; S.quizzes = S.quizzes || {};
  const L = S.lessons, Q = S.quizzes;

  L["c8.1"] = [
    { id: "c8-1-a", t: "The indicator lifecycle and the Pyramid of Pain", mins: 60,
      obj: ["Define IOC, IOA and TTP and give an example of each", "Explain the Pyramid of Pain and why hashes expire and behaviours do not", "Give every indicator an age and a context"],
      body: `
<figure><svg class="dia" viewBox="0 0 640 220" role="img" aria-label="Pyramid of Pain">
<polygon class="d4" points="320,10 360,45 280,45"/><text x="372" y="35" font-size="12">TTPs — tough</text>
<polygon class="d3" points="280,45 360,45 390,75 250,75"/><text x="400" y="65" font-size="12">Tools — challenging</text>
<polygon class="d2" points="250,75 390,75 420,105 220,105"/><text x="430" y="95" font-size="12">Network / host artifacts — annoying</text>
<polygon class="d1" points="220,105 420,105 450,135 190,135"/><text x="460" y="125" font-size="12">Domain names — simple</text>
<polygon class="d1" points="190,135 450,135 480,165 160,165"/><text x="490" y="155" font-size="12">IP addresses — easy</text>
<polygon class="d1" points="160,165 480,165 510,195 130,195"/><text x="520" y="185" font-size="12">Hash values — trivial</text>
<text x="10" y="100" font-size="12">Pain caused to the</text><text x="10" y="116" font-size="12">attacker when you</text><text x="10" y="132" font-size="12">detect and deny it ↑</text></svg><figcaption>After David Bianco's Pyramid of Pain (linked below).</figcaption></figure>
<ul><li><b>IOC</b> (indicator of compromise): an artefact showing something happened — hash, IP, domain, URL, file path, registry key, mutex.</li><li><b>IOA / behaviour</b>: what the attacker is doing — Office spawning PowerShell, LSASS memory read by an unusual process.</li><li><b>TTP</b>: tactics, techniques and procedures — the attacker's method (ATT&amp;CK describes these).</li></ul>
<h4>Why hashes expire</h4><p>Changing one byte changes the hash; builders produce a new hash per victim. IPs and domains are rented and dropped within days or weeks, and later reassigned to innocent owners. Behaviours and tools change slowly because changing them costs the attacker effort. Detections higher on the pyramid last longer.</p>
<h4>Lifecycle</h4><ol><li><b>Observed</b> in an incident or received in a feed — with source, date and context.</li><li><b>Enriched and judged</b> (C8.2) — verdict with a confidence.</li><li><b>Used</b> — blocked, hunted, watch-listed.</li><li><b>Aged out</b> — reviewed or expired (IPs after weeks, domains after months), because a stale block list causes outages and false positives.</li></ol>`,
      res: ["pyramid", "attack"],
      practice: `<ol><li>Read Bianco's Pyramid of Pain post.</li><li>Take the IOC list from one of your C4 or C5 write-ups and place each item on the pyramid. Add one behaviour-level detection idea for the same incident.</li></ol>`,
      ex: { type: "text", prompt: "From one incident you have: a SHA-256 of the dropper, the C2 IP, the C2 domain, the scheduled task name “SysCheck”, and the behaviour “PowerShell with -enc launched by a scheduled task at logon”. Rank them by how long they will stay useful as detections and explain the ranking.",
        keys: [["hash|sha", "puts the hash lowest / shortest-lived"], ["ip", "puts the IP low"], ["domain", "places the domain just above the IP"], ["task|syscheck|artifact|artefact", "places the task name as a host artefact"], ["behaviou?r|ttp|scheduled task.*powershell|powershell.*task", "puts the behaviour highest"], ["change|recompil|cheap|rent|cost|effort", "explains it by the attacker's cost to change"]],
        model: "Longest-lived first: (1) the behaviour — PowerShell with an encoded command launched from a scheduled task at logon — because changing technique costs the attacker real effort; (2) the task name SysCheck — a host artefact, easy to rename but often reused; (3) the C2 domain — cheap to replace but takes registration and setup; (4) the C2 IP — rented and swapped quickly, and may later belong to someone innocent; (5) the hash — a one-byte change or a rebuild makes it useless. Use all of them now, but build the lasting detection on (1)." },
      done: ["Exercise submitted", "You placed a real IOC list on the pyramid and wrote one behaviour detection"] },
  ];

  L["c8.2"] = [
    { id: "c8-2-a", t: "Enrichment, read sceptically", mins: 90,
      obj: ["Use VirusTotal, AbuseIPDB, URLhaus, Shodan, whois and passive DNS", "State a verdict with a confidence level and the reason", "Avoid the five classic misreadings"],
      body: `
<table class="t stack"><thead><tr><th>Source</th><th>Good for</th><th>Misreading to avoid</th></tr></thead><tbody>
<tr><td data-l="Source"><b>VirusTotal</b></td><td data-l="Good for">Engine consensus, family labels, first-seen date, relations (contacted domains, dropped files), community comments</td><td data-l="Avoid">“3/70 = clean” or “3/70 = malicious”. Low counts happen for fresh malware and for odd engine false positives; read <i>which</i> engines and <i>what</i> labels (PUA, Generic, heuristic)</td></tr>
<tr><td data-l="Source"><b>AbuseIPDB</b></td><td data-l="Good for">Crowd reports of abusive IPs (brute force, scanning, spam) with categories and dates</td><td data-l="Avoid">Scanning reports on cloud/VPN IPs are common and old reports may predate the current tenant</td></tr>
<tr><td data-l="Source"><b>URLhaus / MalwareBazaar</b></td><td data-l="Good for">Curated malware URLs and samples with tags</td><td data-l="Avoid">An old URLhaus entry on a big shared host (e.g. a file-sharing site) does not make the whole host malicious</td></tr>
<tr><td data-l="Source"><b>Shodan</b></td><td data-l="Good for">What an IP exposes: ports, banners, certificates (e.g. a default C2 framework certificate)</td><td data-l="Avoid">Open ports are not malice</td></tr>
<tr><td data-l="Source"><b>whois / passive DNS</b></td><td data-l="Good for">Domain age, registrar; which domains share an IP over time</td><td data-l="Avoid">One IP hosting thousands of domains is shared hosting — the IP is not an IOC</td></tr></tbody></table>
<h4>Verdict format</h4><pre class="log">198.51.100.150 — Malicious, HIGH confidence. Served the second-stage PE (files.log) and is listed on URLhaus
for the same campaign since 2026-12-01; no shared-hosting footprint (2 domains in pDNS).</pre>
<p>Confidence reflects the evidence: <b>high</b> = your own telemetry shows harm and sources agree; <b>medium</b> = strong signals but not direct proof; <b>low</b> = weak or conflicting. “Unknown” is a legitimate answer for an indicator with no data and no internal behaviour.</p>
<h4>Your own telemetry outranks reputation</h4><p>A domain with 0/94 that your host beacons to every 300 s is more suspicious than a domain with 4/94 that 300 hosts visit for normal work. Internal behaviour plus context beats engine counts.</p>
<div class="callout warn">Look up — do not visit. Never browse to a suspicious URL from your workstation, and remember that submitting a URL or file to a public service can alert the attacker or leak data (C5.4).</div>`,
      res: ["vt", "abuseip", "urlhaus", "shodan", "bazaar"],
      practice: `<ol><li>Enrich twenty indicators (from your earlier labs, MTA exercises and public feeds). For each write one line: verdict, confidence, reason.</li><li>Mark which ones your first instinct would have got wrong.</li></ol>`,
      ex: { type: "text", prompt: "Give verdict, confidence and reason for: (a) IP 198.51.100.10 — VT 3/94 from obscure engines, passive DNS shows 1,800 domains on it, 40 of your hosts download software updates from it daily; (b) domain new-docs-share.example — VT 0/94, registered yesterday, one of your hosts POSTed a login form to it 10 minutes after a user clicked an email link.",
        keys: [["shared|cdn|hosting|1,?800", "recognises (a) as shared infrastructure"], ["benign|not actionable|no action|do not block|don.t block", "does not call (a) malicious / does not block it"], ["collateral|break|updates|40 hosts", "names the collateral damage of blocking (a)"], ["malicious", "calls (b) malicious"], ["high|medium", "gives (b) a medium/high confidence"], ["post|credential|form|login", "uses the internal POST as the reason for (b)"], ["0/94|new|yesterday|fresh|age", "explains why 0/94 does not clear (b)"]],
        model: "(a) Benign / not actionable, medium confidence: a shared CDN address hosting ~1,800 domains, with stray low-quality detections and normal business use by 40 hosts. Blocking it would break updates; if something specific on it is bad, block that URL or domain instead. (b) Malicious, high confidence: registered yesterday (0/94 is expected for brand-new infrastructure) and your own proxy shows a credential POST from a host right after a user clicked an email link — internal behaviour outweighs the empty reputation." },
      done: ["Exercise submitted", "Twenty indicators enriched with verdict, confidence and reason (course lab)"] },
  ];

  L["c8.3"] = [
    { id: "c8-3-a", t: "ATT&CK structure and mapping behaviour to IDs", mins: 70,
      obj: ["Explain tactics, techniques, sub-techniques and procedures", "Map an observed behaviour to the most specific correct ID", "Avoid mapping guesses as facts"],
      body: `
<table class="t stack"><thead><tr><th>Level</th><th>Question it answers</th><th>Example</th></tr></thead><tbody>
<tr><td data-l="Level"><b>Tactic</b> (TA00xx)</td><td data-l="Q">Why — the attacker's goal at that step</td><td data-l="Ex">TA0003 Persistence</td></tr>
<tr><td data-l="Level"><b>Technique</b> (T1xxx)</td><td data-l="Q">How, in general</td><td data-l="Ex">T1053 Scheduled Task/Job</td></tr>
<tr><td data-l="Level"><b>Sub-technique</b> (T1xxx.00y)</td><td data-l="Q">How, specifically</td><td data-l="Ex">T1053.005 Scheduled Task</td></tr>
<tr><td data-l="Level"><b>Procedure</b></td><td data-l="Q">What this actor actually did</td><td data-l="Ex">schtasks /create /tn SysCheck /sc onlogon /ru SYSTEM …</td></tr></tbody></table>
<h4>Mapping method</h4><ol><li>Write the observed behaviour in one sentence with its evidence.</li><li>Ask which tactic it serves (the same technique can serve several tactics: a scheduled task can be Execution, Persistence or Privilege Escalation).</li><li>Search ATT&amp;CK for the technique; pick the most specific sub-technique the evidence supports.</li><li>If the evidence only supports the parent technique, map to the parent. Do not guess the sub-technique.</li></ol>
<h4>Common mappings from earlier courses</h4><table class="t stack"><tbody>
<tr><td>Password spray (C3)</td><td>T1110.003 Brute Force: Password Spraying</td></tr>
<tr><td>Valid account used after guessing</td><td>T1078 Valid Accounts</td></tr>
<tr><td>Encoded PowerShell</td><td>T1059.001 PowerShell + T1027 Obfuscated Files or Information</td></tr>
<tr><td>Service created for persistence</td><td>T1543.003 Windows Service</td></tr>
<tr><td>Kerberoasting (C3)</td><td>T1558.003 Kerberoasting</td></tr>
<tr><td>Phishing link (C5)</td><td>T1566.002 Spearphishing Link</td></tr>
<tr><td>certutil download</td><td>T1105 Ingress Tool Transfer</td></tr>
<tr><td>Upload to cloud file host</td><td>T1567.002 Exfiltration to Cloud Storage</td></tr></tbody></table>`,
      res: ["attack", "attackLm", "attackKerb"],
      practice: `<ol><li>Map one of your earlier investigations (C3 or C6) to ATT&amp;CK IDs, one line per behaviour with its evidence.</li></ol>`,
      ex: { type: "text", prompt: "Map each behaviour to the most specific ATT&CK ID you can justify: (1) <code>schtasks /create /tn SysCheck /sc onlogon /ru SYSTEM /tr \"powershell -nop -w hidden -enc …\"</code>; (2) 30 failed logons on one account followed by a success; (3) <code>certutil -urlcache -split -f http://…/a.exe</code>; (4) rar.exe archiving a folder with a password before an upload.",
        keys: [["t1053\\.005", "maps (1) to T1053.005"], ["t1059\\.001|t1027", "adds PowerShell/obfuscation for (1)"], ["t1110(\\.001)?", "maps (2) to T1110 / T1110.001"], ["t1078", "adds Valid Accounts for the success"], ["t1105", "maps (3) to T1105"], ["t1560(\\.001)?", "maps (4) to T1560 / T1560.001"]],
        model: "(1) T1053.005 Scheduled Task (persistence/execution), with T1059.001 PowerShell and T1027 for the encoded command. (2) T1110.001 Password Guessing (many tries on one account), then T1078 Valid Accounts for the successful use. (3) T1105 Ingress Tool Transfer (certutil is the procedure; T1218 is not appropriate because certutil is not being used to proxy execution here). (4) T1560.001 Archive via Utility." },
      done: ["Exercise submitted", "One earlier investigation mapped to ATT&CK with evidence per line"] },
  ];

  L["c8.4"] = [
    { id: "c8-4-a", t: "ATT&CK in triage and Navigator layers", mins: 60,
      obj: ["Classify alerts by technique to spot multi-stage activity", "Build a Navigator layer of techniques you have investigated", "Say what the mapping is for — and what it is not for"],
      body: `
<h4>What mapping is for</h4><ul><li><b>Seeing the chain:</b> three alerts on one host mapped to Initial Access → Execution → Persistence is an intrusion, not three unrelated low alerts.</li><li><b>Shared language</b> in hand-offs and reports.</li><li><b>Coverage:</b> which techniques your detections and your skills cover — and which they do not.</li></ul>
<h4>What it is not</h4><ul><li>A score: more techniques does not mean more severe.</li><li>A substitute for evidence: a technique ID in a ticket without the log line is decoration.</li></ul>
<h4>Navigator</h4><p>The ATT&amp;CK Navigator (web, free) colours techniques in a matrix. Create a layer, select the techniques you have personally investigated in labs, add a comment with the lab name, and export the JSON into your portfolio. It is an honest picture of your experience — include it in your README.</p>`,
      res: ["nav", "attack"],
      practice: `<ol><li>Build a Navigator layer of every technique you have investigated so far (C3–C8 labs), with comments.</li><li>Export it as JSON and as an SVG/PNG for your portfolio.</li></ol>`,
      ex: { type: "mcq", prompt: "Three medium alerts on CV-SAL-WS02 within 20 minutes map to T1566.002, T1059.001 and T1053.005. What does the mapping tell you?",
        o: ["Nothing — handle them one by one", "They form a chain (initial access → execution → persistence) on one host and should be handled together as one probable intrusion, escalated", "The host is fine because each is only medium", "Close two as duplicates"],
        a: 1, model: "Option 2. The value of mapping in triage is seeing stages line up on one entity. Individually medium, together they are an intrusion." },
      done: ["Exercise submitted", "Navigator layer of your investigated techniques exported"] },
  ];

  L["c8.5"] = [
    { id: "c8-5-a", t: "Reading threat reports for things you can detect tomorrow", mins: 70,
      obj: ["Extract behaviours, not just IOCs, from a vendor report", "Turn three of them into SIEM queries", "Judge a report's relevance and age"],
      body: `
<h4>Read with three highlighters</h4><ol><li><b>IOCs</b> (hashes, domains, IPs): hunt them once in historic logs; they age fast.</li><li><b>Behaviours</b> (procedures with command lines, parent/child relationships, persistence locations): turn these into detections.</li><li><b>Context</b> (targeted sectors, initial access method, dwell time): does it apply to your organisation?</li></ol>
<h4>From report to query</h4><p>Report sentence: “The actor used <code>rundll32.exe</code> to run a DLL from <code>C:\\ProgramData</code> with an export named <code>Start</code>.”</p>
<pre class="log">SPL:  index=sysmon EventCode=1 Image="*\\rundll32.exe" CommandLine="*\\ProgramData\\*" | table _time host user CommandLine ParentImage
KQL:  DeviceProcessEvents | where FileName =~ "rundll32.exe" and ProcessCommandLine has @"\\ProgramData\\"</pre>
<p>Then ask: how noisy will this be here? Run it over 30 days before proposing it as a rule.</p>
<h4>Judging the report</h4><p>Who wrote it, when, from what visibility; are the IOCs older than a few weeks; does it describe the initial access you actually face (email, VPN, exposed servers)?</p>`,
      res: ["attack"],
      practice: `<ol><li>Pick a current public threat report from a reputable vendor or government advisory (CISA advisories are free).</li><li>Extract three behaviours and write each as an SPL and a KQL query.</li><li>Note how noisy each would be in a typical estate.</li></ol>`,
      ex: { type: "text", prompt: "A report says: “Initial access via ISO attachments containing LNK files; the LNK runs <code>cmd /c start /min powershell -w hidden</code> to download a DLL into %TEMP% and execute it with rundll32.” Write two behaviour detections (plain English or query) and one sentence on their expected noise.",
        keys: [["lnk|explorer.*cmd|cmd.*explorer|shortcut", "detects LNK/explorer launching cmd/powershell"], ["hidden|-w hidden|min", "uses the hidden-window flag"], ["rundll32", "detects rundll32"], ["temp|appdata", "uses the %TEMP% path"], ["iso|mount|vhd", "detects ISO mounting / files from mounted images"], ["noise|false positive|baseline|30 days|admin|legit", "comments on expected noise"]],
        model: "(1) powershell.exe with <code>-w hidden</code> whose parent is cmd.exe launched by explorer.exe (user double-click), especially within a minute of an ISO being mounted (file opened from a mounted drive letter). (2) rundll32.exe loading a DLL from <code>%TEMP%</code> or <code>%APPDATA%</code>: <code>DeviceProcessEvents | where FileName =~ \"rundll32.exe\" and ProcessCommandLine matches regex @\"(?i)\\\\(temp|appdata)\\\\.*\\.dll\"</code>. Noise: (2) is fairly quiet but some installers do it — baseline 30 days and allowlist signed installers; (1) is quiet in most offices but admins' scripts can match." },
      done: ["Exercise submitted", "Three detection ideas from a current public report written as SPL and KQL"] },
  ];

  L["c8.6"] = [
    { id: "c8-6-a", t: "TI platforms: MISP and OpenCTI at awareness level", mins: 45,
      obj: ["Describe what MISP and OpenCTI hold", "Explain why feeds need curation", "Know how an L1 consumes TI in practice"],
      body: `
<ul><li><b>MISP</b>: open-source platform for sharing indicators as <i>events</i> with attributes, tags (TLP, confidence), and sightings; widely used in sharing communities (ISACs, CERTs).</li><li><b>OpenCTI</b>: open-source knowledge graph built on STIX 2.1 — actors, campaigns, malware, techniques, indicators and their relationships.</li><li><b>STIX/TAXII</b>: the standard format and transport for exchanging TI.</li><li><b>TLP</b> (Traffic Light Protocol): CLEAR, GREEN, AMBER, AMBER+STRICT, RED — who you may share with.</li></ul>
<h4>Why curation</h4><p>Raw feeds contain stale IPs, shared hosting, sinkholes, and sometimes legitimate services. Pushing an unfiltered feed into a block list causes outages; pushing it into SIEM matching causes alert floods that teach analysts to ignore TI hits. Good programmes score indicators, expire them, and allowlist known-good (top domains, CDNs, your own ranges).</p>
<h4>As an L1</h4><p>You meet TI as an <b>enrichment panel</b> or a <b>TI-match alert</b> (“host contacted an IP from feed X”). Treat a match as a lead: check the feed's age and confidence, what the host actually did, and whether the indicator is shared infrastructure — exactly the C8.2 discipline.</p>`,
      res: ["misp", "opencti"],
      practice: `<ol><li>Browse the MISP project's public documentation and one public OpenCTI demo or screenshot tour; write five lines on what each would give your SOC.</li></ol>`,
      ex: { type: "mcq", prompt: "A TI-match alert fires: a workstation contacted 198.51.100.10, listed in a feed as “malicious C2 — 2024”. The IP is a large CDN address shared by thousands of sites, and the host was loading a news site. Best handling?",
        o: ["Escalate as C2 — the feed says malicious", "Close as a false positive with the reason (stale entry on shared CDN infrastructure) and report the entry for removal from the feed", "Block the IP", "Isolate the workstation"],
        a: 1, model: "Option 2. Old indicator, shared infrastructure, benign context. Closing with reasons and feeding back to the TI owner improves the feed." },
      done: ["Exercise submitted", "You can explain MISP, OpenCTI, STIX/TAXII and TLP in a sentence each"] },
  ];

  Q["c8.1"] = [
    { q: "Which indicator type causes the attacker the least pain to change?", o: ["TTPs", "Hash values", "Tools", "Domain names"], a: 1, why: "Bottom of the pyramid." },
    { q: "Why do IP indicators need expiry?", o: ["Storage", "They are rented and reassigned — later owners may be innocent", "They change format", "They are encrypted"], a: 1, why: "Stale blocks cause outages and false positives." },
    { q: "“Office spawning PowerShell” is an example of:", o: ["IOC", "Behaviour / IOA", "Hash", "TLP"], a: 1, why: "A behaviour pattern." },
    { q: "Detections built higher on the pyramid…", o: ["Expire faster", "Last longer because attackers find them costly to evade", "Are always noisier", "Cannot be automated"], a: 1, why: "That is the point of the pyramid." },
  ];
  Q["c8.2"] = [
    { q: "VirusTotal 3/70 on a domain registered yesterday that your host beacons to. Verdict?", o: ["Clean", "Suspicious-to-malicious, driven by internal behaviour; low counts are normal for new infrastructure", "Malicious because 3 engines said so", "Unknown — ignore"], a: 1, why: "Your telemetry outweighs engine counts." },
    { q: "Passive DNS shows 2,000 domains on an IP. That IP is probably:", o: ["C2", "Shared hosting/CDN — not a good IOC", "A sinkhole", "Internal"], a: 1, why: "Blocking it causes collateral damage." },
    { q: "What does Shodan tell you?", o: ["Whether an IP is malicious", "What an IP exposes (ports, banners, certificates)", "Who owns a hash", "Email headers"], a: 1, why: "Exposure, not verdicts." },
    { q: "A correct verdict line includes:", o: ["Only malicious/benign", "Verdict, confidence and the reason", "Just the VT score", "A screenshot"], a: 1, why: "Format used throughout C8." },
  ];
  Q["c8.3"] = [
    { q: "T1053.005 is:", o: ["A tactic", "A sub-technique (Scheduled Task)", "A procedure", "A group"], a: 1, why: "Technique T1053, sub-technique .005." },
    { q: "Evidence supports only “brute force” without knowing the variant. You map to:", o: ["T1110.003 anyway", "T1110 (parent)", "Nothing", "T1078"], a: 1, why: "Do not guess the sub-technique." },
    { q: "Tactics answer which question?", o: ["How", "Why — the goal at that step", "Who", "When"], a: 1, why: "Techniques are how." },
    { q: "Archiving data with rar before upload maps to:", o: ["T1105", "T1560.001 Archive via Utility", "T1059", "T1566"], a: 1, why: "Collection: archive collected data." },
  ];
  Q["c8.4"] = [
    { q: "Main triage value of ATT&CK mapping?", o: ["A severity score", "Seeing stages of one intrusion line up across alerts on the same entity", "Making tickets longer", "Compliance only"], a: 1, why: "Chains matter." },
    { q: "More techniques in an alert means:", o: ["Higher severity automatically", "Nothing on its own — severity comes from impact and evidence", "Lower severity", "False positive"], a: 1, why: "Mapping is not a score." },
    { q: "Your portfolio Navigator layer should show:", o: ["Every technique", "Techniques you personally investigated, with comments", "Random colours", "Only tactics"], a: 1, why: "An honest picture of experience." },
    { q: "Navigator layers can be exported as:", o: ["Only screenshots", "JSON (and images)", "PDF only", "They cannot"], a: 1, why: "JSON layers are portable." },
  ];
  Q["c8.5"] = [
    { q: "Which part of a threat report produces the longest-lasting detections?", o: ["IOCs", "Behaviours / procedures", "The title", "The vendor's logo"], a: 1, why: "Pyramid again." },
    { q: "Before proposing a new rule from a report you:", o: ["Deploy it straight away", "Run it over a baseline period to estimate noise", "Email the vendor", "Nothing"], a: 1, why: "Test before alerting." },
    { q: "A report's IOCs are 8 months old. Use them for:", o: ["Blocking everywhere", "A one-off historic hunt, with care", "Nothing", "Alerts with critical severity"], a: 1, why: "Old infrastructure may be reassigned." },
    { q: "Relevance check for a report includes:", o: ["Font", "Whether its initial access and targets match your environment", "Length", "Number of IOCs"], a: 1, why: "Prioritise what applies." },
  ];
  Q["c8.6"] = [
    { q: "OpenCTI is built around which standard?", o: ["CEF", "STIX 2.1", "Syslog", "CSV"], a: 1, why: "STIX objects and relationships." },
    { q: "TLP:AMBER means:", o: ["Public", "Limited disclosure — share within your organisation (and clients) on a need-to-know basis", "Do not read", "Urgent"], a: 1, why: "TLP 2.0 definitions." },
    { q: "Why curate feeds before blocking?", o: ["Licensing", "Stale and shared-infrastructure entries cause outages and alert floods", "Speed", "No reason"], a: 1, why: "Quality over quantity." },
    { q: "A TI-match alert is:", o: ["A verdict", "A lead to verify with context and age", "Always critical", "Always false"], a: 1, why: "Apply C8.2 discipline." },
  ];
})(window.SOC);
