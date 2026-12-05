/* Course 6 — Splunk for SOC analysts: lessons and module checkpoints */
window.SOC = window.SOC || {};
(function (S) {
  S.lessons = S.lessons || {}; S.quizzes = S.quizzes || {};
  const L = S.lessons, Q = S.quizzes;
  const note = `<div class="callout warn">Real SPL below. The academy's practice search box supports only a subset (search terms, <code>stats count/dc/values … by</code>, <code>table</code>, <code>sort</code>, <code>head</code>, <code>where</code>, <code>dedup</code>). Run everything else in your own Splunk Enterprise trial with BOTS v3.</div>`;

  L["c6.1"] = [
    { id: "c6-1-a", t: "How a SIEM thinks: indexes, sourcetypes, fields and time", mins: 80,
      obj: ["Explain index, sourcetype, host and source and use them to narrow searches", "Explain search-time field extraction and normalisation (CIM)", "Explain why time range and early filtering decide search speed"],
      body: `
<figure><svg class="dia" viewBox="0 0 640 140" role="img" aria-label="Splunk data pipeline">
<rect class="d1" x="5" y="45" width="115" height="50" rx="6"/><text x="15" y="66" font-size="13">Forwarder</text><text x="15" y="84" font-size="11">reads logs on host</text>
<rect class="d2" x="140" y="45" width="130" height="50" rx="6"/><text x="150" y="66" font-size="13">Indexer: parse</text><text x="150" y="84" font-size="11">timestamp, host, sourcetype</text>
<rect class="d3" x="290" y="45" width="120" height="50" rx="6"/><text x="300" y="66" font-size="13">Index (buckets)</text><text x="300" y="84" font-size="11">raw + time index</text>
<rect class="d4" x="430" y="45" width="200" height="50" rx="6"/><text x="440" y="66" font-size="13">Search head: your SPL</text><text x="440" y="84" font-size="11">fields extracted at search time</text>
<path class="dl" d="M120 70h20M270 70h20M410 70h20"/></svg></figure>
<table class="t stack"><tbody>
<tr><td><b>index</b></td><td>Where the data is stored (<code>index=botsv3</code>, <code>index=wineventlog</code>). Always specify it: searching all indexes is slow and sometimes forbidden.</td></tr>
<tr><td><b>sourcetype</b></td><td>The format of the data, which decides how fields are extracted (<code>WinEventLog:Security</code>, <code>XmlWinEventLog:Microsoft-Windows-Sysmon/Operational</code>, <code>stream:http</code>, <code>pan:traffic</code>).</td></tr>
<tr><td><b>host / source</b></td><td>The machine and the file or channel the event came from.</td></tr>
<tr><td><b>_time</b></td><td>The parsed event time. If timestamp parsing is wrong, your timeline is wrong — check a raw event.</td></tr>
<tr><td><b>Fields</b></td><td>Mostly extracted when you search (schema-on-read). Different sourcetypes name the same thing differently (<code>src_ip</code>, <code>src</code>, <code>IpAddress</code>, <code>c_ip</code>); the Common Information Model (CIM) maps them to shared names such as <code>src</code>, <code>dest</code>, <code>user</code>.</td></tr></tbody></table>
<h4>Why searches are slow — and how to make them fast</h4><ul><li><b>Time range first.</b> Splunk stores data in time-ordered buckets; a narrow time picker skips most of them.</li><li><b>index, sourcetype and exact terms first</b>, before the first pipe. Filtering after a pipe (<code>| where</code>, <code>| search</code>) happens after all events were retrieved.</li><li>Avoid leading wildcards (<code>*admin</code>) — they cannot use the term index.</li><li>Use <code>fields</code> to drop what you do not need and <code>stats</code> instead of <code>transaction</code> where possible.</li></ul>`,
      res: ["splunkEdu", "splunkDl", "splRef"],
      practice: `<ol><li>Install Splunk Enterprise (free trial licence) on your host and load BOTS v3 (see the course lab note).</li><li>Run <code>| metadata type=sourcetypes index=botsv3</code> and list the ten largest sourcetypes. Write one line on what each contains.</li><li>Run the same search over “All time” and over a 1-hour window and note the job inspector's run time.</li></ol>`,
      ex: { type: "text", prompt: "Rewrite this slow search so it returns the same answer faster, and explain each change: <code>* | search EventCode=4625 | where user=\"administrator\" | stats count by src_ip</code> (time range: All time).",
        keys: [["index=", "adds an index"], ["sourcetype=", "adds a sourcetype"], ["time|range|last|earliest", "narrows the time range"], ["before the (first )?pipe|base search|early|first", "moves filters before the first pipe"], ["leading wildcard|\\*\\s*\\|", "removes the bare * / explains why"]],
        model: "<code>index=wineventlog sourcetype=WinEventLog:Security EventCode=4625 user=administrator earliest=-24h | stats count by src_ip</code>. Index and sourcetype restrict which data is read; the time range (here 24 h, or whatever the alert window is) skips most buckets; putting EventCode and user in the base search (before the first pipe) lets Splunk use its term index instead of retrieving every event (the leading <code>* | search</code> reads everything) and filtering afterwards with <code>search</code> and <code>where</code>." },
      done: ["Exercise submitted", "Splunk Enterprise trial installed with BOTS v3 loaded", "You listed the BOTS v3 sourcetypes"] },
  ];

  L["c6.2"] = [
    { id: "c6-2-a", t: "SPL foundations — and reading someone else's query", mins: 120,
      obj: ["Use search, fields, where, table, rename, dedup and sort", "Explain the difference between search-time terms and where", "Read an unfamiliar query left to right and say what it returns"],
      body: note + `
<table class="t stack"><thead><tr><th>Command</th><th>Does</th><th>Example</th></tr></thead><tbody>
<tr><td data-l="Command"><code>search</code> (implicit)</td><td data-l="Does">Filter events by terms and field=value; wildcards with *</td><td data-l="Example"><code>index=wineventlog EventCode=4688 New_Process_Name="*\\powershell.exe"</code></td></tr>
<tr><td data-l="Command"><code>table</code></td><td data-l="Does">Show chosen fields as columns</td><td data-l="Example"><code>| table _time host user cmd</code></td></tr>
<tr><td data-l="Command"><code>fields</code></td><td data-l="Does">Keep/remove fields (speed)</td><td data-l="Example"><code>| fields _time user src_ip</code></td></tr>
<tr><td data-l="Command"><code>rename</code></td><td data-l="Does">Rename for readability</td><td data-l="Example"><code>| rename src_ip AS "Source"</code></td></tr>
<tr><td data-l="Command"><code>where</code></td><td data-l="Does">Evaluate expressions (numbers, functions)</td><td data-l="Example"><code>| where bytes_out &gt; 10000000</code></td></tr>
<tr><td data-l="Command"><code>dedup</code></td><td data-l="Does">Keep the first event per value</td><td data-l="Example"><code>| dedup user</code></td></tr>
<tr><td data-l="Command"><code>sort</code></td><td data-l="Does">Order; <code>-</code> for descending</td><td data-l="Example"><code>| sort -count</code></td></tr>
<tr><td data-l="Command"><code>head / tail</code></td><td data-l="Does">First / last N</td><td data-l="Example"><code>| head 10</code></td></tr>
<tr><td data-l="Command"><code>eval</code></td><td data-l="Does">Create fields</td><td data-l="Example"><code>| eval mb=round(bytes_out/1024/1024,1)</code></td></tr></tbody></table>
<h4>search versus where</h4><p><code>user=admin*</code> in the search is case-insensitive and supports wildcards; <code>| where user="admin"</code> is case-sensitive, exact, and compares field to field if you omit quotes (<code>where user=admin</code> compares to a field named admin). Use where for numbers and expressions.</p>
<h4>Reading a query</h4><pre class="log">index=proxy sourcetype=squid action=allowed NOT dest=*.cv-corp.example
| stats sum(bytes_out) AS sent dc(src) AS hosts BY dest
| where sent &gt; 50000000 AND hosts &lt; 3
| sort -sent</pre><p>Read it aloud: “allowed proxy traffic to external destinations; per destination, total bytes uploaded and number of distinct internal sources; keep destinations that received over 50 MB from fewer than three hosts; biggest first” — a rare-destination upload hunt.</p>`,
      res: ["splRef", "splunkEdu"],
      practice: `<ol><li>Complete the Splunk eLearning modules <i>Intro to Splunk</i> and <i>Using Fields</i>.</li><li>In BOTS v3, write a search that lists the distinct sourcetypes containing the word “powershell” and a table of the first 20 such events.</li></ol>`,
      ex: { type: "text", prompt: "Explain in plain English what this returns, and one way it could mislead you: <code>index=wineventlog EventCode=4624 Logon_Type=10 | dedup user | table _time user src_ip host</code>",
        keys: [["4624|successful", "identifies successful logons"], ["type 10|rdp|remote ?interactive", "identifies logon type 10 as RDP"], ["one (row|event) per user|first|dedup", "explains dedup keeps one event per user"], ["latest|most recent|first (event|occurrence)|only one|other (hosts|logons)|hides", "explains that dedup hides other logons (other hosts/sources)"]],
        model: "Successful RDP (logon type 10) logons, one row per user — dedup keeps the first event it meets for each user, which with Splunk's default newest-first order is that user's most recent RDP logon — with time, user, source IP and host. Misleading: dedup throws away every other logon by that user, so a user who logged on normally from the VPN today and from a strange IP yesterday shows only the normal one. For investigation, prefer <code>| stats count values(src_ip) values(host) min(_time) max(_time) by user</code>." },
      done: ["Exercise submitted", "Intro to Splunk and Using Fields completed", "You can explain the difference between search terms and where"] },
  ];

  L["c6.3"] = [
    { id: "c6-3-a", t: "SPL for investigation: stats, timechart, eventstats, transaction, lookups", mins: 120,
      obj: ["Aggregate with stats by and read the result", "Use timechart, eventstats and lookups in investigations", "Know when transaction and subsearches are the wrong tool"],
      body: note + `
<h4>stats — the workhorse</h4><pre class="log">index=wineventlog EventCode=4625
| stats count dc(user) AS users values(user) AS tried min(_time) AS first max(_time) AS last BY src_ip
| convert ctime(first) ctime(last) | sort -count</pre><p>One row per source with count, distinct users, first and last seen — enough to tell spray (many users, few tries each) from brute force (one user, many tries).</p>
<h4>timechart</h4><p><code>| timechart span=5m count BY src_ip</code> — volume over time, for bursts and regular patterns.</p>
<h4>eventstats and streamstats</h4><p><code>eventstats</code> adds an aggregate to every event without collapsing them: <code>| eventstats avg(bytes_out) AS avg BY user | where bytes_out &gt; 10*avg</code>. <code>streamstats</code> computes running values, such as the time since the previous event — the basis of beacon detection (C6.5).</p>
<h4>transaction — usually the wrong answer</h4><p><code>transaction</code> groups events into sessions but is slow and memory-limited. <code>stats … by session_id</code> does the same where a shared field exists. Use transaction only when you need start/end markers and no common ID.</p>
<h4>Lookups</h4><p><code>| lookup assets.csv ip AS src_ip OUTPUT owner criticality</code> enriches with asset context; <code>| inputlookup known_admins.csv</code> reads a list. Lookups turn “10.20.0.80” into “CV-WEB01, internet-facing, critical”.</p>
<h4>Subsearches</h4><p><code>index=proxy [search index=edr process=evil.exe | fields dest]</code> runs the inner search first and injects results. They are limited (by default about 10,000 results and a time limit) and silently truncate; for large sets use stats over both datasets or a lookup.</p>`,
      res: ["splRef", "splunkEdu"],
      practice: `<ol><li>Complete <i>Search Under the Hood</i>, <i>Statistical Processing</i> and <i>Comparing Values</i>.</li><li>In BOTS v3 build the failed-logon summary above for any authentication sourcetype present and write two sentences interpreting the top row.</li></ol>`,
      ex: { type: "text", prompt: "Write SPL that, for each source IP with failed Windows logons (4625), shows the number of failures, the number of distinct accounts tried, and the first and last time — then say how you would read “spray” versus “brute force” from the output.",
        keys: [["4625", "filters EventCode 4625"], ["stats", "uses stats"], ["count", "counts failures"], ["dc\\(", "counts distinct accounts with dc()"], ["min\\(_time\\)|earliest\\(|first", "gets first time"], ["max\\(_time\\)|latest\\(|last", "gets last time"], ["by src|by ip|by source", "groups by source"], ["spray|many (users|accounts)", "explains spray = many accounts, few attempts each"]],
        model: "<code>index=wineventlog EventCode=4625 | stats count AS fails dc(user) AS accounts min(_time) AS first max(_time) AS last BY src_ip | convert ctime(first) ctime(last) | sort -fails</code>. Spray: accounts close to fails (one or two attempts per account, many accounts). Brute force: accounts = 1 and fails high. Then check for a 4624 from the same src_ip after the first failure." },
      done: ["Exercise submitted", "Statistical Processing and Comparing Values completed"] },
  ];

  L["c6.4"] = [
    { id: "c6-4-a", t: "Windows data in Splunk: C3, translated into searches", mins: 110,
      obj: ["Write searches for failed logons by source, process trees and service installs", "Use Sysmon fields (Image, ParentImage, CommandLine, hashes) in SPL", "Turn each C3 detection idea into a saved search"],
      body: note + `
<table class="t stack"><thead><tr><th>Question (C3)</th><th>SPL</th></tr></thead><tbody>
<tr><td data-l="Question">Failed logons by source</td><td data-l="SPL"><code>index=wineventlog EventCode=4625 | stats count dc(user) by src_ip, Logon_Type</code></td></tr>
<tr><td data-l="Question">Success after failures</td><td data-l="SPL"><code>index=wineventlog (EventCode=4625 OR EventCode=4624) src_ip=203.0.113.77 | stats count by EventCode, user</code></td></tr>
<tr><td data-l="Question">Office spawning a shell</td><td data-l="SPL"><code>index=sysmon EventCode=1 ParentImage IN ("*\\winword.exe","*\\excel.exe") Image IN ("*\\cmd.exe","*\\powershell.exe")</code></td></tr>
<tr><td data-l="Question">Encoded PowerShell</td><td data-l="SPL"><code>index=sysmon EventCode=1 Image="*\\powershell.exe" CommandLine="*-enc*"</code></td></tr>
<tr><td data-l="Question">Service installs</td><td data-l="SPL"><code>index=wineventlog EventCode=7045 | table _time host Service_Name Service_File_Name</code></td></tr>
<tr><td data-l="Question">New scheduled tasks</td><td data-l="SPL"><code>index=wineventlog EventCode=4698 | table _time host user Task_Name</code></td></tr>
<tr><td data-l="Question">Process tree of a suspect PID</td><td data-l="SPL"><code>index=sysmon host=CV-WEB01 (ProcessGuid="{…}" OR ParentProcessGuid="{…}") | table _time ParentImage Image CommandLine</code></td></tr>
<tr><td data-l="Question">Log cleared</td><td data-l="SPL"><code>index=wineventlog (EventCode=1102 OR EventCode=104)</code></td></tr></tbody></table>
<p>Field names depend on the add-on (Splunk Add-on for Microsoft Windows vs raw XML): <code>src_ip</code> vs <code>Source_Network_Address</code>, <code>user</code> vs <code>Account_Name</code>. Always open one raw event first and look at the field sidebar.</p>
<h4>Rare-is-interesting</h4><p><code>index=sysmon EventCode=1 | stats count dc(host) AS hosts BY Image | where hosts=1 AND count&lt;3</code> — binaries seen on one host only, a few times: a short list to review on a busy estate.</p>`,
      res: ["splRef", "bots3", "sysmon"],
      practice: `<ol><li>In BOTS v3 find the Windows sourcetypes and write each search in the table against them, adapting field names.</li><li>Save three of them as reports — they count towards the ten saved searches in the course labs.</li></ol>`,
      ex: { type: "text", prompt: "Write SPL to find every process started by <code>w3wp.exe</code> (IIS) across all hosts in Sysmon data, showing time, host, child image and command line — and explain why this search is useful.",
        keys: [["eventcode=1|event_?code=1|sysmon", "uses Sysmon process creation (EventCode 1)"], ["parentimage|parent", "filters on the parent image"], ["w3wp", "names w3wp.exe"], ["table|stats", "outputs the required fields"], ["commandline|command", "includes the command line"], ["web ?shell|exploit|iis|should not|rarely", "explains that IIS spawning processes indicates a web shell / exploitation"]],
        model: "<code>index=sysmon EventCode=1 ParentImage=\"*\\\\w3wp.exe\" | table _time host Image CommandLine | sort _time</code>. The IIS worker process should almost never start cmd.exe, powershell.exe, whoami or certutil; when it does, the usual explanation is a web shell or exploitation of the web application, so the result list is short and high-value." },
      done: ["Exercise submitted", "Five C3 detections rewritten as SPL against BOTS fields"] },
  ];

  L["c6.5"] = [
    { id: "c6-5-a", t: "Network and proxy data: beacons, rare domains, volume outliers", mins: 110,
      obj: ["Detect beaconing by interval with streamstats", "Hunt rare domains across the estate", "Find data-volume outliers per host"],
      body: note + `
<h4>Beacon detection by interval</h4><pre class="log">index=proxy src=10.20.0.80
| sort 0 _time
| streamstats current=f last(_time) AS prev BY src, dest
| eval delta=_time-prev
| stats count avg(delta) AS avg stdev(delta) AS sd BY src, dest
| where count &gt; 20 AND sd &lt; 5</pre><p>Many connections with a small standard deviation of the interval = timer-driven. Then judge the destination (C4.3): telemetry and updaters also pass this test.</p>
<h4>Rare domains</h4><pre class="log">index=proxy earliest=-7d
| stats dc(src) AS hosts count min(_time) AS first BY dest
| where hosts=1 AND first &gt; relative_time(now(), "-1d")</pre><p>Domains contacted by a single host and first seen in the last day. Join with domain age from a lookup or threat-intel feed for a high-value list.</p>
<h4>Volume outliers</h4><pre class="log">index=proxy | stats sum(bytes_out) AS up BY src | eventstats avg(up) AS avg stdev(up) AS sd | where up &gt; avg + 3*sd</pre>
<p>The engine in this academy has no <code>streamstats</code>, so in the practice labs you measure intervals by reading the <code>_time</code> column of a sorted table — the reasoning is the same.</p>`,
      res: ["splRef", "bots3", "zeekConn"],
      practice: `<ol><li>Complete <i>Working with Time</i> and <i>Result Modification</i>.</li><li>In BOTS v3 run the rare-domain hunt on its web or DNS sourcetype and investigate the top three results.</li></ol>`,
      ex: { type: "mcq", prompt: "Your beacon search returns <code>src=10.20.4.12 dest=ctldl.windowsupdate.com count=96 sd=1.2</code> and <code>src=10.20.0.80 dest=api.cdn-health.example count=118 sd=2.8</code>. What do you do?",
        o: ["Escalate both — both are beacons", "Treat windowsupdate as expected (Microsoft certificate-list updater) and investigate api.cdn-health.example: domain age, which process, since when", "Ignore both — beacon detections are always false positives", "Block windowsupdate.com"],
        a: 1, model: "Option 2. The search finds regularity; the destination decides. The Windows Update certificate-trust-list host is expected on Windows machines. The unknown domain from a server is the lead — check its age and reputation, the process on 10.20.0.80 making the connections, and when it started." },
      done: ["Exercise submitted", "Working with Time completed", "You ran a rare-domain hunt in BOTS v3"] },
  ];

  L["c6.6"] = [
    { id: "c6-6-a", t: "Alerts and correlation searches: why they fire falsely, and tuning", mins: 100,
      obj: ["Write a scheduled detection with a threshold and throttling", "Name the common causes of false positives", "Tune a noisy rule without going blind"],
      body: `
<h4>Anatomy of a detection</h4><pre class="log">index=wineventlog EventCode=4625 earliest=-15m
| stats count dc(user) AS users BY src_ip
| where count &gt;= 20 OR users &gt;= 10
| lookup known_scanners ip AS src_ip OUTPUT owner
| where isnull(owner)</pre><p>Schedule: every 5 minutes over 15 minutes. Trigger when results &gt; 0. Throttle per <code>src_ip</code> for 1 hour so one attack makes one alert, not twelve.</p>
<h4>Why rules fire falsely</h4><ul><li><b>Expected behaviour that matches the pattern:</b> vulnerability scanners, password-sync tools, a service account with an expired password.</li><li><b>Data problems:</b> duplicated logs, wrong timestamps, missing fields that make conditions true.</li><li><b>Thresholds set without looking at a baseline.</b></li></ul>
<h4>Tuning, in order of preference</h4><ol><li><b>Fix the cause</b> (the stale saved credential) rather than the rule.</li><li><b>Narrow exclusions:</b> exclude <i>this</i> scanner IP doing <i>this</i> thing, via a maintained lookup with an owner and a review date — never “exclude the whole subnet”.</li><li><b>Adjust thresholds</b> from data: run the search over 30 days and look at the distribution.</li><li><b>Add context</b> to raise precision (only internet sources; only privileged accounts).</li></ol>
<div class="callout warn">Every exclusion is a blind spot. Document it: what, why, who approved, when to review. An attacker on the excluded scanner host is invisible to the rule.</div>`,
      res: ["splunkEdu", "splRef"],
      practice: `<ol><li>Complete <i>Introduction to Detection Engineering with Splunk</i>.</li><li>Write a brute-force rule in your Splunk, then generate failures from a test account so it fires. Then create a false positive deliberately (a script retrying a wrong password every minute) and tune it out with a documented lookup exclusion.</li></ol>`,
      ex: { type: "text", prompt: "A rule “≥ 10 failed logons from one source in 10 minutes” fires 40 times a day; 38 are from the vulnerability scanner 10.20.0.60 on Sundays and from svc_backup's stale credential on 10.20.1.15. Describe how you would tune it and what risk each change introduces.",
        keys: [["fix|stale|update the (credential|password)|root cause", "fixes the svc_backup credential at the source"], ["lookup|exclu|allowlist|whitelist", "uses a narrow exclusion for the scanner"], ["10\\.20\\.0\\.60|scanner", "scopes the exclusion to the scanner IP"], ["sunday|schedule|window|time", "limits the exclusion to the scan window"], ["blind|risk|attacker|compromise", "names the blind-spot risk"], ["document|owner|review|approv", "documents and reviews the exclusion"]],
        model: "svc_backup: fix the cause — get the backup team to update the saved credential; no rule change needed. Scanner: add 10.20.0.60 to a maintained exclusion lookup, scoped to its scan window (Sundays) and ideally to the scanner account, with an owner, ticket and review date. Risk: if the scanner host is compromised, or someone runs attacks from it on a Sunday, the rule will not see it — so keep a separate low-volume rule for the scanner account logging on interactively or from any other host. Result: about two alerts a day, both worth looking at." },
      done: ["Exercise submitted", "Detection Engineering course completed", "Your brute-force rule fired, false-fired, and was tuned with a documented exclusion"] },
  ];

  L["c6.7"] = [
    { id: "c6-7-a", t: "Triage dashboards: the view you want at the start of a shift", mins: 80,
      obj: ["Choose the panels that answer start-of-shift questions", "Build panels from saved searches with tokens", "Avoid vanity dashboards"],
      body: `
<h4>Start-of-shift questions</h4><ol><li>What is open and how old is it? (notable events / alerts by status and age)</li><li>What changed overnight? (new services, tasks, admin group changes, new local accounts)</li><li>Who is failing to log on, from where? (top sources of 4625, sign-in failures by country)</li><li>What is new on the network? (first-seen domains, top uploaders)</li><li>Is the data healthy? (events per sourcetype per hour — a silent sensor looks like a quiet night)</li></ol>
<h4>Building it</h4><ul><li>One panel per question, each a saved search you could run on its own.</li><li>A time picker and a host/user text input as tokens (<code>$host_tok$</code>) so panels drill down together.</li><li>Tables for things to act on; time charts only where shape matters (volume, data health).</li><li>Drilldown from a row to the raw events.</li></ul>
<div class="callout">The data-health panel is the one most often missing and most often decisive: “no alerts overnight” and “the domain controller stopped forwarding at 23:10” look identical without it.</div>`,
      res: ["splunkEdu"],
      practice: `<ol><li>In your Splunk build a five-panel dashboard answering the questions above against BOTS v3 (or your own VM data).</li><li>Screenshot it for Project 3.</li></ol>`,
      ex: { type: "mcq", prompt: "Which panel would most change your judgement of a quiet overnight queue?",
        o: ["A pie chart of event types", "Events per sourcetype per hour (data health)", "A map of all IPs worldwide", "Total events today"],
        a: 1, model: "Data health. A quiet queue means nothing if a key source stopped sending. The others are decoration or too coarse to act on." },
      done: ["Exercise submitted", "Five-panel triage dashboard built"] },
  ];

  L["c6.8"] = [
    { id: "c6-8-a", t: "Working a multi-stage intrusion end to end", mins: 120,
      obj: ["Pivot between data sources on host, user, IP and time", "Keep an investigation log as you search", "Write the BOTS incident report as an analyst hand-off (Project 3)"],
      body: `
<figure><svg class="dia" viewBox="0 0 640 140" role="img" aria-label="Pivot loop">
<rect class="d1" x="20" y="50" width="120" height="40" rx="6"/><text x="32" y="75" font-size="13">Entity (IP)</text>
<rect class="d2" x="190" y="50" width="120" height="40" rx="6"/><text x="202" y="75" font-size="13">Search source A</text>
<rect class="d3" x="360" y="50" width="120" height="40" rx="6"/><text x="372" y="75" font-size="13">New entity (user)</text>
<rect class="d4" x="510" y="50" width="120" height="40" rx="6"/><text x="522" y="75" font-size="13">Search source B</text>
<path class="dl" d="M140 70h50M310 70h50M480 70h30M570 90v30H80v-30"/><text x="230" y="134" font-size="12">each answer gives the next pivot — log it</text></svg></figure>
<h4>Method</h4><ol><li>Start from the alert's entities and a time window around it.</li><li>For each entity, ask every source: auth, process, network, proxy, email.</li><li>Record each search, what it showed, and the new entities, in an investigation log (time, query, finding).</li><li>Widen the window backwards until you find the start (initial access), forwards until it stops.</li><li>Build the timeline only from cited events.</li></ol>
<h4>Your BOTS hand-off (Project 3)</h4><p>Not a list of CTF answers: summary, timeline with event references, affected assets and accounts, ATT&amp;CK mapping, IOCs, what is known and unknown, recommended containment, and the searches that prove each claim (in an appendix).</p>
<div class="callout">In the C6 assessment you translate ten plain-English questions into SPL that runs against a practice dataset, then order the incident. The practice engine is a subset; your real BOTS work is where you show depth.</div>`,
      res: ["bots3", "splRef"],
      practice: `<ol><li>Work the full BOTS v3 question set, keeping an investigation log.</li><li>Write ten saved searches that answer questions the official set does not ask.</li><li>Write the incident report as a hand-off (Project 3).</li></ol>`,
      ex: { type: "text", prompt: "A proxy alert shows 10.20.0.80 uploading 84 MB to an unknown domain at 03:40. List, in order, the pivots you would make across data sources and what each is meant to find.",
        keys: [["asset|lookup|host ?name|cv-|what is 10", "identifies the host behind the IP"], ["beacon|before|earlier|other (proxy|destinations)", "looks at the host's earlier network activity"], ["4688|sysmon|process|edr", "checks process activity on the host"], ["4624|logon|auth|account", "checks logons to the host (how the attacker got in)"], ["7045|service|task|persist", "checks for persistence"], ["other hosts|lateral|4624 from|spread|same (domain|indicator)", "checks for spread to other hosts"], ["log|timeline|record", "keeps an investigation log / timeline"]],
        model: "1) Asset lookup: 10.20.0.80 = CV-WEB01, internet-facing web server. 2) All proxy traffic from it over the previous day: earlier beaconing or downloads (when did odd traffic start?). 3) Process creation on CV-WEB01 around those times (4688/Sysmon 1): what made the connections, its parent, command lines. 4) Authentication to CV-WEB01 (4624/4625): how the attacker got in — which account, from where. 5) Persistence: 7045/4698 on the host. 6) Spread: logons from CV-WEB01 or with the same account to other hosts; the indicators on other sources. Log every query and result; build the timeline from cited events only." },
      done: ["Exercise submitted", "BOTS v3 question set worked with an investigation log", "Ten original saved searches written", "Project 3 incident report drafted"] },
  ];

  Q["c6.1"] = [
    { q: "What decides how Splunk extracts fields from an event?", o: ["The index", "The sourcetype", "The host", "The user"], a: 1, why: "Sourcetype = format = extraction rules." },
    { q: "Which change speeds up a search the most?", o: ["Adding | sort at the end", "Narrowing the time range and putting filters before the first pipe", "Using transaction", "Searching All time"], a: 1, why: "Time buckets and the term index are what make Splunk fast." },
    { q: "What does the CIM provide?", o: ["Encryption", "Common field names (src, dest, user) across different data sources", "Storage", "Licensing"], a: 1, why: "Normalisation so one search works across sources." },
    { q: "Why avoid <code>user=*admin</code>?", o: ["It is invalid", "Leading wildcards cannot use the term index and are slow", "It matches nothing", "It is case-sensitive"], a: 1, why: "Prefix lookups only." },
  ];
  Q["c6.2"] = [
    { q: "<code>| where user=admin</code> (no quotes) compares user to:", o: ["The string admin", "A field named admin", "Any admin account", "Nothing — syntax error"], a: 1, why: "Unquoted words in where are field names." },
    { q: "What does <code>| sort -count</code> do?", o: ["Removes count", "Sorts by count descending", "Sorts ascending", "Counts events"], a: 1, why: "Minus = descending." },
    { q: "Risk of <code>| dedup user</code> in an investigation?", o: ["None", "It hides all but one event per user — evidence can vanish", "It is slow", "It changes timestamps"], a: 1, why: "Prefer stats with values()." },
    { q: "Where should exact field filters go?", o: ["After | where", "In the base search, before the first pipe", "In a lookup", "In a dashboard"], a: 1, why: "Earlier filtering means less data retrieved." },
  ];
  Q["c6.3"] = [
    { q: "Which separates spray from brute force in one search?", o: ["count only", "stats count dc(user) by src_ip", "table user", "head 10"], a: 1, why: "Distinct accounts per source tells the pattern." },
    { q: "What does eventstats do differently from stats?", o: ["Nothing", "Adds the aggregate to each event without collapsing them", "Sorts events", "Runs faster always"], a: 1, why: "Keeps events for comparison against the aggregate." },
    { q: "Why prefer stats over transaction?", o: ["transaction is deprecated", "transaction is slow and memory-limited; stats by a shared field is faster", "stats shows raw events", "No reason"], a: 1, why: "Use transaction only without a shared ID." },
    { q: "Main danger of subsearches?", o: ["They are case-sensitive", "Result and time limits silently truncate them", "They cannot use fields", "They need admin rights"], a: 1, why: "Silent truncation gives incomplete answers." },
  ];
  Q["c6.4"] = [
    { q: "SPL for service installs?", o: ["EventCode=4698", "EventCode=7045 in the System log", "EventCode=4720", "EventCode=1102"], a: 1, why: "7045 Service Control Manager." },
    { q: "Why look at a raw event before writing field names?", o: ["Habit", "Field names differ between add-ons and formats", "Raw events are faster", "Splunk requires it"], a: 1, why: "src_ip vs Source_Network_Address etc." },
    { q: "w3wp.exe spawning cmd.exe suggests:", o: ["IIS restart", "Web shell or web-app exploitation", "Windows Update", "Normal logging"], a: 1, why: "IIS worker processes rarely spawn shells." },
    { q: "“Binaries seen on one host, fewer than 3 times” is an example of:", o: ["Signature detection", "Rare-is-interesting hunting", "Threshold alerting", "Baselining CPU"], a: 1, why: "Stacking and rarity." },
  ];
  Q["c6.5"] = [
    { q: "Which statistic indicates a timer-driven beacon?", o: ["High average interval", "Low standard deviation of the interval over many connections", "High bytes", "Many destinations"], a: 1, why: "Regularity = low spread." },
    { q: "A rare-domain hunt surfaces domains contacted by:", o: ["Every host", "One host and recently first seen", "Only DNS servers", "Only blocked hosts"], a: 1, why: "Rarity plus novelty." },
    { q: "Beacon detection flags a Windows Update host. You:", o: ["Escalate", "Recognise it as expected and move on to unknown destinations", "Block it", "Delete the rule"], a: 1, why: "Destination decides." },
    { q: "Which command gives the time since the previous event per pair?", o: ["eventstats", "streamstats with last(_time)", "dedup", "rename"], a: 1, why: "streamstats keeps running state." },
  ];
  Q["c6.6"] = [
    { q: "Best first response to a false positive caused by a stale saved credential?", o: ["Exclude the account", "Fix the credential at the source", "Raise the threshold to 1000", "Disable the rule"], a: 1, why: "Fix causes before touching detections." },
    { q: "What must every exclusion have?", o: ["A colour", "Scope, reason, owner and review date", "Admin approval only", "Nothing"], a: 1, why: "Exclusions are blind spots that must be managed." },
    { q: "What is throttling for?", o: ["Speed", "One attack produces one alert instead of many", "Hiding alerts", "Licensing"], a: 1, why: "Suppression per entity over a window." },
    { q: "Setting a threshold properly starts with:", o: ["A guess", "Looking at the distribution over a baseline period", "Vendor default only", "The highest value seen"], a: 1, why: "Data-driven thresholds." },
  ];
  Q["c6.7"] = [
    { q: "Most important panel often missing from triage dashboards?", o: ["World map", "Data health (events per source per hour)", "Logo", "Total events"], a: 1, why: "Silence must be distinguishable from calm." },
    { q: "What are tokens for in a dashboard?", o: ["Authentication", "Passing inputs (time, host, user) to all panels for drill-down", "Licensing", "Colours"], a: 1, why: "Interactive filtering." },
    { q: "Best visual for “things to act on”?", o: ["Pie chart", "Table with drill-down", "Gauge", "Map"], a: 1, why: "Actionable rows." },
    { q: "Which question belongs on a start-of-shift dashboard?", o: ["What is the CEO's favourite colour", "What changed overnight (new services, tasks, admin group changes)", "Licence usage", "Disk space of your laptop"], a: 1, why: "Persistence and privilege changes." },
  ];
  Q["c6.8"] = [
    { q: "What drives each next search in a pivot loop?", o: ["A fixed checklist only", "The new entity the last search revealed", "Random choice", "The dashboard"], a: 1, why: "Entities chain the investigation." },
    { q: "What goes in the investigation log?", o: ["Only final answers", "Each query, what it showed and new entities, with time", "Screenshots only", "Nothing"], a: 1, why: "Reproducibility and the hand-off." },
    { q: "How is Project 3 different from BOTS answers?", o: ["Longer", "An analyst hand-off: summary, timeline, scope, ATT&CK, IOCs, recommendations, proving searches", "Fewer screenshots", "No timeline"], a: 1, why: "Written for the next responder." },
    { q: "To find initial access you widen the window:", o: ["Forwards", "Backwards from the first suspicious event", "Not at all", "To All time immediately"], a: 1, why: "Start before the first sign." },
  ];
})(window.SOC);
