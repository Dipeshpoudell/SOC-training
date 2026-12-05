/* Course 7 — Microsoft Sentinel and KQL: lessons and module checkpoints */
window.SOC = window.SOC || {};
(function (S) {
  S.lessons = S.lessons || {}; S.quizzes = S.quizzes || {};
  const L = S.lessons, Q = S.quizzes;
  const adx = `<div class="callout">Run these on the free Azure Data Explorer help cluster (Microsoft account sign-in, no subscription) — its <code>SecurityLogs</code>/<code>Samples</code> databases differ from Sentinel's tables, so adapt names — or in your Sentinel workspace from week 18. The academy cannot execute KQL; its KQL drill only checks your query's structure.</div>`;

  L["c7.1"] = [
    { id: "c7-1-a", t: "KQL foundations, from SPL", mins: 120,
      obj: ["Write where, project, extend, summarize, join, union and let", "Filter time with ago() and between", "Translate any SPL from C6 into KQL"],
      body: adx + `
<table class="t stack"><thead><tr><th>SPL (C6)</th><th>KQL</th></tr></thead><tbody>
<tr><td data-l="SPL"><code>index=wineventlog EventCode=4625</code></td><td data-l="KQL"><code>SecurityEvent | where EventID == 4625</code></td></tr>
<tr><td data-l="SPL"><code>| table _time user src_ip</code></td><td data-l="KQL"><code>| project TimeGenerated, Account, IpAddress</code></td></tr>
<tr><td data-l="SPL"><code>| eval mb=bytes/1048576</code></td><td data-l="KQL"><code>| extend MB = SentBytes / 1048576.0</code></td></tr>
<tr><td data-l="SPL"><code>| stats count dc(user) by src_ip</code></td><td data-l="KQL"><code>| summarize count(), dcount(Account) by IpAddress</code></td></tr>
<tr><td data-l="SPL"><code>| sort -count | head 10</code></td><td data-l="KQL"><code>| top 10 by count_</code> or <code>| sort by count_ desc | take 10</code></td></tr>
<tr><td data-l="SPL"><code>| timechart span=1h count</code></td><td data-l="KQL"><code>| summarize count() by bin(TimeGenerated, 1h) | render timechart</code></td></tr>
<tr><td data-l="SPL"><code>earliest=-24h</code></td><td data-l="KQL"><code>| where TimeGenerated &gt; ago(24h)</code></td></tr></tbody></table>
<h4>Operators you must know</h4><pre class="log">let window = 1d;
let suspects = SecurityEvent
  | where TimeGenerated &gt; ago(window) and EventID == 4625
  | summarize Fails = count() by IpAddress
  | where Fails &gt; 20;
SecurityEvent
| where TimeGenerated &gt; ago(window) and EventID == 4624
| join kind=inner suspects on IpAddress
| project TimeGenerated, Account, Computer, IpAddress, Fails</pre>
<ul><li><code>==</code> is case-sensitive, <code>=~</code> case-insensitive; <code>has</code> matches whole terms (fast), <code>contains</code> substrings (slow); <code>in~ (…)</code> for lists.</li><li><code>join</code> defaults to <code>innerunique</code>, which de-duplicates the left side — state <code>kind=inner</code> or <code>leftouter</code> explicitly.</li><li><code>union</code> combines tables (<code>union SecurityEvent, Syslog</code>).</li><li>Put the time filter first: it is the biggest speed lever, as in Splunk.</li></ul>`,
      res: ["kqlTut", "kql", "adx", "sc200kql"],
      practice: `<ol><li>Work the Microsoft “learn common operators” tutorial on the help cluster.</li><li>Translate five of your C6 saved searches into KQL in a notes file — the start of your query library.</li></ol>`,
      ex: { type: "text", prompt: "Translate to KQL: <code>index=wineventlog EventCode=4625 earliest=-24h | stats count dc(user) AS users BY src_ip | where count &gt; 20 | sort -count</code> (Sentinel table SecurityEvent, fields EventID, Account, IpAddress, TimeGenerated).",
        keys: [["securityevent", "starts from SecurityEvent"], ["ago\\(\\s*(24h|1d)\\s*\\)", "filters time with ago(24h)"], ["eventid\\s*==\\s*4625", "filters EventID == 4625"], ["summarize", "uses summarize"], ["dcount\\(\\s*account", "uses dcount(Account)"], ["by\\s+ipaddress", "groups by IpAddress"], ["sort by|order by|top", "sorts descending"]],
        model: "<code>SecurityEvent | where TimeGenerated &gt; ago(24h) and EventID == 4625 | summarize Count = count(), Users = dcount(Account) by IpAddress | where Count &gt; 20 | sort by Count desc</code>" },
      done: ["Exercise submitted", "KQL operators tutorial completed on the help cluster", "Five C6 searches translated to KQL"] },
  ];

  L["c7.2"] = [
    { id: "c7-2-a", t: "KQL for the security tables", mins: 110,
      obj: ["Know what SecurityEvent, SigninLogs, DeviceProcessEvents, DeviceNetworkEvents and CommonSecurityLog contain", "Write the standard triage query for each", "Parse dynamic (JSON) columns"],
      body: adx + `
<table class="t stack"><thead><tr><th>Table</th><th>Source</th><th>Key columns</th><th>Triage query</th></tr></thead><tbody>
<tr><td data-l="Table"><b>SecurityEvent</b></td><td data-l="Source">Windows Security log via agent</td><td data-l="Columns">EventID, Account, Computer, IpAddress, LogonType, NewProcessName, CommandLine</td><td data-l="Query"><code>SecurityEvent | where EventID == 4688 and CommandLine has "-enc"</code></td></tr>
<tr><td data-l="Table"><b>SigninLogs</b></td><td data-l="Source">Entra ID interactive sign-ins</td><td data-l="Columns">UserPrincipalName, ResultType (0 = success), IPAddress, Location, AppDisplayName, ConditionalAccessStatus, DeviceDetail (dynamic)</td><td data-l="Query"><code>SigninLogs | where ResultType == "0" | summarize Countries = dcount(Location) by UserPrincipalName | where Countries &gt; 1</code></td></tr>
<tr><td data-l="Table"><b>DeviceProcessEvents</b></td><td data-l="Source">Defender for Endpoint</td><td data-l="Columns">DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName, SHA256</td><td data-l="Query"><code>DeviceProcessEvents | where InitiatingProcessFileName in~ ("winword.exe","excel.exe") and FileName in~ ("powershell.exe","cmd.exe")</code></td></tr>
<tr><td data-l="Table"><b>DeviceNetworkEvents</b></td><td data-l="Source">Defender for Endpoint</td><td data-l="Columns">RemoteIP, RemoteUrl, RemotePort, InitiatingProcessFileName, ActionType</td><td data-l="Query"><code>DeviceNetworkEvents | where RemoteUrl has "cdn-health.example" | summarize count() by DeviceName, InitiatingProcessFileName</code></td></tr>
<tr><td data-l="Table"><b>CommonSecurityLog</b></td><td data-l="Source">Firewalls/proxies via CEF</td><td data-l="Columns">DeviceVendor, SourceIP, DestinationIP, DestinationPort, DeviceAction, SentBytes</td><td data-l="Query"><code>CommonSecurityLog | summarize Sent = sum(SentBytes) by SourceIP, DestinationIP | top 10 by Sent</code></td></tr></tbody></table>
<h4>Dynamic columns</h4><p><code>SigninLogs | extend OS = tostring(DeviceDetail.operatingSystem), City = tostring(LocationDetails.city)</code>. Use <code>parse_json()</code> for JSON stored as strings and <code>mv-expand</code> to split arrays into rows.</p>
<h4>SigninLogs ResultType</h4><p>A string: <code>"0"</code> success; <code>50126</code> invalid username or password; <code>50053</code> account locked; <code>50074</code>/<code>50076</code> MFA required; <code>53003</code> blocked by Conditional Access. A spray shows many 50126 across many users from one IP.</p>`,
      res: ["sc200kql", "kql"],
      practice: `<ol><li>Complete the SC-200 KQL learning path modules on multi-table statements and working with data.</li><li>Write the five triage queries above into your library with a comment on what makes each fire falsely.</li></ol>`,
      ex: { type: "text", prompt: "Write a KQL query on SigninLogs that finds IP addresses with failed sign-ins (ResultType 50126) against more than 10 distinct users in the last hour — a password spray — and shows the users tried.",
        keys: [["signinlogs", "uses SigninLogs"], ["ago\\(\\s*(1h|60m)\\s*\\)", "limits to the last hour"], ["50126", "filters ResultType 50126"], ["summarize", "summarizes"], ["dcount\\(\\s*userprincipalname", "counts distinct users"], ["make_set\\(|make_list\\(", "lists the users with make_set/make_list"], ["by\\s+ipaddress", "groups by IPAddress"], ["> ?10", "applies the >10 threshold"]],
        model: "<code>SigninLogs | where TimeGenerated &gt; ago(1h) and ResultType == \"50126\" | summarize Users = dcount(UserPrincipalName), Tried = make_set(UserPrincipalName, 50), Attempts = count() by IPAddress | where Users &gt; 10 | sort by Users desc</code>" },
      done: ["Exercise submitted", "Five table triage queries in your library with false-positive notes"] },
  ];

  L["c7.3"] = [
    { id: "c7-3-a", t: "Sentinel architecture and what it costs", mins: 70,
      obj: ["Name workspace, data connectors, analytics rules, incidents and entities and how they connect", "Explain what drives cost (ingestion) and the free-trial window", "Plan your week-18 enablement so the free window is not wasted"],
      body: `
<figure><svg class="dia" viewBox="0 0 640 130" role="img" aria-label="Sentinel architecture">
<rect class="d1" x="5" y="40" width="120" height="50" rx="6"/><text x="15" y="62" font-size="13">Data connectors</text><text x="15" y="80" font-size="11">agents, APIs, CEF</text>
<rect class="d2" x="145" y="40" width="140" height="50" rx="6"/><text x="155" y="62" font-size="13">Log Analytics</text><text x="155" y="80" font-size="11">workspace (tables)</text>
<rect class="d3" x="305" y="40" width="120" height="50" rx="6"/><text x="315" y="62" font-size="13">Analytics rules</text><text x="315" y="80" font-size="11">KQL on a schedule</text>
<rect class="d4" x="445" y="40" width="90" height="50" rx="6"/><text x="455" y="62" font-size="13">Alerts</text>
<rect class="d1" x="550" y="40" width="85" height="50" rx="6"/><text x="558" y="62" font-size="13">Incidents</text><text x="558" y="80" font-size="11">+ entities</text>
<path class="dl" d="M125 65h20M285 65h20M425 65h20M535 65h15"/></svg></figure>
<ul><li><b>Workspace:</b> where the data lives; retention and cost are set here.</li><li><b>Data connectors:</b> Microsoft sources (Entra ID, Defender, Office 365) are a few clicks; Windows via the Azure Monitor Agent with a data collection rule; Linux syslog and CEF through a forwarder.</li><li><b>Analytics rules:</b> scheduled KQL that creates alerts; alerts are grouped into incidents.</li><li><b>Entities:</b> accounts, hosts, IPs, URLs, files mapped from query columns — they power the investigation graph.</li></ul>
<h4>Cost</h4><p>You pay mainly for data ingested (per GB) and retained beyond the included period. Some Microsoft sources are free to ingest. The free trial covers a new workspace for its first 31 days up to a daily limit; read the current Microsoft billing page before enabling, because terms change.</p>
<div class="callout warn">Your plan: week 17 KQL on the free help cluster only; enable Sentinel at the start of week 18; collect only your VM's Security log with a narrow data collection rule; set a daily cap; delete the workspace when C7 is done. If you cannot get an Azure account, follow the curriculum's fallback (Microsoft Learn guided exercises) and say so honestly in interviews.</div>`,
      res: ["sentinelBill", "sc200kql"],
      practice: `<ol><li>Read the Sentinel billing page and write down today's free-trial terms with the date you checked.</li><li>Write your enablement checklist: workspace region, daily cap, which connector, which events, when you will delete it.</li></ol>`,
      ex: { type: "mcq", prompt: "Which decision best protects your one free Sentinel window?",
        o: ["Enable Sentinel now and learn KQL inside it", "Learn KQL on the free help cluster first, enable Sentinel in week 18 with a single narrow connector and a daily cap, and delete the workspace afterwards", "Connect every possible data source to make it realistic", "Never enable it"],
        a: 1, model: "Option 2: the trial clock starts at enablement and ingestion drives cost, so arrive ready, ingest only what you need, cap it, and clean up." },
      done: ["Exercise submitted", "Current trial terms recorded with the date checked", "Enablement checklist written"] },
  ];

  L["c7.4"] = [
    { id: "c7-4-a", t: "Working an incident in Sentinel", mins: 90,
      obj: ["Use the incident page, entities and the investigation graph", "Record bookmarks and comments as you work", "Close with the right classification and a written reason"],
      body: `
<ol><li><b>Assign and set Active</b> — nobody else picks it up.</li><li><b>Read the alert evidence and entities</b>: which account, host, IP; the rule's query and time window.</li><li><b>Entity pages</b>: an account's recent sign-ins and alerts; a host's alerts and logons.</li><li><b>Investigation graph</b>: expand related alerts and entities to see connections.</li><li><b>Hunt with your own KQL</b> from the incident's logs link; <b>bookmark</b> results that matter — bookmarks attach evidence to the incident.</li><li><b>Comment as you go</b>: the incident's comment thread is your investigation log.</li><li><b>Close</b> with a classification: <i>True Positive — suspicious activity</i>, <i>Benign Positive — suspicious but expected</i>, <i>False Positive — incorrect alert logic</i> or <i>incorrect data</i>, or <i>Undetermined</i>, plus a written reason.</li></ol>
<div class="callout">Sentinel's <b>Benign Positive</b> is the C10 idea of a benign true positive: the rule worked correctly, the activity was real, but it was expected (an admin's approved scan). <b>False Positive</b> means the rule logic or data was wrong — and should lead to tuning.</div>`,
      res: ["sc200kql", "sentinelBill"],
      practice: `<ol><li>In week 18–19, trigger one of your rules from the Windows VM (for example ten failed logons), then work the incident: assign, comment, bookmark two query results, close with a classification and reason.</li><li>Screenshot the closed incident for your library.</li></ol>`,
      ex: { type: "text", prompt: "Your rule “admin group membership changed” fires: j.berg added t.ng to local Administrators on CV-HR-WS03 at 10:14. A change ticket CHG-2231 approves temporary admin for t.ng until Friday 11 Dec for a software install. Write the closing classification and comment.",
        keys: [["benign positive|benign true", "classifies as benign positive"], ["chg-2231|ticket|change", "cites the change ticket"], ["j\\.berg|t\\.ng", "names the accounts"], ["friday|remov|revert|expir|temporar", "notes the removal date / follow-up"], ["not.*(false positive)|rule (worked|correct)|correct(ly)? fired|fired correctly", "explains why it is not a false positive"]],
        model: "Classification: Benign Positive — suspicious but expected. Comment: “Rule fired correctly: at 10:14 j.berg added t.ng to local Administrators on CV-HR-WS03. Approved under CHG-2231 (temporary admin for a software install until Fri 11 Dec). No other admin changes or unusual activity by t.ng in the past 24 h (query bookmarked). Follow-up: confirm removal after Friday; reopen if membership persists.”" },
      done: ["Exercise submitted", "One incident worked to a documented close (week 18–19, or the Learn fallback)"] },
  ];

  L["c7.5"] = [
    { id: "c7-5-a", t: "Analytics rules: thresholds, grouping and tuning", mins: 100,
      obj: ["Configure a scheduled rule: query, frequency, lookback, threshold, entity mapping", "Use alert grouping to make one incident from related alerts", "Tune a noisy rule down without going blind"],
      body: `
<h4>Scheduled rule settings</h4><table class="t stack"><tbody>
<tr><td><b>Query</b></td><td>The KQL; project the columns you will map to entities.</td></tr>
<tr><td><b>Run every / Lookup data from the last</b></td><td>e.g. every 5 min over the last 10 min — overlap prevents gaps from ingestion delay; dedupe with grouping or suppression.</td></tr>
<tr><td><b>Threshold</b></td><td>Alert when the number of results is greater than 0 (put the logic in the query).</td></tr>
<tr><td><b>Entity mapping</b></td><td>Account → UserPrincipalName, Host → Computer, IP → IpAddress. Without it the graph and entity pages are empty.</td></tr>
<tr><td><b>Event grouping / Alert grouping</b></td><td>One alert per result or per run; group alerts into one incident when entities match within a time window.</td></tr>
<tr><td><b>Suppression</b></td><td>Stop running for a period after an alert.</td></tr></tbody></table>
<h4>Tuning without going blind</h4><ul><li>Exclude with a <b>watchlist</b> (C7.6) rather than hard-coding values: <code>| where IpAddress !in (_GetWatchlist('ApprovedScanners') | project SearchKey)</code>.</li><li>Raise precision with context (privileged accounts only; external IPs only: <code>where not(ipv4_is_private(IpAddress))</code>).</li><li>Keep a lower-severity companion rule for whatever you excluded.</li><li>Record each change in the rule description.</li></ul>`,
      res: ["sc200kql", "kql"],
      practice: `<ol><li>Write five analytics rules in your workspace (brute force, new local admin, encoded PowerShell, new service, log cleared), map entities, and trigger each from your VM.</li><li>Make one fire falsely and tune it with a watchlist exclusion.</li></ol>`,
      ex: { type: "text", prompt: "Write the KQL for a scheduled rule that alerts when a Windows Security log is cleared (EventID 1102) on any machine, projecting the columns you would map to Host and Account entities. Then state the run frequency and lookback you would choose and why.",
        keys: [["securityevent", "uses SecurityEvent"], ["eventid\\s*==\\s*1102", "filters EventID 1102"], ["project", "projects columns"], ["computer", "includes Computer (Host entity)"], ["account|subjectusername", "includes the account"], ["every|frequency|5 ?m|10 ?m|15 ?m", "states the run frequency"], ["lookback|last|overlap|delay", "states the lookback and why (overlap for ingestion delay)"]],
        model: "<code>SecurityEvent | where EventID == 1102 | project TimeGenerated, Computer, Account = SubjectUserName, SubjectDomainName, Activity</code> — map Host → Computer, Account → Account. Run every 5 minutes over the last 10 minutes: log clearing is rare and high-value, so fast detection is worth it, and the overlap covers ingestion delay; enable alert grouping by Host to avoid duplicates." },
      done: ["Exercise submitted", "Five analytics rules written and triggered (or Learn fallback)", "One rule tuned with a watchlist"] },
  ];

  L["c7.6"] = [
    { id: "c7-6-a", t: "Workbooks and watchlists", mins: 60,
      obj: ["Create a watchlist and use it in queries", "Build a small monitoring workbook", "Know when a watchlist beats a hard-coded list"],
      body: `
<p><b>Watchlists</b> are CSV lists uploaded to Sentinel and queried with <code>_GetWatchlist('Name')</code>. Use them for known-asset lists (servers, VIPs, approved scanners, terminated users) that change without editing every rule.</p>
<pre class="log">let vip = _GetWatchlist('VIPUsers') | project UPN = tostring(SearchKey);
SigninLogs
| where TimeGenerated &gt; ago(1d) and ResultType == "0"
| where UserPrincipalName in~ (vip)
| summarize Countries = make_set(Location) by UserPrincipalName</pre>
<p><b>Workbooks</b> are dashboards: KQL-backed tiles, parameters (time, user) and drill-downs — the Sentinel equivalent of C6.7. Start from a built-in template, then build one with the start-of-shift panels: open incidents by age, sign-in failures by country, new admin memberships, data-connector health.</p>`,
      res: ["sc200kql"],
      practice: `<ol><li>Create a watchlist of your two VMs with role and owner, and join it into one rule.</li><li>Build a three-tile workbook including data-connector health.</li></ol>`,
      ex: { type: "mcq", prompt: "Why use a watchlist of approved scanner IPs instead of typing the IPs into each rule?",
        o: ["Watchlists are faster to query", "One maintained list, with an owner, updates every rule that uses it — and exclusions stay visible and reviewable", "Rules cannot contain IP addresses", "Watchlists are free and rules are not"],
        a: 1, model: "Option 2. Maintainability and visibility of exclusions are the point; hard-coded values rot unseen in many rules." },
      done: ["Exercise submitted", "Watchlist created and used in a rule", "Three-tile workbook built"] },
  ];

  L["c7.7"] = [
    { id: "c7-7-a", t: "Defender XDR at awareness level", mins: 50,
      obj: ["Describe what the unified Defender portal shows", "Explain how endpoint alerts reach Sentinel", "Map Defender advanced hunting tables to what you already know"],
      body: `
<p>The Microsoft Defender portal brings endpoint (Defender for Endpoint), identity (Defender for Identity), email (Defender for Office 365) and cloud-app alerts into one <b>incident queue</b>, and Microsoft has been moving Sentinel into the same portal. Its <b>advanced hunting</b> uses KQL over tables you met in C7.2: <code>DeviceProcessEvents</code>, <code>DeviceNetworkEvents</code>, <code>DeviceFileEvents</code>, <code>DeviceLogonEvents</code>, <code>EmailEvents</code>, <code>IdentityLogonEvents</code>.</p>
<h4>How alerts arrive</h4><ul><li>The Microsoft Defender XDR connector streams incidents and alerts (and optionally raw advanced-hunting events) into Sentinel, with two-way status sync.</li><li>An L1 often triages the same incident from either portal; know which one your SOC treats as the source of truth.</li></ul>
<h4>Device page</h4><p>Timeline, alerts, logged-on users, software inventory, and response actions (isolate, collect investigation package, run antivirus scan, restrict app execution) — the EDR workflow of C9, in Microsoft's console.</p>`,
      res: ["sc200kql", "sc200"],
      practice: `<ol><li>Work the Microsoft Learn module on Defender XDR incidents (part of the SC-200 path; free).</li><li>Write three advanced-hunting queries for your library on DeviceProcessEvents and DeviceNetworkEvents.</li></ol>`,
      ex: { type: "text", prompt: "Write an advanced-hunting KQL query that lists, for the last 7 days, every device where <code>rundll32.exe</code> made a network connection to a public IP, with the remote IP, URL and the parent process.",
        keys: [["devicenetworkevents", "uses DeviceNetworkEvents"], ["ago\\(\\s*7d\\s*\\)", "limits to 7 days"], ["initiatingprocessfilename\\s*(=~|==)\\s*\"rundll32\\.exe\"|rundll32", "filters rundll32 as the initiating process"], ["public|ipv4_is_private|remoteiptype", "restricts to public IPs"], ["remoteip", "includes RemoteIP"], ["remoteurl", "includes RemoteUrl"], ["initiatingprocessparentfilename|parent", "includes the parent process"]],
        model: "<code>DeviceNetworkEvents | where TimeGenerated &gt; ago(7d) | where InitiatingProcessFileName =~ \"rundll32.exe\" | where RemoteIPType == \"Public\" | project TimeGenerated, DeviceName, RemoteIP, RemoteUrl, RemotePort, InitiatingProcessCommandLine, InitiatingProcessParentFileName</code> (in the Defender portal the time column is <code>Timestamp</code>)." },
      done: ["Exercise submitted", "Defender XDR Learn module completed", "Three advanced-hunting queries in your library"] },
  ];

  Q["c7.1"] = [
    { q: "KQL equivalent of SPL <code>stats dc(user) by src_ip</code>?", o: ["count by IpAddress", "summarize dcount(Account) by IpAddress", "distinct Account", "project dcount"], a: 1, why: "dcount() inside summarize." },
    { q: "Case-insensitive equality in KQL?", o: ["==", "=~", "has", "contains"], a: 1, why: "=~ ignores case." },
    { q: "Why state <code>kind=inner</code> on join?", o: ["Style", "The default innerunique de-duplicates the left side and can silently drop rows", "Required syntax", "Speed"], a: 1, why: "Know your join semantics." },
    { q: "Biggest single speed lever?", o: ["project early", "Time filter first", "Using contains", "render"], a: 1, why: "Same as Splunk." },
  ];
  Q["c7.2"] = [
    { q: "Successful sign-ins in SigninLogs have ResultType:", o: ["\"1\"", "\"0\"", "50126", "Success"], a: 1, why: "\"0\" (a string) is success." },
    { q: "Which table holds Defender for Endpoint process creation?", o: ["SecurityEvent", "DeviceProcessEvents", "CommonSecurityLog", "Syslog"], a: 1, why: "DeviceProcessEvents." },
    { q: "Firewall logs via CEF land in:", o: ["SigninLogs", "CommonSecurityLog", "DeviceNetworkEvents", "AuditLogs"], a: 1, why: "CEF → CommonSecurityLog." },
    { q: "How do you read DeviceDetail.operatingSystem?", o: ["split()", "extend OS = tostring(DeviceDetail.operatingSystem)", "parse it with regex only", "You cannot"], a: 1, why: "Dot-notation on dynamic columns, cast with tostring." },
  ];
  Q["c7.3"] = [
    { q: "What mainly drives Sentinel cost?", o: ["Number of analysts", "Data ingested (and retention beyond the included period)", "Number of rules", "Number of incidents"], a: 1, why: "Ingestion-based pricing." },
    { q: "When does the free-trial clock start?", o: ["When you create an Azure account", "When you enable Sentinel on the workspace", "When you write your first rule", "At the end of the month"], a: 1, why: "Hence learning KQL first on the free cluster." },
    { q: "What do entity mappings enable?", o: ["Billing", "Entity pages and the investigation graph", "Faster ingestion", "Encryption"], a: 1, why: "Entities connect alerts." },
    { q: "Where do analytics rules run?", o: ["On the endpoint", "As scheduled KQL against the workspace", "In the firewall", "In Excel"], a: 1, why: "Scheduled queries create alerts." },
  ];
  Q["c7.4"] = [
    { q: "An approved admin activity triggered a correct rule. Classification?", o: ["False positive", "Benign positive", "True positive", "Undetermined"], a: 1, why: "Real, correctly detected, expected." },
    { q: "What does a bookmark do?", o: ["Saves the browser page", "Attaches query results as evidence to the investigation", "Closes the incident", "Mutes the rule"], a: 1, why: "Evidence preservation." },
    { q: "First action on picking up an incident?", o: ["Close it", "Assign it to yourself and set it Active", "Delete alerts", "Email the CEO"], a: 1, why: "Ownership prevents duplicate work." },
    { q: "When is “False Positive — incorrect alert logic” right?", o: ["When activity was approved", "When the rule's logic matched something it should not have — and the rule needs tuning", "Always for admins", "Never"], a: 1, why: "It points at the rule." },
  ];
  Q["c7.5"] = [
    { q: "Why overlap the lookback with the run frequency?", o: ["Cost", "Ingestion delay could otherwise leave gaps", "Required by Azure", "Faster"], a: 1, why: "Late events would be missed." },
    { q: "Preferred way to exclude approved scanners?", o: ["Hard-code IPs in each rule", "A watchlist referenced by the rule", "Disable the rule", "Raise threshold to 1000"], a: 1, why: "Maintainable and visible." },
    { q: "What does alert grouping do?", o: ["Deletes alerts", "Combines related alerts into one incident by matching entities within a window", "Sorts alerts", "Encrypts alerts"], a: 1, why: "Reduces duplicate incidents." },
    { q: "Without entity mapping…", o: ["Rules do not run", "Entity pages and the graph have nothing to show", "Costs rise", "Nothing changes"], a: 1, why: "Mapping powers investigation features." },
  ];
  Q["c7.6"] = [
    { q: "How do you read a watchlist in KQL?", o: ["watchlist('x')", "_GetWatchlist('Name')", "lookup Name", "import Name"], a: 1, why: "_GetWatchlist returns its rows." },
    { q: "Good watchlist candidates?", o: ["Every log line", "VIP users, approved scanners, critical servers, terminated users", "KQL operators", "Passwords"], a: 1, why: "Slowly changing reference lists." },
    { q: "Workbooks are Sentinel's equivalent of:", o: ["Analytics rules", "Dashboards", "Playbooks", "Watchlists"], a: 1, why: "KQL-backed visual reports." },
    { q: "Which workbook tile tells you a quiet day is real?", o: ["Logo", "Data connector health", "Weather", "Licence count"], a: 1, why: "Same lesson as C6.7." },
  ];
  Q["c7.7"] = [
    { q: "Advanced hunting in Defender uses:", o: ["SPL", "KQL", "SQL", "Sigma"], a: 1, why: "Same language as Sentinel." },
    { q: "How do Defender XDR incidents reach Sentinel?", o: ["Email", "The Microsoft Defender XDR connector, with status sync", "Manual export", "They do not"], a: 1, why: "Connector integration." },
    { q: "Which response action isolates a device from the network?", o: ["Run AV scan", "Isolate device", "Collect package", "Restrict app execution"], a: 1, why: "Network containment." },
    { q: "Defender table for email delivery events?", o: ["DeviceEvents", "EmailEvents", "SigninLogs", "OfficeActivity only"], a: 1, why: "EmailEvents." },
  ];
})(window.SOC);
