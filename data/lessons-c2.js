/* Course 2 — Linux investigation: lessons and module checkpoints */
window.SOC = window.SOC || {};
(function (S) {
  S.lessons = S.lessons || {}; S.quizzes = S.quizzes || {};
  const L = S.lessons, Q = S.quizzes;

  L["c2.1"] = [
    { id: "c2-1-a", t: "The Linux log estate", mins: 70,
      obj: ["Know where authentication, system and kernel events are written on Debian- and RHEL-family hosts", "Query journald by unit, time and priority", "Recognise the signs of log tampering"],
      body: `
<table class="t stack"><thead><tr><th>Source</th><th>Debian / Ubuntu</th><th>RHEL / Fedora</th><th>What it answers</th></tr></thead><tbody>
<tr><td>Authentication</td><td><code>/var/log/auth.log</code></td><td><code>/var/log/secure</code></td><td>SSH, sudo, su, PAM, user/group changes</td></tr>
<tr><td>General system</td><td><code>/var/log/syslog</code></td><td><code>/var/log/messages</code></td><td>Services, cron runs, daemons</td></tr>
<tr><td>Kernel</td><td><code>/var/log/kern.log</code></td><td>journal / messages</td><td>Modules loaded, segfaults, firewall drops</td></tr>
<tr><td>Logon records (binary)</td><td colspan="2"><code>/var/log/wtmp</code> (<code>last</code>), <code>/var/log/btmp</code> (<code>lastb</code>), <code>lastlog</code></td><td>Who logged in, from where, failed attempts</td></tr>
<tr><td>systemd journal</td><td colspan="2"><code>journalctl</code> (binary, in <code>/var/log/journal</code> if persistent)</td><td>Everything above, queryable</td></tr>
<tr><td>Audit</td><td colspan="2"><code>/var/log/audit/audit.log</code> (if auditd runs)</td><td>Syscall-level: execve, file watches</td></tr></tbody></table>
<h4>journalctl, the queries you will actually type</h4>
<pre class="log">journalctl -u ssh --since "2026-12-04 00:00" --until "2026-12-04 06:00"
journalctl _COMM=sudo -o short-iso
journalctl -p warning -b          # priority warning and worse, this boot
journalctl --list-boots           # did the host reboot during the incident?</pre>
<p>Syslog severities, worst first: emerg, alert, crit, err, warning, notice, info, debug. Most security-relevant lines are <b>info</b> or <b>notice</b> — never filter to "errors only" during an investigation.</p>
<h4>Tampering signs</h4>
<ul><li><b>Gaps:</b> hours of silence on a busy server, or timestamps that jump backwards.</li>
<li><b>Truncation:</b> <code>auth.log</code> starting minutes before you looked, with no rotation file to explain it.</li>
<li><b>Stopped logging:</b> <code>rsyslogd</code> or <code>systemd-journald</code> stopped/restarted in the journal; auditd disabled.</li>
<li><b>History tricks:</b> <code>unset HISTFILE</code>, <code>HISTSIZE=0</code>, <code>history -c</code>, or <code>.bash_history</code> symlinked to <code>/dev/null</code>.</li>
<li><b>wtmp/utmp edits:</b> <code>last</code> output disagreeing with <code>auth.log</code>.</li></ul>
<div class="callout">Absence of evidence on a tampered host is not evidence of absence. If logs look edited, say so explicitly in your write-up and escalate — tampering itself raises severity.</div>`,
      res: ["journal", "auditd", "cubed"],
      practice: `<ol><li>On your Linux VM run <code>journalctl --list-boots</code>, then <code>journalctl -u ssh -o short-iso | tail</code>.</li><li>Run <code>last -Fai | head</code> and <code>sudo lastb | head</code> and compare with <code>auth.log</code>.</li></ol>`,
      ex: { type: "text", prompt: "You are handed a RHEL web server that 'might be compromised'. List the first five log sources/commands you would check, in order, and what each would tell you.",
        keys: [["secure", "uses /var/log/secure (not auth.log) on RHEL"], ["journalctl|journal", "queries the journal"], ["last|wtmp|lastb|btmp", "checks logon records"], ["messages|syslog", "checks the general system log"], ["audit", "checks auditd if present"], ["boot|gap|tamper|truncat|rsyslog", "checks for gaps or tampering"]],
        model: "1) <code>/var/log/secure</code> — SSH/sudo/su activity (RHEL, not auth.log). 2) <code>last -Fai</code> and <code>lastb</code> — logons and failures from wtmp/btmp; compare with secure. 3) <code>journalctl --list-boots</code> plus <code>journalctl -u sshd -u httpd --since …</code> — unexpected reboots, service restarts. 4) <code>/var/log/messages</code> — cron runs, new services, daemon errors. 5) <code>/var/log/audit/audit.log</code> with <code>ausearch -m EXECVE</code> if auditd runs. Throughout: look for gaps, truncated files and a stopped rsyslog/journald." },
      done: ["Exercise submitted", "You can name the RHEL and Debian auth log paths without thinking", "You ran journalctl, last and lastb on your VM"] },
  ];

  L["c2.2"] = [
    { id: "c2-2-a", t: "Authentication investigation: SSH, sudo and new accounts", mins: 75,
      obj: ["Read every common sshd and sudo log line", "Tell brute force from a successful compromise", "Spot account creation and key-based persistence in auth logs"],
      body: `
<pre class="log">Dec  4 02:10:13 web01 sshd[2101]: Invalid user admin from 198.51.100.77 port 50122
Dec  4 02:10:15 web01 sshd[2101]: Failed password for invalid user admin from 198.51.100.77 port 50122 ssh2
Dec  4 02:11:40 web01 sshd[2188]: Failed password for deploy from 198.51.100.77 port 50410 ssh2
Dec  4 02:14:02 web01 sshd[2241]: Accepted password for deploy from 198.51.100.77 port 50991 ssh2
Dec  4 02:14:02 web01 sshd[2241]: pam_unix(sshd:session): session opened for user deploy(uid=1001) by (uid=0)
Dec  4 02:16:30 web01 sudo:   deploy : user NOT in sudoers ; TTY=pts/0 ; PWD=/home/deploy ; USER=root ; COMMAND=/bin/bash
Dec  4 02:20:11 web01 useradd[2390]: new user: name=sysupd, UID=0, GID=0, home=/root, shell=/bin/bash</pre>
<ul><li><b>Invalid user</b> = the username does not exist (guessing). <b>Failed password for deploy</b> = it exists (the attacker found a real account).</li>
<li><b>Accepted password</b> from the same IP after failures = <b>successful brute force</b>. <b>Accepted publickey</b> = a key was used — check whether that key is expected.</li>
<li><b>sudo … NOT in sudoers</b> = a privilege-escalation attempt that failed (and was reported). A successful sudo line has <code>COMMAND=</code> without the error.</li>
<li><b>useradd … UID=0</b> = a second root account. Very rarely legitimate.</li></ul>
<h4>The questions in order</h4>
<ol><li>Which source IPs failed, and did any of them later <b>succeed</b>?</li><li>For successes: which account, which method (password/key), from where, and is that normal for the account?</li><li>What happened in that session: sudo, su, new users, key changes?</li><li>Is the account used elsewhere (same password on other hosts)?</li></ol>
<pre class="log"># Did any brute-forcing IP succeed?
grep "Failed password" auth.log | grep -oE 'from [0-9.]+' | sort -u > failed_ips
grep "Accepted" auth.log | grep -Ff failed_ips</pre>`,
      res: ["cubed", "cyberdef"],
      practice: `<ol><li>From your Arch host run 20 wrong-password SSH attempts against your Linux VM, then one correct one.</li><li>Find all of them in the VM's auth log and run the "did any failing IP succeed" pipeline above.</li></ol>`,
      ex: { type: "text", prompt: "Using the seven log lines in this lesson, write a three-sentence finding: what happened, how confident you are, and what you would do next.",
        keys: [["198\\.51\\.100\\.77", "names the source IP"], ["deploy", "names the compromised account"], ["brute|guess|password", "identifies password brute force as the method"], ["sudo.*(fail|denied|not)|not in sudoers", "notes sudo escalation failed"], ["uid ?=? ?0|sysupd|root account|useradd", "flags the UID 0 account sysupd"], ["escalat|disable|reset|isolat|tier ?2", "gives a next step"]],
        model: "198.51.100.77 brute-forced SSH on web01, found the valid account <b>deploy</b> and logged in with a password at 02:14:02. A sudo attempt failed at 02:16:30, but at 02:20:11 a UID-0 account <b>sysupd</b> was created — which requires root, so the attacker gained root by some route not shown in these lines (high confidence of compromise, root obtained by unknown method). Escalate immediately as a confirmed root compromise; recommend disabling deploy and sysupd, blocking the IP, and preserving the host for Tier 2 — do not just delete the account." },
      done: ["Exercise submitted", "You can explain the difference between 'Invalid user' and 'Failed password for <user>'"] },
  ];

  L["c2.3"] = [
    { id: "c2-3-a", t: "Process and network state: tying a connection to a process and a user", mins: 75,
      obj: ["Map a network connection to its PID, binary and user", "Use /proc to see what a process really is", "Recognise deleted binaries, odd parents and fileless tricks"],
      body: `
<pre class="log">$ sudo ss -tunap state established
tcp  ESTAB 0 0 10.30.0.12:43122  198.51.100.77:4444  users:(("bash",pid=23111,fd=3))

$ ps -o pid,ppid,user,lstart,cmd -p 23111,23110
  PID  PPID USER   STARTED                  CMD
23110     1 deploy Fri Dec  4 02:31:02 2026 /bin/bash /tmp/.x.sh
23111 23110 deploy Fri Dec  4 02:31:02 2026 bash -i

$ sudo ls -l /proc/23110/exe /proc/23110/cwd
/proc/23110/exe -> /usr/bin/bash
/proc/23110/cwd -> /tmp</pre>
<p>Chain it: <b>connection</b> (ss) → <b>PID</b> → <b>parent</b> and <b>user</b> (ps) → <b>real binary and working directory</b> (/proc). An interactive <code>bash -i</code> with its socket to an external IP on 4444 is a <b>reverse shell</b>. Its parent is a hidden script in <code>/tmp</code>, re-parented to PID 1 because whatever launched it exited.</p>
<h4>/proc is the ground truth</h4>
<ul><li><code>/proc/PID/exe</code> — the actual binary. If it says <code>(deleted)</code>, the file was removed after launch: a classic malware trick. Copy it out with <code>cp /proc/PID/exe /root/evidence.bin</code>.</li>
<li><code>/proc/PID/cmdline</code> — full arguments (null-separated). <code>/proc/PID/environ</code> — environment, sometimes with C2 config.</li>
<li><code>/proc/PID/cwd</code> — working directory; <code>/tmp</code>, <code>/dev/shm</code>, <code>/var/tmp</code> are red flags.</li></ul>
<h4>Suspicious shapes</h4>
<ul><li>A web server user (<code>www-data</code>, <code>apache</code>, <code>nginx</code>) parenting <code>sh</code>, <code>bash</code>, <code>python</code>, <code>wget</code> or <code>curl</code> — web shell.</li>
<li>Processes named to blend in (<code>[kworker/0:1]</code> in brackets but owned by a normal user; <code>sshd</code> running from <code>/tmp</code>).</li>
<li>Unexplained high CPU from an unfamiliar binary — cryptominer.</li></ul>
<div class="callout"><code>lsof -i -P -n -p PID</code> and <code>ss -p</code> answer the same question; use whichever exists on the box. On a compromised host, also suspect the tools themselves (a replaced <code>ps</code>) — /proc is harder to fake.</div>`,
      res: ["ssman", "cubed"],
      practice: `<ol><li>On your VM run <code>nc -lvnp 4444</code> in one terminal, connect to it from another with <code>bash -c 'bash -i >&amp; /dev/tcp/127.0.0.1/4444 0>&amp;1'</code>.</li><li>Find the shell with <code>ss -tnap</code>, then walk its PID through <code>ps</code> and <code>/proc</code>. This is a harmless local reverse shell — it shows you exactly what the real thing looks like.</li></ol>`,
      ex: { type: "mcq", prompt: "<code>ls -l /proc/4410/exe</code> returns <code>/tmp/.cache/kworker (deleted)</code>, owned by <code>www-data</code>, with 98% CPU. Which conclusion and action is best?",
        o: ["Kernel worker thread under load; ignore", "Likely malicious (deleted binary from /tmp run by the web user, high CPU — e.g. a miner); preserve the binary from /proc, record the process details, and escalate", "Delete /tmp/.cache and reboot", "Kill the process and close the alert"], a: 1,
        model: "Real kernel workers have no exe link and are not owned by www-data. A deleted binary in /tmp run by the web service account at 98% CPU fits a cryptominer dropped through the web app. Preserve first (<code>cp /proc/4410/exe</code>, record cmdline/network), then escalate. Killing or rebooting destroys evidence and does not remove the entry point." },
      done: ["Exercise answered", "You traced the local reverse shell from socket to /proc"] },
  ];

  L["c2.4"] = [
    { id: "c2-4-a", t: "Persistence locations", mins: 75,
      obj: ["List the Linux persistence locations an L1 analyst must check", "Read cron and systemd unit syntax", "Find recently changed persistence quickly"],
      body: `
<table class="t stack"><thead><tr><th>Location</th><th>Check with</th><th>Malicious looks like</th></tr></thead><tbody>
<tr><td>User crontabs</td><td><code>ls /var/spool/cron/crontabs/</code> (Debian) or <code>/var/spool/cron/</code> (RHEL); <code>crontab -l -u USER</code></td><td><code>*/5 * * * * /tmp/.x.sh &gt;/dev/null 2&gt;&amp;1</code></td></tr>
<tr><td>System cron</td><td><code>/etc/crontab</code>, <code>/etc/cron.d/</code>, <code>/etc/cron.{hourly,daily}</code></td><td>New file with a curl/wget pipe to sh</td></tr>
<tr><td>systemd units</td><td><code>/etc/systemd/system/</code>, <code>~/.config/systemd/user/</code>; <code>systemctl list-unit-files --state=enabled</code></td><td><code>ExecStart=/var/tmp/.k</code>, <code>Restart=always</code></td></tr>
<tr><td>systemd timers</td><td><code>systemctl list-timers --all</code></td><td>A timer you cannot explain</td></tr>
<tr><td>Shell profiles</td><td><code>~/.bashrc</code>, <code>~/.profile</code>, <code>/etc/profile.d/</code></td><td>A line that launches something in the background</td></tr>
<tr><td>SSH keys</td><td><code>~/.ssh/authorized_keys</code> for every user incl. root</td><td>A key with an unfamiliar comment, added at incident time</td></tr>
<tr><td>Accounts</td><td><code>/etc/passwd</code> (UID 0), <code>/etc/sudoers</code>, <code>/etc/sudoers.d/</code></td><td>Second UID 0, NOPASSWD entries</td></tr>
<tr><td>SUID binaries</td><td><code>find / -perm -4000 -type f 2&gt;/dev/null</code></td><td>A copy of bash/find/python with SUID</td></tr>
<tr><td>Preload</td><td><code>/etc/ld.so.preload</code></td><td>Any content at all on most systems</td></tr></tbody></table>
<h4>Cron syntax in one line</h4>
<pre class="log">*/5  *  *  *  *   /tmp/.x.sh
min hr dom mon dow  command        → every 5 minutes, forever
@reboot /var/tmp/.k                → at every boot</pre>
<h4>Find what changed around the incident</h4>
<pre class="log">find /etc /var/spool/cron /home /root /tmp /var/tmp /dev/shm -newermt "2026-12-04 02:00" ! -newermt "2026-12-04 03:00" -ls 2>/dev/null</pre>
<p>Timestamps can be faked (<code>touch</code>), but most attackers do not bother — and ctime (inode change) is harder to fake than mtime.</p>`,
      res: ["cronman", "cubed"],
      practice: `<ol><li>On your VM, plant two harmless persistence items: a cron line <code>*/10 * * * * /usr/bin/true</code> and an <code>authorized_keys</code> key with comment <code>lab-test</code>.</li><li>Find both using only the commands in the table — then remove them.</li></ol>`,
      ex: { type: "text", prompt: "Write the shortest checklist (commands only, one per line) that would catch: a malicious user crontab, an enabled rogue systemd service, an added SSH key for root, and a SUID shell.",
        keys: [["crontab -l|/var/spool/cron", "user crontabs"], ["systemctl|/etc/systemd", "systemd units"], ["authorized_keys", "root's authorized_keys"], ["-perm -4000|-perm -u=s|suid", "SUID search"]],
        model: "<pre class=\"log\">for u in $(cut -d: -f1 /etc/passwd); do crontab -l -u $u 2&gt;/dev/null | sed \"s/^/$u: /\"; done\nsystemctl list-unit-files --type=service --state=enabled; ls -lt /etc/systemd/system | head\ncat /root/.ssh/authorized_keys; ls -l --time-style=full-iso /root/.ssh/\nfind / -perm -4000 -type f -newermt \"30 days ago\" 2&gt;/dev/null</pre>" },
      done: ["Exercise submitted", "Both planted items found and removed on your VM"] },
  ];

  L["c2.5"] = [
    { id: "c2-5-a", t: "Live host triage: a repeatable 15-minute check", mins: 90,
      obj: ["Order triage steps from most volatile to least", "Write version 1 of your Linux triage runbook", "Record evidence as you go so the write-up writes itself"],
      body: `
<p>A runbook beats memory under pressure. Order matters: collect what disappears first (connections, processes, logged-in users), then what persists (logs, files, persistence).</p>
<table class="t stack"><thead><tr><th>Min</th><th>Step</th><th>Commands</th><th>Why</th></tr></thead><tbody>
<tr><td>0-2</td><td>Context</td><td><code>hostname; date -u; uptime; id</code></td><td>Time zone and uptime anchor every timestamp</td></tr>
<tr><td>2-4</td><td>Who is on</td><td><code>w; last -Fai | head -20; lastb | head</code></td><td>Active attacker sessions</td></tr>
<tr><td>4-7</td><td>Network</td><td><code>ss -tunap; ss -lntup</code></td><td>Connections and listeners, with PIDs</td></tr>
<tr><td>7-9</td><td>Processes</td><td><code>ps auxf --sort=-%cpu | head -30</code>; <code>/proc/PID/exe</code> for anything odd</td><td>Tie connections to binaries</td></tr>
<tr><td>9-11</td><td>Auth log</td><td>failures → successes pipeline; sudo; useradd</td><td>Entry point</td></tr>
<tr><td>11-13</td><td>Persistence</td><td>cron, systemd, keys, UID 0, SUID</td><td>How they come back</td></tr>
<tr><td>13-15</td><td>Recent files</td><td><code>find / -xdev -mmin -1440 -type f</code> in tmp/home/etc</td><td>Dropped tools</td></tr></tbody></table>
<h4>Rules of the runbook</h4>
<ul><li>Record every command and its output with a UTC time — <code>script -a triage.log</code> does it for you.</li>
<li>Do not "fix" anything at L1: no killing, deleting or rebooting before evidence is preserved and Tier 2 agrees.</li>
<li>Escalate when you find: a successful logon you cannot explain, an outbound shell, root-level persistence, or tampering.</li></ul>
<div class="callout">This runbook is the course assignment and becomes part of <a href="#project-p1">Project 1</a>. Version 1 now; version 2 after you test it against the C2 lab image.</div>`,
      res: ["cubed", "cyberdef"],
      practice: `<p><b>Course lab:</b> build your runbook from the table, then run it against a deliberately compromised image (CyberDefenders free Linux labs) and against the <a href="#lab-lnx-01">LNX-01 simulated host</a>. Note what it missed and revise.</p>`,
      ex: { type: "text", prompt: "Paste your runbook version 1 (Markdown is fine). It must include ordering, commands, what to look for, and escalation triggers.",
        keys: [["ss |netstat|lsof", "network state step"], ["ps |/proc", "process step"], ["auth|secure|journalctl", "auth log step"], ["cron|systemd|authorized_keys", "persistence step"], ["escalat", "escalation triggers"], ["utc|date|time", "records time"]],
        model: "A compact example: (1) <code>date -u</code> and record the time of every step; (2) network state first — <code>ss -tupan</code>; (3) processes — <code>ps auxf</code>, <code>ls -l /proc/&lt;pid&gt;/exe</code>; (4) auth logs — <code>journalctl -u ssh</code> or /var/log/auth.log; (5) persistence — cron, systemd units, authorized_keys; (6) escalate on an unknown process with a network connection, a new key or account, or a deleted binary still running. Compare yours with the table: does it run volatile steps first, say <i>why</i> for each step, record time and output, avoid destructive actions, and end with explicit escalation triggers? Save it to Notes (tag C2) — it becomes Project 1's Linux runbook." },
      done: ["Runbook v1 written and saved to Notes", "Runbook tested against at least one compromised host and revised"] },
  ];

  L["c2.6"] = [
    { id: "c2-6-a", t: "Bash for investigation: pipelines over log files", mins: 75,
      obj: ["Build grep | awk | sort | uniq pipelines confidently", "Rank failed logins by source IP in one line", "Debug a pipeline that returns nothing"],
      body: `
<h4>The core pattern: filter → extract → count → rank</h4>
<pre class="log">grep "Failed password" /var/log/auth.log \\
  | grep -oE 'from ([0-9]{1,3}\\.){3}[0-9]{1,3}' \\
  | awk '{print $2}' \\
  | sort | uniq -c | sort -rn | head</pre>
<p>Output: count then IP, highest first. That is the C2 lab deliverable "failed logins by source IP, ranked".</p>
<h4>Tools and when to use each</h4>
<ul><li><code>grep -E</code> extended regex; <code>-o</code> print only the match; <code>-v</code> invert; <code>-c</code> count; <code>-F</code> fixed strings (fast, no regex surprises).</li>
<li><code>awk '{print $9}'</code> print a whitespace-separated field; <code>awk -F'"' '{print $6}'</code> split on quotes (user agent in web logs).</li>
<li><code>cut -d: -f1</code> for clean single-character delimiters (passwd files).</li>
<li><code>sort | uniq -c | sort -rn</code> — frequency table. <code>sort -u</code> unique values.</li></ul>
<h4>More one-liners worth keeping</h4>
<pre class="log"># Accounts that succeeded, with source
grep "Accepted" auth.log | awk '{print $9, $11}' | sort | uniq -c
# Hourly failure histogram
grep "Failed password" auth.log | awk '{print $3}' | cut -d: -f1 | sort | uniq -c
# Top web clients by requests (nginx/apache combined format)
awk '{print $1}' access.log | sort | uniq -c | sort -rn | head
# Requests that are not GET/POST
awk -F'"' '{print $2}' access.log | awk '{print $1}' | sort | uniq -c</pre>
<div class="callout warn">Field numbers shift. "Failed password for invalid user admin from…" has two more words than "Failed password for root from…", so <code>$11</code> is the IP in one and not the other. Prefer extracting with <code>grep -oE</code> on a pattern, then trimming.</div>`,
      res: ["cubed"],
      practice: `<p>Write and save (Notes, tag C2) a set of one-liners that extract: failed logins by source IP ranked, successful logins by account, and sudo commands run. Test them on your VM's auth log.</p>`,
      ex: { type: "text", prompt: `Troubleshooting: this pipeline returns nothing on a Debian host whose auth.log clearly has failed SSH logons. Find two problems and fix it.<pre class="log">grep "failed password" /var/log/secure | awk '{print $11}' | sort | uniq -c | sort -n</pre>`,
        keys: [["-i|Failed|case", "grep is case-sensitive: 'failed' vs 'Failed'"], ["auth\\.log", "Debian uses auth.log, not secure"], ["\\$11|field|invalid user|grep -o", "field position shifts for invalid users"], ["-rn|reverse", "sort -rn to rank highest first"]],
        model: "1) <b>Wrong file</b>: Debian writes <code>/var/log/auth.log</code>; <code>/var/log/secure</code> is RHEL. 2) <b>Case</b>: the message is <code>Failed password</code>; grep is case-sensitive (or use <code>-i</code>). Also: <code>$11</code> is wrong for 'invalid user' lines, and <code>sort -n</code> ranks lowest first. Fixed:<pre class=\"log\">grep \"Failed password\" /var/log/auth.log | grep -oE 'from [0-9.]+' | awk '{print $2}' | sort | uniq -c | sort -rn</pre>" },
      done: ["Troubleshooting exercise submitted", "One-liner set saved in Notes and tested on your VM"] },
  ];

  Q["c2.1"] = [
    { q: "On a RHEL host, SSH logon events are written to:", o: ["/var/log/auth.log", "/var/log/secure", "/var/log/kern.log", "/var/log/wtmp only"], a: 1, why: "RHEL-family uses /var/log/secure; Debian-family uses /var/log/auth.log." },
    { q: "Which command lists failed logon attempts from the binary btmp file?", o: ["last", "lastb", "lastlog", "who"], a: 1, why: "lastb reads /var/log/btmp (failed logins); last reads wtmp (successful)." },
    { q: "Which is the strongest sign of log tampering?", o: ["Many info-level messages", "auth.log starts ten minutes ago on a server up for 90 days, with no rotated file", "Cron messages every hour", "A kernel warning"], a: 1, why: "Unexplained truncation of a log on a long-running host suggests deliberate clearing." },
    { q: "Why not filter journalctl to <code>-p err</code> during an investigation?", o: ["It is slower", "Most security-relevant events are info/notice and would be hidden", "It only shows kernel messages", "It requires root"], a: 1, why: "Logons, sudo and cron runs are logged at info/notice." },
  ];
  Q["c2.2"] = [
    { q: "'Failed password for invalid user admin' tells you:", o: ["admin exists but the password was wrong", "The username admin does not exist on this host", "The account is locked", "Key authentication failed"], a: 1, why: "'invalid user' = no such account. 'Failed password for deploy' would mean the account exists." },
    { q: "The decisive line for a successful brute force is:", o: ["Many 'Failed password' lines", "'Accepted password' from an IP that previously failed", "'session closed'", "'Connection closed by authenticating user'"], a: 1, why: "Failures alone are noise on any internet-facing host. Success from the same source is the compromise." },
    { q: "<code>useradd … UID=0</code> during an incident means:", o: ["A normal service account was created", "A second root-equivalent account was created", "A user changed their password", "sudo was configured"], a: 1, why: "UID 0 is root regardless of the account name." },
    { q: "'deploy : user NOT in sudoers ; … COMMAND=/bin/bash' indicates:", o: ["Successful privilege escalation", "A failed privilege-escalation attempt by deploy", "deploy is an admin", "A cron job ran"], a: 1, why: "sudo refused; the attempt is still evidence of intent." },
  ];
  Q["c2.3"] = [
    { q: "Which command shows established TCP connections with the owning PID?", o: ["ss -tnp", "ip a", "ps -ef", "netstat -r"], a: 0, why: "ss -t (TCP) -n (numeric) -p (process). Add -a for listeners too." },
    { q: "<code>/proc/PID/exe</code> showing '(deleted)' means:", o: ["The process crashed", "The binary was removed from disk after launch", "The process is a kernel thread", "The file is encrypted"], a: 1, why: "A common evasion. Recover the binary by copying /proc/PID/exe." },
    { q: "Which parent-child pair most suggests a web shell?", o: ["systemd → nginx", "nginx (www-data) → sh → wget", "sshd → bash (admin user)", "cron → logrotate"], a: 1, why: "Web servers do not normally spawn shells and downloaders." },
    { q: "Why prefer /proc over ps on a host you suspect is compromised?", o: ["/proc is faster", "Userland tools like ps can be replaced; /proc is harder to fake", "ps needs root", "/proc shows network data"], a: 1, why: "Rootkits often replace ps/ls/netstat; /proc comes from the kernel." },
  ];
  Q["c2.4"] = [
    { q: "<code>*/5 * * * * /tmp/.x.sh</code> runs:", o: ["At 5am daily", "Every 5 minutes", "Five times at boot", "On the 5th of each month"], a: 1, why: "*/5 in the minute field = every 5 minutes; asterisks elsewhere = every hour/day/month/weekday." },
    { q: "Where are Debian user crontabs stored?", o: ["/etc/crontab", "/var/spool/cron/crontabs/", "~/.cron", "/etc/systemd/system/"], a: 1, why: "Per-user crontabs live in /var/spool/cron/crontabs/ (RHEL: /var/spool/cron/)." },
    { q: "Which find command lists SUID files?", o: ["find / -perm -4000 -type f", "find / -name '*.suid'", "find / -user root", "find / -mtime -1"], a: 0, why: "-perm -4000 matches the setuid bit." },
    { q: "An attacker who wants to survive a password reset most likely uses:", o: ["A cron job", "An authorized_keys entry", "A shell alias", "A larger HISTSIZE"], a: 1, why: "Key-based access ignores password changes — always check authorized_keys for every account." },
  ];
  Q["c2.5"] = [
    { q: "Which should you collect first on a live host?", o: ["Old rotated logs", "Network connections and running processes", "Installed package list", "Disk usage"], a: 1, why: "Volatile data disappears first; logs persist." },
    { q: "At L1, after finding a reverse shell, you should:", o: ["Kill it immediately and close the ticket", "Preserve evidence, record details and escalate per the runbook", "Reboot the host", "Delete the attacker's files"], a: 1, why: "Destroying evidence and tipping off the attacker are both worse than a short delay for Tier 2." },
    { q: "Why record <code>date -u</code> and <code>uptime</code> at the start?", o: ["Courtesy", "They anchor all timestamps and show unexpected reboots", "They are required by Linux", "To check NTP"], a: 1, why: "Time zone confusion and unexplained reboots break timelines." },
    { q: "Which tool records every command and its output to a file?", o: ["tee", "script", "history", "logger"], a: 1, why: "script -a file starts a recorded shell session." },
  ];
  Q["c2.6"] = [
    { q: "What does <code>sort | uniq -c | sort -rn</code> produce?", o: ["Unique lines alphabetically", "A frequency table, most common first", "Line numbers", "Duplicates removed, original order"], a: 1, why: "uniq -c counts adjacent duplicates (hence sort first); sort -rn ranks numerically, descending." },
    { q: "Why can <code>awk '{print $11}'</code> give wrong IPs from auth.log?", o: ["awk cannot read logs", "Field positions shift between 'invalid user' and normal lines", "IPs are in field 1", "auth.log is binary"], a: 1, why: "Extra words move fields. Extract by pattern with grep -oE instead." },
    { q: "Which grep flag prints only the matched text?", o: ["-v", "-c", "-o", "-l"], a: 2, why: "-o prints only the matching portion — ideal for pulling IPs out of lines." },
    { q: "Troubleshooting: <code>grep -E '[0-9]+.[0-9]+.[0-9]+.[0-9]+'</code> matches version strings like 2.31.0.1-beta. Why?", o: ["-E is wrong", "An unescaped dot matches any character", "grep cannot match digits", "The pattern needs -F"], a: 1, why: "'.' means any character in regex; escape it (\\.) and bound octets ({1,3})." },
  ];

  // ---------- C2 course assessment: 45-minute timed host investigation (unseen scenario)
  S.exams = S.exams || {};
  S.exams.c2 = { kind: "lab", lab: "exam-c2", mins: 45,
    intro: "A 45-minute timed investigation of an unfamiliar host. Identify the <b>entry point</b>, the <b>persistence mechanism</b> and <b>what the attacker executed</b>. Pass requires all three correct <b>with evidence cited by log line</b> (click lines to cite them). Nothing is revealed until you submit." };
})(window.SOC);
