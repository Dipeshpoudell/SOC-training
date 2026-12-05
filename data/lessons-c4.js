/* Course 4 — Network traffic analysis: lessons and module checkpoints */
window.SOC = window.SOC || {};
(function (S) {
  S.lessons = S.lessons || {}; S.quizzes = S.quizzes || {};
  const L = S.lessons, Q = S.quizzes;

  // ---------------- 4.1 Wireshark as an analyst's tool
  L["c4.1"] = [
    { id: "c4-1-a", t: "Wireshark for investigation, not curiosity", mins: 90,
      obj: ["Tell capture filters (BPF) from display filters and write both", "Answer the three first questions about any capture with Statistics views", "Follow a stream and export transferred objects safely"],
      body: `
<figure><svg class="dia" viewBox="0 0 640 150" role="img" aria-label="Capture filter versus display filter">
<rect class="d1" x="10" y="45" width="130" height="50" rx="6"/><text x="22" y="66" font-size="13">Wire / interface</text><text x="22" y="84" font-size="12">all packets</text>
<rect class="d2" x="190" y="45" width="140" height="50" rx="6"/><text x="200" y="66" font-size="13">Capture filter (BPF)</text><text x="200" y="84" font-size="12">host 10.0.0.5 and port 53</text>
<rect class="d3" x="380" y="45" width="100" height="50" rx="6"/><text x="392" y="66" font-size="13">.pcap file</text><text x="392" y="84" font-size="12">what you kept</text>
<rect class="d4" x="520" y="45" width="110" height="50" rx="6"/><text x="530" y="66" font-size="13">Display filter</text><text x="530" y="84" font-size="12">dns.qry.name</text>
<path class="dl" d="M140 70h50M330 70h50M480 70h40"/>
<text x="190" y="125" font-size="12">Discards for ever — decided before capture</text><text x="440" y="125" font-size="12">Hides only — change it any time</text>
</svg><figcaption>As an analyst you almost always receive a capture someone else took, so you live in display filters.</figcaption></figure>
<h4>The two filter languages</h4>
<table class="t stack"><thead><tr><th>Goal</th><th>Capture filter (BPF)</th><th>Display filter</th></tr></thead><tbody>
<tr><td data-l="Goal">One host</td><td data-l="BPF"><code>host 10.20.4.31</code></td><td data-l="Display"><code>ip.addr == 10.20.4.31</code></td></tr>
<tr><td data-l="Goal">DNS only</td><td data-l="BPF"><code>port 53</code></td><td data-l="Display"><code>dns</code></td></tr>
<tr><td data-l="Goal">HTTP requests</td><td data-l="BPF">— (cannot see method)</td><td data-l="Display"><code>http.request</code></td></tr>
<tr><td data-l="Goal">TLS Client Hello with SNI</td><td data-l="BPF">—</td><td data-l="Display"><code>tls.handshake.type == 1</code></td></tr>
<tr><td data-l="Goal">Exclude noise</td><td data-l="BPF"><code>not arp</code></td><td data-l="Display"><code>!(arp or ssdp or mdns)</code></td></tr>
<tr><td data-l="Goal">SYN without ACK (scan starts)</td><td data-l="BPF"><code>tcp[tcpflags] &amp; tcp-syn != 0</code></td><td data-l="Display"><code>tcp.flags.syn == 1 and tcp.flags.ack == 0</code></td></tr></tbody></table>
<div class="callout warn">Classic mistake: <code>ip.addr != 10.0.0.5</code> is true for any packet with <i>another</i> address in it, so it hides almost nothing. Use <code>!(ip.addr == 10.0.0.5)</code>.</div>
<h4>The first five minutes with any capture</h4>
<ol><li><b>Statistics → Capture File Properties:</b> start, end and duration. Times anchor the whole report. Set <i>View → Time Display Format</i> to UTC date and time.</li>
<li><b>Statistics → Conversations (IPv4, TCP):</b> who talked to whom and how much. Sort by bytes; the internal host with the biggest external conversation is a lead.</li>
<li><b>Statistics → Protocol Hierarchy:</b> what is in there. Unexpected SMB to the internet, or IRC, stands out at once.</li>
<li><b>Display filter <code>dns</code></b> then <code>http.request</code> then <code>tls.handshake.type == 1</code>: the names the host asked for, the URLs it fetched and the TLS servers it named.</li>
<li><b>Statistics → Endpoints:</b> identify the internal hosts. DHCP (<code>dhcp</code>) gives hostname and MAC; Kerberos (<code>kerberos.CNameString</code>) and NBNS give user and host names.</li></ol>
<h4>Following and exporting</h4>
<p><b>Follow → TCP Stream</b> (Ctrl+Alt+Shift+T) rebuilds one conversation as text: client in red, server in blue. Use it for HTTP, SMTP, FTP control and anything in cleartext. <b>File → Export Objects → HTTP/SMB/IMF</b> lists transferred files with their source; export into your isolated analysis VM only, then hash them (<code>sha256sum</code>) and look up the hash before anything else.</p>
<div class="callout bad">Exported objects are live malware in most exercise captures. Export inside the analysis VM, never on your host, and never double-click. Malware-Traffic-Analysis zips are password-protected for this reason; read the site's "about" page for the password convention.</div>`,
      res: ["wsug", "mtaEx", "greer"],
      practice: `<ol><li>Download one beginner exercise from Malware-Traffic-Analysis.net into your analysis VM.</li><li>Do the five-minute routine above and write down: capture start/end in UTC, the internal victim (IP, MAC, hostname, user if visible) and the top three external conversations by bytes.</li><li>Find one HTTP object and export it; record its SHA-256. Do not open it.</li><li>Compare your notes with the exercise answers.</li></ol>`,
      ex: { type: "text", prompt: "You open an unfamiliar capture from a user's workstation. Write the display filters you would use, in order, to find (1) the victim's hostname, (2) every domain the victim looked up, (3) every URL it requested, (4) every HTTPS server name it contacted, and (5) any file downloaded over HTTP.",
        keys: [["dhcp|nbns|kerberos|bootp", "identifies the hostname from DHCP, NBNS or Kerberos"], ["dns\\.qry\\.name|\\bdns\\b", "uses a DNS filter"], ["http\\.request", "uses http.request for URLs"], ["tls\\.handshake\\.type ?== ?1|extensions_server_name|\\bsni\\b", "uses the Client Hello / SNI for HTTPS names"], ["export objects|export", "uses Export Objects for files"]],
        model: "(1) <code>dhcp</code> (option 12 host name) or <code>nbns</code>, and <code>kerberos.CNameString</code> for the user. (2) <code>dns.flags.response == 0</code> and read <code>dns.qry.name</code> (add it as a column). (3) <code>http.request</code> with columns for <code>http.host</code> and <code>http.request.uri</code>. (4) <code>tls.handshake.type == 1</code> with a column for <code>tls.handshake.extensions_server_name</code>. (5) File → Export Objects → HTTP (and <code>http.response.code == 200</code> with content type to see what was served). Add <code>ip.src == &lt;victim&gt;</code> to each to stay on the host." },
      done: ["Exercise submitted", "You can write capture and display filters for the same goal", "You completed the five-minute routine on one MTA exercise and recorded the victim details"] },
  ];

  // ---------------- 4.2 Protocols under suspicion
  L["c4.2"] = [
    { id: "c4-2-a", t: "HTTP, DNS, SMB, TLS and FTP as they appear in incidents", mins: 100,
      obj: ["Read the fields of each protocol that matter for a verdict", "Recognise cleartext credentials in HTTP, FTP, SMTP and Basic auth", "State what a normal and an abnormal pattern looks like for each protocol"],
      body: `
<table class="t stack"><thead><tr><th>Protocol</th><th>Fields that decide things</th><th>Suspicious looks like</th></tr></thead><tbody>
<tr><td data-l="Protocol"><b>DNS</b> (53/udp, tcp for large)</td><td data-l="Fields">query name, type (A, AAAA, TXT, MX, NULL), response code (NOERROR, NXDOMAIN), answers, TTL</td><td data-l="Suspicious">A newly seen domain right before a download; many NXDOMAINs (DGA); long random subdomains or TXT floods (tunnelling); very low TTLs with changing answers (fast flux); a workstation querying an external resolver directly</td></tr>
<tr><td data-l="Protocol"><b>HTTP</b> (80, any port)</td><td data-l="Fields">method, Host, URI, User-Agent, Referer, response code, Content-Type, size</td><td data-l="Suspicious">GET of <code>.exe/.dll/.hta/.js</code> or a ZIP from a raw IP or fresh domain; <code>Content-Type</code> that does not match the bytes (an MZ header served as image/png); scripted User-Agents (<code>PowerShell</code>, <code>curl</code>, <code>python-requests</code>) from a user workstation; repeated POSTs of small bodies to one URI (check-ins)</td></tr>
<tr><td data-l="Protocol"><b>TLS</b> (443)</td><td data-l="Fields">SNI in the Client Hello, certificate subject/issuer/validity, JA3/JA4 fingerprint, bytes and timing</td><td data-l="Suspicious">SNI absent or a raw IP; self-signed or very new certificate; certificate CN unrelated to the SNI; a regular rhythm of small sessions</td></tr>
<tr><td data-l="Protocol"><b>SMB</b> (445)</td><td data-l="Fields">tree connect path (<code>\\\\host\\ADMIN$</code>, <code>C$</code>, <code>IPC$</code>), file names written, NTLM/Kerberos user</td><td data-l="Suspicious">A workstation writing an executable to <code>ADMIN$</code> of another workstation (PsExec-style lateral movement); one host touching many hosts' C$; any SMB to the internet</td></tr>
<tr><td data-l="Protocol"><b>FTP</b> (21 + data)</td><td data-l="Fields"><code>USER</code>, <code>PASS</code>, <code>STOR</code>, <code>RETR</code></td><td data-l="Suspicious">STOR from an internal host to an external server (exfiltration — some info-stealers use FTP); credentials visible in the clear</td></tr>
<tr><td data-l="Protocol"><b>SMTP</b> (25/587)</td><td data-l="Fields"><code>AUTH LOGIN</code> (base64 user/pass), <code>MAIL FROM</code>, <code>RCPT TO</code>, DATA</td><td data-l="Suspicious">A workstation speaking SMTP directly to the internet (spam bot or stealer exfiltrating by email)</td></tr></tbody></table>
<h4>Cleartext credentials</h4>
<p>Wireshark's <b>Tools → Credentials</b> lists what it can extract (HTTP Basic, FTP, POP, IMAP, SMTP AUTH). By hand: <code>http.authorization</code>, <code>ftp.request.command == "PASS"</code>, <code>smtp.req.command == "AUTH"</code>, and <code>http.request.method == "POST"</code> then follow the stream to read the form body (<code>username=…&amp;password=…</code>). <code>AUTH LOGIN</code> and Basic auth are only base64 — decode them in CyberChef. In a report, state that credentials were exposed and for which account; <b>do not paste the password</b>.</p>
<h4>HTTP response codes you will quote</h4>
<p><code>200</code> served, <code>301/302</code> redirect (follow the <code>Location</code>), <code>404</code> nothing there (the download failed — an important finding), <code>403</code> refused, <code>5xx</code> server error. "The host requested the payload" and "the host received the payload" are different findings: check the response and its size.</p>`,
      res: ["mdnHttp", "cfDns", "cyberchef", "wsug"],
      practice: `<ol><li>In an MTA exercise, filter <code>http.request</code> and list each Host, URI and User-Agent. Mark which are browser traffic and which look scripted.</li><li>Filter <code>dns</code> and count NXDOMAIN responses: <code>dns.flags.rcode == 3</code>.</li><li>Find any SMB tree connect: <code>smb2.cmd == 3</code> and read the paths.</li><li>Run Tools → Credentials and note what it finds (if nothing, say so).</li></ol>`,
      ex: { type: "text", prompt: "In a capture, workstation 10.20.4.55 sends <code>GET /img/logo.png</code> to <code>198.51.100.23</code> (no Host name, just the IP) with User-Agent <code>WindowsPowerShell/5.1</code>. The response is 200, Content-Type image/png, 412 KB, and the body starts with <code>MZ</code>. Explain what this is and what each detail contributes to the verdict.",
        keys: [["mz|pe|executable|windows binary", "recognises MZ as a Windows executable"], ["content.?type|mismatch|disguis|png", "notes the content type and extension do not match the bytes"], ["powershell|user.?agent|script", "notes a scripted User-Agent from a workstation"], ["raw ip|no host|ip address|without a domain", "notes the request goes to a raw IP"], ["200|succeed|received|downloaded", "notes the download succeeded"], ["hash|sha|export", "plans to export and hash the file"]],
        model: "A PowerShell-driven download of a Windows executable disguised as a PNG. MZ is the header of a PE file, so the bytes contradict both the .png name and the image/png Content-Type: deliberate disguise. The <code>WindowsPowerShell/5.1</code> User-Agent means a script, not a browser, fetched it — typically a second stage after a malicious document or script ran. Contacting a raw IP with no Host name avoids DNS-based controls. The 200 with 412 KB means the payload was delivered, not just requested. Next: export the object, hash it, look up the hash, find what ran PowerShell on 10.20.4.55 at that time (EDR / 4688 / 4104), and check for follow-on traffic from the host. True positive; escalate." },
      done: ["Exercise submitted", "You can name the decisive fields for DNS, HTTP, TLS, SMB and FTP", "You extracted (or confirmed the absence of) cleartext credentials in one capture"] },
  ];

  // ---------------- 4.3 Attacks visible in traffic
  L["c4.3"] = [
    { id: "c4-3-a", t: "Scanning, brute force, exfiltration, tunnelling and beaconing", mins: 100,
      obj: ["Identify horizontal and vertical scans from connection patterns", "Measure a beacon interval and jitter and argue it is automated", "Recognise DNS tunnelling and volume-based exfiltration"],
      body: `
<figure><svg class="dia" viewBox="0 0 640 150" role="img" aria-label="Beacon timeline versus human browsing">
<text x="10" y="30" font-size="13">Beacon</text><path class="dl" d="M90 25h540"/>
<rect class="d2" x="100" y="15" width="6" height="20"/><rect class="d2" x="160" y="15" width="6" height="20"/><rect class="d2" x="221" y="15" width="6" height="20"/><rect class="d2" x="280" y="15" width="6" height="20"/><rect class="d2" x="341" y="15" width="6" height="20"/><rect class="d2" x="400" y="15" width="6" height="20"/><rect class="d2" x="461" y="15" width="6" height="20"/><rect class="d2" x="520" y="15" width="6" height="20"/><rect class="d2" x="580" y="15" width="6" height="20"/>
<text x="10" y="90" font-size="13">Human</text><path class="dl" d="M90 85h540"/>
<rect class="d4" x="110" y="75" width="40" height="20"/><rect class="d4" x="175" y="75" width="10" height="20"/><rect class="d4" x="330" y="75" width="70" height="20"/><rect class="d4" x="560" y="75" width="25" height="20"/>
<text x="90" y="126" font-size="12">Beacon: same small size, ~60 s apart, all night, even with nobody logged on → automated.</text><text x="90" y="143" font-size="12">Human: bursty, varied sizes, office hours.</text>
</svg></figure>
<h4>Scanning</h4>
<ul><li><b>Vertical scan:</b> one source, one target, many ports. In packets: many SYNs, answered by RST/ACK (closed) or SYN/ACK (open). In Zeek <code>conn.log</code>: many <code>REJ</code> or <code>S0</code> states.</li>
<li><b>Horizontal scan / sweep:</b> one source, one port (445, 3389, 22), many targets — what worms and post-compromise discovery look like.</li>
<li>Wireshark: <i>Statistics → Conversations</i> shows one source with dozens of tiny conversations; filter <code>tcp.flags.syn==1 and tcp.flags.ack==0</code>.</li></ul>
<h4>Brute force over the network</h4>
<p>Many short sessions from one source to one service (SSH 22, RDP 3389, SMB 445, HTTP login POSTs), each a few hundred bytes, at a steady rate. Success looks different: a session that lasts longer and moves much more data than the failures. That difference in duration and bytes is how you find the one that worked.</p>
<h4>Beaconing</h4>
<p>C2 implants check in on a timer. Measure it: list the connection times to one destination, subtract consecutive times, and look at the spread. A <b>mean of 300 s with a range of 290–310 s</b> is a sleep of 300 s with about ±3% jitter. Your argument for "automated" has four legs: <b>regular interval</b>, <b>consistent size</b>, <b>persistence when the user is idle</b> (overnight, lunch, logged off), and <b>a destination with no business reason</b> (new domain, no reputation, odd certificate). Legitimate software also beacons — update checkers, telemetry, NTP, AV — so the destination and context, not the regularity alone, decide.</p>
<h4>DNS tunnelling</h4>
<p>Data encoded into subdomain labels: <code>4a6f686e2e536d697468.x.badzone.example</code>. Indicators: long, high-entropy labels; many unique subdomains of one parent domain; unusual record types (TXT, NULL); a high volume of queries from one host to one zone. Tools: dnscat2, iodine.</p>
<h4>Exfiltration</h4>
<p>Look for the reverse of normal: workstations download far more than they upload. An internal host whose <b>upload bytes</b> to one external destination are in the megabytes or gigabytes — HTTP POST, FTP STOR, cloud storage, or a long TLS session with orig_bytes ≫ resp_bytes — at an odd hour is an exfiltration lead. Confirm the destination is not a sanctioned backup or sync service before calling it.</p>`,
      res: ["mtaEx", "zeekConn", "greer"],
      practice: `<ol><li>In a capture with C2 traffic (MTA exercises tagged with a malware family usually have it), filter traffic to the suspected C2 and add a column for <code>frame.time_delta_displayed</code>. Read the interval.</li><li>Export the times to a spreadsheet, compute mean, minimum and maximum, and write one sentence on jitter.</li><li>Find the host's idle period (overnight) and confirm whether the check-ins continued.</li></ol>`,
      ex: { type: "text", prompt: "Connection times from 10.20.4.31 to 192.0.2.80:443 (all ~1.2 KB out, ~0.4 KB in): 00:59:58, 01:05:00, 01:09:55, 01:14:59, 01:20:01, 01:24:58 … continuing until 06:10. The user's badge shows they left at 18:40. Calculate the interval and jitter, and argue whether this is automated and whether it is malicious.",
        keys: [["300|5 ?min|five minutes", "computes an interval of about 300 s / 5 minutes"], ["jitter|±|\\+/-|295|305|varies by", "states the jitter (a few seconds)"], ["size|1\\.2|bytes|consistent", "notes the consistent size"], ["night|idle|left|nobody|no user|overnight", "uses the absence of the user"], ["destination|reputation|domain|certificate|new|business", "says the destination decides malicious versus legitimate"], ["escalat|investigat|process|edr|which process", "says what to check next"]],
        model: "Intervals: 302, 295, 304, 302, 297 s — a 300 s sleep with roughly ±5 s (under 2%) jitter. Sizes are constant, and it continues for hours after the user left at 18:40, so no person is driving it: it is automated. Automated is not yet malicious; update agents also poll. What makes it suspicious is the destination: check the SNI/domain age, certificate and reputation, and whether any approved software uses it. Next: identify the process making the connection (EDR network events, Sysmon 3), its parent and when it first started; if the destination has no business owner, treat it as probable C2 and escalate with the timing analysis." },
      done: ["Exercise submitted", "You measured a beacon interval from real exercise data", "You can describe scan, brute-force, tunnelling and exfiltration patterns in one sentence each"] },
  ];

  // ---------------- 4.4 Encrypted traffic
  L["c4.4"] = [
    { id: "c4-4-a", t: "What you can still read when everything is TLS", mins: 70,
      obj: ["List what remains visible in a TLS 1.2 and TLS 1.3 session", "Use SNI, certificate details and JA3/JA4 fingerprints as evidence", "Draw conclusions from volume and timing without decrypting"],
      body: `
<table class="t stack"><thead><tr><th>Visible</th><th>Where</th><th>What it tells you</th></tr></thead><tbody>
<tr><td data-l="Visible"><b>DNS lookup before the session</b></td><td data-l="Where"><code>dns</code></td><td data-l="Tells">The name the host intended to reach (unless DNS-over-HTTPS)</td></tr>
<tr><td data-l="Visible"><b>SNI</b></td><td data-l="Where">Client Hello, <code>tls.handshake.extensions_server_name</code></td><td data-l="Tells">The server name requested, in clear (unless Encrypted Client Hello is used)</td></tr>
<tr><td data-l="Visible"><b>Certificate</b></td><td data-l="Where">TLS 1.2 Server Hello / Certificate; <b>encrypted in TLS 1.3</b></td><td data-l="Tells">Subject, issuer, validity dates. Self-signed, brand-new, or a CN unrelated to the SNI are leads. In TLS 1.3 you lose this from the packets — rely on Zeek x509 logs where the sensor still sees it in 1.2 sessions, or on certificate transparency lookups</td></tr>
<tr><td data-l="Visible"><b>JA3 / JA4</b></td><td data-l="Where">Hash of Client Hello parameters (Zeek, many sensors)</td><td data-l="Tells">Fingerprints the client software. A JA3 matching a known malware family or tool is a lead; a JA3 shared by every Chrome install is not. JA3 is weakened by modern browsers randomising extension order; JA4 was designed to cope with that</td></tr>
<tr><td data-l="Visible"><b>IP, port, bytes, duration, timing</b></td><td data-l="Where">conn.log / Conversations</td><td data-l="Tells">Beaconing, exfiltration volume, long-lived tunnels</td></tr></tbody></table>
<h4>Reasoning without the payload</h4>
<ul><li>"10.20.4.31 made 74 TLS connections to <code>cdn-telemetry-sync.net</code>, a domain registered 3 days ago, with a Let's Encrypt certificate issued yesterday, every 300 s, constant 1.2 KB" is a strong finding although you never saw a byte of content.</li>
<li>Free certificates are normal; most legitimate sites use them. Their <i>age</i> combined with the domain's age is what matters.</li>
<li>Domain fronting and popular cloud hosting make the SNI look legitimate. When the SNI is a big CDN, timing and process context carry more weight.</li></ul>
<h4>What you cannot claim</h4>
<p>Without decryption you cannot say what was sent: "credentials were exfiltrated" is an overclaim; "about 48 MB was uploaded over TLS to an unapproved destination" is evidence. Corporate TLS inspection (on the proxy) may give you URLs; say so when you have them.</p>`,
      res: ["wsug", "zeek", "greer"],
      practice: `<ol><li>In any capture, filter <code>tls.handshake.type == 1</code>, add the SNI as a column, and list the distinct names.</li><li>For one TLS 1.2 session, open the Certificate message and note subject, issuer and validity.</li><li>If you have Zeek output (C4.5), read <code>ssl.log</code> for <code>server_name</code> and <code>ja3</code> fields.</li></ol>`,
      ex: { type: "mcq", prompt: "A host makes regular TLS sessions to 198.51.100.77 on 443. There is no DNS query for it, the Client Hello has no SNI, and the certificate is self-signed with CN <code>localhost</code>. Which statement is the most defensible?",
        o: ["It is HTTPS, so it is encrypted and safe", "It is malicious data theft — the certificate proves it", "It is a strong lead for C2: direct-to-IP, no SNI and a self-signed default certificate are unusual for legitimate software; identify the process and escalate if no owner is found", "Nothing can be concluded without decryption"],
        a: 2, model: "Option 3. Encryption hides the content, not the behaviour. Direct-to-IP with no DNS, no SNI and a default self-signed certificate is what many C2 frameworks look like out of the box. It does not prove theft (option 2 overclaims), and 'nothing can be concluded' (option 4) is wrong: metadata is evidence. The next step is the process on the host." },
      done: ["Exercise submitted", "You can list what TLS 1.2 and 1.3 leave visible", "You listed SNIs and one certificate from a real capture"] },
  ];

  // ---------------- 4.5 Zeek logs
  L["c4.5"] = [
    { id: "c4-5-a", t: "Zeek: the same questions, answered from logs", mins: 100,
      obj: ["Read conn.log fields and connection states", "Join conn, dns, http and ssl logs on uid", "Explain why summarised network logs beat packets at enterprise scale"],
      body: `
<p>Zeek turns packets into one line per connection (<code>conn.log</code>) plus one line per protocol transaction (<code>dns.log</code>, <code>http.log</code>, <code>ssl.log</code>, <code>files.log</code>, <code>x509.log</code>). Every line of the same connection shares a <code>uid</code> — that is your join key.</p>
<pre class="log">#fields ts uid id.orig_h id.orig_p id.resp_h id.resp_p proto service duration orig_bytes resp_bytes conn_state
1733273998.1 CAb12 10.20.4.31 50122 192.0.2.80 443 tcp ssl 1.21 1180 402 SF</pre>
<table class="t stack"><thead><tr><th>conn_state</th><th>Meaning</th><th>Typical cause</th></tr></thead><tbody>
<tr><td data-l="State"><code>SF</code></td><td data-l="Meaning">Normal establishment and termination</td><td data-l="Cause">A completed connection</td></tr>
<tr><td data-l="State"><code>S0</code></td><td data-l="Meaning">SYN seen, no reply</td><td data-l="Cause">Scan of a filtered port, dead host, blocked C2</td></tr>
<tr><td data-l="State"><code>REJ</code></td><td data-l="Meaning">SYN answered by RST</td><td data-l="Cause">Closed port — scanning</td></tr>
<tr><td data-l="State"><code>RSTO / RSTR</code></td><td data-l="Meaning">Reset by originator / responder</td><td data-l="Cause">Aborted sessions, some tools</td></tr>
<tr><td data-l="State"><code>OTH</code></td><td data-l="Meaning">No SYN seen</td><td data-l="Cause">Capture started mid-connection</td></tr></tbody></table>
<h4>Questions you answer from Zeek</h4>
<ul><li><b>Who talked to the bad IP?</b> conn.log where <code>id.resp_h</code> is it — list <code>id.orig_h</code>.</li>
<li><b>Did it succeed?</b> <code>conn_state</code> and <code>resp_bytes</code>; for HTTP, <code>status_code</code> in http.log.</li>
<li><b>What name did it use?</b> dns.log <code>query</code> just before; ssl.log <code>server_name</code>; http.log <code>host</code>.</li>
<li><b>What file?</b> files.log <code>mime_type</code>, <code>sha256</code> (if hashing is enabled), linked by <code>conn_uids</code>.</li>
<li><b>Beacon?</b> sort conn.log by ts for one pair and compute the deltas.</li></ul>
<h4>Why logs beat packets at scale</h4>
<p>Full packet capture for an enterprise is tens of terabytes a day and is kept for days at most; Zeek logs are a tiny fraction of that size, are kept for months, and load straight into a SIEM. Most network questions an L1 is asked — who, when, how much, which name, did it succeed — are answered by logs. Packets are for the rare case where you need the content.</p>
<p>To generate logs from a capture yourself: <code>zeek -C -r capture.pcap</code> in an empty folder (<code>-C</code> ignores checksum errors common in captures). Zeek is free and open-source; install it in your Linux VM.</p>`,
      res: ["zeek", "zeekConn", "mtaEx"],
      practice: `<ol><li>Install Zeek in your Linux VM and run <code>zeek -C -r exercise.pcap</code> on an MTA exercise.</li><li>Answer from logs only: victim IP, the domains it resolved (<code>cat dns.log | zeek-cut query | sort | uniq -c | sort -rn</code>), any HTTP downloads (<code>zeek-cut host uri status_code &lt; http.log</code>).</li><li>Compare the answers with what you found in Wireshark. Note which question was easier in which tool.</li></ol>`,
      ex: { type: "text", prompt: "conn.log shows 10.20.6.12 making 240 connections in 2 minutes to 10.20.1.0–10.20.1.255 on port 445; 231 are <code>S0</code> or <code>REJ</code>, 9 are <code>SF</code> with a few hundred bytes each. What is happening, what do the states tell you, and what do you check next?",
        keys: [["scan|sweep|discover", "identifies a horizontal scan / sweep"], ["445|smb", "notes the SMB port"], ["s0|no reply|filtered|dead", "explains S0"], ["rej|rst|closed", "explains REJ"], ["sf|9|open|answered|respond", "notes the SF connections are hosts with 445 open"], ["process|host|10\\.20\\.6\\.12|edr|who|worm|lateral", "checks what on 10.20.6.12 is scanning (process, user, follow-on SMB activity)"]],
        model: "A horizontal sweep of a /24 for SMB from 10.20.6.12 — the pattern of worm propagation or post-compromise discovery. S0: no answer (no host or filtered); REJ: host up but 445 closed; the 9 SF connections are hosts that answered on 445 — the candidates for lateral movement. Next: what process on 10.20.6.12 generated it (EDR / Sysmon 3), whether it is an approved scanner or IT tool (check with the asset owner), and whether any of the 9 saw follow-on SMB writes, service installs (7045) or logons from 10.20.6.12. Unapproved: escalate." },
      done: ["Exercise submitted", "You generated Zeek logs from a capture yourself", "You answered the same three questions from Wireshark and from Zeek"] },
  ];

  // ---------------- 4.6 From packet to verdict
  L["c4.6"] = [
    { id: "c4-6-a", t: "Turning a capture into a finding someone can act on", mins: 80,
      obj: ["Structure a network investigation as host, timeline, indicators and scope", "Write an incident-report version of a Malware-Traffic-Analysis exercise", "Separate observation from inference in every sentence"],
      body: `
<figure><svg class="dia" viewBox="0 0 640 110" role="img" aria-label="Capture to verdict workflow">
<rect class="d1" x="5" y="30" width="110" height="46" rx="6"/><text x="15" y="58" font-size="13">1 Who (victim)</text>
<rect class="d2" x="130" y="30" width="115" height="46" rx="6"/><text x="140" y="58" font-size="13">2 What first</text>
<rect class="d3" x="260" y="30" width="115" height="46" rx="6"/><text x="270" y="58" font-size="13">3 Then what</text>
<rect class="d4" x="390" y="30" width="115" height="46" rx="6"/><text x="400" y="58" font-size="13">4 Indicators</text>
<rect class="d1" x="520" y="30" width="115" height="46" rx="6"/><text x="530" y="58" font-size="13">5 Verdict + ask</text>
<path class="dl" d="M115 53h15M245 53h15M375 53h15M505 53h15"/></svg></figure>
<h4>The report, not the Q&amp;A</h4>
<p>MTA exercises ask questions; your C4 assignment is to answer the question nobody asked: <i>what should we do?</i></p>
<pre class="log">Summary: On 2026-12-04 between 00:58 and 06:10 UTC, workstation CV-FIN-WS07 (10.20.4.31, user a.patel)
downloaded a disguised executable and then beaconed every ~300 s to cdn-telemetry-sync[.]net (192.0.2.80).
Verdict: true positive — malware infection with active C2. Severity: high. Escalated to Tier 2.
Timeline (UTC):
  00:58:41  DNS query invoice-portal-docs[.]com → 203.0.113.140
  00:58:43  HTTP GET /download/inv_8841.zip → 200, 214 KB (frame 1220)
  00:59:58  first TLS session to cdn-telemetry-sync[.]net (SNI), then every 300 s ±5 s until 06:10
Indicators: domains, IPs, SHA-256 of the exported ZIP, JA3 if distinctive
Scope: no other internal host contacted either domain in this capture (capture covers one host only).
Recommended: isolate CV-FIN-WS07 via EDR, block both domains, reset a.patel's credentials, hunt the indicators in proxy/DNS logs for other hosts.</pre>
<h4>Observation versus inference</h4>
<p>Write what you saw, then what it means, with the word that marks the step: "The host requested X (frame 1220). This <i>indicates</i> a second-stage download." Never "the attacker stole data" when you saw "48 MB was uploaded". The C4 assessment fails a correct list of IOCs with a wrong order of events, because order is causation: the download must come before the beacon it caused.</p>
<h4>Scope statement</h4>
<p>Always say what the evidence covers. A capture from one host cannot tell you whether other hosts are infected; say that, and say where to look (proxy, DNS, firewall logs for the indicators).</p>`,
      res: ["mtaEx", "mta", "greer"],
      practice: `<ol><li>Pick an MTA exercise you have not seen. Set a 60-minute timer.</li><li>Produce the report above: summary, timeline with frame numbers, indicators (defanged), scope statement, recommendations.</li><li>Only then read the answers. Mark where your timeline order or claims differed. This is the C4 assignment draft.</li></ol>`,
      ex: { type: "text", prompt: "Rewrite this weak finding as two or three report sentences that separate observation from inference and give the scope: “The PC got hacked from a bad website and the attacker stole data over HTTPS.” Facts: host 10.20.4.88 visited <code>update-flashplayer[.]top</code> at 13:02, downloaded <code>setup.exe</code> (200, 1.8 MB), and from 13:05 sent 47 MB over TLS to 203.0.113.9. The capture covers only this host.",
        keys: [["13:0[25]", "gives the times"], ["10\\.20\\.4\\.88", "names the host"], ["setup\\.exe|1\\.8", "cites the download and its success"], ["47 ?mb|upload", "states the upload volume as observed"], ["indicat|suggest|consistent with|likely|probabl", "marks inference as inference"], ["only this host|one host|scope|other hosts|cannot (tell|say|determine)", "states the scope limit"]],
        model: "“At 13:02 UTC host 10.20.4.88 downloaded setup.exe (HTTP 200, 1.8 MB) from update-flashplayer[.]top, a domain imitating a software update site. From 13:05 the host uploaded about 47 MB over TLS to 203.0.113.9; the content is encrypted and could not be inspected, but the volume and timing are consistent with data exfiltration following execution of the download. The capture covers only this host, so other hosts' exposure is unknown; the indicators should be searched in proxy and DNS logs.”" },
      done: ["Exercise submitted", "You wrote one MTA exercise as an incident report (the C4 assignment)", "Every claim in your report cites a frame number or log line"] },
  ];

  // ---------------- checkpoints
  Q["c4.1"] = [
    { q: "Which display filter shows every packet <i>not</i> involving 10.0.0.5?", o: ["ip.addr != 10.0.0.5", "!(ip.addr == 10.0.0.5)", "not host 10.0.0.5", "ip.src != 10.0.0.5"], a: 1, why: "ip.addr != x matches any packet with some other address, so it hides almost nothing. Negate the equality instead. Option 3 is BPF (capture filter) syntax." },
    { q: "You received a .pcap from a colleague. Which kind of filter can you still change?", o: ["Capture filter", "Display filter", "Both", "Neither"], a: 1, why: "Capture filters decided what was recorded; anything they dropped is gone. Display filters only hide." },
    { q: "Fastest way to see which internal host moved the most data to the internet?", o: ["Follow TCP stream on every packet", "Statistics → Conversations, sorted by bytes", "Protocol Hierarchy", "Expert Information"], a: 1, why: "Conversations aggregates per pair of endpoints with byte counts." },
    { q: "Where do you open objects exported from an exercise capture?", o: ["On your host, to check them", "Nowhere — export inside the isolated analysis VM, hash and look up; do not execute", "In a browser", "Email them to yourself"], a: 1, why: "Exported objects are often live malware. Hashing and lookup come first; execution only in a sandbox." },
  ];
  Q["c4.2"] = [
    { q: "An HTTP response with Content-Type image/png starts with the bytes <code>MZ</code>. What does that indicate?", o: ["A corrupted image", "A Windows executable disguised as an image", "A compressed PNG", "Nothing — content types are often wrong"], a: 1, why: "MZ is the DOS/PE header. The mismatch is deliberate disguise." },
    { q: "Which of these exposes a password in the clear (or trivially decodable)?", o: ["TLS 1.3 login form", "HTTP Basic authentication", "Kerberos AS-REQ", "SSH password login"], a: 1, why: "Basic auth is base64 of user:password in a header. The others are encrypted or never send the password." },
    { q: "A workstation writes <code>svc.exe</code> to <code>\\\\10.20.4.70\\ADMIN$</code> over SMB. What does this suggest?", o: ["Printer sharing", "PsExec-style remote execution / lateral movement", "Windows Update", "A user saving a document"], a: 1, why: "Copying a binary to ADMIN$ and then creating a service is how PsExec and many attack tools execute remotely." },
    { q: "The host requested <code>/payload.bin</code> and got 404. How do you report it?", o: ["Payload delivered", "Download attempted but failed — the server did not serve it; check for other attempts", "Ignore it", "The host is clean"], a: 1, why: "Requested is not received. A failed stage is still evidence that something on the host tried, so the host is not clean." },
  ];
  Q["c4.3"] = [
    { q: "Connections every 60 s ±2 s, constant size, all night, to a 2-day-old domain. Best description?", o: ["Human browsing", "Automated beaconing to a suspicious destination — strong C2 lead", "Definitely Windows Update", "A port scan"], a: 1, why: "Regularity + consistent size + idle hours = automated; the new domain makes it suspicious." },
    { q: "One source, port 3389, 250 internal targets in 3 minutes. What is it?", o: ["Vertical scan", "Horizontal scan (sweep) for RDP", "Brute force", "Beacon"], a: 1, why: "Same port, many hosts = horizontal." },
    { q: "Which DNS pattern suggests tunnelling?", o: ["Many queries for www.microsoft.com", "Thousands of unique long random subdomains of one zone, many TXT records", "One NXDOMAIN", "Low TTLs on a CDN"], a: 1, why: "Data encoded into unique labels, often with TXT responses, is the tunnelling signature." },
    { q: "In a brute-force run, how do you find the attempt that succeeded?", o: ["It is always the last one", "It differs in duration and bytes — longer session, more data", "You cannot without decryption", "It has a different destination port"], a: 1, why: "Failures are short and uniform; the success continues into a real session." },
  ];
  Q["c4.4"] = [
    { q: "In TLS 1.3, which of these is still visible to a passive observer by default?", o: ["The server certificate", "The SNI in the Client Hello (unless ECH is used)", "The URL path", "The HTTP cookies"], a: 1, why: "TLS 1.3 encrypts the certificate; SNI stays in clear unless Encrypted Client Hello is deployed." },
    { q: "What does a JA3 hash fingerprint?", o: ["The server's certificate", "The client's TLS Client Hello parameters (the client software)", "The user", "The payload"], a: 1, why: "JA3 hashes version, ciphers, extensions, curves and formats from the Client Hello." },
    { q: "A colleague writes “credentials were exfiltrated over TLS” based on 3 MB uploaded to a suspicious host. Your comment?", o: ["Correct", "Overclaim — the content is unknown; state the volume, destination and timing and what it is consistent with", "Should say 30 MB", "TLS cannot upload"], a: 1, why: "Encryption hides content. Report what you observed and mark the inference." },
    { q: "Is a Let's Encrypt certificate on its own suspicious?", o: ["Yes, always", "No — it is widely used legitimately; its very recent issue date together with a new domain can be a lead", "Only on port 443", "Only in TLS 1.3"], a: 1, why: "Free certificates are normal. Context (age, domain age, mismatch) matters." },
  ];
  Q["c4.5"] = [
    { q: "Which field joins conn.log to http.log for the same connection?", o: ["ts", "uid", "id.orig_h", "service"], a: 1, why: "Every log line for one connection carries the same uid." },
    { q: "conn_state <code>REJ</code> means:", o: ["Completed normally", "SYN answered by RST — port closed", "No reply at all", "Data rejected by the firewall after transfer"], a: 1, why: "REJ = connection attempt rejected (RST)." },
    { q: "Why do SOCs keep Zeek logs for months but packets for days?", o: ["Packets are illegal to keep", "Logs are a small fraction of the size and answer most who/when/how-much questions", "Zeek logs are encrypted", "Packets cannot be searched"], a: 1, why: "Storage and searchability; packets are for the rare content question." },
    { q: "Which conn.log pattern points to exfiltration?", o: ["resp_bytes ≫ orig_bytes", "orig_bytes ≫ resp_bytes from an internal host to an external destination", "Many S0", "duration 0"], a: 1, why: "Internal originator sending far more than it receives = upload." },
  ];
  Q["c4.6"] = [
    { q: "Why does the C4 assessment fail a correct IOC list with a wrong timeline?", o: ["Pedantry", "Order is causation — getting it wrong shows you did not understand what caused what", "Timelines are worth more marks", "IOCs are optional"], a: 1, why: "A defender acts on cause and effect: what to contain first follows from order." },
    { q: "Which sentence separates observation from inference correctly?", o: ["The attacker stole the payroll file", "The host uploaded 48 MB to 203.0.113.9 at 02:10; this is consistent with exfiltration", "Data was definitely stolen", "Something bad happened at night"], a: 1, why: "It states what was seen and marks the interpretation." },
    { q: "Your capture covers one workstation. What do you write about other hosts?", o: ["They are clean", "Their exposure is unknown from this evidence; search the indicators in proxy/DNS logs", "They are infected", "Nothing"], a: 1, why: "A scope statement prevents others from assuming coverage you did not have." },
    { q: "How should indicators appear in a report?", o: ["As clickable links", "Defanged, e.g. hxxp://bad[.]example", "Only hashes", "Only IPs"], a: 1, why: "Defanging prevents accidental clicks and auto-linking." },
  ];
})(window.SOC);
