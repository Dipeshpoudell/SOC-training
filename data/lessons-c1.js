/* Course 1 — Networking for defenders: lessons and module checkpoints */
window.SOC = window.SOC || {};
(function (S) {
  S.lessons = S.lessons || {}; S.quizzes = S.quizzes || {};
  const L = S.lessons, Q = S.quizzes;

  L["c1.1"] = [
    { id: "c1-1-a", t: "Layers, and what the SOC sees at each one", mins: 60,
      obj: ["Name the header fields a SOC analyst actually reads at layers 2, 3, 4 and 7", "Say which log source records which layer", "Read a TCP three-way handshake from packet summary lines"],
      body: `
<p>You do not need the OSI model as theory. You need it as a map of <b>which log tells you what</b>. Every alert you triage is evidence from one layer, and most mistakes come from asking a log a question it cannot answer — like asking a firewall log which URL was requested.</p>
<figure><svg class="dia" viewBox="0 0 640 230" role="img" aria-label="Layers and log sources">
<g font-size="13">
<rect x="10" y="10" width="300" height="44" rx="6" class="d1"/><text x="22" y="37">L7 Application — HTTP, DNS, SMB, SSH</text>
<rect x="10" y="62" width="300" height="44" rx="6" class="d2"/><text x="22" y="89">L4 Transport — TCP/UDP ports, flags</text>
<rect x="10" y="114" width="300" height="44" rx="6" class="d3"/><text x="22" y="141">L3 Network — IP addresses, TTL</text>
<rect x="10" y="166" width="300" height="44" rx="6" class="d4"/><text x="22" y="193">L2 Data link — MAC, VLAN</text>
<text x="340" y="37">Proxy, DNS server, mail gateway, EDR</text>
<text x="340" y="89">Firewall, NetFlow, Zeek conn.log</text>
<text x="340" y="141">Firewall, router, NetFlow</text>
<text x="340" y="193">Switch, DHCP, ARP tables (rarely in SIEM)</text>
<path d="M316 32h18M316 84h18M316 136h18M316 188h18" class="dl"/></g></svg>
<figcaption>Each layer has its own witnesses. Pick the log that saw the thing you are asking about.</figcaption></figure>
<h4>What you read at each layer</h4>
<ul><li><b>L2:</b> MAC address. Useful only for tying an IP to a physical device via DHCP logs ("which laptop had 10.20.4.31 at 09:12?").</li>
<li><b>L3:</b> source and destination IP. Internal versus external, documentation of which network a host sits in. TTL occasionally hints at the OS or at spoofing.</li>
<li><b>L4:</b> protocol (TCP/UDP), ports, TCP flags, bytes. This is where you see <i>whether a connection succeeded</i>.</li>
<li><b>L7:</b> the content: the URL, the DNS name, the SMB share, the user agent. This is where you see <i>what was asked for</i>.</li></ul>
<h4>The handshake you must recognise instantly</h4>
<pre class="log">09:14:02.101 IP 10.20.4.31.51544 > 198.51.100.23.443: Flags [S], seq 1840221
09:14:02.139 IP 198.51.100.23.443 > 10.20.4.31.51544: Flags [S.], seq 7781001, ack 1840222
09:14:02.140 IP 10.20.4.31.51544 > 198.51.100.23.443: Flags [.], ack 7781002
09:14:02.141 IP 10.20.4.31.51544 > 198.51.100.23.443: Flags [P.], length 517</pre>
<p>Read it as a conversation: the client (high, random <b>ephemeral port</b> 51544) sends SYN <code>[S]</code>; the server answers SYN-ACK <code>[S.]</code>; the client ACKs <code>[.]</code>; data starts flowing with PSH-ACK <code>[P.]</code>. The <b>client is whoever sent the first SYN</b> — that is how you tell direction, even when both sides use odd ports.</p>
<div class="callout">SOC habit: before interpreting an alert, write down <b>who initiated</b>, <b>to which port</b>, and <b>did the handshake complete</b>. Three facts, ten seconds, and half of all network alerts are already explained.</div>`,
      res: ["messer", "htbNet"],
      practice: `<ol><li>On your Arch host run <code>sudo tcpdump -ni any -c 20 'tcp port 443'</code> while opening a website.</li><li>Find one complete handshake and the first data packet.</li><li>Note which side is the client and which port is ephemeral.</li></ol>`,
      ex: { type: "text", prompt: `Annotate these four lines in plain English: who is the client, what service, did the connection succeed, and what happened?<pre class="log">02:11:40.001 IP 10.20.4.77.40122 > 10.20.0.12.445: Flags [S]
02:11:40.002 IP 10.20.0.12.445 > 10.20.4.77.40122: Flags [R.]
02:11:40.004 IP 10.20.4.77.40123 > 10.20.0.12.3389: Flags [S]
02:11:40.005 IP 10.20.0.12.3389 > 10.20.4.77.40123: Flags [S.]</pre>`,
        keys: [["client|10\\.20\\.4\\.77", "identifies 10.20.4.77 as the client"], ["445|smb", "names SMB on 445"], ["rst|reset|refus|reject|closed", "says 445 was refused (RST)"], ["3389|rdp", "names RDP on 3389"], ["open|listen|syn.?ack|answered", "says 3389 answered SYN-ACK"]],
        model: `<p>10.20.4.77 is the client in both cases (it sent the SYNs from ephemeral ports 40122/40123). It tried SMB (445) on 10.20.0.12 and got an immediate RST — port closed or filtered by a host firewall. Two milliseconds later it tried RDP (3389) and got SYN-ACK — the port is open. Consecutive ports, millisecond spacing and no completed handshake (no final ACK shown) is the signature of a <b>port probe or SYN scan</b>, not a user opening a session. Worth a look: which process on 10.20.4.77 is doing this?</p>` },
      done: ["Exercise submitted and compared with the model answer", "You can state client, port and handshake outcome for any packet summary in under 30 seconds"] },
    { id: "c1-1-b", t: "TCP flags, connection states and the ports that matter", mins: 60,
      obj: ["Map TCP flag patterns to Zeek conn_state values", "Recognise a SYN scan, a refused connection and a normal session", "Know the ~15 ports that appear in most L1 alerts"],
      body: `
<p>You will rarely read raw packets at L1; you will read <b>summaries</b> of them — firewall logs, NetFlow, Zeek <code>conn.log</code>. Zeek's <code>conn_state</code> field compresses the whole flag exchange into one code. Learn these six and you can read most connection logs.</p>
<table class="t"><thead><tr><th>conn_state</th><th>Meaning</th><th>Typical cause</th></tr></thead><tbody>
<tr><td><code>SF</code></td><td>Normal establishment and termination</td><td>A real, completed session</td></tr>
<tr><td><code>S0</code></td><td>SYN seen, no reply</td><td>Dropped by firewall, host down, or scan of a filtered port</td></tr>
<tr><td><code>REJ</code></td><td>SYN answered with RST</td><td>Port closed; mass REJ from one source = scanning</td></tr>
<tr><td><code>RSTO</code> / <code>RSTR</code></td><td>Established, then reset by originator / responder</td><td>Aborted transfers, some scanners, some app behaviour</td></tr>
<tr><td><code>SH</code></td><td>SYN then FIN, no SYN-ACK</td><td>Odd; often scanning or asymmetric routing</td></tr>
<tr><td><code>OTH</code></td><td>No SYN seen (midstream)</td><td>Capture started mid-connection; usually not suspicious alone</td></tr></tbody></table>
<h4>UDP has no handshake</h4>
<p>A UDP "connection" in a log is just packets that share a 5-tuple within a timeout. You cannot tell success from the flags — you look at whether <b>bytes came back</b>. DNS (53), NTP (123), SNMP (161) and Syslog (514) are UDP; DNS also uses TCP for large answers and zone transfers.</p>
<h4>Ports you should know without looking up</h4>
<table class="t stack"><thead><tr><th>Port</th><th>Service</th><th>Why the SOC cares</th></tr></thead><tbody>
<tr><td>22</td><td>SSH</td><td>Brute force, remote admin, tunnelling</td></tr>
<tr><td>25 / 587</td><td>SMTP</td><td>Mail; a workstation speaking 25 outbound is a spam bot sign</td></tr>
<tr><td>53</td><td>DNS</td><td>Every malware family uses it; tunnelling</td></tr>
<tr><td>80 / 443</td><td>HTTP / HTTPS</td><td>Most C2 and all phishing pages</td></tr>
<tr><td>88</td><td>Kerberos</td><td>Domain authentication; Kerberoasting</td></tr>
<tr><td>135 / 139 / 445</td><td>RPC / NetBIOS / SMB</td><td>Lateral movement, PsExec, file shares</td></tr>
<tr><td>389 / 636 / 3268</td><td>LDAP / LDAPS / Global Catalog</td><td>AD enumeration</td></tr>
<tr><td>3389</td><td>RDP</td><td>Brute force from the internet, lateral movement</td></tr>
<tr><td>5985 / 5986</td><td>WinRM</td><td>PowerShell remoting, lateral movement</td></tr>
<tr><td>4444, 8080, 8443…</td><td>No fixed meaning</td><td>Common in C2 and tooling defaults — context, not proof</td></tr></tbody></table>
<div class="callout warn">A port number is a convention, not a guarantee. C2 over 443 is normal for attackers; a web server on 8080 is normal for developers. Use ports to form a hypothesis, then confirm with L7 evidence.</div>`,
      res: ["zeekConn", "messer"],
      practice: `<ol><li>Read the <code>conn_state</code> table in the Zeek conn.log documentation (linked below).</li><li>Run <code>ss -tan state syn-sent</code> on your Arch box while you curl a closed port on a VM, and watch the state.</li></ol>`,
      ex: { type: "mcq", prompt: "One internal host produces 1,900 conn.log entries in 40 seconds to a single destination, ports 1–1024, almost all <code>REJ</code> and a few <code>S0</code>, zero bytes. What is the best description?",
        o: ["A failing backup job retrying", "A vertical port scan of one host", "A horizontal scan of the subnet", "Normal SMB browsing"], a: 1,
        model: "One source, one destination, many ports, almost no completed handshakes, zero bytes: a <b>vertical</b> scan (many ports on one host). A <b>horizontal</b> scan is one port across many hosts. A failing backup would hammer one port, not a thousand." },
      done: ["Exercise answered", "You can translate SF, S0, REJ, RSTO and OTH without the table"] },
  ];

  L["c1.2"] = [
    { id: "c1-2-a", t: "Resolution flow and record types", mins: 55,
      obj: ["Trace a DNS lookup from stub resolver to authoritative server", "Know which record types matter for investigations", "Read a DNS server log line and its response code"],
      body: `
<svg viewBox="0 0 640 160" class="dia" role="img" aria-label="DNS resolution flow"><g font-size="12">
<rect x="8" y="58" width="110" height="44" rx="6" class="d1"/><text x="18" y="84">Workstation</text>
<rect x="168" y="58" width="130" height="44" rx="6" class="d2"/><text x="178" y="78">Internal resolver</text><text x="178" y="94">(logs live here)</text>
<rect x="356" y="8" width="120" height="36" rx="6" class="d3"/><text x="366" y="31">Root ( . )</text>
<rect x="356" y="62" width="120" height="36" rx="6" class="d3"/><text x="366" y="85">TLD ( .top )</text>
<rect x="356" y="116" width="120" height="36" rx="6" class="d3"/><text x="366" y="139">Authoritative</text>
<text x="490" y="139">← attacker controls this</text>
<path d="M118 80h50M298 72l58-46M298 80h58M298 88l58 46" class="dl"/></g></svg>
<p>The workstation asks the <b>internal resolver</b> (often a domain controller). The resolver walks root → TLD → the domain's <b>authoritative</b> server and caches the answer. Two consequences for you:</p>
<ul><li>Your DNS logs usually show the <b>workstation's</b> query at the internal resolver — that is where you attribute a lookup to a host.</li>
<li>Whoever owns a domain runs its authoritative server and <b>sees every query that reaches it</b>. That is why DNS can carry data out of a network.</li></ul>
<h4>Record types that matter</h4>
<table class="t stack"><thead><tr><th>Type</th><th>Holds</th><th>Investigative angle</th></tr></thead><tbody>
<tr><td>A / AAAA</td><td>IPv4 / IPv6 address</td><td>The IP a host was about to contact — pivot into firewall/proxy logs</td></tr>
<tr><td>CNAME</td><td>Alias to another name</td><td>Phishing on cloud hosting hides behind CNAME chains</td></tr>
<tr><td>MX</td><td>Mail servers</td><td>Email infrastructure checks in C5</td></tr>
<tr><td>TXT</td><td>Arbitrary text</td><td>SPF/DKIM records — and data channels for tunnelling</td></tr>
<tr><td>PTR</td><td>Reverse lookup</td><td>What name an IP claims; easily faked</td></tr>
<tr><td>NS</td><td>Authoritative servers</td><td>Who controls the domain</td></tr></tbody></table>
<h4>Response codes</h4>
<pre class="log">04-Dec-2026 09:41:07 client 10.20.4.31#53122: query: login.corvidlogistics-support.com IN A + (10.20.0.10)  NOERROR 203.0.113.120
04-Dec-2026 09:41:09 client 10.20.4.31#53140: query: qz7vkp1xw.biz IN A + (10.20.0.10)  NXDOMAIN</pre>
<p><b>NOERROR</b> = the name exists. <b>NXDOMAIN</b> = it does not. <b>SERVFAIL</b> = the resolver could not get an answer. Bursts of NXDOMAIN for random-looking names are a classic DGA signal (next lesson).</p>`,
      res: ["cfDns", "messer"],
      practice: `<ol><li>Run <code>dig +trace example.com</code> on your Arch host and identify the root, TLD and authoritative steps.</li><li>Run <code>dig TXT</code> on a domain you use and find its SPF record.</li></ol>`,
      ex: { type: "text", prompt: `A proxy alert says workstation 10.20.4.31 connected to 203.0.113.120. Which DNS evidence would tell you <i>why</i> the host went there, and what would you pivot to next?`,
        keys: [["dns|query|lookup|resolver", "looks at DNS queries from the host"], ["a record|\\bA\\b|resolv|answer", "matches the answer IP to a name"], ["time|before|preced", "checks timing (lookup just before the connection)"], ["proxy|url|http|whois|age|domain", "pivots to the name: URL, domain age or reputation"]],
        model: "Search the internal resolver's logs for queries from 10.20.4.31 shortly <b>before</b> the connection whose answer was 203.0.113.120. That gives you the <b>domain name</b> the host was resolving (e.g. login.corvidlogistics-support.com). The name is far more informative than the IP: pivot to proxy logs for the full URL, check domain age and reputation, and check whether other hosts resolved the same name." },
      done: ["Exercise submitted", "You can explain why the internal resolver log, not the authoritative server, is your source"] },
    { id: "c1-2-b", t: "DNS abuse: tunnelling and DGA signals", mins: 55,
      obj: ["Recognise DNS tunnelling in query logs", "Recognise domain-generation algorithm (DGA) behaviour", "Avoid the common false positives (CDNs, telemetry, antivirus lookups)"],
      body: `
<h4>Tunnelling: data hidden in names</h4>
<pre class="log">client 10.20.4.31: query: aGVsbG8gd29ybGQgZnJvbSBjb3J2aWQ.x7.data-sync-cdn.top IN TXT
client 10.20.4.31: query: c2Vjb25kIGNodW5rIG9mIGRhdGE.x7.data-sync-cdn.top IN TXT
client 10.20.4.31: query: dGhpcmQgY2h1bmsgaGVyZQ.x7.data-sync-cdn.top IN TXT</pre>
<p>Signals, strongest first: <b>long, high-entropy labels</b> (base32/base64 chunks), <b>many unique subdomains under one parent domain</b>, <b>TXT</b> (or NULL) query types from a workstation, high query volume from one host, and a young, unfamiliar parent domain.</p>
<h4>DGA: malware searching for its controller</h4>
<pre class="log">client 10.20.4.58: query: qz7vkp1xw.biz IN A  NXDOMAIN
client 10.20.4.58: query: hfu2ldkq0ah.biz IN A  NXDOMAIN
client 10.20.4.58: query: m3ncx8y4tq.biz IN A  NXDOMAIN
client 10.20.4.58: query: pl0ovw7e2s.biz IN A  NOERROR 198.51.100.61</pre>
<p>Malware generates hundreds of pseudo-random names per day; the operator registers only one. The signature is a <b>burst of NXDOMAIN</b> for random-looking names from one host, with the occasional success. The success is your IOC.</p>
<h4>False positives you will meet daily</h4>
<ul><li>Antivirus and EDR products encode hashes into DNS lookups (reputation-over-DNS) — long labels, but to the vendor's well-known domain.</li>
<li>CDNs and cloud services use long hex-like hostnames.</li><li>Browsers probe random names at start-up to detect DNS hijacking (short bursts of NXDOMAIN).</li></ul>
<div class="callout">Judge the <b>parent domain</b> first: age, owner, how many hosts query it. Random-looking labels under a vendor domain every endpoint uses are noise; under a nine-day-old <code>.top</code> domain one host uses, they are a finding.</div>`,
      res: ["cfDns", "mta"],
      practice: `<p>In the <a href="#lab-net-01">network lab</a>, filter the DNS log for TXT queries and count unique subdomains per parent domain.</p>`,
      ex: { type: "mcq", prompt: "Which single observation most strongly separates DNS tunnelling from a security product's reputation lookups?",
        o: ["Labels longer than 30 characters", "TXT query type", "The parent domain is young, unknown and queried by one host only", "Queries happen every few seconds"], a: 2,
        model: "Long labels, TXT records and frequent queries all occur in legitimate security products too. What does not occur in legitimate products is a <b>young, unknown parent domain used by a single host</b>. Always judge the parent domain." },
      done: ["Exercise answered", "You can list three tunnelling signals and two common false positives"] },
  ];

  L["c1.3"] = [
    { id: "c1-3-a", t: "HTTP, HTTPS and TLS through a proxy's eyes", mins: 75,
      obj: ["Read every field of a proxy log line", "Know what HTTPS hides and what it does not (SNI, certificate, volume)", "Spot the common malicious HTTP patterns"],
      body: `
<pre class="log">1733304702.114 233 10.20.4.18 TCP_MISS/200 4383210 GET http://192.0.2.44/x/inv.hta - HIER_DIRECT/192.0.2.44 application/hta "Mozilla/4.0 (compatible; MSIE 7.0; Windows NT 10.0; Win64; x64; Trident/7.0)"</pre>
<p>Field by field (Squid-style): epoch time, duration ms, <b>client IP</b>, cache result/<b>status code</b>, <b>bytes</b>, <b>method</b>, <b>URL</b>, user (none), upstream, <b>content type</b>, <b>user agent</b>. Four red flags in one line: a URL that is a bare IP, an <code>.hta</code> file (HTML Application — executes script), an archaic MSIE user agent on Windows 10, and 4 MB delivered successfully.</p>
<h4>Status codes worth knowing</h4>
<p><b>200</b> OK · <b>301/302</b> redirect (phishing chains) · <b>401/403</b> auth required/forbidden · <b>404</b> not found (scanners) · <b>407</b> proxy auth required (malware that cannot authenticate to your proxy!) · <b>500</b> server error.</p>
<h4>HTTPS: what you still see</h4>
<pre class="log">1733304811.020 60211 10.20.4.31 TCP_TUNNEL/200 5120 CONNECT cdn-telemetry-sync.net:443 - HIER_DIRECT/192.0.2.80 -</pre>
<p>Without TLS inspection the proxy sees only <code>CONNECT host:443</code>, the bytes and the duration. The URL path, headers and body are encrypted. Still readable on the wire: the <b>SNI</b> (server name in the ClientHello), the destination IP, timing and volume, and in TLS 1.2 the server certificate (TLS 1.3 encrypts the certificate; Encrypted Client Hello can hide SNI).</p>
<h4>Patterns to recognise</h4>
<ul><li>Executables or scripts (<code>.exe .dll .hta .js .vbs .ps1 .iso</code>) downloaded from IPs or new domains</li>
<li>POST requests to unfamiliar domains straight after a GET of a login-looking page (credential harvesting)</li>
<li>Rare or scripting user agents (<code>python-requests</code>, <code>curl</code>, <code>PowerShell</code>, <code>Microsoft BITS</code>) from user workstations</li>
<li>Many 407s from one host: something that is not the browser is trying to get out</li></ul>`,
      res: ["mdnHttp", "messer"],
      practice: `<ol><li>Open your browser developer tools (Network tab) and load any site: find the method, status, content type and user agent of the main request.</li><li>Run <code>curl -v https://example.com</code> and spot the SNI-bearing ClientHello in the verbose output.</li></ol>`,
      ex: { type: "text", prompt: `Rank these three proxy entries by how urgently you would look at them, and give one reason each.<pre class="log">A  10.20.4.12 TCP_MISS/200 81234 GET https://www.wikipedia.org/ "Mozilla/5.0 ... Chrome/131"
B  10.20.4.40 TCP_DENIED/407 0 CONNECT 198.51.100.140:8080 "-"   (x 340 in 1 hour)
C  10.20.4.19 TCP_MISS/200 1544 POST http://corvidlogistics-support.com/owa/auth.php "Mozilla/5.0 ... Edg/131"</pre>`,
        keys: [["c.*(first|most|urgent|top)|(first|most|urgent).*\\bc\\b", "ranks C (credential POST) first or near the top"], ["post|credential|password|harvest", "recognises C as a possible credential submission"], ["407|auth|non-browser|malware|beacon|repeated", "recognises B as a non-browser process failing proxy auth"], ["wikipedia|normal|benign|\\ba\\b.*last", "ranks A as normal"]],
        model: "<b>C first:</b> a successful POST to a lookalike domain at an OWA-style path is likely credential submission — the user may already have given away a password, which is time-critical. <b>B second:</b> 340 denied CONNECTs to a bare IP on 8080 is a non-browser process (no user agent, cannot authenticate to the proxy) trying to reach out on a schedule — probable malware, currently blocked. <b>A last:</b> normal browsing. Some analysts put B first because it implies an infection; that is defensible if you say so, but C has a clock running on a stolen credential." },
      done: ["Exercise submitted", "You can name every field of a Squid-style line", "You can say what HTTPS hides and what it does not"] },
  ];

  L["c1.4"] = [
    { id: "c1-4-a", t: "SMB, RDP, LDAP and SSH: normal use and where it is logged", mins: 75,
      obj: ["Describe normal use of each access protocol in a corporate network", "Know which host and log records each one", "Recognise the abnormal patterns that become alerts"],
      body: `
<table class="t stack"><thead><tr><th>Protocol</th><th>Normal</th><th>Logged where</th><th>Abnormal</th></tr></thead><tbody>
<tr><td><b>SMB</b> 445</td><td>Workstations → file servers and DCs (SYSVOL, mapped drives)</td><td>Destination host Security log (4624 type 3, 5140/5145 share access), Zeek smb_files</td><td>Workstation → workstation; writes to <code>ADMIN$</code>/<code>C$</code>; PSEXESVC.exe appearing</td></tr>
<tr><td><b>RDP</b> 3389</td><td>Admins from jump hosts → servers</td><td>Destination: 4624 type 10, TerminalServices logs; failed NLA logons as 4625 type 3</td><td>From the internet; from a normal user's workstation; at 3am; to many hosts in sequence</td></tr>
<tr><td><b>LDAP</b> 389/636</td><td>Every domain machine → DCs, constantly</td><td>DC (Directory Service events if enabled), Zeek ldap</td><td>Bulk queries for all users/SPNs/admins from a workstation (enumeration, Kerberoasting recon)</td></tr>
<tr><td><b>SSH</b> 22</td><td>Admins/automation → Linux servers</td><td>Destination <code>/var/log/auth.log</code> or <code>secure</code>, journald</td><td>Bursts of failures; success after failures; logins from new IPs; outbound SSH from Windows workstations</td></tr></tbody></table>
<h4>The rule that solves most of these alerts</h4>
<p>Access protocols are normal <b>in a direction</b>. Admin → server is the design. Workstation → workstation is almost never the design. When you see SMB, RDP or WinRM, first ask: <b>is this source a host that is supposed to administer that destination?</b></p>
<pre class="log">Zeek smb_files: 10.20.4.31 -> 10.20.0.12  \\\\FS01\\ADMIN$  action=SMB::FILE_WRITE  name=PSEXESVC.exe</pre>
<p>That line says a workstation wrote PsExec's service binary to a server's admin share: remote execution. It is an alert whether it is an attacker or an IT admin — which one is decided by <i>who</i>, <i>when</i> and <i>whether there is a change ticket</i> (you will practise exactly this in the <a href="#lab-edr-01">EDR lab</a>).</p>
<div class="callout">Logged where it lands: for inbound access, the <b>destination</b> host's logs record the logon. A common beginner mistake is searching the source workstation's Security log for an RDP logon it made to someone else.</div>`,
      res: ["messer", "uws4624"],
      practice: `<ol><li>From your Arch host, SSH into your Linux VM, then run <code>journalctl -u ssh --since "10 min ago"</code> on the VM and find your own logon.</li><li>RDP into your Windows VM once and find the 4624 with logon type 10 in Event Viewer → Security.</li></ol>`,
      ex: { type: "mcq", prompt: "An alert fires: 4624 logon type 10 on file server FS01 for user <code>k.brandt</code> from 10.20.4.66 at 02:40. Which single extra fact would most quickly make this benign?",
        o: ["k.brandt has logged on to FS01 before", "10.20.4.66 is the IT jump host and k.brandt is an admin on an approved change", "The logon succeeded on the first try", "FS01 is patched"], a: 1,
        model: "Direction and authorisation decide access-protocol alerts. If the source is the designated admin jump host and there is an approved change, a 2am RDP session is expected. Prior logons and a first-try success are consistent with stolen credentials too." },
      done: ["Exercise answered", "You can say where each protocol's logon is recorded", "Your own SSH and RDP logons located in the VM logs"] },
  ];

  L["c1.5"] = [
    { id: "c1-5-a", t: "Normal versus abnormal: baselines, beacons, scans and volume", mins: 90,
      obj: ["Build a simple baseline of a network", "Recognise beacon shape (interval, jitter, size)", "Separate scanning from normal traffic", "Spot data-volume anomalies"],
      body: `
<p>"Abnormal" only means something against a <b>baseline</b>: which hosts talk to which, on which ports, how much, and when. You will build one for your own network this week — the assignment.</p>
<h4>Beacon shape</h4>
<svg viewBox="0 0 640 120" class="dia" role="img" aria-label="Beacon timing compared with human browsing"><g font-size="12">
<text x="8" y="22">Beacon</text><path d="M80 30v-16M150 30v-16M221 30v-16M290 30v-16M361 30v-16M430 30v-16M501 30v-16M570 30v-16" class="bk"/>
<path d="M70 30h560" class="dl"/><text x="80" y="48">every ~70s, ±2s, ~300 bytes each</text>
<text x="8" y="86">Human</text><path d="M92 94v-16M100 94v-16M106 94v-16M260 94v-16M268 94v-16M415 94v-16M600 94v-16" class="hm"/>
<path d="M70 94h560" class="dl"/><text x="80" y="112">bursty, irregular, variable size</text></g></svg>
<p>Malware checks in on a timer: <b>regular interval</b>, a little <b>jitter</b> (randomness added to dodge naive detection), <b>small, similar request sizes</b>, and it continues <b>when the user is away</b> (nights, lunch, weekends). Humans are bursty. To measure it: take connection timestamps to one destination, compute the differences, and look at their spread.</p>
<pre class="log">ts            delta
09:00:03      -
09:05:01      298s
09:10:04      303s
09:15:02      298s
09:20:00      298s     → mean ≈ 300s, spread ±5s: automated</pre>
<h4>Scan patterns</h4>
<ul><li><b>Vertical:</b> one source, one destination, many ports (what services does this host run?)</li>
<li><b>Horizontal:</b> one source, one port, many destinations (who runs SMB/RDP?) — the shape of worms and of lateral-movement recon</li>
<li>Tell-tales: many <code>S0</code>/<code>REJ</code>, near-zero bytes, sequential addresses or ports, millisecond spacing.</li></ul>
<h4>Volume anomalies</h4>
<p>Normal browsing downloads more than it uploads. A workstation where <b>orig_bytes ≫ resp_bytes</b> to an unfamiliar destination — especially off-hours — is the shape of exfiltration. Legitimate exceptions: cloud backup, sync clients, video calls. Check the destination before you judge the volume.</p>`,
      res: ["mta", "zeekConn"],
      practice: `<p><b>Course lab — 24-hour home baseline.</b> Capture on your home network (e.g. <code>sudo tcpdump -i &lt;iface&gt; -w day.pcap</code> or Zeek if you have it) for 24 hours. Then answer: top 10 destinations by bytes, which device makes DNS queries at night, anything with a regular interval. Write the one-page baseline in the Notes section (tag C1) — that is the course assignment.</p>`,
      ex: { type: "text", prompt: `Connection times from host 10.20.4.31 to 192.0.2.80:443 are: <code>01:00:02, 01:05:04, 01:09:59, 01:15:03, 01:20:01, 01:24:58, 01:30:02</code>, each ~310 bytes out and ~250 bytes in. The user badged out at 18:10. Compute the interval, describe the shape, and say what you would check next.`,
        keys: [["300|5 ?min|five", "computes ~300s / 5 minutes"], ["jitter|±|\\+/-|spread|regular", "notes regular interval with small jitter"], ["automat|beacon|c2|malware", "names it automated beaconing"], ["user.*(away|absent|left|badge|out of)|after hours|night", "uses the user-absent context"], ["domain|sni|dns|reputation|process|edr", "next step: name/reputation of destination or the process on the host"]],
        model: "Deltas are 302, 295, 304, 298, 297, 304 s — mean ≈ 300 s with about ±5 s jitter. Small, near-identical sizes and activity while the user is out of the building: an <b>automated beacon</b>, not a person. Next: resolve 192.0.2.80 to a name via DNS/SNI, check its age and reputation, find which <b>process</b> on 10.20.4.31 owns the connection (EDR or Sysmon 3), and check whether other hosts talk to the same destination." },
      done: ["Exercise submitted", "24-hour home capture taken", "One-page baseline written in Notes (course assignment)"] },
  ];

  L["c1.6"] = [
    { id: "c1-6-a", t: "Reading firewall, proxy and DNS log lines (and NAT confusion)", mins: 90,
      obj: ["Extract the five-tuple and decision from any firewall line", "Explain how NAT and proxies change the IP you see", "Annotate a mixed log extract line by line"],
      body: `
<pre class="log">2026-12-04T02:14:07Z fw01 action=deny proto=tcp src=203.0.113.9 sport=51234 dst=10.20.0.5 dport=3389 rule=inet-default-deny
2026-12-04T09:40:55Z fw01 action=allow proto=tcp src=10.20.4.31 sport=50112 dst=192.0.2.80 dport=443 nat_src=198.51.100.2 nat_sport=40221 bytes_out=1840 bytes_in=920</pre>
<p>The <b>five-tuple</b> is protocol, source IP, source port, destination IP, destination port. It identifies one flow. Then read the <b>action</b> and the <b>rule</b>. Line 1 is internet background noise against RDP, blocked by the default rule — log it, do not chase it, unless there are thousands or one gets <code>allow</code>.</p>
<h4>NAT: why the IP in one log is not the IP in another</h4>
<p>Line 2 shows the internal host 10.20.4.31 leaving as <code>198.51.100.2</code> (the firewall's public address). Outside parties — and threat-intel reports, abuse complaints, cloud logs — only ever see <b>198.51.100.2</b>. To find the real host you need the firewall's NAT columns or its translation logs, matched on <b>time and source port</b>.</p>
<p>Proxies cause the same confusion: firewall logs show the <b>proxy</b> as the source of all web traffic, so "10.20.0.8 contacted a malicious domain" often means "some user behind the proxy did". The proxy log has the real client.</p>
<div class="callout">Before you attribute anything to a host, ask: <b>is this IP a NAT address, a proxy, a load balancer or a VPN concentrator?</b> Write the answer in your notes. Mis-attribution is how innocent hosts get isolated.</div>
<h4>Allow does not mean success; deny does not mean safe</h4>
<p>An <code>allow</code> with <code>bytes_in=0</code> may be a connection nobody answered. A <code>deny</code> outbound from an internal host means something on that host tried to leave — the attempt is the finding even though it was blocked.</p>`,
      res: ["messer", "mta"],
      practice: `<p><b>Course lab — annotate a firewall extract.</b> Take 20 lines from your home router or pfSense/OPNsense log (or the extract in the C1 assessment once you have sat it) and write one sentence per line: flow, decision, worth a look or not.</p>`,
      ex: { type: "text", prompt: `Threat intel says <code>198.51.100.2</code> (your firewall's public IP) contacted a known C2 server <code>192.0.2.80</code> at 09:40:55. Explain why that IP is not the culprit and how you find the real host.`,
        keys: [["nat|translat", "identifies 198.51.100.2 as a NAT address"], ["firewall|nat log|translation log", "uses firewall/NAT logs"], ["port|sport|source port", "matches on the translated source port"], ["time|09:40", "matches on time"], ["10\\.20\\.4\\.31|internal host|real host", "lands on the internal host"]],
        model: "198.51.100.2 is the firewall's <b>NAT</b> address — every internal host leaves the network as that IP, so it identifies the network, not the machine. Search the firewall logs for flows to 192.0.2.80 at 09:40:55 and read the pre-NAT source; if the logs only show translations, match on the <b>translated source port</b> and time. Here that gives 10.20.4.31. Then confirm with proxy/EDR data before acting on the host." },
      done: ["Exercise submitted", "20-line firewall extract annotated", "You can explain NAT and proxy attribution to a colleague"] },
  ];

  // ---------- C1 module checkpoints (3-5 questions from memory; the practical task is each lesson's exercise)
  Q["c1.1"] = [
    { q: "In a packet capture, how do you decide which host is the client?", o: ["The one using a port below 1024", "The one that sent the first SYN", "The one with the higher IP address", "The one that sent more bytes"], a: 1, why: "The initiator sends the first SYN. Ports are only a hint: servers can listen on high ports and clients can use low ones." },
    { q: "Zeek conn_state <code>REJ</code> means:", o: ["The connection completed normally", "A SYN was sent and nothing came back", "A SYN was answered with a RST", "The capture started midstream"], a: 2, why: "REJ = connection attempt rejected (RST to the SYN). No reply at all is S0." },
    { q: "Which log can tell you the URL a user requested over plain HTTP?", o: ["Firewall log", "NetFlow", "Proxy log", "DHCP log"], a: 2, why: "Firewalls and NetFlow see layers 3-4 (IPs, ports, bytes). The URL is layer 7 — the proxy sees it." },
    { q: "Troubleshooting: your filter <code>tcp.port == 53</code> shows almost no DNS traffic from a host you know is resolving names. Most likely reason?", o: ["The host uses DNS over UDP, which this filter excludes", "DNS does not use port 53", "The capture is encrypted", "Wireshark cannot decode DNS"], a: 0, why: "Normal DNS is UDP/53; TCP/53 is only for large answers and zone transfers. Use <code>udp.port == 53</code> or simply <code>dns</code>." },
  ];
  Q["c1.2"] = [
    { q: "Where should you look to attribute a DNS lookup to a specific workstation?", o: ["The authoritative server for the domain", "The internal resolver's query log", "The root servers", "The firewall's NAT table"], a: 1, why: "Workstations ask the internal resolver; its log records the client IP. The authoritative server only sees your resolver." },
    { q: "A burst of NXDOMAIN responses for random-looking names from one host, followed by one NOERROR, most suggests:", o: ["A misconfigured printer", "Domain-generation algorithm (DGA) malware", "DNS tunnelling", "A browser start-up check"], a: 1, why: "DGA malware tries many generated names until it hits the one the operator registered. Browsers do short bursts too, but not followed by a real connection to the one that resolves." },
    { q: "Which record type is most associated with DNS tunnelling?", o: ["A", "MX", "TXT", "PTR"], a: 2, why: "TXT records carry arbitrary text in the response, giving the attacker a downstream channel. (NULL and CNAME are also used.)" },
    { q: "Which check best avoids a false positive on 'long random DNS labels'?", o: ["Count characters", "Check the parent domain's age, owner and how many hosts use it", "Block all TXT queries", "Check whether the query was UDP"], a: 1, why: "Security products and CDNs use long labels legitimately. The parent domain decides it." },
  ];
  Q["c1.3"] = [
    { q: "Without TLS inspection, what does an explicit proxy record for an HTTPS request?", o: ["Full URL and headers", "CONNECT host:443, bytes and duration", "Only the client IP", "The POST body"], a: 1, why: "The client asks the proxy to open a tunnel (CONNECT); everything inside is encrypted." },
    { q: "Many HTTP 407 responses for one workstation usually mean:", o: ["The website is down", "A non-browser process cannot authenticate to the proxy", "The user typed the wrong password on a website", "A redirect loop"], a: 1, why: "407 = proxy authentication required. Browsers handle it; malware and odd tools often cannot." },
    { q: "Which is still visible in TLS 1.3 traffic without decryption (absent Encrypted Client Hello)?", o: ["The server certificate", "The URL path", "The SNI server name", "Cookies"], a: 2, why: "TLS 1.3 encrypts the certificate, but the SNI in the ClientHello is plaintext unless ECH is used." },
    { q: "Which user agent on a finance user's Windows workstation deserves the most attention?", o: ["Mozilla/5.0 … Chrome/131", "Microsoft Office/16.0", "python-requests/2.31", "Microsoft-CryptoAPI/10.0"], a: 2, why: "A Python HTTP library on a finance workstation is unusual; the others are normal Windows/browser/Office traffic." },
    { q: "A GET to a login page on an unfamiliar domain is followed seconds later by a POST to the same domain. The most important question is:", o: ["Was the page HTTPS?", "Did the user submit credentials, and who is the user?", "What browser was used?", "Was the response cached?"], a: 1, why: "A POST after a credential-harvest page means a password may be gone. That drives severity and the response (reset, session revoke)." },
  ];
  Q["c1.4"] = [
    { q: "A user's RDP session into server SRV02 is recorded where?", o: ["The user's workstation Security log as 4624 type 10", "SRV02's Security log as 4624 type 10", "The firewall only", "The domain controller as 4624 type 2"], a: 1, why: "The destination records the logon. The DC sees Kerberos/NTLM authentication events, not the interactive session." },
    { q: "Which SMB activity is most suspicious?", o: ["Workstation reads \\\\DC01\\SYSVOL", "Workstation writes PSEXESVC.exe to another workstation's ADMIN$", "Workstation maps \\\\FS01\\Finance", "Print server traffic"], a: 1, why: "Writing PsExec's service to another host's admin share is remote execution, and workstation-to-workstation is not normal design." },
    { q: "A workstation running LDAP queries for every account with a servicePrincipalName is consistent with:", o: ["Normal Group Policy processing", "Kerberoasting reconnaissance", "DNS tunnelling", "Password expiry checks"], a: 1, why: "Kerberoasting targets service accounts (accounts with SPNs) to request crackable service tickets." },
    { q: "First question to ask on any access-protocol alert:", o: ["Is the port open?", "Is this source supposed to administer this destination?", "Is the protocol encrypted?", "How many bytes moved?"], a: 1, why: "Access protocols are normal in a direction (admin → server). Direction and authorisation solve most of these alerts." },
  ];
  Q["c1.5"] = [
    { q: "Which pattern best indicates automated beaconing?", o: ["Large downloads at lunchtime", "Regular interval with small jitter and similar sizes, continuing while the user is away", "Many destinations on port 443", "One long-lived connection"], a: 1, why: "Timers produce regular intervals; jitter hides perfect regularity; similar sizes; and machines don't go home." },
    { q: "One source hits port 445 on 250 internal addresses in 20 seconds. This is a:", o: ["Vertical scan", "Horizontal scan", "Beacon", "DNS tunnel"], a: 1, why: "One port across many hosts = horizontal. Many ports on one host = vertical." },
    { q: "Which volume pattern most suggests exfiltration?", o: ["resp_bytes ≫ orig_bytes to a CDN", "orig_bytes ≫ resp_bytes to an unfamiliar destination at night", "Equal bytes both ways on a video call", "Zero bytes with REJ"], a: 1, why: "Uploads dwarfing downloads, to somewhere new, off-hours. Still check backup/sync services before judging." },
    { q: "What must exist before 'abnormal' means anything?", o: ["A SIEM", "A baseline of normal behaviour", "Threat intel feeds", "Packet capture"], a: 1, why: "Abnormal is a comparison. Without a baseline you are guessing." },
  ];
  Q["c1.6"] = [
    { q: "The five-tuple is:", o: ["Time, user, host, action, rule", "Protocol, source IP, source port, destination IP, destination port", "MAC, IP, port, URL, status", "Allow, deny, drop, reset, log"], a: 1, why: "Those five values identify a single flow." },
    { q: "An abuse report names your firewall's public IP. To find the internal host you need:", o: ["The DHCP log only", "NAT translation data matched on time and translated source port", "The proxy cache", "A reverse DNS lookup"], a: 1, why: "Every internal host shares the public IP; the translated source port plus time picks out the flow." },
    { q: "Outbound <code>deny</code> from an internal workstation to an unknown IP on 4444 means:", o: ["Nothing — it was blocked", "Something on the host tried to connect out; the attempt itself is the finding", "The firewall is broken", "The user mistyped a URL"], a: 1, why: "Blocked does not mean safe. Users do not browse to raw IPs on 4444; a process did." },
    { q: "Firewall logs show all web traffic coming from 10.20.0.8. Most likely 10.20.0.8 is:", o: ["The infected host", "The web proxy", "The DNS server", "A scanner"], a: 1, why: "With a proxy, the firewall only sees the proxy as source. The proxy log has the real client." },
  ];

  // ---------- C1 course assessment: ten log lines (timed). Each graded on protocol, what happened, warrants a look, plus reasoning.
  S.exams = S.exams || {};
  S.exams.c1 = { kind: "lines", mins: 30, pass: 8,
    intro: "Ten log lines from mixed sources. For each: which protocol, what happened, and does it warrant a look. Give your reasoning in a sentence. A line counts only if all three choices are right <b>and</b> your reasoning holds up. Pass: 8 of 10. The clock starts when you press Start; answers are not shown until you submit.",
    protos: ["DNS", "HTTP", "TLS", "SMB", "RDP", "SSH", "LDAP", "ICMP", "Kerberos"],
    lines: [
      { l: "2026-11-03T02:14:07Z fw01 action=deny proto=tcp src=203.0.113.9 sport=51234 dst=10.20.0.5 dport=3389 rule=inet-default-deny", p: "RDP",
        o: ["Inbound connection attempt from the internet blocked by default rule", "Successful RDP logon from the internet", "Outbound RDP from an internal host"], a: 0, look: false,
        why: "Single blocked inbound attempt to RDP from the internet: background noise the firewall did its job on. It would warrant a look if it were allowed, or thousands from one source." },
      { l: "client 10.20.4.31#53122: query: aGVsbG8gd29ybGQ.x7.data-sync-cdn.top IN TXT +  NOERROR", p: "DNS",
        o: ["Normal SPF lookup", "TXT query with an encoded label under an unfamiliar domain — possible tunnelling", "Reverse lookup of an IP"], a: 1, look: true,
        why: "Base64-looking label, TXT type, from a workstation, under an unknown .top domain: tunnelling signals. Check volume and the parent domain." },
      { l: '1733304702.114 233 10.20.4.18 TCP_MISS/200 4383210 GET http://192.0.2.44/x/inv.hta - HIER_DIRECT/192.0.2.44 application/hta "Mozilla/4.0 (compatible; MSIE 7.0; Windows NT 10.0)"', p: "HTTP",
        o: ["Windows Update download", "Successful download of an HTA script file from a bare IP with an archaic user agent", "Blocked download"], a: 1, look: true,
        why: "HTA executes script; downloaded successfully (200, 4 MB) from an IP, not a domain; MSIE 7 UA on Windows 10 is a scripting/LOLBin tell (mshta)." },
      { l: "sshd[2231]: Accepted publickey for backup from 10.30.0.5 port 50112 ssh2: ED25519 SHA256:Qm9vT2+fYk3uQd0e…", p: "SSH",
        o: ["Successful key-based logon for the backup account from an internal host", "Brute-force attack", "Failed password logon"], a: 0, look: false,
        why: "Key-based logon for a service account from an internal address is what backup automation looks like. Verify only if 10.30.0.5 is not the backup server." },
      { l: "zeek smb_files: 10.20.4.31 -> 10.20.0.12 path=\\\\FS01\\ADMIN$ action=SMB::FILE_WRITE name=PSEXESVC.exe size=383240", p: "SMB",
        o: ["User saving a document to a file share", "Write of PsExec's service binary to a server's admin share — remote execution", "Printer driver install"], a: 1, look: true,
        why: "PSEXESVC.exe written to ADMIN$ is PsExec remote execution. Could be IT, could be lateral movement — either way it needs checking against who/when/change ticket." },
      { l: "zeek ssl: 10.20.4.22:50433 -> 443/tcp server_name=teams.microsoft.com issuer=\"CN=Microsoft Azure RSA TLS Issuing CA 03\" validation_status=ok", p: "TLS",
        o: ["TLS session to Microsoft Teams with a valid certificate", "Self-signed certificate to an unknown host", "Expired certificate"], a: 0, look: false,
        why: "Expected SaaS traffic, valid certificate, matching SNI. Normal." },
      { l: "DC01 ldap: client=10.20.4.31 search base=DC=corp,DC=corvid,DC=local filter=(&(objectCategory=person)(servicePrincipalName=*)) attrs=servicePrincipalName,samAccountName", p: "LDAP",
        o: ["Group Policy refresh", "Workstation enumerating all user accounts that have SPNs — Kerberoasting reconnaissance", "Password change"], a: 1, look: true,
        why: "Querying every person-object with an SPN from a workstation is the first step of Kerberoasting. Note that 10.20.4.31 also appears in the DNS and SMB lines." },
      { l: "fw01 action=allow proto=icmp type=echo-request src=10.20.4.77 dst=10.20.4.1-10.20.4.254 count=254 duration=3s", p: "ICMP",
        o: ["Network monitoring heartbeat", "Ping sweep of the whole /24 in three seconds from a workstation", "Traceroute to the internet"], a: 1, look: true,
        why: "254 echo-requests across the subnet in 3 seconds from a workstation is host discovery. Monitoring servers do this — workstations do not." },
      { l: "client 10.20.4.12#60111: query: www.wikipedia.org IN A +  NOERROR", p: "DNS",
        o: ["Normal A-record lookup for a well-known site", "DNS tunnelling", "DGA activity"], a: 0, look: false,
        why: "Ordinary lookup. Nothing to see." },
      { l: '203.0.113.66 - - [04/Dec/2026:03:12:44 +0000] "POST /wp-login.php HTTP/1.1" 200 4180 "-" "python-requests/2.31"  (412 identical requests in 60s)', p: "HTTP",
        o: ["Administrator logging in", "Automated password guessing against the WordPress login from an external IP", "Search engine crawler"], a: 1, look: true,
        why: "412 POSTs a minute with a scripting UA is a brute force. Check for any response that differs (a 302 redirect after success) and whether the site has lockout." },
    ] };
})(window.SOC);
