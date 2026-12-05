/* Course 4 — timed assessment (exam-c4): Zeek logs from an unfamiliar office capture. All data is fictional; external addresses are documentation ranges and malicious names use the reserved .example domain. */
window.SOC = window.SOC || {};
(function (S) {
  S.exams = S.exams || {};
  S.exams.c4 = { kind: "lab", lab: "exam-c4", mins: 60,
    intro: "Sixty minutes with Zeek logs generated from an unfamiliar three-hour capture of a sales-office segment. Decide <b>which host is compromised</b>, put <b>what happened in order</b>, extract <b>the indicators</b>, measure the C2 rhythm and decide <b>what you escalate and recommend</b>. Pass requires every part — and the timeline must be fully in the right order; correct IOCs with a wrong order do not pass. Nothing is revealed until you submit." };

  const p2 = n => String(n).padStart(2, "0");
  const T = s => { const h = Math.floor(s / 3600), m = Math.floor((s % 3600) / 60), x = s % 60; return `2026-12-03T${p2(h)}:${p2(m)}:${p2(x)}`; };
  const at = (h, m, s) => h * 3600 + m * 60 + s;
  const uid = (() => { let n = 7; return () => "C" + ((n = (n * 48271) % 2147483647).toString(36).toUpperCase().padStart(6, "Q")).slice(0, 8); })();

  const conn = [], ssl = [], dns = [], http = [], files = [];
  const C = (t, oh, op, rh, rp, svc, dur, ob, rb, st) => { const u = uid(); conn.push([t, `${T(t)} ${u} ${oh} ${op} ${rh} ${rp} tcp ${svc} ${dur} ${ob} ${rb} ${st}`]); return u; };
  const D = (t, oh, q, qt, rc, ans, ttl) => dns.push([t, `${T(t)} ${oh} ${q} ${qt} ${rc} ${ans} ${ttl}`]);

  // background: CV-SAL-WS05 (10.20.5.34) and normal WS02 traffic
  for (let k = 0; k < 18; k++) { const t = at(9, 3, 20) + k * 600 + (k % 3); const u = C(t, "10.20.5.34", 51000 + k, "20.42.65.92", 443, "ssl", "0.38", 1460, 5320, "SF"); ssl.push([t, `${T(t)} ${u} 10.20.5.34 20.42.65.92 settings-win.data.microsoft.com ok 773906b0efdefa24a7f2b8eb6985bf37`]); }
  [[9, 2, 11], [9, 31, 40], [10, 5, 2], [10, 47, 30], [11, 33, 9]].forEach(([h, m, s], i) => { const t = at(h, m, s); D(t - 1, "10.20.5.21", "outlook.office365.com", "A", "NOERROR", "52.97.146.162", 30); const u = C(t, "10.20.5.21", 52100 + i, "52.97.146.162", 443, "ssl", "62.10", 18420, 96211, "SF"); ssl.push([t, `${T(t)} ${u} 10.20.5.21 52.97.146.162 outlook.office365.com ok 773906b0efdefa24a7f2b8eb6985bf37`]); });
  D(at(9, 20, 14), "10.20.5.34", "cv-print02.cv.local", "A", "NXDOMAIN", "-", "-");
  D(at(9, 20, 16), "10.20.5.34", "cv-print02.cv.local", "AAAA", "NXDOMAIN", "-", "-");
  { const t = at(9, 44, 2); D(t - 1, "10.20.5.34", "www.bbc.co.uk", "A", "NOERROR", "151.101.0.81", 300); const u = C(t, "10.20.5.34", 53300, "151.101.0.81", 443, "ssl", "14.2", 4100, 822000, "SF"); ssl.push([t, `${T(t)} ${u} 10.20.5.34 151.101.0.81 www.bbc.co.uk ok 773906b0efdefa24a7f2b8eb6985bf37`]); }
  { const t = at(10, 12, 40); const u = C(t, "10.20.5.34", 53410, "10.20.5.10", 445, "smb", "31.7", 22100, 1840220, "SF"); }

  // 1. lure
  { const t = at(9, 14, 5); D(t, "10.20.5.21", "sharedocs-portal.example", "A", "NOERROR", "203.0.113.61", 60);
    const u = C(t + 1, "10.20.5.21", 52211, "203.0.113.61", 80, "http", "1.42", 612, 90412, "SF");
    http.push([t + 1, `${T(t + 1)} ${u} 10.20.5.21 203.0.113.61 GET sharedocs-portal.example /d/Q4_Commission_Review.zip https://mail.cv-corp.example/ 200 application/zip 90112 "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0"`]);
    files.push([t + 1, `${T(t + 1)} ${u} 203.0.113.61 10.20.5.21 HTTP application/zip Q4_Commission_Review.zip 90112 6f1c0e2b9a4d7c3e58b1a0f4d2e97c6b3a8f5e0d1c2b4a6978e3d5f1a0b2c4d6`]); }
  // 2. second stage from raw IP, disguised
  { const t = at(9, 15, 41); const u = C(t, "10.20.5.21", 52230, "198.51.100.150", 80, "http", "2.88", 388, 364920, "SF");
    http.push([t, `${T(t)} ${u} 10.20.5.21 198.51.100.150 GET 198.51.100.150 /wp-content/uploads/k.png - 200 image/png 364544 "Mozilla/4.0 (compatible; Win32; WinHttp.WinHttpRequest.5)"`]);
    files.push([t, `${T(t)} ${u} 198.51.100.150 10.20.5.21 HTTP application/x-dosexec k.png 364544 b7e2d94c1a0f83e6d5c4b3a29180f7e6d5c4b3a2918f0e7d6c5b4a3928170f6e`]); }
  // 3. beacon
  { let t = at(9, 16, 10); D(t - 1, "10.20.5.21", "api.metric-sync.example", "A", "NOERROR", "192.0.2.140", 30); const jit = [2, -3, 4, 1, -4, 0, 3, -2, -1, 4, -3, 2]; let k = 0;
    while (t < at(11, 58, 0)) { const u = C(t, "10.20.5.21", 52300 + k, "192.0.2.140", 443, "ssl", "0.6" + (k % 4), 912 + (k % 3) * 4, 318 + (k % 2) * 6, "SF"); ssl.push([t, `${T(t)} ${u} 10.20.5.21 192.0.2.140 api.metric-sync.example ok e7d705a3286e19ea42f587b344ee6865`]); t += 120 + jit[k % jit.length]; k++; } }
  // 4. SMB sweep
  { const base = at(10, 42, 0); for (let i = 1; i <= 60; i++) { if (i === 21) continue; const t = base + Math.floor(i * 1.5); const st = i === 10 || i === 34 ? "SF" : i % 4 === 0 ? "REJ" : "S0"; C(t, "10.20.5.21", 53000 + i, "10.20.5." + i, 445, st === "SF" ? "smb" : "-", st === "SF" ? "0.21" : st === "REJ" ? "0.00" : "-", st === "SF" ? 1640 : 0, st === "SF" ? 1311 : 0, st); } }
  // 5. exfiltration
  { const t = at(11, 20, 13); D(t - 1, "10.20.5.21", "files.drop-store.example", "A", "NOERROR", "203.0.113.200", 60); const u = C(t, "10.20.5.21", 53911, "203.0.113.200", 443, "ssl", "412.77", 61408220, 9114, "SF"); ssl.push([t, `${T(t)} ${u} 10.20.5.21 203.0.113.200 files.drop-store.example ok e7d705a3286e19ea42f587b344ee6865`]); }

  const sorted = (arr, head) => [head, ...arr.sort((a, b) => a[0] - b[0]).map(x => x[1])];

  S.labs.push({ id: "exam-c4", area: "net", exam: true, examFor: "c4", title: "C4 assessment: sales-office capture, 3 Dec 2026", mins: 60,
    brief: `<p><b>Situation</b> · The network team took a three-hour capture (09:00–12:00 UTC, 3 Dec 2026) on the sales-office switch after the proxy flagged <i>uncategorised upload</i>. They ran Zeek over it and handed you the logs. No alert names a host.</p>
<p><b>Assets</b> · <b>10.20.5.21</b> CV-SAL-WS02 (user r.diaz) · <b>10.20.5.34</b> CV-SAL-WS05 (user t.ng) · <b>10.20.5.10</b> CV-FS01 file server · both workstations use the sanctioned Microsoft 365 tenant and Windows telemetry · <code>cv-print02</code> was decommissioned last week.</p>
<p>Decide which host is compromised, reconstruct the order of events, extract indicators, measure the C2 interval and decide what to escalate. Pin the log lines that prove each answer. Timestamps are UTC.</p>`,
    artifacts: [
      { n: "conn.log", lines: sorted(conn, "#fields ts uid id.orig_h id.orig_p id.resp_h id.resp_p proto service duration orig_bytes resp_bytes conn_state") },
      { n: "dns.log", lines: sorted(dns, "#fields ts id.orig_h query qtype rcode answers TTL") },
      { n: "http.log", lines: sorted(http, "#fields ts uid id.orig_h id.resp_h method host uri referrer status_code resp_mime_type response_body_len user_agent") },
      { n: "ssl.log", lines: sorted(ssl, "#fields ts uid id.orig_h id.resp_h server_name validation_status ja3") },
      { n: "files.log", lines: sorted(files, "#fields ts conn_uid tx_host rx_host source mime_type filename total_bytes sha256") }],
    qs: [
      { id: "host", q: "Which host is compromised? (IP or hostname)", type: "text", accept: ["10\\.20\\.5\\.21", "cv-sal-ws02"], why: "Only 10.20.5.21 downloaded the lure and the executable, beacons, sweeps SMB and uploads 61 MB." },
      { id: "order", q: "Put the events in the order they happened (1 = first).", type: "order",
        o: ["SMB sweep of 10.20.5.0/24 on port 445", "Executable disguised as k.png fetched from a raw IP by WinHttp", "61 MB uploaded over TLS to files.drop-store.example", "DNS lookup and download of Q4_Commission_Review.zip", "Regular TLS check-ins to api.metric-sync.example begin"],
        a: [3, 1, 4, 0, 2], why: "09:14 lure ZIP → 09:15 second stage (PE as PNG) → 09:16 beacon starts → 10:42 SMB sweep → 11:20 upload." },
      { id: "iocs", q: "Which of these are indicators to block or hunt? (select all that apply)", type: "multi",
        o: ["sharedocs-portal.example / 203.0.113.61", "198.51.100.150", "api.metric-sync.example / 192.0.2.140", "files.drop-store.example / 203.0.113.200", "settings-win.data.microsoft.com", "10.20.5.10 (CV-FS01)", "SHA-256 b7e2d94c…170f6e (k.png)", "cv-print02.cv.local"],
        a: [0, 1, 2, 3, 6], why: "The four external destinations and the second-stage hash. settings-win.data.microsoft.com is Windows telemetry from the other host; CV-FS01 is an internal asset that was scanned (a victim, not an indicator); cv-print02 is a decommissioned printer still configured on WS05." },
      { id: "beacon", q: "What is the C2 check-in interval, in seconds?", type: "text", accept: ["^\\s*1[12]\\d\\s*(s|sec|seconds)?\\s*$", "\\b2 ?min", "\\b120\\b"], why: "About 120 s with ±4 s jitter, 09:16 to 11:58, constant ~0.9 KB out — automated." },
      { id: "benign", q: "CV-SAL-WS05 (10.20.5.34) connects to settings-win.data.microsoft.com every ~600 s. How do you treat it?", type: "mcq",
        o: ["Second compromised host — same pattern as the C2", "Benign: regular, but a Microsoft telemetry endpoint from a sanctioned system; note and exclude", "Block it to be safe", "Cannot tell"], a: 1, why: "Regularity alone is not malice. Destination and context decide; blocking Windows telemetry for an office is harmful noise." }],
    groups: [{ n: "Compromised host", q: "host", k: "host" }, { n: "Timeline in correct order", q: "order", k: "timeline" }, { n: "Indicators", qs: ["iocs", "beacon"] }, { n: "Escalation and response", dec: true }, { n: "False-positive discipline", q: "benign", k: null }],
    key: [
      { a: "http.log", m: "Q4_Commission_Review\\.zip", g: "host", why: "The lure download (09:14:06, 200, application/zip)" },
      { a: "files.log", m: "x-dosexec", g: "host", why: "files.log shows k.png is a Windows executable" },
      { a: "ssl.log", m: "drop-store", g: "timeline", why: "The 61 MB upload session (also visible in conn.log)" },
      { a: "conn.log", m: "203\\.0\\.113\\.200 443 tcp ssl 412", g: "timeline", why: "conn.log line with orig_bytes 61,408,220 — the exfiltration volume" },
      { a: "ssl.log", m: "metric-sync", why: "Any beacon session" },
      { a: "conn.log", m: "10\\.20\\.5\\.21 \\d+ 10\\.20\\.5\\.\\d+ 445 tcp - .* (S0|REJ)", why: "The SMB sweep (S0/REJ to many hosts)" }],
    verdict: "tp", sev: "high", esc: true,
    actions: { o: ["Escalate to Tier 2 as an active intrusion with probable data exfiltration", "Request isolation of CV-SAL-WS02 through the EDR", "Block the four external domains/IPs at proxy and DNS", "Hunt the indicators across proxy and DNS logs for other internal hosts", "Isolate the file server CV-FS01 at L1 straight away", "Block settings-win.data.microsoft.com", "Close: the upload went to a cloud storage site"],
      req: [0, 1, 2, 3], bad: [4, 5, 6] },
    iocs: { good: ["sharedocs-portal.example", "203.0.113.61", "198.51.100.150", "api.metric-sync.example", "192.0.2.140", "files.drop-store.example", "203.0.113.200"], bad: ["10.20.5.10", "settings-win.data.microsoft.com", "20.42.65.92", "52.97.146.162"] },
    ents: ["10.20.5.21", "CV-SAL-WS02", "r.diaz"],
    model: `<p><b>Summary.</b> CV-SAL-WS02 (10.20.5.21, r.diaz) was compromised on 3 Dec 2026 from a lure link and then used to scan the office for SMB and upload about 61 MB to an external file host.</p>
<p><b>Timeline (UTC)</b><br>09:14:05 DNS <code>sharedocs-portal[.]example</code> → 203.0.113.61; 09:14:06 Edge GET <code>/d/Q4_Commission_Review.zip</code> (200, 90 KB; referrer is webmail — delivered by email).<br>09:15:41 <code>WinHttp.WinHttpRequest.5</code> (a script, not the browser) GET <code>/wp-content/uploads/k.png</code> from raw IP 198.51.100.150 — 200, served as image/png, but files.log identifies <b>application/x-dosexec</b> (SHA-256 b7e2d94c…170f6e).<br>09:16:10 first TLS session to <code>api.metric-sync[.]example</code> (192.0.2.140), then every <b>120 s ±4 s</b> with ~0.9 KB out, until 11:58 — automated C2. JA3 e7d705a3… differs from the browser's.<br>10:42:01–10:43:30 sweep of 10.20.5.1–60 on 445: mostly S0/REJ; SMB answered on 10.20.5.10 (CV-FS01) and 10.20.5.34.<br>11:20:13 TLS to <code>files.drop-store[.]example</code> (203.0.113.200): <b>61,408,220 bytes out</b>, 9 KB in, 413 s — probable exfiltration (content encrypted; volume observed).</p>
<p><b>Verdict:</b> true positive, high (exfiltration likely; the capture cannot show what data). <b>Escalated</b> to Tier 2. <b>Recommended:</b> isolate CV-SAL-WS02 via EDR; block the four destinations; hunt the indicators in proxy/DNS logs for other hosts; Tier 2 to determine what was read from CV-FS01 (it answered the sweep — check its access logs, do not isolate a file server at L1); reset r.diaz's credentials; find and purge the lure email.</p>
<p><b>Not part of the incident:</b> WS05's 600 s telemetry to settings-win.data.microsoft.com (sanctioned), WS05's NXDOMAINs for decommissioned cv-print02 (stale printer mapping — housekeeping ticket), Outlook traffic.</p>
<p><b>Scope:</b> one segment, three hours; other segments not covered.</p>`,
    pitfalls: "Ordering the sweep before the beacon; calling WS05 compromised because of its regular telemetry; listing CV-FS01 or Microsoft endpoints as IOCs; claiming specific files were stolen when only the volume is visible; recommending isolation of the file server at L1." });
})(window.SOC);
