/* Course 5 — timed assessment (exam-c5): three unseen reported emails. All data is fictional; addresses use documentation ranges and reserved .example domains. */
window.SOC = window.SOC || {};
(function (S) {
  S.exams = S.exams || {};
  S.exams.c5 = { kind: "lab", lab: "exam-c5", mins: 45,
    intro: "Forty-five minutes, three user-reported emails you have not seen. For each: <b>verdict, severity, recommended action, and the single piece of evidence that decided it</b> (pin that line). One of the three is benign — <b>calling it malicious fails the assessment</b>, because false-positive discipline is the point. Missing a malicious one also fails. Nothing is revealed until you submit." };

  const VER = ["Malicious — credential harvesting", "Malicious — business email compromise (fraud)", "Malicious — malware delivery", "Spam / unwanted marketing", "Legitimate (benign)"];
  const SEV = ["None / informational", "Low", "Medium", "High", "Critical"];
  const ACT = ["Purge from all mailboxes; block the sender domain and URL; reset passwords and revoke sessions for users who submitted; escalate to Tier 2", "Purge and block the exact sender address; warn finance to verify any bank-detail change by phone using contact details already on file; escalate as attempted fraud", "Close as legitimate; tell the reporter it is genuine and thank them; no blocking", "Block the sender's whole email provider organisation-wide", "Delete it from the reporter's mailbox only and close"];

  S.labs.push({ id: "exam-c5", area: "phish", exam: true, examFor: "c5", title: "C5 assessment: three reported emails", mins: 45, noVerdict: true, noCrit: true,
    brief: `<p><b>Situation</b> · Three emails were reported through the “Report phishing” button on 4 Dec 2026. You have the original messages with full headers, the gateway's message trace and click log, and enrichment results already run for you.</p>
<p><b>Context</b> · Your domain is <code>cv-corp.example</code>. Executive: <b>Martin Hale</b>, CEO, <code>m.hale@cv-corp.example</code>. HR benefits vendor: <b>Harbor Benefits</b> (<code>harborbenefits.example</code>), contracted since 2019 — open enrolment runs until Friday 11 Dec and was announced on the intranet. Approved bulk senders: none for IT notices — IT never sends password emails from outside <code>cv-corp.example</code>.</p>
<p>For each email answer the four questions and pin the line that decided your verdict.</p>`,
    artifacts: [
      { n: "Email 1 (reported by k.osei)", lines: [
        "Received: from mx-in.cv-corp.example (10.20.0.25) by exch01.cv-corp.example; Fri, 4 Dec 2026 08:02:19 +0000",
        "Received: from mail.cv-corp-support.example ([203.0.113.48]) by mx-in.cv-corp.example with ESMTPS; Fri, 4 Dec 2026 08:02:17 +0000",
        "Authentication-Results: mx-in.cv-corp.example; spf=pass smtp.mailfrom=cv-corp-support.example; dkim=pass header.d=cv-corp-support.example; dmarc=pass header.from=cv-corp-support.example",
        "From: \"CV IT Service Desk\" <it-desk@cv-corp-support.example>",
        "Return-Path: <it-desk@cv-corp-support.example>",
        "To: k.osei@cv-corp.example",
        "Subject: [Action Required] Your password expires in 24 hours",
        "Message-ID: <20261204080215.7731@cv-corp-support.example>",
        "",
        "Hello k.osei, your Microsoft 365 password expires today. To keep your current password, verify your account within 24 hours:",
        "  [Keep my password]  -> https://cv-corp-support.example/m365/keep?u=k.osei@cv-corp.example",
        "Failure to verify will lock your mailbox. — CV IT Service Desk"] },
      { n: "Email 2 (reported by p.nair, Accounts Payable)", lines: [
        "Received: from mx-in.cv-corp.example (10.20.0.25) by exch01.cv-corp.example; Fri, 4 Dec 2026 10:41:55 +0000",
        "Received: from smtp.freemail.example ([198.51.100.212]) by mx-in.cv-corp.example with ESMTPS; Fri, 4 Dec 2026 10:41:53 +0000",
        "Authentication-Results: mx-in.cv-corp.example; spf=pass smtp.mailfrom=freemail.example; dkim=pass header.d=freemail.example; dmarc=pass header.from=freemail.example",
        "From: \"Martin Hale\" <martin.hale.office@freemail.example>",
        "Reply-To: <mhale.ceo.private@freemail.example>",
        "To: p.nair@cv-corp.example",
        "Subject: Confidential - vendor payment today",
        "Message-ID: <CAJ8x91kq@mail.freemail.example>",
        "",
        "Priya, I'm in back-to-back meetings with the auditors and can't take calls. Northline Logistics changed banks and the",
        "December invoice (GBP 48,600) must go to their new account today or we lose the contract. Details attached in the text below.",
        "Sort code 00-11-22, account 87654321. Keep this between us until the deal is announced. Reply only to this email. - Martin",
        "Sent from my iPhone"] },
      { n: "Email 3 (reported by d.chen)", lines: [
        "Received: from mx-in.cv-corp.example (10.20.0.25) by exch01.cv-corp.example; Fri, 4 Dec 2026 13:15:08 +0000",
        "Received: from mta-22.harborbenefits.example ([192.0.2.61]) by mx-in.cv-corp.example with ESMTPS; Fri, 4 Dec 2026 13:15:06 +0000",
        "Authentication-Results: mx-in.cv-corp.example; spf=pass smtp.mailfrom=bounce.harborbenefits.example; dkim=pass header.d=harborbenefits.example; dmarc=pass header.from=harborbenefits.example",
        "From: \"Harbor Benefits\" <enrolment@harborbenefits.example>",
        "To: d.chen@cv-corp.example",
        "Subject: Action required: confirm your 2027 benefit choices by Friday",
        "Message-ID: <enr2027.d41f7@harborbenefits.example>",
        "",
        "Hi Dana, open enrolment for CV Corp closes on Friday 11 December. If you do nothing, your 2026 choices roll over.",
        "  [Review my benefits] -> https://portal.harborbenefits.example/cvcorp/enrol",
        "Questions? Call the number on the back of your benefits card or visit the CV Corp intranet benefits page."] },
      { n: "Enrichment results", lines: [
        "whois cv-corp-support.example        created 2026-12-02 (2 days before delivery)  registrar: (privacy service)",
        "urlscan cv-corp-support.example/m365  final page: Microsoft-styled sign-in · form action → https://cv-corp-support.example/m365/p.php · certificate issued 2026-12-02",
        "whois freemail.example                 created 1998 · large public free-mail provider",
        "whois harborbenefits.example           created 2013-05-14 · registrant Harbor Benefits Ltd",
        "urlscan portal.harborbenefits.example  final page: Harbor Benefits member portal (SSO) · certificate issued 2026-09-30 · same IP range as previous scans",
        "gateway history harborbenefits.example  2,914 messages to cv-corp.example since 2019 · last enrolment campaign 5 Dec 2025, same template",
        "gateway history freemail.example → p.nair  first message ever from this sender",
        "HR directory  Martin Hale (CEO) mailbox m.hale@cv-corp.example · no personal free-mail address on record"] },
      { n: "Message trace and click log", lines: [
        "trace  Email 1  sender it-desk@cv-corp-support.example  delivered: 38 mailboxes (Finance, Sales)  08:02:17-08:02:41",
        "trace  Email 2  sender martin.hale.office@freemail.example  delivered: 1 mailbox (p.nair)",
        "trace  Email 3  sender enrolment@harborbenefits.example  delivered: 812 mailboxes (all staff)",
        "proxy  08:05:12  10.20.4.31 k.osei      GET  https://cv-corp-support.example/m365/keep?u=k.osei@…  200",
        "proxy  08:11:40  10.20.4.58 s.mendes    GET  https://cv-corp-support.example/m365/keep?u=s.mendes@…  200",
        "proxy  08:12:03  10.20.4.58 s.mendes    POST https://cv-corp-support.example/m365/p.php  302",
        "proxy  13:20:55  10.20.4.77 d.chen      GET  https://portal.harborbenefits.example/cvcorp/enrol  200",
        "signin 08:19:27  s.mendes  success  IP 203.0.113.90  country: unfamiliar  client: browser  MFA: satisfied by token"] }],
    qs: [
      { id: "v1", q: "Email 1 — verdict", type: "mcq", o: VER, a: 0, why: "Lookalike domain created two days earlier, IT never mails from outside the corporate domain, Microsoft-styled login clone." },
      { id: "s1", q: "Email 1 — severity", type: "mcq", o: SEV, a: 3, why: "High: s.mendes submitted (POST) and the account was then used from an unfamiliar IP with a replayed token." },
      { id: "a1", q: "Email 1 — recommended action", type: "mcq", o: ACT, a: 0, why: "Purge from 38 mailboxes, block the domain/URL, contain s.mendes (revoke sessions, reset, check rules/MFA), escalate." },
      { id: "e1", q: "Email 1 — the single decisive piece of evidence", type: "mcq", o: ["The subject says Action Required", "SPF/DKIM/DMARC pass", "The sender domain cv-corp-support.example was registered two days before delivery and hosts a Microsoft-styled login clone", "It was sent at 08:02"], a: 2, why: "Authentication passing is not evidence of legitimacy; the domain's age plus the cloned login page is." },
      { id: "v2", q: "Email 2 — verdict", type: "mcq", o: VER, a: 1, why: "CEO impersonation from free-mail with a diverting Reply-To, urgency and secrecy, bank-detail change — BEC." },
      { id: "s2", q: "Email 2 — severity", type: "mcq", o: SEV, a: 2, why: "Medium: a targeted fraud attempt with no evidence money has moved yet (it becomes high/critical if the payment was made)." },
      { id: "a2", q: "Email 2 — recommended action", type: "mcq", o: ACT, a: 1, why: "Block the exact address (never the whole provider), verify with finance by phone, escalate as attempted fraud." },
      { id: "e2", q: "Email 2 — the single decisive piece of evidence", type: "mcq", o: ["It was sent from an iPhone", "The CEO's name appears on an external free-mail address never seen before, with a Reply-To to a second free-mail address, asking for a bank-detail change", "DMARC passed", "The amount is large"], a: 1, why: "The CEO has no personal free-mail on record; first-ever sender; replies diverted." },
      { id: "v3", q: "Email 3 — verdict", type: "mcq", o: VER, a: 4, why: "Contracted vendor, aligned DKIM from a 13-year-old domain, same template as last year, link to its own portal, campaign announced internally." },
      { id: "s3", q: "Email 3 — severity", type: "mcq", o: SEV, a: 0, why: "None — legitimate." },
      { id: "a3", q: "Email 3 — recommended action", type: "mcq", o: ACT, a: 2, why: "Close, reassure and thank. Purging an enrolment email from 812 mailboxes two days before the deadline would cause real harm." },
      { id: "e3", q: "Email 3 — the single decisive piece of evidence", type: "mcq", o: ["It has a deadline", "DKIM aligned for harborbenefits.example, the contracted vendor's domain since 2013, with the same template as 2,914 earlier messages and a link to its own portal", "It was sent to all staff", "The user reported it"], a: 1, why: "Identity plus history plus destination." }],
    overcall: { v1: [3, 4], v2: [3, 4], v3: [0, 1, 2, 3], a3: [0, 1, 3, 4] },
    groups: [{ n: "Email 1 verdict", q: "v1", k: "m1" }, { n: "Email 1 severity, action, evidence", qs: ["s1", "a1", "e1"], min: 2 },
      { n: "Email 2 verdict", q: "v2", k: "m2" }, { n: "Email 2 severity, action, evidence", qs: ["s2", "a2", "e2"], min: 2 },
      { n: "Email 3 verdict", q: "v3", k: "m3" }, { n: "Email 3 severity, action, evidence", qs: ["s3", "a3", "e3"], min: 2 },
      { n: "No harmful call", nocrit: true }],
    key: [
      { a: "Enrichment results", m: "cv-corp-support\\.example\\s+created 2026-12-02|urlscan cv-corp-support", g: "m1", why: "Email 1: the lookalike domain's age or the login clone" },
      { a: "Message trace and click log", m: "POST .*p\\.php|signin .*s\\.mendes", g: "m1", why: "Email 1: the credential submission or the attacker sign-in (sets severity)" },
      { a: "Email 2 (reported by p.nair, Accounts Payable)", m: "^From:|^Reply-To:", g: "m2", why: "Email 2: the free-mail From or the diverting Reply-To" },
      { a: "Enrichment results", m: "first message ever|no personal free-mail", g: "m2", why: "Email 2: never-seen sender / CEO has no free-mail address" },
      { a: "Email 3 (reported by d.chen)", m: "dkim=pass header\\.d=harborbenefits", g: "m3", why: "Email 3: aligned DKIM for the vendor domain" },
      { a: "Enrichment results", m: "harborbenefits", g: "m3", why: "Email 3: vendor domain age, portal scan or sending history" }],
    ents: ["s.mendes", "p.nair", "cv-corp-support", "harborbenefits"],
    model: `<p><b>Email 1 — malicious, credential harvesting, high.</b> Decisive: <code>cv-corp-support[.]example</code> was registered on 2 Dec (two days before delivery) and hosts a Microsoft-styled sign-in clone posting to <code>/m365/p.php</code>; IT never sends from outside cv-corp.example. SPF/DKIM/DMARC pass only proves the attacker owns the lookalike. Impact: 38 delivered, 2 clicked (k.osei, s.mendes), <b>s.mendes submitted</b> (POST 08:12:03) and the account signed in from 203.0.113.90 at 08:19:27 with the MFA satisfied by a token (adversary-in-the-middle). Actions: escalate; revoke s.mendes's sessions, reset, review inbox rules/MFA methods/OAuth consents; purge from 38 mailboxes; block the domain and URL; confirm k.osei did not submit.</p>
<p><b>Email 2 — malicious, business email compromise, medium.</b> Decisive: the CEO's name on <code>martin.hale.office[@]freemail[.]example</code>, a first-time sender, with replies diverted to a second free-mail address, asking AP to pay GBP 48,600 to new bank details in secrecy. Actions: block the two exact addresses (not the provider), tell p.nair not to reply or pay, have finance verify Northline's details by phone using contact details on file, escalate as attempted fraud; check whether any payment was already made (that would raise it to high/critical).</p>
<p><b>Email 3 — legitimate, none.</b> Decisive: aligned DKIM for <code>harborbenefits.example</code> (the contracted vendor since 2019, domain registered 2013), identical to last year's campaign among 2,914 earlier messages, linking to the vendor's own portal, with the campaign announced on the intranet. Actions: close, tell d.chen it is genuine and thank them. Do not purge or block — 812 staff need it before Friday.</p>`,
    pitfalls: "Treating SPF/DKIM/DMARC pass on Email 1 as proof of legitimacy; blocking freemail.example for the whole company; calling Email 3 malicious because of “Action required” and a deadline; setting Email 1 to medium without noticing the POST and the attacker sign-in; calling Email 2 spam." });
})(window.SOC);
