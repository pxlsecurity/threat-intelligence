# Kylin phishing kit

Indicators of compromise and detection rules for **Kylin**, a phishing-as-a-service kit that had no public reporting
when PXLSec documented it. Collected on 27 November 2026 from a fake DHL delivery message sent to a phone in
Bulgaria. **TLP:CLEAR.**

| | |
| --- | --- |
| Kit | Kylin (names itself in its own code: `__KYLIN_ANTI_RED_GUARD__`, `kylin-client.js`) |
| Lure | Fake DHL "incomplete address" message over iMessage, Bulgaria |
| Collected | 27 November 2026 (observation only; nothing was entered into any form) |
| Infrastructure seen | 52 servers, 236 sibling domains, 285 Kylin host names recorded by FOFA |
| In this folder | 7 indicator files, 5 YARA rules, 5 Suricata signatures |
| Full write-up | [Kylin: a new phishing kit behind a DHL text in Bulgaria](https://pxlsec.com/blog/kylin-phishing-kit-dhl-bulgaria) · [на български](https://pxlsec.com/bg/blog/kylin-phishing-kit-dhl-bulgaria) · [technical appendix](https://pxlsec.com/blog/kylin-phishing-kit-technical-appendix) |

## What happened

At 13:16 on 27 November 2026 an iPhone in Sofia received a message claiming that a DHL parcel could not be delivered because of an incomplete address. It came over iMessage, from an iCloud address, not as an SMS. The link pointed to `dhlbges[.]pro`. The domain had been registered that same morning.

## Key findings

- **Kylin is new to public reporting.** The kit identifies itself in its own code (`__KYLIN_ANTI_RED_GUARD__`, `kylin-client.js`, `kylin.realtime.contract.v1`). Searches of the open web and public code for those identifiers returned nothing on 27 November 2026.
- **It is about ten weeks old and replaced a much larger predecessor.** The first server with the Kylin backend appears on 15 September 2026, and 21 more in the last two weeks of October. Its version string is `goframe-refactor`. FOFA records about 17,900 host names for an older build of the same backend, in use since at least November 2025, against about 350 for Kylin.
- **Two gates stand in front of every lure.** The first is a blank 13 KB "admission" page that fingerprints the browser for automation, virtual machines and software rendering, and shows a fabricated 404 or 503 to visitors it rejects. The second is a counterfeit Cloudflare "Verifying you are human" page drawn by the kit itself.
- **The funnel ends in real-time verification.** The steps are `home → details → payment → pending → otpValid → appValid → customOtpValid → finish`, over a live Socket.IO channel. The operator answers each submission with a result type, and the page obeys.
- **The lure came over iMessage from an iCloud address**, not as an SMS, so it never passed a mobile operator's filters. The domain was two and a half hours old when the message arrived.
- **Cloudflare hides a Tencent Cloud origin, one of at least 52.** The backend adds response headers that Cloudflare does not strip. That fingerprint matched 52 servers on Shodan, 47 of them on Tencent Cloud and Alibaba Cloud, which carried at least 236 phishing domains in the previous 30 days.
- **The domain lived for under ten hours; the campaign survived it.** Cloudflare was blocking the message domain by 14:47 UTC and the registrar suspended it at 18:03. The next morning both servers still served the Bulgarian theme and three other Bulgarian domains were still live.

The write-up has the evidence for each point, the attack chain, the timeline and what we could not determine.

## Files

| File | What it is | Size | Format |
| --- | --- | --- | --- |
| [`indicators/fleet_ips.txt`](indicators/fleet_ips.txt) | 52 server addresses of the fleet | 52 entries | one IPv4 address per line |
| [`indicators/fleet_domains.txt`](indicators/fleet_domains.txt) | 236 sibling domains seen on the fleet | 236 entries | one host name per line |
| [`indicators/operator_console_domains.txt`](indicators/operator_console_domains.txt) | 61 domains listed by the operator console | 61 entries | one host name per line |
| [`indicators/fofa_kylin_domains.tsv`](indicators/fofa_kylin_domains.tsv) | Kylin domain names and servers recorded by FOFA | 285 entries | host name, tab, server address |
| [`indicators/fofa_predecessor_domains_partial.tsv`](indicators/fofa_predecessor_domains_partial.tsv) | Domains of the predecessor build (partial) | 2,939 entries | host name, tab, server address |
| [`indicators/operator_uploaded_images.tsv`](indicators/operator_uploaded_images.tsv) | Hashes of the images the operator uploaded | 7 entries | SHA-256, tab, file name as served |
| [`indicators/theme-dhl-bg_1.0.1_files.tsv`](indicators/theme-dhl-bg_1.0.1_files.tsv) | SHA-256 hashes of the 45 files of the Bulgarian theme | 45 entries | SHA-256, tab, size in bytes, tab, path inside the theme |
| [`rules/kylin_phishing_kit.yar`](rules/kylin_phishing_kit.yar) | Five YARA rules for saved web content (proxy captures, crawler output, DOM dumps) | 5 rules | YARA |
| [`rules/kylin_phishing_kit.suricata.rules`](rules/kylin_phishing_kit.suricata.rules) | Five Suricata signatures for decrypted HTTP; they load cleanly in Suricata 8.0.8 and have not been run against live traffic | 5 rules | Suricata |

The lists are plain text for tooling: values are **not** defanged. They are a snapshot of 27 November 2026.
Infrastructure of this kind moves within hours (the lure domain lived for under ten hours), so use the lists for
hunting and retrospective search, and check dates before blocking on them. The fingerprints below last longer.

## Using the rules

**YARA** is for saved web content (proxy captures, crawler output, DOM dumps, browser cache), not for executables:

```sh
yara -r rules/kylin_phishing_kit.yar /path/to/saved/pages
```

| Rule | Matches |
| --- | --- |
| `Kylin_Admission_Gate_Page` | the blank "admission" page that fingerprints the browser |
| `Kylin_AntiRed_Guard_Page` | the counterfeit "Verifying you are human" page |
| `Kylin_Theme_Page` | a lure page built from a Kylin theme |
| `Kylin_Client_Runtime` | the `kylin-client.js` runtime |
| `Kylin_Operator_Verification_Page` | a verification fragment built by the operator |

**Suricata** signatures match decrypted HTTP (a TLS-inspecting proxy or a sandbox). Lure traffic is HTTPS, so on a
plain network tap only the DNS and SNI indicators in the lists apply. They load cleanly in Suricata 8.0.8 and have
not been run against live traffic: test before alerting on them.

```sh
suricata -T -S rules/kylin_phishing_kit.suricata.rules      # check that they load
```

| SID | Signature |
| --- | --- |
| 9920001 | Visitor bootstrap request |
| 9920002 | Anti-red guard challenge |
| 9920003 | Runtime script request |
| 9920004 | Backend response headers (GoFrame behind Caddy with request id) |
| 9920005 | Admission gate page body |

## Fingerprints

These identify the platform without ever seeing a brand, and held on every deployment we touched.

| Type | Value |
| --- | --- |
| Gate-one page SHA-256 (token removed) | `031fe4541a7058081e369129146d5dc65c995b5def21a5b1e08c26dcb861c362` |
| Probe script SHA-256 | `64c9b24f7fc1ff0308b0e215082b1d34a06416ee6ff282a2c4eab47ce9780611` |
| HTML | `<script id="browser-integrity-probe">`, `data-kylin-antired-guard`, `<!-- kylin-antired-guard:start -->` |
| JavaScript globals | `__BROWSER_INTEGRITY_STATE__`, `__KYLIN_ANTI_RED_GUARD__`, `__KYLIN_POLICY__`, `__KYLIN_THEME__`, `__KYLIN_CLIENT__`, `__KYLIN_DEPLOY_RUNTIME__` |
| DOM events | `kylin:antired-guard-pass`, `kylin:runtime-ready`, `kylin:runtime-error` |
| Endpoints | `POST /api/visitor/bootstrap`, `/api/visitor/init`, `/api/visitor/contents`, `/api/visitor/event`, `/api/visitor/access/challenge`, `/api/visitor/access/verify`, WebSocket `/ws?token=` |
| Runtime SHA-256 | `049bfab200920306b3eca571e21b017c0caba4a48b084e93b2b183addcc8da12` (`kylin-client.js`, version `goframe-refactor`, schema `kylin.realtime.contract.v1`) |
| Paths | `/runtime/kylin-client.js`, `/themes/theme-<brand>-<cc>/<version>/`, `/socket.io/socket.io.js` |
| Runtime build | `kylin-client.js?v=<n>:f3a7705e6270-c41e3900e1a4` |
| Socket.IO client SHA-256 | `06bcd336ae9b4be2d4534ca27848f33a12be9a511e19da6ec6e88d7adbf2d129` (socket.io-client 4.8.3; a stock library, significant only with the other markers) |
| Tokens | `ba2.dmlzaXRvci1jYXAtdjE.<blob>`; cookie `_automation_access_token=kva1.visitor-cap-v1.…` |
| Response headers | `Via: 1.1 Caddy` with `Trace-Id`, `Traceparent`, `X-Trace-Id` and `X-Request-Id: req_<32 hex>` |
| Origin banner | `Server: GoFrame HTTP Server`; root path returns `404` and `{"error":"not found"}` |

## Hunting

```
urlscan: filename:"kylin-client.js"                          (finds Kylin sites behind Cloudflare too)
Shodan:  "Server: GoFrame HTTP Server" "Via: 1.1 Caddy"      (then filter on X-Request-Id: req_)
urlscan: page.ip:("43.160.207.169" OR "8.220.137.160" OR …)  (fleet list published with this post)
```

## MITRE ATT&CK

| ID | Technique | Evidence |
| --- | --- | --- |
| T1583.001 | Acquire Infrastructure: Domains | Same-day registration at NameSilo |
| T1583.003 | Acquire Infrastructure: Virtual Private Server | Tencent Cloud and Alibaba Cloud hosts |
| T1608.005 | Stage Capabilities: Link Target | Origin staged two days before the send |
| T1660 | Phishing (Mobile) | iMessage delivery with a link |
| T1585 | Establish Accounts | Apple Account used as the sending identity (or T1586, Compromise Accounts; not determined) |
| T1566.002 | Phishing: Spearphishing Link | Lure URL |
| T1204.001 | User Execution: Malicious Link | "Reply D" to enable the link |
| T1036 | Masquerading | DHL pretext, `/bg-en` path, counterfeit Cloudflare check, fabricated 404/503 |
| T1090.002 | Proxy: External Proxy | Cloudflare in front of the origin |
| T1497.001 | Virtualization/Sandbox Evasion: System Checks | VM, headless and automation checks |
| T1217 | Browser Information Discovery | User agent, client hints, WebGL renderer |
| T1056.003 | Input Capture: Web Portal Capture | Card and verification steps in sibling policy; not observed on this domain |
| T1111 | Multi-Factor Authentication Interception | `otpValid`, `appValid`, `customOtpValid` steps in sibling policy; not observed in progress |
| T1071.001 | Application Layer Protocol: Web Protocols | Socket.IO over HTTPS |

## Limits

- Observation only. We requested pages the way a visitor's browser would and typed nothing into any form.
- We did not pass the second gate on the domain from the message; the Bulgarian pages were observed on a second
  domain of the same fleet that serves the same theme.
- Attribution in the write-up is an assessment with stated confidence, not a certainty.

## Feedback

Seen the same kit elsewhere, or found an error? Write to hello@pxlsec.com.

---

Published by [PXLSec](https://pxlsec.com/) (PXLSecurity LTD., Sofia, Bulgaria): independent penetration testing and offensive security since 2014.
Text and data are licensed under [CC BY 4.0](../LICENSE): reuse them with attribution.
