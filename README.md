# PXLSec threat intelligence

Indicators of compromise and detection rules from threat research published by [PXLSec](https://pxlsec.com/), an independent
penetration testing and offensive-security company.

Every folder here accompanies a public write-up that explains how the data was collected, what it shows and what it
does not. Everything is **TLP:CLEAR**: share it freely.

## Research

| Research | Published | What you get |
| --- | --- | --- |
| [**Kylin phishing kit**](kylin-phishing-kit/): a new phishing-as-a-service kit behind a fake DHL message in Bulgaria | 28 Nov 2026 | 52 server addresses, 236 + 285 + 61 domains, file hashes, 5 YARA rules, 5 Suricata signatures, fingerprints, hunting queries, ATT&CK mapping |

## How to use this repository

```sh
git clone https://github.com/pxlsecurity/threat-intelligence.git
cd threat-intelligence/kylin-phishing-kit
yara -r rules/kylin_phishing_kit.yar /path/to/saved/pages
```

Or take a single file: every list is plain text, one value per line or tab-separated, ready for a SIEM, a blocklist
or `grep`.

## Conventions

- **One folder per piece of research**, with `indicators/`, `rules/` and a README that says how to use them.
- **Snapshots, with dates.** Infrastructure moves; each README says when the data was collected.
- **Values are not defanged** in the files, so tools can read them. They are defanged in the write-ups.
- **Observation only.** We look at what a server returns to an ordinary visitor. We do not enter data into phishing
  forms, and we do not publish victim data.
- **Rules are tested against our own captures** and say so; test them in your environment before alerting.

## Feedback

Seen the same infrastructure elsewhere, found a false positive or an error? Write to hello@pxlsec.com.

Related: [threat intelligence service](https://pxlsec.com/services/threat-intelligence) · [all research and advisories](https://pxlsec.com/research) · [blog](https://pxlsec.com/blog/)

---

Published by [PXLSec](https://pxlsec.com/) (PXLSecurity LTD., Sofia, Bulgaria): independent penetration testing and offensive security since 2014.
Text and data are licensed under [CC BY 4.0](LICENSE): reuse them with attribution.
