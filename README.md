# PhishGuard AI 2.0 — Intelligent Phishing Detection & Threat Intelligence Platform

PhishGuard AI 2.0 is a full-stack digital media and URL threat investigation platform built with a 5-layer independent phishing detection engine, server-side threat intelligence connectors, evidence-weighted risk scoring, an Investigator Insight & Hypothesis Reasoning system, an interactive cybersecurity command centre, and a multi-page forensic PDF report generator.

## Upgraded Architecture & Capabilities

- **5-Layer Detection Engine**:
  1. **URL Structural Analysis**: URL length, subdomain depth, `@` authority tricks, risky TLDs, query redirect cues, and canonical brand recognition.
  2. **Domain, DNS, TLS & IP Intelligence**: DNS (`A`, `AAAA`, `NS`, `MX`, `TXT`/SPF), RDAP domain registration age separated from TLS issuance dates, and AbuseIPDB public IP reputation (strictly excluding private/loopback/reserved IPs).
  3. **SSRF-Safe Website Behaviour Inspection**: Manual redirect following (max 5 hops), pre-connection DNS-to-IP SSRF validation on every hop, 256 KB read-only body scan for password inputs, external `<form action>` targets, and brand-impersonation HTML cues.
  4. **Threat Intelligence Correlation**: VirusTotal API v3 (URL, domain, and IP reports + gated opt-in submission), Google Safe Browsing v4 / Google Web Risk, URLhaus (malware-distribution only), PhishTank (verified vs unverified distinction), and AbuseIPDB API v2—with PostgreSQL caching and provider health telemetry.
  5. **Independent Local Heuristics**: Typosquatting edit distance + leet normalization, Punycode/IDN homographs, nested percent-encoding, and raw IP literal detection—operating even when external API keys are not yet configured.
- **Evidence-Weighted Risk Scoring (`0–100`) & 6 Verdicts**:
  - Risk Categories: `Very Low Observed Risk` (`0–19`), `Low Risk` (`20–39`), `Moderate Risk` (`40–59`), `High Risk` (`60–79`), `Critical Risk` (`80–100`).
  - Separate **Coverage Confidence** breakdown (`Evidence Strength`, `Source Coverage`, `Corroboration Level`, `Limitations`).
  - Verdicts: `CONFIRMED PHISHING MATCH`, `KNOWN MALWARE URL`, `HIGH-RISK / STRONGLY SUSPICIOUS`, `SUSPICIOUS`, `LOW OBSERVED RISK`, `INCONCLUSIVE`.
- **Investigator Insight & Forensic Guidance**:
  - Multi-hypothesis submission and evaluation (`Supported`, `Partially Supported`, `Not Supported`, `Contradicted`, `Requires Further Verification`).
  - Contextual next-step Investigation Hints and an evidence-cited Investigator Reasoning Assistant (`gemini-4-hydrogen` + deterministic fallback).
- **Multi-Page Forensic PDF Generator**: Cover page, technical layers, evidence analysis, hypotheses/remarks, visual risk bars, final verdict, limitations, and page numbers.

## Server-Side Environment Variables

Never expose API keys in browser code or client config files. Configure them in AI Studio Secrets, local `.env`, or Netlify Environment Variables:

| Variable | Provider | Purpose |
| --- | --- | --- |
| `GEMINI_API_KEY` | Google Gemini API | AI telemetry synthesis & Investigator Reasoning Assistant |
| `DATABASE_URL` | Cloud SQL / Supabase PostgreSQL | Persistent cases, scans, caches, hypotheses & audit logs |
| `VIRUSTOTAL_API_KEY` | VirusTotal API v3 | URL, domain & IP reports |
| `GOOGLE_SAFE_BROWSING_API_KEY` | Google Safe Browsing v4 | `SOCIAL_ENGINEERING`, `MALWARE`, `UNWANTED_SOFTWARE` |
| `GOOGLE_WEB_RISK_API_KEY` *(optional)* | Google Cloud Web Risk v1 | Commercial Web Risk SLA option |
| `URLHAUS_AUTH_KEY` | abuse.ch URLhaus | Malware-distribution URL intelligence |
| `PHISHTANK_APP_KEY` | PhishTank | Verified & unverified community phishing lookup |
| `ABUSEIPDB_API_KEY` | AbuseIPDB API v2 | Public host IP abuse reputation |

## Local Development & Verification

```bash
npm install
npm run dev
```

Run the 10-scenario PhishGuard 2.0 validation suite & precision/recall tests:

```bash
npx tsx --test tests/phishguard.test.ts
```

## Netlify Deployment Instructions

1. Push the repository to GitHub (excluding `.env` and secrets).
2. Connect the repository in Netlify (`build command: npm run build`, `publish: dist`, `functions: netlify/functions`).
3. Configure your server-side API keys (`GEMINI_API_KEY`, `DATABASE_URL`, `VIRUSTOTAL_API_KEY`, `GOOGLE_SAFE_BROWSING_API_KEY`, `URLHAUS_AUTH_KEY`, `PHISHTANK_APP_KEY`, `ABUSEIPDB_API_KEY`) under **Site Configuration -> Environment Variables**.
4. Apply `/supabase/schema.sql` in your Supabase SQL Editor to provision all 12 relational tables with Row Level Security enabled.
