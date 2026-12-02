# VeriSuri security and privacy verification baseline

This is a release-gate checklist for the PWA and FastAPI service. It maps the
controls implemented in this repository to the OWASP MASVS control groups and
the relevant OWASP ASVS backend topics. It is not an OWASP certification or an
independent security assessment.

## Automated repository evidence

Run before every release:

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s backend\tests
npm.cmd run build
```

The regression suite verifies request validation, rate limiting, bounded abuse
tracking, privacy-preserving client fingerprints, API security headers, model
release gates, URL input safety, and the no-unsafe-result policy. The frontend
build verifies TypeScript and the production PWA bundle.

## MASVS and backend verification mapping

| Baseline | Repository evidence | Verification owner |
| --- | --- | --- |
| MASVS-AUTH | Supabase Auth, authenticator-app MFA, AAL2 gates for staff moderation, session revocation, and device records. | Application owner + Supabase administrator |
| MASVS-STORAGE / PRIVACY | Row Level Security migrations, hashed report identifiers, redacted evidence workflow, opt-in training samples, no API caching, and ignored environment/model/data files. | Database administrator |
| MASVS-NETWORK | HTTPS-only production origins, API CORS allowlist, Vercel HSTS/CSP/referrer/permission headers, server-side threat checks. | Deployment owner |
| MASVS-PLATFORM | PWA service worker excludes `/api/` responses from cache; no browser-side threat-feed or server-secret access. | Application owner |
| MASVS-CODE / RESILIENCE | Input schemas, request-size bounds, rate limiting, safe URL inspection, request IDs, and structured privacy-safe security logs. | Application owner |
| OWASP ASVS automation and logging | Per-route abuse limits, `429` responses with retry information, hashed client fingerprints, audit-log migrations, and request/security event logs. | Deployment owner |
| Accessibility | Keyboard focus states, skip link, semantic labels, high contrast, text-size settings, forced-colors support, and reduced-motion support. | Accessibility tester |

## Required release evidence outside this repository

1. Apply every Supabase migration and verify RLS policies with separate member,
   moderator, and admin test accounts.
2. Set `ENVIRONMENT=production`, a unique 32+ character
   `SECURITY_MONITORING_SALT`, and exact HTTPS `ALLOWED_ORIGINS` with no path,
   query, fragment, or wildcard in Vercel.
3. Configure equivalent distributed rate limiting and alerting at the CDN/WAF;
   in-process rate limiting is intentionally only a first line of defence.
4. Retain audit and security logs according to the approved privacy policy;
   logs must never contain raw messages, URLs, OTPs, access tokens, or account
   identifiers.
5. Have an independent qualified tester perform authenticated and unauthenticated
   API, PWA, Supabase RLS, OAuth redirect, MFA, and accessibility testing.
   Record findings, remediation, and retest evidence before representing the
   application as independently assessed.

## Accessibility test script

For each supported browser (iOS Safari, Android Chrome, desktop Chrome/Edge):

1. Complete sign-in, tool checks, reporting, recovery, account security, and
   moderator journeys using keyboard only where applicable.
2. Test browser zoom and VeriSuri text-size settings at the largest option.
3. Test reduced-motion and high-contrast / forced-colors preferences.
4. Test with a screen reader and verify every icon-only control has a name,
   dialogs keep focus, and status/error messages are announced.
5. Record the browser/version, device, result, defect, owner, and retest date.
