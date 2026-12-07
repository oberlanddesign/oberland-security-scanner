# Local verification

Preparation date: 7 December 2026. These results describe local checks, not a public release or production certification.

- **Automated tests:** 71 passing tests across five files. Coverage includes input and IP boundaries, partial DNS failure, socket pinning, redirect revalidation and caps, response limits, authentication, browser Origin checks, body size, process-wide limits and conservative interpretation.
- **Builds:** Next.js production build and standalone build completed. TypeScript check completed. The standalone Node server started locally with its static assets. This does not establish that the Docker image builds or runs.
- **Dependency audit:** `npm audit --omit=dev` reported zero known advisories at preparation time. The announced 15 December 2026 Next.js security release remains a release/deployment consideration; see the checklist.
- **Production HTTP smoke:** page returned 200 with nosniff; unauthenticated scan returned 401; foreign Origin returned 403; local browser Origin was accepted and an IP-literal target rejected with 422; missing server key returned 503.
- **Browser:** actual authorized request against the maintainer's own domain, oberlanddesign.de, returned 22 findings spanning Website, TLS, Headers, DNS and SEO. JSON export was parsed successfully. TLS/DNS filtering, DKIM disclosure and selector entry, keyboard focus movement and private-IP rejection were exercised. No console errors were observed in that session.
- **Responsive:** rendered at 390, 768 and 1440 CSS pixels; document width matched viewport width. Full-page screenshots were inspected. A separate read-only UI review reported no material usability findings at that scope.
- **Source boundary:** created as a new standalone directory. No private OberlandOS source was opened or imported. A targeted scan of candidate project text found no credential/private-key patterns, local user paths or temporary preview key. This is not a comprehensive secret-scanner certification.

## Not verified

At local preparation time: Docker image build, Compose runtime and resource restrictions (Docker is absent on the preparation machine); GitHub Actions (repository not yet uploaded). The public source verification below supersedes the image-build and Actions limits; remaining limits include public deployment; physical mobile devices; long-term operation; external adoption; complete DNS/CSP/SEO validity; penetration-test coverage.

The preview used a disposable local-only access key, and its server was stopped after verification. Real scan reports and screenshots with domain-specific findings are outside the source repository and are not part of publication.

## Public source verification — 8 December 2026

- Published with explicit maintainer approval at https://github.com/oberlanddesign/oberland-security-scanner.
- Initial source commit `765344760cacb73194c225f9b9307f3e9592e228` passed [GitHub Actions](https://github.com/oberlanddesign/oberland-security-scanner/actions/runs/47940155033), including the Docker image build. Container runtime and Compose restrictions remain unverified.
- Public visibility and anonymous access to README, MIT license, contribution and security guidance verified. Private vulnerability reporting enabled and confirmed through GitHub.
- Dependency audit repeated immediately before publication: zero known production advisories. The previously announced Next.js update still requires follow-up.
- No hosted scanner deployment, tagged release or application submission occurred. No adoption metrics are asserted.
