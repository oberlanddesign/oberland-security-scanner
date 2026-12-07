# Oberland Security Scanner

A small, self-hosted tool for inspecting the public configuration of a website. Built with Next.js, TypeScript and Node.js. MIT licensed.

Enter a domain, inspect the evidence, and export a JSON report. Results are observations and heuristics, not a security score, penetration test or certification.

## Checks

- **Website:** final HTTP status and redirect count.
- **TLS:** normal certificate-chain and hostname validation, certificate expiry, negotiated TLS version.
- **Headers:** HSTS, enforced CSP, framing restrictions, content-type protection, referrer and permissions policies.
- **DNS:** SPF, DMARC, optional DKIM selector, MX, NS and CAA records at the input hostname.
- **SEO:** title, meta description, canonical URL, H1, generic indexing directives and document language in server-delivered HTML.

No crawling, JavaScript execution, port scans, exploit requests, password attempts or selector guessing. Only inspect websites you own or have permission to check.

## Run locally

Requires Node.js 24 and npm. From this directory:

```sh
git clone https://github.com/oberlanddesign/oberland-security-scanner.git
cd oberland-security-scanner
npm ci --ignore-scripts
cp .env.example .env.local
openssl rand -hex 32
```

Put the generated value in `SCANNER_API_KEY` in `.env.local`, then run:

```sh
npm run dev
```

Open <http://127.0.0.1:3000>. Enter the same key in the access-key field. Without a server-side key of at least 32 characters, scans return HTTP 503. The key is never bundled into browser code or persisted by the application; the browser keeps the entered value in page memory. Do not prefix it with `NEXT_PUBLIC_`.

For a production build on loopback:

```sh
npm run build
npm start
```

## Docker

Requires Docker Engine/Desktop with Compose. Create a `.env` file containing a generated `SCANNER_API_KEY` of at least 32 characters, then:

```sh
docker compose up --build -d
```

The supplied configuration binds port 3000 to **127.0.0.1 only**, runs as a non-root user, uses a read-only filesystem, drops Linux capabilities and bounds memory, CPU and processes. Do not commit `.env` files. The image build passed in GitHub Actions. Compose runtime and resource restrictions still require validation on a Docker-enabled machine before a production release; see [release checklist](docs/RELEASE_CHECKLIST.md).

## API

`POST /api/scan` requires `Authorization: Bearer <operator-key>` and `Content-Type: application/json`.

Request body:

```json
{ "target": "example.com", "authorized": true, "selector": "selector1" }
```

`selector` is optional and must be one DNS label. The target must be a public DNS name or root HTTP(S) URL. Input paths, query strings, fragments, credentials, IP literals and nonstandard ports are rejected. The `authorized` field is an acknowledgement, not proof of domain ownership.

Successful responses contain `version`, `target`, `finalUrl`, `checkedAt`, `durationMs`, `findings` and `limitations`. Each finding includes a category, status, title, observed detail and optional review guidance. `pass` means a basic heuristic was met; `warn` suggests review; `info` requires context; `unknown` means insufficient evidence. No status proves security. API responses use `Cache-Control: no-store`.

## Network and abuse boundaries

- Resolve both A and AAAA. Reject targets when any answer is private, loopback, link-local, reserved, mapped or otherwise non-public. Incomplete DNS resolution fails closed.
- Pin each outbound socket to a validated IP while retaining the original hostname for HTTP Host and TLS SNI. Revalidate each redirect. Never disable certificate validation.
- Standard HTTP(S) ports only. At most three redirects / four HTTP requests. Block HTTPS downgrades. Never forward cookies, authorization headers or the operator key to targets.
- One final response body, at most 512 KiB; 16 KiB HTTP-header limit. Identity encoding only; unexpected compression is rejected. Eight-second HTTP deadlines and a 25-second overall scan budget; DNS resolution uses bounded resolver retries.
- API JSON bodies are limited to 2 KiB and five seconds. At most two active scans and six scan starts per rolling minute **per process**, shared by all authenticated callers. Client forwarding headers do not control the limiter.
- Foreign browser Origins are rejected. Behind an HTTPS reverse proxy, set `SCANNER_ORIGIN` to the exact public origin (for example `https://scanner.example.com`, without a trailing slash). Without that setting, the server compares the browser origin with the request Host and internal protocol; it never trusts forwarding headers for this check. Non-browser API clients can omit Origin but still require the key. Access keys and inspected HTML are not deliberately logged or stored by the application. Hosting, DNS and target operators may log network activity.

Run this as an operator tool behind a firewall or VPN. A shared key is **not multi-user authentication**. Internet-facing or multi-instance operation requires a gateway with individual authentication, shared rate limits, trusted proxy configuration, HTTPS, request limits and outbound firewall rules. Application-level address checks do not replace network isolation. Keep this container away from private workloads and metadata services.

## Interpretation limits

DNS findings describe the **input hostname**; website findings describe the **final redirect destination**. SPF dependencies and syntax, DMARC organizational-domain fallback, DKIM signatures, DNSSEC, CAA inheritance, complete CSP semantics, TLS cipher suites, robots.txt, bot-specific directives, rendered HTML and actual search indexing are not verified. DNS timeouts are reported as unknown, not as missing records. DKIM is unknown until a selector is provided. A failed TLS handshake stops the scan with an error; it never becomes a passing TLS result.

Only one resolved public address is connected to. Responses vary by geography, load balancer, time and user agent. Findings are a point-in-time starting point for manual review.

## Development

```sh
npm test
npm run build
npm run typecheck
npm audit --omit=dev
```

Tests cover unsafe targets and address families, mixed/failed DNS resolution, socket pinning, redirect validation and limits, payload limits, API access controls, rate limits and conservative interpretation. Deterministic tests use mocks and do not scan third-party websites. The [initial published commit passed GitHub Actions](https://github.com/oberlanddesign/oberland-security-scanner/actions/runs/47940155033), including the tests, build, type check, dependency audit and Docker image build. See [local verification](docs/VERIFICATION.md) for scope and remaining limits.

See [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md) and [the roadmap](docs/ROADMAP.md).

## Project status

Early public source version. No tagged release or hosted service is provided. No public usage, adoption, contributor counts or community impact are claimed. This project was created independently without importing private OberlandOS application code. AI assistance was used for initial implementation and documentation. Maintainers remain responsible for review and releases.

The `package.json` flag `private: true` prevents accidental npm publication; it does not restrict the MIT license or public GitHub source distribution.

## License

[MIT](LICENSE).
