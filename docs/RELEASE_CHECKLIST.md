# Release checklist

See [local verification](VERIFICATION.md) for completed checks and their limits. Local preparation is not public publication. The maintainer approved public source publication on 8 December 2026. Repository: https://github.com/oberlanddesign/oberland-security-scanner. No application was submitted and no hosted service was deployed.

- [x] Maintainer approves the prepared source, MIT license and public repository name (8 December 2026).
- [x] Confirm only this standalone project is included; no private application source, secrets, customer assets or exported scan reports.
- [x] Validate `docker build` in GitHub Actions on the initial published commit.
- [ ] Validate Compose startup and container non-root/read-only operation and resource restrictions. Local Node checks do not prove container runtime behavior.
- [ ] Review dependency advisories immediately before publication and before hosting. The Next.js team has announced a security release for **15 December 2026**: https://nextjs.org/blog/upcoming-nextjs-security-release-december-2026 . Upgrade to the appropriate patched release when available, rerun checks and review applicability before an internet-facing deployment. A clean npm audit does not establish absence of announced but unpublished vulnerabilities.
- [x] Approve the public upload. Create the public repository and push the reviewed local history without backdated activity or imported private history.
- [x] Enable private vulnerability reporting; verify the Security page channel.
- [x] Run GitHub Actions on the initial published commit, including the Docker build: [successful run](https://github.com/oberlanddesign/oberland-security-scanner/actions/runs/47940155033).
- [x] Confirm the public README, license, source tree and contribution guidance are accessible anonymously.
- [x] Prepare a separate local application draft with the real repository URL and no unverified impact claims. Submission remains explicitly excluded.

GitHub CLI was authenticated as `oberlanddesign` during local preparation; the app connector authenticated as a different account. Use the intended owner explicitly and recheck authentication before any write.
