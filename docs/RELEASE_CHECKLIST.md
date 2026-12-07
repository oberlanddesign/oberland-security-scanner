# Release checklist

See [local verification](VERIFICATION.md) for completed checks and their limits. Local preparation is not public publication. The intended repository is `oberlanddesign/oberland-security-scanner`; the maintainer must approve the public upload first.

- [ ] Maintainer reviews source, MIT attribution, documentation and intended public repository name.
- [ ] Confirm only this standalone project is included; no private application source, secrets, customer assets or exported scan reports.
- [ ] Validate `docker build`, Compose startup, non-root/read-only operation, missing-key refusal and an authorized scan of a domain controlled by the maintainer.
- [ ] Review dependency advisories immediately before publication and before hosting. The Next.js team has announced a security release for **15 December 2026**: https://nextjs.org/blog/upcoming-nextjs-security-release-december-2026 . Upgrade to the appropriate patched release when available, rerun checks and review applicability before an internet-facing deployment. A clean npm audit does not establish absence of announced but unpublished vulnerabilities.
- [ ] Approve the public upload. Create the public repository and push the reviewed local history without backdated activity or imported private history.
- [ ] Enable private vulnerability reporting; verify the Security page channel.
- [ ] Run GitHub Actions on the actual published commit, including the Docker build. Do not describe the workflow as passing before it runs.
- [ ] Confirm the public README, license, source tree and contribution guidance are accessible.
- [ ] Prepare an application with the real repository URL and current verified usage; no acceptance or impact claims.

GitHub CLI was authenticated as `oberlanddesign` during local preparation; the app connector authenticated as a different account. Use the intended owner explicitly and recheck authentication before any write.
