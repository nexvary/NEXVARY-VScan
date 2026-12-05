# Stage 2000 release candidate gate

| Check | Evidence or acceptance requirement |
| --- | --- |
| Authorization and outbound scope | Regression tests plus Compose fixture. Deployment operators must verify network-level private, link-local and metadata egress controls on the actual host. |
| Local reverse proxy | Verify HTTPS, a trusted local fixture CA, HSTS and secure session cookies through Compose QA. |
| Public TLS | Pending a dedicated, operator-authorized staging hostname. Configure public DNS for the proxy, open TCP 443 and use a publicly trusted certificate. From an independent client run `sh qa/public_https_check.sh https://STAGING_HOST` and record the observed DNS answers and certificate validity window. Verify network enforcement from the same deployment. |
| Dependencies and image risk | Prior audit found zero known Python advisories and zero Alpine published fixes above installed versions after upgrading the proxy image. Debian had no rated High/Critical entries in that snapshot, and five available fixes have since been applied. The remaining 111 open unassigned entries require impact triage. |
| Database migration | Produce a separate historical-evidence copy, verify SQLite integrity, confirm output exclusions and original backup preservation, then validate restore in staging. |
| Presentation | Repeat the populated bilingual/theme matrix. Check visible focus, keyboard traversal, meaningful labels and contrast. Full WCAG 2.2 AA verification requires broader coverage. |
| Lifecycle and CI | Run installer, restart, backup, restore, regression and live smoke checks. Verify both branch and PR workflows on the intended commit. |
| Release | Keep version 1.7.5 until remaining gates are closed. Prepare the candidate for owner review before approval to merge or publish. |
| Stage 2500 | Begin adapter work after Stage 2000 acceptance. |
