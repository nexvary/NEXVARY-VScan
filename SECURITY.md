# Security policy and Stage 2000 review

Only assess targets explicitly authorized for the deployment. Report a suspected VScan security issue privately through the repository's security advisory interface or to info@nexvary.com. Include the affected revision, feature and impact. Redact credentials and client evidence.

## Reviewed controls

- Ownership verification and the built-in passive engine use the same outbound policy. Each HTTP read checks scheme, host, port and allowed path. The TCP connection uses a validated numeric address, while the original hostname is used for the HTTP authority and certificate verification. Automatic redirects and ambient HTTP proxies are disabled for assessment traffic.
- Private, reserved, multicast, link-local, metadata and selected IPv6 transition destinations are denied. Explicit development test mode permits loopback and production rejects that mode. Deployment network filtering should enforce the same boundary independently.
- The assessment engine claims an approved, verified scan atomically. Administrator routes require the admin role. Form writes require a session-bound CSRF token.
- Browser authentication uses a signed cookie with an opaque token and a server-side expiry. Logout and offline restore invalidate stored sessions. Production sets Secure, HttpOnly and SameSite attributes and uses a host-only cookie name. The proxy terminates HTTPS.
- SQLAlchemy parameterizes assessment and authentication queries. Jinja escapes user-supplied evidence in HTML. The container app runs without added capabilities or a published backend port.
- The final Python dependency set passed a known-advisory check. The Caddy image pin was updated to an upstream release beyond the reviewed advisory ranges. See the test report for audit scope.

## Open release checks

User roles currently share one database and authorized asset space. Qualify this operating model before allowing users with distinct client access requirements. A production review must exercise request throttling, public HTTPS deployment, triage of OS advisories without an assigned urgency, and the target environment’s DNS, routing and egress enforcement. Conduct a separate tenant-isolation review before enabling multiple organizations.

Cookie findings now record only known attribute names. Browser reports and JSON also redact historical cookie evidence on read. Existing database rows and previously generated backups or exports may still hold historical values and require restricted access.

To prepare a sanitized staging copy, run `python -m app.backup --sanitize-history source.sqlite new-sanitized.sqlite`. The exclusive output preserves the source backup, removes known historical cookie values and client-side secret finding evidence, and drops login sessions. The operation rebuilds and validates the SQLite file. Treat all backup copies as sensitive. Its scope is the known finding formats, not generic secret discovery or filesystem erasure.
