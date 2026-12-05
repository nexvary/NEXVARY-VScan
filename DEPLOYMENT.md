# Deployment

This deployment targets a single VScan instance with SQLite on a local Docker volume. Use Docker Engine with the Compose plugin, Python 3 and a standard POSIX shell on Debian or Ubuntu.

## Install

From the repository root on a clean checkout:

```sh
./deploy/install.sh
```

The installer creates a mode-0600 `.env` with generated credentials on first run and starts both services. The default bind address is loopback. Visit `https://localhost` and sign in as `admin` using the initial password in `.env`. Local HTTPS uses Caddy’s local certificate authority. Export its certificate for local trust using `docker compose exec -T https cat /data/caddy/pki/authorities/local/root.crt`. Verify the CA fingerprint before adding it to a client trust store.

For an operator-managed public HTTPS endpoint, configure the DNS name as `VSCAN_HOSTNAME`, publish the intended interface with `VSCAN_BIND_ADDRESS` and keep TCP 443 reachable for the TLS challenge. The VScan service itself has no published port. Use a firewall or network policy to deny private, metadata and infrastructure destinations independently of the application’s egress policy.

The image runs with a non-root account and the Compose application service has a read-only root filesystem. The dedicated SQLite volume retains state through process and container restarts. `GET /health` provides the local application check. The administrator environment variable initializes a new database and also replaces the known legacy development password on production startup. For databases with a custom administrator password, changing that variable alone does not rotate the existing password. Retain distinct production secrets and copy them only through protected deployment channels.

## Backup and restore

Operate from the repository root. Store backups on protected storage with the same access restrictions as the live database.

```sh
./deploy/db.sh backup /secure/backups/vscan-before-upgrade.sqlite
./deploy/db.sh restore /secure/backups/vscan-before-upgrade.sqlite
```

Backup uses the SQLite online backup API and refuses to overwrite an existing backup path. Restore stops both services, validates the supplied database, replaces it atomically and starts the stack. Take an independent backup of the current database before restoration. If restore fails, correct the error and restart the stack after confirming the existing data is intact. Restore invalidates all stored browser sessions. Rotate the session secret independently when you suspect it was exposed.

## Upgrade and rollback

1. Record the current Git revision and running image ID. Tag the existing application image under a unique local rollback tag.
2. Create a database backup and preserve `.env` separately. Read the target revision’s schema and release notes.
3. Check out the approved revision. Run the installer, then verify HTTPS, authorization and application data. This revision adds a login-session table and expires browser sessions from the old cookie format.
4. To roll back, stop the stack, return to the prior deployment configuration, and run the saved image without rebuilding it. Restore the matching pre-upgrade backup if the database schema or data cannot be used by the prior revision. Confirm the HTTPS endpoint and persisted data before reopening access.

The installer assumes a working Docker daemon and access to the image and package registries. Where a managed proxy injects its own CA, provide that CA at build time using a BuildKit secret and retain TLS verification.
