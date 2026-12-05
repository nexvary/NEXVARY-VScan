#!/bin/sh
set -eu
case "${1:-}" in
    backup)
        [ "$#" -eq 2 ] || exit 2
        umask 077
        snapshot=$(mktemp "${2}.XXXXXX")
        trap 'rm -f "$snapshot"' EXIT
        docker compose exec -T vscan sh -ec '
            snapshot=$(mktemp)
            trap "rm -f \"\$snapshot\"" EXIT
            python -m app.backup /data/vscan.db "$snapshot"
            cat "$snapshot"
        ' > "$snapshot"
        ln "$snapshot" "$2"
        ;;
    restore)
        [ "$#" -eq 2 ] && [ -s "$2" ] || exit 2
        docker compose stop https vscan
        docker compose run --rm -T --no-deps vscan sh -ec '
            snapshot=$(mktemp)
            trap "rm -f \"\$snapshot\"" EXIT
            cat > "$snapshot"
            python -m app.backup --revoke-sessions "$snapshot" /data/vscan.db
        ' < "$2"
        docker compose up --wait --wait-timeout 90
        ;;
    *)
        printf '%s\n' "Usage: $0 backup|restore PATH" >&2
        exit 2
        ;;
esac
