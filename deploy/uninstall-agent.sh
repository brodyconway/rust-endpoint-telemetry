#!/usr/bin/env bash
set -euo pipefail

PURGE=0

usage() {
    cat <<'EOF'
Usage: uninstall-agent.sh [--purge]

Stops and removes the endpoint-agent systemd unit and binary.
Must be run as root.

Options:
  --purge   Also remove /etc/endpoint-agent and the agent state directory
            (/var/lib/endpoint-agent), including enrollment identity and spool.
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --purge) PURGE=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) echo "unknown argument: $1" >&2; usage >&2; exit 1 ;;
    esac
done

if [[ "$(id -u)" -ne 0 ]]; then
    echo "uninstall-agent.sh must be run as root" >&2
    exit 1
fi

systemctl disable --now endpoint-agent.service 2>/dev/null || true

rm -f /etc/systemd/system/endpoint-agent.service
systemctl daemon-reload

rm -f /usr/local/bin/endpoint-agent

if [[ "${PURGE}" -eq 1 ]]; then
    rm -rf /etc/endpoint-agent
    rm -rf /var/lib/endpoint-agent /var/lib/private/endpoint-agent
    echo "endpoint-agent removed, including configuration and state."
else
    echo "endpoint-agent removed. Configuration and state kept."
    echo "re-run with --purge to remove /etc/endpoint-agent and /var/lib/endpoint-agent."
fi
