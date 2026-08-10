#!/usr/bin/env bash
set -euo pipefail

BINARY="${AGENT_BINARY:-}"
SERVER_URL="${AGENT_SERVER_URL:-}"
ENROLLMENT_TOKEN="${AGENT_ENROLLMENT_TOKEN:-}"

usage() {
    cat <<'EOF'
Usage: install-agent.sh [--binary PATH] [--server-url URL] [--enrollment-token TOKEN]

Installs the endpoint-agent binary, configuration, and systemd unit.
Must be run as root on a Linux host (kernel >= 5.8).

Options:
  --binary PATH            Path to a prebuilt endpoint-agent binary.
                           Defaults to target/release/endpoint-agent in the repo.
  --server-url URL         Server base URL written into the config.
  --enrollment-token TOKEN Enrollment token written into the config (first run only).
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --binary) BINARY="$2"; shift 2 ;;
        --server-url) SERVER_URL="$2"; shift 2 ;;
        --enrollment-token) ENROLLMENT_TOKEN="$2"; shift 2 ;;
        -h|--help) usage; exit 0 ;;
        *) echo "unknown argument: $1" >&2; usage >&2; exit 1 ;;
    esac
done

if [[ "$(id -u)" -ne 0 ]]; then
    echo "install-agent.sh must be run as root" >&2
    exit 1
fi

if [[ "$(uname -s)" != "Linux" ]]; then
    echo "the endpoint agent runs only on Linux" >&2
    exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"

if [[ -z "${BINARY}" ]]; then
    BINARY="${REPO_DIR}/target/release/endpoint-agent"
fi

if [[ ! -x "${BINARY}" ]]; then
    echo "agent binary not found or not executable: ${BINARY}" >&2
    echo "build it with: cargo build -p agent --release --features ebpf" >&2
    exit 1
fi

install -m 0755 "${BINARY}" /usr/local/bin/endpoint-agent

install -d -m 0755 /etc/endpoint-agent
if [[ -f /etc/endpoint-agent/agent.conf ]]; then
    echo "keeping existing /etc/endpoint-agent/agent.conf"
else
    install -m 0640 "${SCRIPT_DIR}/agent.conf" /etc/endpoint-agent/agent.conf
fi

if [[ -n "${SERVER_URL}" ]]; then
    sed -i "s#^AGENT_SERVER_URL=.*#AGENT_SERVER_URL=${SERVER_URL}#" /etc/endpoint-agent/agent.conf
fi
if [[ -n "${ENROLLMENT_TOKEN}" ]]; then
    sed -i "s#^AGENT_ENROLLMENT_TOKEN=.*#AGENT_ENROLLMENT_TOKEN=${ENROLLMENT_TOKEN}#" /etc/endpoint-agent/agent.conf
fi

install -m 0644 "${SCRIPT_DIR}/endpoint-agent.service" /etc/systemd/system/endpoint-agent.service

systemctl daemon-reload
systemctl enable endpoint-agent.service

echo "endpoint-agent installed."
echo "edit /etc/endpoint-agent/agent.conf, then start with: systemctl start endpoint-agent"
