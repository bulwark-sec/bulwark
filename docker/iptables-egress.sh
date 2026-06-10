#!/bin/sh
# Apply iptables egress filter on the ops-net bridge.
#
# Reads /scope.yaml and builds a whitelist of authorized targets.
# Default DROP for ops-net outbound traffic, ACCEPT only authorized hosts.
#
# Idempotent: flushes the HELLHOUND-EGRESS chain before re-applying.

set -eu

SCOPE_FILE="/scope.yaml"
CHAIN="HELLHOUND-EGRESS"
OPS_BRIDGE="${OPS_BRIDGE:-br-ops-net}"

apk add --no-cache iptables yq jq >/dev/null

# Create or flush the chain
iptables -N "$CHAIN" 2>/dev/null || true
iptables -F "$CHAIN"

# Always allow DNS (UDP/TCP 53) so the agent can resolve. Optional: lock to a
# specific resolver in V1.
iptables -A "$CHAIN" -p udp --dport 53 -j ACCEPT
iptables -A "$CHAIN" -p tcp --dport 53 -j ACCEPT

# Always allow HTTPS to LLM provider hostnames. Pinning IPs is fragile; we
# resolve at chain-load time. Refresh by re-running this compose service.
for host in api.anthropic.com api.deepseek.com api.openai.com; do
    for ip in $(getent ahostsv4 "$host" | awk '{print $1}' | sort -u); do
        iptables -A "$CHAIN" -d "$ip" -p tcp --dport 443 -j ACCEPT
    done
done

# Whitelist scope domains from scope.yaml (resolved at chain-load).
yq '.scope.domains[]' "$SCOPE_FILE" 2>/dev/null | while read -r d; do
    d="$(echo "$d" | tr -d '"' | sed 's/^\*\.//')"
    for ip in $(getent ahostsv4 "$d" | awk '{print $1}' | sort -u); do
        iptables -A "$CHAIN" -d "$ip" -j ACCEPT
        echo "[+] allow $d -> $ip"
    done
done

# Whitelist scope IP/CIDR ranges from scope.yaml.
yq '.scope.ips[]' "$SCOPE_FILE" 2>/dev/null | while read -r net; do
    net="$(echo "$net" | tr -d '"')"
    iptables -A "$CHAIN" -d "$net" -j ACCEPT
    echo "[+] allow $net"
done

# Default deny.
iptables -A "$CHAIN" -j REJECT --reject-with icmp-port-unreachable

# Hook chain to FORWARD for the ops-net bridge interface.
iptables -D FORWARD -i "$OPS_BRIDGE" -j "$CHAIN" 2>/dev/null || true
iptables -I FORWARD -i "$OPS_BRIDGE" -j "$CHAIN"

echo "[+] HELLHOUND egress filter applied on $OPS_BRIDGE"
