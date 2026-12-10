#!/usr/bin/env bash
set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1
DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
PROFILE="${1:?Usage: check-ip-mode.sh PROFILE}"
if [[ "$EUID" == 0 || ! "$PROFILE" =~ ^[a-z][a-z0-9-]{0,19}$ || "$PROFILE" == test ]]; then
    echo 'Invalid profile or root user' >&2; exit 1
fi
STATUS="$(/usr/bin/python3 "$DIR/client.py" status "$PROFILE")"
# Use verified runtime state, not potentially stale config.json.
if ! SETTINGS="$(/usr/bin/python3 "$DIR/ip_mode_status.py" <<< "$STATUS")"; then
    exit 1
fi
read -r PORT MODE <<< "$SETTINGS"
PROXY="127.0.0.1:$PORT"
echo "GATEWAY=$PROXY MODE=$MODE"
if ! curl -q --noproxy '' --socks5-hostname "$PROXY" --connect-timeout 5 --max-time 15 --fail --silent --show-error https://api.ipify.org; then
    echo 'FAIL: IPv4 test failed; cannot interpret IPv6 result' >&2; exit 1
fi
echo
bad=0
for URL in 'https://api6.ipify.org' 'https://[2606:4700:4700::1111]/cdn-cgi/trace'; do
    echo "========== $URL =========="
    if curl -q --noproxy '' --socks5-hostname "$PROXY" --connect-timeout 5 --max-time 15 --fail --silent --show-error "$URL"; then
        echo
        if [[ "$MODE" == ipv4 ]]; then echo 'FAIL: IPv6 reached through IPv4-only gateway'; bad=1; else echo 'PASS: IPv6 available'; fi
    else
        code=$?
        echo "EXIT_CODE=$code"
        if [[ "$MODE" == ipv4 && "$code" == 97 ]]; then
            echo 'PASS: SOCKS rejected IPv6 destination'
        elif [[ "$MODE" == ipv4 ]]; then
            echo 'INCONCLUSIVE: failure not specifically SOCKS rejection'; bad=1
        else
            echo 'IPv6 unavailable for this test (upstream may not support it)'
        fi
    fi
done
exit "$bad"
