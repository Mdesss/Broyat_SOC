#!/usr/bin/env bash
# Broyat SOC lab health check. READ-ONLY. Run on the Wazuh server:
#     cd ~/Broyat_SOC/backend && bash labcheck.sh
# One line per machine: UP / DOWN / UNKNOWN, with a plain-English hint when DOWN.
# Exit 0 only if every REQUIRED machine is UP.
# Reads the Wazuh API credentials from backend/.env and never prints them.

set -u
cd "$(dirname "$0")"
ENV_FILE=".env"
T=3   # seconds per check

# ---------------------------------------------------------------- read .env (no `source`: values may contain $ or spaces)
env_get() {
  [ -f "$ENV_FILE" ] || return 0
  sed -n "s/^[[:space:]]*$1[[:space:]]*=[[:space:]]*//p" "$ENV_FILE" | tail -n1 | sed -e 's/^"\(.*\)"$/\1/' -e "s/^'\(.*\)'$/\1/"
}
WAZUH_API_URL="$(env_get WAZUH_API_URL)"; WAZUH_API_URL="${WAZUH_API_URL:-https://127.0.0.1:55000}"
WAZUH_API_USER="$(env_get WAZUH_API_USER)"
WAZUH_API_PASSWORD="$(env_get WAZUH_API_PASSWORD)"
PFSENSE_URL="$(env_get PFSENSE_URL)"; PFSENSE_URL="${PFSENSE_URL:-https://172.20.10.9}"
P2_HOST="$(printf '%s' "$PFSENSE_URL" | sed -E 's#^[a-z]+://##; s#[:/].*$##')"
SHUFFLE_HOST="172.20.10.12"
HOTSPOT="172.20.10.1"
KALI="172.20.10.3"
UBUNTU_AGENT="002"
BACKEND_SERVICE="broyat-api"

# ---------------------------------------------------------------- output
REQ_DOWN=0
line() {  # status, required|optional, machine, detail, hint
  local status="$1" need="$2" name="$3" detail="$4" hint="${5:-}"
  printf '%-8s %-9s %-34s %s\n' "$status" "[$need]" "$name" "$detail"
  if [ "$status" != "UP" ] && [ -n "$hint" ]; then printf '         -> %s\n' "$hint"; fi
  if [ "$need" = "required" ] && [ "$status" != "UP" ]; then REQ_DOWN=$((REQ_DOWN + 1)); fi
}
http_code() { curl -sk -o /dev/null -w '%{http_code}' --connect-timeout "$T" --max-time "$T" "$1" 2>/dev/null || true; }
pingable() { ping -c1 -W2 "$1" >/dev/null 2>&1; }
tcp_open() { timeout "$T" bash -c "</dev/tcp/$1/$2" >/dev/null 2>&1; }

echo "Broyat SOC lab check  $(date '+%Y-%m-%d %H:%M:%S')"
echo "------------------------------------------------------------------------"

# P1 firewall = default gateway
GW="$(ip route 2>/dev/null | awk '/^default/{print $3; exit}')"
if [ -z "$GW" ]; then line UNKNOWN required "P1 firewall (default gateway)" "no default route found" "Run: ip route"
elif pingable "$GW"; then line UP required "P1 firewall ($GW)" "ping ok"
else line DOWN required "P1 firewall ($GW)" "no ping reply" "Turn on the P1 firewall VM"; fi

# Wazuh services on this server
c="$(http_code "$WAZUH_API_URL/")"
if [ -n "$c" ] && [ "$c" != "000" ]; then line UP required "Wazuh manager API (:55000)" "HTTP $c"
else line DOWN required "Wazuh manager API (:55000)" "no answer" "sudo systemctl restart wazuh-manager"; fi
c="$(http_code "https://127.0.0.1:9200/")"
if [ -n "$c" ] && [ "$c" != "000" ]; then line UP required "Wazuh indexer (:9200)" "HTTP $c (401 = up)"
else line DOWN required "Wazuh indexer (:9200)" "no answer" "sudo systemctl restart wazuh-indexer"; fi
c="$(http_code "https://127.0.0.1:443/")"
if [ -n "$c" ] && [ "$c" != "000" ]; then line UP optional "Wazuh dashboard (:443)" "HTTP $c"
else line DOWN optional "Wazuh dashboard (:443)" "no answer" "sudo systemctl restart wazuh-dashboard"; fi

# Network outside the firewalls
if pingable "$HOTSPOT"; then line UP required "Phone hotspot ($HOTSPOT)" "ping ok"
else line DOWN required "Phone hotspot ($HOTSPOT)" "no ping reply" "Check the phone hotspot is on (and that P1 routes to 172.20.10.0/28)"; fi

# Shuffle + TheHive VM
c="$(http_code "http://$SHUFFLE_HOST:3001/")"
if [ -n "$c" ] && [ "$c" != "000" ]; then line UP required "Shuffle ($SHUFFLE_HOST:3001)" "HTTP $c"
else line DOWN required "Shuffle ($SHUFFLE_HOST:3001)" "no answer" "Turn on the Shuffle/TheHive VM. If it is on, run 'sudo docker compose up -d' in the Shuffle folder."; fi
c="$(http_code "http://$SHUFFLE_HOST:9000/api/status")"
if [ "$c" = "200" ]; then line UP required "TheHive ($SHUFFLE_HOST:9000)" "HTTP 200"
elif [ -n "$c" ] && [ "$c" != "000" ]; then line DOWN required "TheHive ($SHUFFLE_HOST:9000)" "HTTP $c (starting or broken)" "Wait 1-2 min: TheHive is slow to start. If it stays, restart TheHive on the Shuffle/TheHive VM."
else line DOWN required "TheHive ($SHUFFLE_HOST:9000)" "no answer" "Turn on the Shuffle/TheHive VM, or start TheHive on it (exact command: to be confirmed in Step 2)"; fi

# P2 firewall (WAN IP is DHCP: taken from PFSENSE_URL in .env)
if tcp_open "$P2_HOST" 443; then line UP required "P2 firewall ($P2_HOST:443)" "TCP 443 open"
else line DOWN required "P2 firewall ($P2_HOST:443)" "TCP 443 closed" "Turn on the P2 VM. If it is on, check its WAN IP did not change (pfSense console, option 'Interfaces')."; fi

# Agents, via the Wazuh API (credentials go to curl on stdin, never on the command line)
if [ -z "$WAZUH_API_USER" ] || [ -z "$WAZUH_API_PASSWORD" ] || [ "$WAZUH_API_PASSWORD" = "change-me" ]; then
  line UNKNOWN required "Ubuntu client (agent $UBUNTU_AGENT)" "WAZUH_API_USER/PASSWORD not filled in .env yet" "Fill those two lines in backend/.env"
  line UNKNOWN optional "Windows client" "WAZUH_API_USER/PASSWORD not filled in .env yet"
else
  TOKEN="$(printf 'user = "%s:%s"\n' "$WAZUH_API_USER" "$WAZUH_API_PASSWORD" | \
           curl -sk --connect-timeout "$T" --max-time "$T" -K - -X POST "$WAZUH_API_URL/security/user/authenticate?raw=true" 2>/dev/null || true)"
  AGENTS=""
  case "$TOKEN" in eyJ*.*.*) ;; *) TOKEN="" ;; esac  # real token = JWT; an error reply is JSON
  if [ -n "$TOKEN" ]; then
    AGENTS="$(printf 'header = "Authorization: Bearer %s"\n' "$TOKEN" | \
              curl -sk --connect-timeout "$T" --max-time "$T" -K - "$WAZUH_API_URL/agents?select=id,name,status,os.platform&limit=500" 2>/dev/null || true)"
  fi
  unset TOKEN
  if [ -z "$AGENTS" ]; then
    line UNKNOWN required "Ubuntu client (agent $UBUNTU_AGENT)" "Wazuh API login failed" "Check WAZUH_API_USER/PASSWORD in .env (or the manager is down)"
    line UNKNOWN optional "Windows client" "Wazuh API login failed"
  else
    read -r U_STATUS W_INFO <<EOF
$(printf '%s' "$AGENTS" | python3 -c '
import json, sys
try:
    items = json.load(sys.stdin)["data"]["affected_items"]
except Exception:
    print("unreadable none"); sys.exit()
u = next((a for a in items if a.get("id") == sys.argv[1]), None)
w = next((a for a in items if (a.get("os") or {}).get("platform") == "windows"), None)
print((u or {}).get("status", "missing"), ((w["id"] + ":" + w.get("status", "?")) if w else "none"))
' "$UBUNTU_AGENT")
EOF
    if [ "$U_STATUS" = "active" ]; then line UP required "Ubuntu client (agent $UBUNTU_AGENT)" "agent active"
    elif [ "$U_STATUS" = "unreadable" ]; then line UNKNOWN required "Ubuntu client (agent $UBUNTU_AGENT)" "could not read the agent list from the Wazuh API" "Check WAZUH_API_USER/PASSWORD in .env, then run this again"
    else line DOWN required "Ubuntu client (agent $UBUNTU_AGENT)" "agent status: $U_STATUS" "Turn on the Ubuntu VM, or on it run: sudo systemctl restart wazuh-agent"; fi
    case "$W_INFO" in
      none) if [ "$U_STATUS" = "unreadable" ]; then line UNKNOWN optional "Windows client" "could not read the agent list"
            else line UNKNOWN optional "Windows client" "no Windows agent registered"; fi ;;
      *:active) line UP optional "Windows client (agent ${W_INFO%%:*})" "agent active" ;;
      *) line DOWN optional "Windows client (agent ${W_INFO%%:*})" "agent status: ${W_INFO#*:}" "Turn on the Windows VM" ;;
    esac
  fi
fi

# Kali (ping may be blocked: then UNKNOWN, not DOWN)
if pingable "$KALI"; then line UP optional "Kali attacker ($KALI)" "ping ok"
else line UNKNOWN optional "Kali attacker ($KALI)" "no ping reply (may be blocked)" "Turn on Kali, only needed for the attack test"; fi

# Our dashboard backend
c="$(http_code "http://127.0.0.1:8000/health")"
if [ "$c" = "200" ]; then line UP required "Broyat SOC backend (:8000)" "HTTP 200"
else line DOWN required "Broyat SOC backend (:8000)" "no answer" "sudo systemctl restart $BACKEND_SERVICE   (before Step 6: start it by hand with uvicorn)"; fi

echo "------------------------------------------------------------------------"
if [ "$REQ_DOWN" -eq 0 ]; then echo "RESULT: all required machines are UP"; exit 0
else echo "RESULT: $REQ_DOWN required check(s) not UP (see the hints above)"; exit 1; fi
