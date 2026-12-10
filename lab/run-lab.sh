#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
OUT="$(pwd)/../evidence"
mkdir -p "$OUT"
D=(docker compose)
collect() {
  "${D[@]}" ps -a > "$OUT/compose-status.txt" 2>&1 || true
  "${D[@]}" logs --no-color > "$OUT/containers.log" 2>&1 || true
  for file in eve.json fast.log suricata.log; do
    "${D[@]}" cp "target:/var/log/suricata/$file" "$OUT/$file" || true
  done
  for file in fail2ban.log auth.log; do
    "${D[@]}" cp "target:/var/log/$file" "$OUT/$file" || true
  done
}
trap collect EXIT
# This dedicated project contains only the two disposable lab containers.
"${D[@]}" down
rm -f "$OUT/verification.json"
"${D[@]}" build > "$OUT/build.log" 2>&1
"${D[@]}" up -d --wait --wait-timeout 90
for attempt in $(seq 1 30); do
  if "${D[@]}" logs target 2>&1 | grep -q 'Engine started'; then break; fi
  sleep 1
done
"${D[@]}" exec -T target mkdir -p /tmp/suricata-config-test
"${D[@]}" exec -T target suricata -T -l /tmp/suricata-config-test -c /etc/suricata/suricata.yaml -S /etc/suricata/rules/local.rules > "$OUT/rules-test.txt" 2>&1
{
  date -u -Is
  "${D[@]}" ps
  "${D[@]}" exec -T target cat /etc/os-release
  "${D[@]}" exec -T target dpkg-query -W suricata fail2ban openssh-server nginx iptables
  "${D[@]}" exec -T attacker dpkg-query -W nmap hydra
  "${D[@]}" exec -T target ip -br -4 addr
  "${D[@]}" exec -T attacker ip -br -4 addr
  "${D[@]}" exec -T target ss -lntp
} > "$OUT/environment.txt" 2>&1
"${D[@]}" exec -T target fail2ban-client status sshd > "$OUT/01-fail2ban-before.txt"
date -u -Is > "$OUT/01-start.txt"
for mode in A T S V; do
  { date -u -Is; echo "# nmap -s${mode} 172.30.13.10"; "${D[@]}" exec -T attacker nmap "-s${mode}" 172.30.13.10; date -u -Is; } > "$OUT/01-nmap-s${mode}.txt" 2>&1
  sleep 2
done
sleep 3
"${D[@]}" exec -T target fail2ban-client status sshd > "$OUT/01-fail2ban-after.txt"
"${D[@]}" cp target:/var/log/fail2ban.log "$OUT/01-fail2ban.log"
"${D[@]}" cp target:/var/log/auth.log "$OUT/01-auth.log"
"${D[@]}" cp target:/var/log/suricata/eve.json "$OUT/01-eve.json"
"${D[@]}" cp target:/var/log/suricata/fast.log "$OUT/01-fast.log"
date -u -Is > "$OUT/01-end.txt"
date -u -Is > "$OUT/02-start.txt"
set +e
"${D[@]}" exec -T attacker timeout 75 hydra -L users.txt -P pass.txt -t 1 -W 1 -w 3 -V 172.30.13.10 ssh > "$OUT/02-hydra.txt" 2>&1
hydra_rc=$?
set -e
printf 'Hydra/timeout exit status: %s\n' "$hydra_rc" >> "$OUT/02-hydra.txt"
for attempt in $(seq 1 20); do
  if "${D[@]}" exec -T target fail2ban-client get sshd banip | grep -q 172.30.13.20; then break; fi
  sleep 1
done
"${D[@]}" exec -T target fail2ban-client status sshd > "$OUT/02-fail2ban-status.txt"
"${D[@]}" exec -T target iptables -L -n -v > "$OUT/02-iptables.txt"
"${D[@]}" exec -T attacker nmap -sT -Pn -p22 --max-retries 0 --host-timeout 15s 172.30.13.10 > "$OUT/02-block-check.txt" 2>&1
"${D[@]}" exec -T target iptables -L -n -v >> "$OUT/02-iptables.txt"
"${D[@]}" exec -T target ss -lntp > "$OUT/02-listeners.txt"
"${D[@]}" exec -T attacker nmap -sT -Pn -p80 --max-retries 0 --host-timeout 15s 172.30.13.10 > "$OUT/02-http-control.txt" 2>&1
date -u -Is > "$OUT/02-end.txt"
sleep 3
collect
python3 ../verify.py
trap - EXIT
"${D[@]}" down
