#!/usr/bin/env python3
"""Verify actual logs from the isolated lab, without synthesizing events."""
import collections
import json
import re
from pathlib import Path

p = Path(__file__).parent / 'evidence'
def load(name):
    return (p/name).read_text()
events = [json.loads(line) for line in load('eve.json').splitlines() if line.strip()]
first = [json.loads(line) for line in load('01-eve.json').splitlines() if line.strip()]
alerts = [e for e in events if e.get('event_type') == 'alert']
scan_alerts = [e for e in first if e.get('event_type') == 'alert']
ids = collections.Counter(e['alert']['signature_id'] for e in alerts)
scan_ids = collections.Counter(e['alert']['signature_id'] for e in scan_alerts)
checks = {
    'ack_scan_unfiltered': 'unfiltered' in load('01-nmap-sA.txt'),
    'tcp_connect_ssh_http': all(re.search(rf'{port}/tcp\s+open', load('01-nmap-sT.txt')) for port in (22, 80)),
    'syn_scan_ssh_http': all(re.search(rf'{port}/tcp\s+open', load('01-nmap-sS.txt')) for port in (22, 80)),
    'service_detection': all(v in load('01-nmap-sV.txt') for v in ('OpenSSH', 'nginx')),
    'suricata_scan_syn': scan_ids[1000001] > 0,
    'suricata_scan_ack': scan_ids[1000002] > 0,
    'no_ban_after_scan': bool(re.search(r'Total banned:\s+0', load('01-fail2ban-after.txt'))),
    'hydra_attempts': '[ATTEMPT]' in load('02-hydra.txt'),
    'suricata_ssh_libssh': ids[1000003] > 0,
    'fail2ban_real_ban': bool(re.search(r'\[sshd\]\s+Ban 172\.30\.13\.20', load('fail2ban.log'))),
    'fail2ban_ip_list': '172.30.13.20' in load('02-fail2ban-status.txt'),
    'firewall_reject_rule': '172.30.13.20' in load('02-iptables.txt') and 'REJECT' in load('02-iptables.txt'),
    'sshd_still_listening': bool(re.search(r'LISTEN.*:22\s', load('02-listeners.txt'))),
    'http_still_accessible': bool(re.search(r'80/tcp\s+open', load('02-http-control.txt'))),
    'ssh_blocked': bool(re.search(r'22/tcp\s+(filtered|closed)', load('02-block-check.txt'))),
}
summary = {'checks': checks, 'all_passed': all(checks.values()), 'alert_counts': dict(ids), 'scan_alert_counts': dict(scan_ids)}
for stage in ('01', '02'):
    for boundary in ('start', 'end'):
        summary[f'{stage}_{boundary}'] = load(f'{stage}-{boundary}.txt').strip()
(p/'verification.json').write_text(json.dumps(summary, ensure_ascii=False, indent=2)+'\n')
(p/'alerts.jsonl').write_text(''.join(json.dumps(e, ensure_ascii=False)+'\n' for e in alerts))
print(json.dumps(summary, ensure_ascii=False, indent=2))
assert all(checks.values()), 'Evidence validation failed; inspect verification.json and raw logs'
