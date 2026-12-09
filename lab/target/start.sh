#!/usr/bin/env bash
set -euo pipefail
mkdir -p /run/sshd /run/fail2ban /var/log/suricata
# All names tested by Hydra are deliberately nonexistent; no valid password is distributed.
touch /var/log/auth.log
cat > /etc/rsyslog.conf <<'RSYSLOG'
module(load="imuxsock")
template(name="LabAuthFormat" type="string" string="%timereported:::date-rfc3339% %hostname% %syslogtag%%msg%\n")
auth,authpriv.* /var/log/auth.log;LabAuthFormat
RSYSLOG
rsyslogd
for attempt in $(seq 1 20); do test ! -S /dev/log || break; sleep 0.1; done
ssh-keygen -A
/usr/sbin/sshd
nginx
fail2ban-client -x start
exec suricata -c /etc/suricata/suricata.yaml -S /etc/suricata/rules/local.rules -i eth0 -k none --set 'vars.address-groups.HOME_NET=[172.30.13.0/24]' --set 'vars.address-groups.EXTERNAL_NET=any' --set 'af-packet.0.threads=1'
