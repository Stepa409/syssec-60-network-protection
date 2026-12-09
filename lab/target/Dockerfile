FROM ubuntu:24.04
ENV DEBIAN_FRONTEND=noninteractive TZ=Europe/Moscow
RUN apt-get update && apt-get install -y --no-install-recommends suricata fail2ban openssh-server rsyslog nginx iptables iproute2 procps python3 ca-certificates && rm -rf /var/lib/apt/lists/*
COPY start.sh /usr/local/bin/start-lab
COPY local.rules /etc/suricata/rules/local.rules
COPY sshd.local /etc/fail2ban/jail.d/sshd.local
COPY sshd_config /etc/ssh/sshd_config
ENTRYPOINT ["bash", "/usr/local/bin/start-lab"]
