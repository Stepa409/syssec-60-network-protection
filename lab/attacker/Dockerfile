FROM ubuntu:24.04
ENV DEBIAN_FRONTEND=noninteractive TZ=Europe/Moscow
RUN apt-get update && apt-get install -y --no-install-recommends nmap hydra openssh-client iproute2 coreutils ca-certificates && rm -rf /var/lib/apt/lists/*
COPY users.txt pass.txt /lab/
WORKDIR /lab
CMD ["sleep", "infinity"]
