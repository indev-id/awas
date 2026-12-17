# One image for the SSH server and for everyone who talks to it.
FROM debian:stable-slim
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends \
      openssh-server openssh-client sshpass sudo rsyslog curl >/dev/null && rm -rf /var/lib/apt/lists/* \
 && sed -i '/imklog/d' /etc/rsyslog.conf && mkdir -p /run/sshd \
 && useradd -m -s /bin/bash -G sudo deploy && echo 'deploy:letmein' | chpasswd \
 && useradd -m -s /bin/bash maya && echo 'maya:correct-horse' | chpasswd \
 && echo 'deploy ALL=(ALL) NOPASSWD: ALL' > /etc/sudoers.d/deploy \
 && printf 'PasswordAuthentication yes\nPerSourcePenalties no\n' > /etc/ssh/sshd_config.d/lab.conf
