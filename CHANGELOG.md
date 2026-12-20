# Changelog

## Unreleased

- Incidents stay below `max_database_mb` (100 MB by default), and the database gives deleted
  space back to the disk every hour, on agents too. `awas doctor` shows its size
- Incidents are resolved: by hand with `awas resolve`, or after `resolve_after_hours` without new
  activity. `awas status` shows open ones, `--all` also the resolved ones

## 0.2.0

- Ignore rules: stop scoring a finding by address, rule, path, log text or server, in `awas.yaml` or
  with `awas ignore add`, which works without a restart and can expire
- Every message starts with "Awas", so it can't be mixed up with alerts from other tools

## 0.1.0

First release.

- `scan` checks log files once, without any setup. `watch` follows them and keeps the score
- Reads SSH, `sudo` and journald logs, the access logs of nginx, Apache, Caddy, Traefik, HAProxy,
  Envoy, Tomcat, lighttpd, OpenLiteSpeed and Node.js apps, and the logs of Redis, MongoDB,
  PostgreSQL, MySQL and MariaDB. Docker and Kubernetes container logs work too
- 34 rules. The score of a source grows with evidence and fades with time. Random scanning stays
  medium; critical needs evidence that something worked
- Alerts through Slack, Telegram and webhooks, and a daily summary. They wait up to a week for a
  channel that is down
- Secrets and personal data are removed before anything is stored or sent
- Several servers: agents send their findings to one main server, so channels and keys are set up
  once. An alert when an agent goes silent
- A `[BLIND]` alert when awas can't read or understand a log, and `alerts.ping_url` to let an uptime
  service check that awas still works
- Cloudflare's addresses are recognised, and not called the attacker
- Optional AI with your own key: Jev gives a second opinion on unclear cases, and Claude or any
  OpenAI-style model explains incidents. It can raise a level to high, and never lower one
- `status`, `explain`, `doctor`, `rules` and `test-notify`
