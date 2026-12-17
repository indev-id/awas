# Changelog

## Unreleased

- Several servers: agents send their findings to one main server, so channels and keys are set up
  once. `agent add`, `join`, and an alert when an agent goes silent
- Stricter removal of secrets and personal data: values in web requests are hidden unless they are
  part of the attack
- `alerts.ping_url` tells an uptime service that awas still works
- Optional AI with your own key: Jev gives a second opinion on unclear cases, and Claude or any
  OpenAI-style model explains incidents. It can raise a level to high when an attack probably worked, and never lower one
- `sudo` without a terminal is recognised

## 0.1.0

First release.

- `scan` checks log files once, without any setup
- `watch` follows SSH, sudo, nginx, Apache, Caddy and journald logs
- 27 rules, with a score per source that grows with evidence and fades with time
- Alerts through Slack (with its own compact layout), Telegram and webhooks, and a daily summary
- `status`, `explain`, `doctor`, `rules` and `test-notify`
