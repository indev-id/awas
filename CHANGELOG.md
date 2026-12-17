# Changelog

## Unreleased

- Optional AI with your own key: Jev gives a second opinion on unclear cases, and Claude or any
  OpenAI-style model explains incidents. It can raise a level to high, and never lower one
- `sudo` without a terminal is recognised

## 0.1.0

First release.

- `scan` checks log files once, without any setup
- `watch` follows SSH, sudo, nginx, Apache, Caddy and journald logs
- 26 rules, with a score per source that grows with evidence and fades with time
- Alerts through Slack, Telegram and webhooks, and a daily summary
- `status`, `explain`, `doctor`, `rules` and `test-notify`
