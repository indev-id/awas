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
- A `[BLIND]` alert when awas can't read a log, doesn't understand it, sees a wrong time zone or
  can't save. `status` returns an error code then, and `ping_url` stops
- New evidence is told even when the level stays the same. Noise can't use up the alerts for a leak,
  and one refused message no longer holds up the others
- Alerts about evidence wait up to a week for a channel that is down
- A full disk no longer stops awas
- Logs of Docker and Kubernetes containers
- Access logs of Traefik, HAProxy, Envoy, Tomcat, lighttpd and OpenLiteSpeed, and JSON from nginx
  or Node.js apps
- Logs of Redis, MongoDB, PostgreSQL, MySQL and MariaDB with `type: database`
- More exploit paths and leaked files, and databases or tools that should not be public. There are
  now 34 rules
- Cloudflare's addresses are recognised, and not called the attacker
- Fewer false alarms: scripts such as `thumb.php`, offices that share one address, expired tokens,
  and sites that answer every address with one page
- Random scanning stays medium, however many kinds of attack it tries. Without evidence, high now
  takes 100 attacks by one source on the input of pages that exist
- The AI no longer takes a 200 for an attack inside a parameter as a success, and a normal page is
  recognised when its size varies a little
- A leaked file can no longer be hidden by making the home page look the same size
- Rotated logs that match a `*` are read once, with any naming scheme
- Less memory when catching up, and less disk use during a flood
- Arguments of `sudo` commands are never shown

## 0.1.0

First release.

- `scan` checks log files once, without any setup
- `watch` follows SSH, sudo, nginx, Apache, Caddy and journald logs
- 27 rules, with a score per source that grows with evidence and fades with time
- Alerts through Slack (with its own compact layout), Telegram and webhooks, and a daily summary
- `status`, `explain`, `doctor`, `rules` and `test-notify`
