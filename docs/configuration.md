# Configuration

awas reads `./awas.yaml`, then `/etc/awas/awas.yaml`, or the file given with `--config` or
`AWAS_CONFIG`. Create one with `awas init`. An unknown setting is an error, so a typo can't go
unnoticed.

| Setting | Default | |
| --- | --- | --- |
| `server` | host name | Name in alerts |
| `data_dir` | `.awas` | Database folder, relative to this file |
| `interval` | `5` | Seconds between checks |
| `half_life_minutes` | `60` | Points halve after this long |
| `learning_hours` | `24` | Known addresses and sudo users are learned first, not reported |
| `retention_days` | `30` | Incidents older than this are deleted |
| `allowlist` | `[]` | Addresses and ranges that are never scored |
| `rules_dir` | none | Folder with your own rules |
| `sources` | `[]` | See below |
| `alerts.min_level` | `high` | `low`, `medium`, `high` or `critical` |
| `alerts.max_per_hour` | `20` | Per channel; critical alerts are always sent |
| `alerts.digest_hour` | none | Local hour of the daily summary |
| `notifications` | `[]` | See below |

## Sources

```yaml
sources:
  - type: ssh        # sshd, sudo and useradd messages
    path: /var/log/auth.log
  - type: web        # nginx, Apache or Caddy; * is allowed
    path: /var/log/nginx/*access.log
  - type: journald   # instead of `ssh`, where there is no auth.log
```

Don't use `ssh` and `journald` together: the same login would count twice.

Access logs need the standard `combined` format, or Caddy's JSON. **Behind a proxy or
Cloudflare**, set up `real_ip` in nginx or `mod_remoteip` in Apache. Otherwise every visitor
has the proxy's address. `awas doctor` warns about this.

## Notifications

`${NAME}` is replaced by an environment variable, so secrets stay out of the file.

```yaml
notifications:
  - type: slack
    webhook_url: ${SLACK_WEBHOOK_URL}
  - type: telegram
    bot_token: ${TELEGRAM_BOT_TOKEN}
    chat_id: "-1001234567890"
  - type: webhook
    url: https://example.com/awas
    bearer_token: ${AWAS_WEBHOOK_TOKEN}   # optional
```

Each channel hears about an incident once, and again when its level rises. A channel that fails
is tried again later.

A webhook gets JSON with `version`, `type` (`incident`, `digest` or `test`), `server` and
`text`. For incidents, `incident` has the same fields as `awas explain <ID> --json`. Parts of
it are written by attackers: never run it, and treat it as data if you pass it to an AI.

## Your own rules

Put `.yaml` files in `rules_dir`. A rule with an existing id replaces that rule, and
`points: 0` switches it off.

```yaml
rules:
  - id: shop.admin-probe
    title: Old admin panel requested
    points: 5
    cap: 25
    fields: [path]            # url, path, ua or referer
    patterns: ['(?i)^/old-admin']
    advice: The panel was removed in 2025.
    matches: ["/old-admin/login"]
    benign: ["/blog/old-admin"]
```

```bash
awas rules --test
```
