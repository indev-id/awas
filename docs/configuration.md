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
| `resolve_after_hours` | `24` | An incident without new activity for this long is [resolved](how-it-works.md#incidents) |
| `retention_days` | `30` | Incidents older than this are deleted, those of level low after a week |
| `max_database_mb` | `100` | When incidents take more than this, the least serious and oldest are deleted early. See [storage](#storage) |
| `allowlist` | `[]` | Addresses and ranges that are never scored |
| `ignore` | `[]` | Findings that are not scored, see [below](#ignoring-findings) |
| `rules_dir` | none | Folder with your own rules |
| `sources` | `[]` | See below |
| `alerts.min_level` | `high` | `low`, `medium`, `high` or `critical` |
| `alerts.max_per_hour` | `20` | Per channel. Alerts with evidence have their own 20, and up to 100 critical ones are sent |
| `alerts.digest_hour` | none | Local hour of the daily summary |
| `alerts.ping_url` | none | Requested every minute while awas works and can read everything |
| `notifications` | `[]` | See below |
| `agents` | none | Makes this a main server, see below |

## Sources

```yaml
sources:
  - type: ssh        # sshd, sudo and useradd messages
    path: /var/log/auth.log
  - type: web        # web servers and proxies; * is allowed
    path: /var/log/nginx/*access.log
  - type: database   # Redis, MongoDB, PostgreSQL, MySQL or MariaDB
    path: /var/log/postgresql/*.log
  - type: journald   # instead of `ssh`, where there is no auth.log
```

Don't use `ssh` and `journald` together: the same login would count twice.

### Web servers

awas recognises the format by itself, line by line:

| Server | What to set |
| --- | --- |
| nginx, Apache, lighttpd, OpenLiteSpeed, Gunicorn and others with the `common` or `combined` format | Nothing |
| Caddy | Nothing, once the access log is on |
| Traefik | `accessLog: {}`, better with `format: json` and the `User-Agent` header kept |
| Tomcat | Nothing. `pattern="combined"` adds the browser and the referring page |
| HAProxy | `option httplog`, and `http-request capture req.hdr(User-Agent) len 200` for scanners |
| Envoy | Its default format, with `use_remote_address: true`. Otherwise visitors can choose the address that is logged |
| JSON from nginx or an app | Names as in nginx (`remote_addr`, `request`, `status`, `body_bytes_sent`, `http_user_agent`, `time_iso8601`) or pino (`req`, `res`) |

IIS and other formats are not supported. `awas doctor` shows what is not understood. **Behind a proxy or
Cloudflare**, set up `real_ip` in nginx or `mod_remoteip` in Apache. Otherwise every visitor
has the proxy's address. `awas doctor` warns about this, and so does an alert when the address
belongs to Cloudflare.

### Databases

Databases log less than you would expect. Without these settings, awas sees little or nothing:

| Database | What awas sees | What to set |
| --- | --- | --- |
| Redis, Valkey | Takeover through `REPLICAOF`, modules loaded from odd folders, web requests sent to Redis. **Never wrong passwords or `CONFIG SET`**, because Redis does not log them | `logfile` |
| MongoDB 4.4 and newer | Failed logins, a login that follows them, deleted databases, no access control | Nothing |
| PostgreSQL | Failed logins, refused addresses. A login that follows them only with both settings | `log_line_prefix = '%m [%p] %h '` for the address, `log_connections = on` for logins that work |
| MySQL 8 | Failed logins | `log_error_verbosity = 3` |
| MariaDB | Failed logins | `log_warnings = 2`, the default |

A database that cannot be reached from outside is worth more than any of this.

awas must be allowed to read the file. On Debian and Ubuntu the group `adm` usually is enough.
Otherwise add the group of the file to `SupplementaryGroups` in `awas.service`. `awas doctor` shows
what it can't read.

### Containers

**Logs of containers** work too: awas understands the lines that Docker and Kubernetes write. Give
the log of the web server's container, because the output of other programs is not an access log:

```yaml
sources:
  - type: web        # Kubernetes
    path: /var/log/containers/ingress-nginx-*.log
  - type: web        # Docker: `docker inspect -f '{{.LogPath}}' <container>` shows the path
    path: /var/lib/docker/containers/<id>/<id>-json.log
```

[A complete setup for Docker behind Cloudflare](../examples/docker-cloudflare/README.md) uses log files
instead.

A Docker path changes when the container is created again, so a log file in a mounted folder is
more reliable.

**When awas can't read something** for ten minutes, you get a `[BLIND]` alert: a file is missing,
most lines are not understood, the time zone is wrong, or the disk is full. `awas status` then also
returns an error code, and `ping_url` is no longer requested. This works for agents' files too.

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

Each channel hears about an incident once, and again when its level rises or there is new evidence.
More evidence of the same kind is told once an hour at most. A channel that fails is tried again
later, and evidence is kept for it up to a week.

Every message starts with "Awas", so it can't be mixed up with alerts from other tools.

A webhook gets JSON with `version`, `type` (`incident`, `digest`, `awas` or `test`), `server` and
`text`. For incidents, `incident` has the same fields as `awas explain <ID> --json`. Parts of
it are written by attackers: never run it, and treat it as data if you pass it to an AI.

## Ignoring findings

`allowlist` trusts an address completely. `ignore` is narrower: your uptime monitor on `/health`, a
scanner you hired for one week, or a search page whose queries look like SQL injection.

```yaml
ignore:
  - why: uptime monitor checks the database page
    source: 203.0.113.10
    target: /health*
  - why: our own scanner, until the audit is over
    source: [198.51.100.0/24, 192.0.2.7]
    rule: web.*
    until: 2027-03-31
  - why: product search allows quotes, and nothing else uses q=
    rule: web.sqli
    target: /search
    sample: 're:\?q=[^&]*$'
    server: shop-*
```

| Field | Matches | Example |
| --- | --- | --- |
| `why` | Needed, so others know later | `uptime monitor` |
| `source` | The attacker: address, range, or `account:`/`user:` name | `203.0.113.0/24`, `account:deploy*` |
| `rule` | The rule that found it. `awas rules` lists them | `web.sqli`, `ssh.*` |
| `target` | The path without `?…`, user or database that was attacked | `/api/health*` |
| `sample` | The request as alerts show it, such as `GET /search?q=… -> 200`, or the log text of SSH and databases. It has the user agent only for `web.scanner-ua` | `*/health?deep=1*` |
| `server` | The server that saw it, on a main server with agents | `web-2` |
| `until` | The last day, optional | `2027-03-31` |

A finding is ignored when **every field given** matches. Each field takes one value or a list, and
one of them must match. `*` stands for anything, and `re:` starts a regular expression.
`awas explain <ID> --json` shows the values of an incident. A rule must name at least one field, and
can't match every attack.

**Without a restart:** `awas ignore add` takes the same fields, and a running awas applies it within
seconds. It shows which incidents of the last week the rule would have touched, so you can check it
first:

```bash
sudo awas ignore add --why "pentest by Acme" --source 198.51.100.0/24 --for 7d
```

| Command | |
| --- | --- |
| `awas ignore list` | All rules, and how many findings each ignored |
| `awas ignore remove i1` | Score them again. Rules in `awas.yaml` are removed there |

- **Ignored is gone:** an ignored finding doesn't count, and doesn't appear in `status`. Existing
  incidents stay as they are.
- **Evidence is counted:** if a rule ignores evidence that an attack worked, `awas ignore list`
  says so in red. Look at the rule again.
- **With agents**, put rules on the main server: they apply to every server. An agent's own rules
  apply to what it sends.

## Agents

**Setting it up?** Follow [the guide](deployment.md#several-servers), with the firewall and a test of the
port. This part explains the settings.

One main server scores and alerts for all others. On the main server:

```yaml
agents:
  address: awas.example.com     # how agents reach it: a host name or IP address
  listen: 0.0.0.0:7676          # the default
  silent_after_minutes: 5       # the default
alerts:
  ping_url: https://example.com/your-check   # optional
```

| Command | Where | |
| --- | --- | --- |
| `awas agent add web-1` | main | Prints the join command. It works once, within a day |
| `awas join <CODE>` | agent | Creates `awas.yaml` if there is none |
| `awas agent list` | main | Who reports, and who doesn't |
| `awas agent remove web-1` | main | Refuses this agent from now on |
| `awas leave` | agent | Works on its own again |

Restart awas after `join` and `leave`.

- **An agent uses** its own `sources`, `interval`, `learning_hours`, `allowlist` and `ignore`. The main
  server adds its own `allowlist` and `rules_dir`; change them there and restart it. Channels, AI
  and `rules_dir` in an agent's file are ignored.
- **What is sent:** findings with secrets removed, and the names and errors of the log files.
  Never whole logs.
- **The connection** is encrypted. The join code contains the main server's fingerprint, so you
  need no domain or certificate. Limit the port to your servers or a VPN if you can.
- **When the main server is away**, an agent keeps up to 50,000 findings and sends them later.
- **If the main server itself stops**, nobody can alert you. Create a check at an uptime service
  that expects a request every minute, and put its address in `ping_url`.
- **A hacked agent** can send false findings under its own name, so it can cause false alarms. It
  can't read incidents, keys or channels, or change what other servers reported.
- Keep the main server apart from the servers it watches, and update it first.

## Storage

awas keeps no log lines: only incidents, and what it needs to carry on. Pruning is always on.

| What | How long |
| --- | --- |
| Incidents | `retention_days` (30), those of level low 7 days. When they take more than `max_database_mb` (100 MB), the least serious and oldest go first |
| An agent's findings while the main server is away | Up to 50,000. Those with evidence go last |
| Findings from agents, on the main server | Until they are scored, a few seconds. At most 4 MB waiting per agent |

Once an hour awas deletes what is too old and gives the space back to the disk. `awas doctor` shows
the size. A database from an older version is rewritten once, at the first start.

## AI

Optional, with your own keys. Without this section awas never contacts an AI.

```yaml
ai:
  classifier:                        # Jev, by TypeSafe: a second opinion on unclear cases
    api_key: ${TYPESAFE_API_KEY}
  explainer:                         # a plain explanation in the alert
    provider: anthropic
    api_key: ${ANTHROPIC_API_KEY}
    model: claude-opus-5-5           # the default
  max_per_hour: 5                    # the default, for each of the two
```

`provider: openai` works with OpenAI, OpenRouter, Ollama and other servers that speak the same
language. It needs a `model`, and a `url` unless you use OpenAI:

```yaml
ai:
  explainer:
    provider: openai
    url: http://localhost:11434/v1   # Ollama: nothing leaves this server
    model: your-model
```

- **It can raise a level to high, and nothing else.** It can't lower a score, reach critical or
  hold back an alert. Without an answer you get the normal alert.
- **It raises only when an attack probably worked**, and never when the web server rejected every
  request. "Targeted" is just a label: your own security scanner looks the same, so put that on
  the `allowlist`.
- **What is sent:** the findings, with secrets removed, one shortened example each, and the
  names of user accounts involved. Not your server's name, and not the attacker's address. See
  it for any incident with `awas explain <ID> --ai-preview`.
- [What it costs](../README.md#tokens-and-cost), measured.
- Test your keys with `awas test-ai`. It asks about an invented incident.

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
