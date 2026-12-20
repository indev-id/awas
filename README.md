<p align="center">
  <a href="https://github.com/indev-id/awas"><img src="assets/brand/banner.png" alt="awas by Indev. Your server is attacked all day. awas tells you when it matters, and why. From Developer to Developer." width="100%"></a>
</p>

# awas

<p>
  <a href="https://github.com/indev-id/awas/actions/workflows/ci.yml"><img src="https://github.com/indev-id/awas/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI"></a>
  <a href="https://github.com/indev-id/awas/releases/latest"><img src="https://img.shields.io/github/v/release/indev-id/awas" alt="Latest release"></a>
  <a href="https://hub.docker.com/r/indevid/awas"><img src="https://img.shields.io/docker/pulls/indevid/awas?label=docker%20pulls" alt="Docker pulls"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-GPL--3.0--or--later-blue" alt="License: GPL-3.0-or-later"></a>
  <a href="CONTRIBUTING.md"><img src="https://img.shields.io/badge/contributions-welcome-brightgreen" alt="Contributions welcome"></a>
</p>

**Your server is attacked all day. awas tells you when it matters, and why.**

*Awas* is Indonesian for "watch out". It reads your SSH, web and database logs, scores who is
behind them, and stays quiet about the noise. One failed probe is nothing. A password that
works after 34 failures is an alert.

<p align="center">
  <img src="assets/terminal.png" alt="Terminal: awas scan auth.log access.log. One critical, one high, two medium and one low incident. Critical, score 95: 198.51.100.23, administrator activity after a suspicious login. The evidence: deploy logged in with a password after 34 failures within an hour, ran sudo, and user support2 was created. What to do: treat the server as compromised, isolate it and keep the logs." width="768">
</p>

<p align="center"><sub>A scan of the <a href="examples">example logs</a>, shortened to fit.</sub></p>

- **Scored, not just matched**: how often, how many kinds, and above all whether it worked
- **Explained**: every point and what to do next, without any AI or account
- **One place for many servers**: [agents](#watch-several-servers) need no keys or channels of their own
- **Private**: nothing leaves your servers except the alerts you set up
- **AI if you want it**: [your own key](#enhance-it-with-an-llm), or a local model. It can't hide an attack

## Try it

```bash
docker run --rm --network none -u 0 -v /var/log:/var/log:ro indevid/awas scan /var/log/auth.log
```

No setup. Your logs are read-only, and without a network nothing can leave. Add more files at the
end, such as `/var/log/nginx/access.log`.

## What it needs

| | |
| --- | --- |
| Memory | About 20 MB |
| Disk | About 10 MB, or 20 MB as a Docker image, plus a small database |
| System | Linux, Intel or ARM. `awas scan` also works on macOS |
| Network | Outgoing HTTPS for alerts. Only a main server with agents opens a port |
| Rights | No root: it only needs to read the logs |

## How it works

```mermaid
flowchart LR
    web1["<b>web-1</b><br/>finds attacks<br/>in its logs"]
    web2["<b>web-2</b><br/>finds attacks<br/>in its logs"]
    subgraph main["Main server"]
        score["<b>Score</b><br/>one incident<br/>per attacker"]
        ai["<b>AI</b><br/>optional"]
    end
    chat["Slack, Telegram<br/>or webhook"]
    web1 -->|"findings"| score
    web2 -->|"findings"| score
    score <-.-> ai
    score -->|"high and<br/>critical"| chat
```

1. **Find.** Fixed rules look for attacks in SSH, web and database logs. Secrets and personal
   data are removed before anything is stored or sent.
2. **Score.** All findings about one attacker become one incident. Attempts add points, and
   evidence that something worked makes it critical.
3. **Ask AI**, if you want to. It can raise a level to high or explain an incident. It can't
   lower a score or stop an alert.
4. **Alert** for high and critical. The rest stays in `awas status`.

With one server, all of this happens there. [More about the score](docs/how-it-works.md).

## Install

### Let an AI do it

Give this to Claude Code or another assistant that can run commands on your server:

```text
Read https://raw.githubusercontent.com/indev-id/awas/main/docs/ai-guide.md and set up awas on
this server. Show me every command that changes something before you run it. Never ask me to
paste a key or webhook here: tell me which file to put it in.
```

[What it is told](docs/ai-guide.md), so you can check it first.

### With Docker

Image: [indevid/awas](https://hub.docker.com/r/indevid/awas).

| Your server | Guide |
| --- | --- |
| Any server with log files | [Docker, step by step](docs/deployment.md#one-server-with-docker) |
| nginx in Docker, behind Cloudflare | [Docker behind Cloudflare](examples/docker-cloudflare/README.md), in 15 minutes |

### Without Docker

[install.sh](install.sh) gets the latest release and checks it. The same command updates awas:

```bash
curl -fsSL https://raw.githubusercontent.com/indev-id/awas/main/install.sh | sudo env AWAS_INSTALL_DIR=/usr/local/bin sh
```

Or build it yourself, with [Rust](https://rustup.rs) 1.89 or newer:

```bash
cargo install --locked --git https://github.com/indev-id/awas --tag v0.3.0
```

```bash
sudo install ~/.cargo/bin/awas /usr/local/bin/
```

## Watch a server

**1. Create the configuration.** It finds your logs:

```bash
sudo mkdir -p /etc/awas && sudo awas init /etc/awas/awas.yaml
```

**2. Check what awas can see**, and what it can't:

```bash
sudo awas doctor
```

**3. Get notified.** Add a channel to `/etc/awas/awas.yaml`:

```yaml
notifications:
  - type: slack
    webhook_url: ${SLACK_WEBHOOK_URL}
```

**4. Keep it running** as a service without root:
[the service, step by step](docs/deployment.md#one-server-with-systemd).

**5. Look at it any time:**

```bash
sudo awas status
```

```bash
sudo awas explain 2
```

## Where it can notify you

<img src="assets/channels/slack.svg" alt="" width="18" height="18" align="texttop"> Slack &nbsp;
<img src="assets/channels/telegram.svg" alt="" width="18" height="18" align="texttop"> Telegram &nbsp;
<img src="assets/channels/webhook.svg" alt="" width="18" height="18" align="texttop"> [Webhook](docs/configuration.md#notifications)

## Watch several servers

One main server has your channels and keys. The others, called agents, only send it what they find,
so an attacker who tries three servers becomes one incident. They can be anywhere: the connection is
encrypted and needs no domain or certificate.

| | Port | |
| --- | --- | --- |
| **Main server** | Incoming TCP 7676 | Open it **only for your agents' addresses**, or use a VPN |
| **Agents** | None | Outgoing connections to port 7676 of the main server |

In short:

```yaml
# /etc/awas/awas.yaml on the main server, then restart awas
agents:
  address: 203.0.113.10   # how agents reach it: an IP address or host name
```

```bash
sudo awas agent add web-1   # on the main server: prints the command for web-1
```

**[Connect servers over the internet, step by step](docs/deployment.md#several-servers)**, with the
firewall, a test of the port, Docker, and what to do when it doesn't connect.

## Enhance it with an LLM

Optional. awas finds, scores and alerts without any AI. With your own key, it also adds:

- **A plain explanation** to each alert, from an LLM: what happened, whether it worked, what to do
- **A second opinion** on unclear cases, from the classifier [Jev](https://typesafe.ai)

Use both, one or none. Secrets and personal data are removed first, and your server's name and the
attacker's address are never sent. An AI can't lower a score or stop an alert.

**1. Put your keys** in `/etc/awas/awas.env`, readable only by root (`chmod 600`):

```
ANTHROPIC_API_KEY=...
TYPESAFE_API_KEY=...
```

**2. Add this** to `/etc/awas/awas.yaml`. With several servers, only on the main one:

```yaml
ai:
  explainer:
    provider: anthropic
    api_key: ${ANTHROPIC_API_KEY}
    model: claude-opus-5-5
  classifier:
    api_key: ${TYPESAFE_API_KEY}
  max_per_hour: 5   # the default, for each of the two
```

**3. Test the keys** with an invented incident, then restart awas:

```bash
sudo sh -c 'set -a; . /etc/awas/awas.env; awas -c /etc/awas/awas.yaml test-ai'
```

### Supported providers

| For | Provider | Setting | Tested with the real service |
| --- | --- | --- | --- |
| Explanation | Anthropic (Claude) | `provider: anthropic` | Yes |
| Explanation | OpenAI | `provider: openai` and a `model` | Not yet |
| Explanation | OpenRouter, Ollama, vLLM, LM Studio and others with an OpenAI-style API | `provider: openai`, a `model` and a `url` | Not yet |
| Second opinion | TypeSafe (Jev) | `classifier` | Yes |

With Ollama on the same server, it costs nothing and nothing leaves the server.
[All settings](docs/configuration.md#ai).

### Tokens and cost

awas asks for an explanation when an incident reaches high or critical, not for every log line.
We recommend **Claude Opus 5.5**, the default. Claude Haiku 5.5 is the cheapest, with slightly
less careful answers in our few tests.

| Model | Tokens in | Tokens out | One answer | 1 a day | 10 a day | 50 a day |
| --- | --- | --- | --- | --- | --- | --- |
| **Claude Opus 5.5** (recommended) | 630–1,260 | 190–320 | $0.008 | $0.24 a month | $2.40 | $12 |
| Claude Sonnet 5.5 | 630–1,260 | 220–300 | $0.004 | $0.11 a month | $1.10 | $5.50 |
| Claude Haiku 5.5 | 630–1,260 | 190–310 | $0.0002 | $0.01 a month | $0.06 | $0.30 |
| Jev (second opinion) | 600–1,050 | free | $0.00003 | under $0.01 a month | $0.01 | $0.04 |

- **An estimate, not a promise.** Measured on 17 December 2026 with three invented incidents, five
  times each. Costs are for the middle one, with 30 days a month and without tax.
- **How many a day** depends on your server. An incident can be asked about twice: at high, and
  again at critical. Jev is also asked about unclear medium ones, so expect more of those.
- **The most it can cost** is set by `max_per_hour`. At the default of 5, every hour, all month,
  Opus would cost about $28 to $40. Alerts still arrive when the limit is reached, only without
  the AI text. Set a spending limit at your provider too.
- **Prices change:** check [Anthropic](https://platform.claude.com/docs/en/about-claude/pricing),
  [TypeSafe](https://typesafe.ai/pricing) and [OpenAI](https://developers.openai.com/api/docs/pricing).

## What it reads

| | |
| --- | --- |
| SSH and accounts | `auth.log` or journald: logins, `sudo`, new users |
| Web servers | nginx, Apache, Caddy, Traefik, HAProxy, Envoy, Tomcat, lighttpd, OpenLiteSpeed, JSON logs |
| Databases | PostgreSQL, MySQL, MariaDB, MongoDB, Redis |
| Containers | Log files of Docker and Kubernetes |

Some need a setting first: [Configuration](docs/configuration.md#sources).

## What it doesn't do

awas doesn't block anyone; use it next to fail2ban or CrowdSec. Access logs don't contain POST
bodies, so many attacks through forms are invisible. [The full list](docs/how-it-works.md#what-it-cannot-see)
is short and worth reading.

## Commands

| Command | What it does |
| --- | --- |
| `awas scan FILE…` | Check log files once, no setup. `-` reads standard input |
| `awas init` | Create `awas.yaml` with the logs it finds |
| `awas doctor` | What awas can see, and what it can't |
| `awas watch` | Keep watching and alert |
| `awas status` | Is it running, and what did it find |
| `awas explain ID` | Where a score comes from, and what to do |
| `awas resolve ID` | Mark an incident as handled. Quiet ones resolve by themselves after a day |
| `awas agent add NAME` | Let another server report to this one |
| `awas ignore add` | Stop scoring something harmless, such as your uptime monitor |
| `awas test-notify` | Send a test message |

The rest is in `awas help`.

## Read more

[Deployment](docs/deployment.md) ·
[Configuration](docs/configuration.md) ·
[How it works](docs/how-it-works.md) ·
[Docker behind Cloudflare](examples/docker-cloudflare/README.md) ·
[Let an AI set it up](docs/ai-guide.md)

Planned: Discord, Microsoft Teams and email, and watching new SSH keys, cron jobs and shell history.
awas is at 0.x: it works, but commands and configuration can still [change](CHANGELOG.md).

## Join in

Found a false alarm, or an attack awas missed?
[Open an issue](https://github.com/indev-id/awas/issues/new/choose). Want to help? Start with
[Contributing](CONTRIBUTING.md). Found a security problem? [Report it privately](SECURITY.md).

awas is free software under the [GPL-3.0-or-later](LICENSE): use it, change it and share it, also at
work. If you pass on a changed version, share its source too.

## Made by Indev

<a href="https://indev.id/en"><img src="assets/brand/indev-mark.svg" alt="Indev" width="40"></a>

Made by [Indev](https://indev.id/en), a digital product studio in Indonesia.
From Developer to Developer. Also try [Ronda](https://github.com/indev-id/ronda), which tells you
which vulnerabilities your software has.
