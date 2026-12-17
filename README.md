# awas

**Your server is attacked all day. awas tells you when it matters, and why.**

*Awas* is Indonesian for "watch out". It reads your SSH, web and database logs, scores who is
behind them, and stays quiet about the noise. One failed probe is nothing. A password that
works after 34 failures is an alert.

```
   ID  LEVEL     SCORE  SOURCE          EVENTS  WHAT
    2  critical     95  198.51.100.23       37  Administrator activity after a suspicious login +2 more
    4  high         79  192.0.2.44          14  SQL injection attempt +5 more
    1  medium       22  192.0.2.201          7  Failed SSH logins +1 more
```

- **Scored, not just matched**: how often, how many kinds, and above all whether it worked
- **Explained**: every point and what to do next, without any AI or account
- **Light**: one program of about 8 MB, around 20 MB of memory. Only a main server opens a port
- **One place for many servers**: [agents](#watch-several-servers) need no keys or channels of their own
- **Private**: nothing leaves your servers except the alerts you set up
- **AI if you want it**: [your own key](#enhance-it-with-an-llm), or a local model. It can't hide an attack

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

**Docker, behind Cloudflare?** Follow [this guide](examples/docker-cloudflare/README.md), from start
to finish in 15 minutes. Everything else below is for servers without Docker.

There is no release yet, so build awas with [Rust](https://rustup.rs) 1.89 or newer:

```bash
cargo install --locked --git https://github.com/indev-id/awas
```

```bash
sudo install ~/.cargo/bin/awas /usr/local/bin/
```

From the first release on, [install.sh](install.sh) and [docker-compose.yml](docker-compose.yml) get
a ready-made program instead.

## Try it

```bash
sudo awas scan /var/log/auth.log /var/log/nginx/access.log
```

No setup, and nothing is changed. Compressed logs work too:

```bash
zcat /var/log/nginx/access.log.*.gz | awas scan -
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

**3. Add a channel** in `/etc/awas/awas.yaml`: Slack, Telegram or a
[webhook](docs/configuration.md#notifications). Then run it as a service without root, with
[packaging/awas.service](packaging/awas.service).

**4. Look at it any time:**

```bash
sudo awas status
```

```bash
sudo awas explain 2
```

## Watch several servers

Set up one main server as above, with your channels and keys. The others only send it what they
find. An attacker who tries three servers becomes one incident.

**1. On the main server**, add this to `/etc/awas/awas.yaml`, restart awas, and let the other
servers reach TCP port 7676:

```yaml
agents:
  address: awas.example.com   # or an IP address
```

**2. Still there**, get a join command for each server:

```bash
sudo awas agent add web-1
```

**3. On web-1**, install awas, run the join command, and start the
[service](packaging/awas.service). It finds the logs by itself. Nothing else to set up.

`awas status` on the main server shows every server, and you get an alert when one goes silent.
[More about agents](docs/configuration.md#agents).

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

## What it doesn't do

awas doesn't block anyone; use it next to fail2ban or CrowdSec. Access logs don't contain POST
bodies, so many attacks through forms are invisible. [The full list](docs/how-it-works.md#what-it-cannot-see)
is short and worth reading.

## Next

- Discord, Microsoft Teams and email
- New SSH keys, cron jobs and shell history

awas is at 0.x: commands and configuration can still [change](CHANGELOG.md).

[How it works](docs/how-it-works.md) · [Configuration](docs/configuration.md) ·
[Contributing](CONTRIBUTING.md) · [Security](SECURITY.md) · [GPL-3.0-or-later](LICENSE)
