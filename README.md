# awas

**Your server is attacked all day. awas tells you when it matters, and why.**

*Awas* is Indonesian for "watch out". It reads your SSH and web logs, scores who is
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
- **AI if you want it**: [your own key](docs/configuration.md#ai), or a local model. It can't hide an attack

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

1. **Find.** Fixed rules look for attacks in SSH and web logs. Secrets and personal
   data are removed before anything is stored or sent.
2. **Score.** All findings about one attacker become one incident. Attempts add points, and
   evidence that something worked makes it critical.
3. **Ask AI**, if you want to. It can raise a level to high or explain an incident. It can't
   lower a score or stop an alert.
4. **Alert** for high and critical. The rest stays in `awas status`.

With one server, all of this happens there. [More about the score](docs/how-it-works.md).

## Try it

```bash
sudo awas scan /var/log/auth.log /var/log/nginx/access.log
```

No setup, and nothing is changed. Compressed logs work too:

```bash
zcat /var/log/nginx/access.log.*.gz | awas scan -
```

## Install

Linux and macOS ([read the script](install.sh)):

```bash
curl -fsSL https://raw.githubusercontent.com/indev-id/awas/main/install.sh | sudo AWAS_INSTALL_DIR=/usr/local/bin sh
```

Without `sudo` and the setting, it goes to `~/.local/bin`, where `sudo awas` can't find it.

With [Rust](https://rustup.rs) 1.89 or newer:

```bash
cargo install --locked --git https://github.com/indev-id/awas
```

With Docker, see [docker-compose.yml](docker-compose.yml).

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
