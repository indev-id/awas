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
- **Light**: one program of about 7 MB, around 20 MB of memory, no open ports
- **Private**: nothing leaves your server except the alerts you set up
- **AI if you want it**: [your own key](docs/configuration.md#ai), or a local model. It can't hide an attack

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

## What it doesn't do

awas doesn't block anyone; use it next to fail2ban or CrowdSec. Access logs don't contain POST
bodies, so many attacks through forms are invisible. [The full list](docs/how-it-works.md#what-it-cannot-see)
is short and worth reading.

## Next

- Discord, Microsoft Teams and email
- Several servers: agents that report to one host, so keys and channels are set up once
- New SSH keys, cron jobs and shell history

awas is at 0.x: commands and configuration can still [change](CHANGELOG.md).

[How it works](docs/how-it-works.md) · [Configuration](docs/configuration.md) ·
[Contributing](CONTRIBUTING.md) · [Security](SECURITY.md) · [GPL-3.0-or-later](LICENSE)
