# Set up awas on a Docker server behind Cloudflare

For a server where nginx runs in Docker and Cloudflare is in front. It takes about 15 minutes. awas
only reads logs and sends alerts: it blocks nobody and changes nothing in your apps.

**You need:** SSH access with `sudo`, Docker with Compose v2, about 2 GB of free disk for
the first build, and a [Slack incoming webhook](https://api.slack.com/messaging/webhooks).

| File | What it is |
| --- | --- |
| [cloudflare.conf](cloudflare.conf) | For nginx, so logs show the visitor instead of Cloudflare |
| [docker-compose.yml](docker-compose.yml) | Runs awas, built from GitHub |
| [awas.yaml](awas.yaml) | What awas reads, and where alerts go |

## 1. Get the files

```bash
git clone https://github.com/indev-id/awas.git
cp -r awas/examples/docker-cloudflare ~/awas-setup
cd ~/awas-setup
```

## 2. Let nginx log the real visitor

Add two volumes to the nginx service in **its own** compose file. Use the full path of
`cloudflare.conf`:

```yaml
services:
  nginx:
    volumes:
      - /home/YOU/awas-setup/cloudflare.conf:/etc/nginx/conf.d/cloudflare.conf:ro
      - /var/log/nginx:/var/log/nginx
```

Create the container again, which interrupts the site for a few seconds:

```bash
docker compose up -d nginx
```

`docker logs` no longer shows requests after this. They are in `/var/log/nginx/access.log`.

**Check:** open the site through its normal address, then look at the last line. It must start with
your own public address, not one of [Cloudflare's](https://www.cloudflare.com/ips/):

```bash
sudo tail -n 1 /var/log/nginx/access.log
```

| What you see | What to do |
| --- | --- |
| A Cloudflare address | nginx did not load `cloudflare.conf`. Its `nginx.conf` must include `/etc/nginx/conf.d/*.conf` |
| `172.…` or `10.…` | Something else is in front of nginx, such as Cloudflare Tunnel. Add its network to `cloudflare.conf`, for example `set_real_ip_from 172.18.0.0/16;`, and restart nginx |
| No file | nginx logs somewhere else. Look for `access_log` in its configuration |

## 3. Configure awas

Create `.env` in `~/awas-setup`. Never commit it:

```bash
SLACK_WEBHOOK_URL=https://hooks.slack.com/services/...
```

In `awas.yaml`, add your office, VPN, uptime monitors and other servers to `allowlist`. If the
server has no `/var/log/auth.log`, remove the `ssh` source. Many new systems only use journald,
which awas cannot read from a container.

## 4. Start and check

```bash
docker compose up -d --build
```

The first build takes a few minutes. Then:

```bash
docker compose exec awas awas doctor
```

Every source must say `ok`.

```bash
docker compose exec awas awas test-notify
```

A test message must arrive in Slack.

**Try a harmless attack** from a computer that is not in the allowlist. Replace the address:

```bash
curl "https://dev.example.com/?id=1%27%20UNION%20SELECT%201,2--"
```

```bash
docker compose exec awas awas status
```

Your public address must be in the list. There is no Slack message, because one failed attempt is
not worth one. If the list stays empty, Cloudflare may have blocked the request first.

## 5. Close the way around Cloudflare

Anyone who knows the server's own address can skip Cloudflare. Allow ports 80 and 443 only from
[Cloudflare's addresses](https://www.cloudflare.com/ips/), in the firewall of your **provider**.
`ufw` does not stop traffic to ports that Docker publishes. Databases should have no public port.

## 6. Rotate the logs

nginx in Docker does not limit its log files. Create `/etc/logrotate.d/nginx-docker`, unless there
is already a file there for `/var/log/nginx`:

```
/var/log/nginx/*.log {
    daily
    rotate 14
    compress
    delaycompress
    missingok
    notifempty
    copytruncate
}
```

## Every day

| | |
| --- | --- |
| Who is attacking | `docker compose exec awas awas status` |
| Why one has its score | `docker compose exec awas awas explain <ID>` |
| Follow what awas does | `docker compose logs -f awas` |
| After changing `awas.yaml` | `docker compose restart awas` |
| After changing `.env` | `docker compose up -d` |
| Update | `docker compose build --pull --no-cache && docker compose up -d` |
| Remove awas and its data | `docker compose down -v` |

Run these in `~/awas-setup`.

| Alert | Meaning |
| --- | --- |
| `high` | A file that may be exposed, or somebody who keeps attacking your app. Look at it today |
| `critical` | Evidence that something worked. Look at it now |
| `[BLIND]` | awas cannot read a log, so it may miss attacks. Run `doctor` |

A false alarm? Add the address to `allowlist` if it is yours, or
[ignore](../../docs/configuration.md#ignoring-findings) just that finding. Otherwise keep the output of `explain`
and [open an issue](https://github.com/indev-id/awas/issues), without private data.

## Also watch databases

Their logs must be files below `/var/log` too. Then add them to `awas.yaml`:

```yaml
sources:
  - type: database   # Redis, MongoDB, PostgreSQL, MySQL or MariaDB
    path: /var/log/postgresql/*.log
```

Some of them log almost nothing without extra settings:
[what each one needs](../../docs/configuration.md#databases).
