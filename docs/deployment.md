# Deployment

| You have | Read |
| --- | --- |
| One server, programs installed on it | [One server with systemd](#one-server-with-systemd) |
| One server, Docker | [One server with Docker](#one-server-with-docker) |
| nginx in Docker, behind Cloudflare | [Its own guide](../examples/docker-cloudflare/README.md) |
| Two servers or more | One of the above on each, then [several servers](#several-servers) |

## One server with systemd

**1. Install awas** to `/usr/local/bin/awas`, as in the [README](../README.md#without-docker).

**2. Create the configuration** and check it. Every source must say `ok`:

```bash
sudo mkdir -p /etc/awas && sudo awas init /etc/awas/awas.yaml
```

```bash
sudo awas doctor
```

**3. Put secrets in their own file**, which only root can read:

```bash
sudo install -m 600 /dev/null /etc/awas/awas.env
```

```bash
sudo nano /etc/awas/awas.env
```

```
SLACK_WEBHOOK_URL=https://hooks.slack.com/services/...
```

Then use it in `/etc/awas/awas.yaml`, instead of the line `notifications: []`:

```yaml
notifications:
  - type: slack
    webhook_url: ${SLACK_WEBHOOK_URL}
```

**4. Start the service.** It runs without root and can only read logs:

```bash
sudo curl -fsSL https://raw.githubusercontent.com/indev-id/awas/main/packaging/awas.service -o /etc/systemd/system/awas.service
```

```bash
sudo systemctl daemon-reload && sudo systemctl enable --now awas
```

**5. Check it:**

```bash
sudo awas status
```

```bash
sudo sh -c 'set -a; . /etc/awas/awas.env; awas -c /etc/awas/awas.yaml test-notify'
```

| | |
| --- | --- |
| After changing `awas.yaml` or `awas.env` | `sudo systemctl restart awas` |
| What awas itself says | `journalctl -u awas` |
| Update | Install the new program the same way, then restart |
| Remove | `sudo systemctl disable --now awas`, then delete `/etc/awas`, `/var/lib/private/awas`, `/var/lib/awas`, the service file and the program |

## One server with Docker

journald can't be read from a container, so the server needs log files such as `/var/log/auth.log`.

**1. Get the image:**

```bash
docker pull indevid/awas
```

**2. Make a folder** with the compose file:

```bash
mkdir -p ~/awas && cd ~/awas && curl -fsSLO https://raw.githubusercontent.com/indev-id/awas/main/docker-compose.yml
```

**3. Create `awas.yaml` next to it**, before the first start. Remove the sources you don't have:

```yaml
server: web-1        # shown in alerts
data_dir: /data      # keep this line

sources:
  - type: ssh
    path: /var/log/auth.log
  - type: web
    path: /var/log/nginx/*access.log

notifications:
  - type: slack
    webhook_url: ${SLACK_WEBHOOK_URL}
```

**4. Create `.env`** in the same folder, and never commit it:

```
SLACK_WEBHOOK_URL=https://hooks.slack.com/services/...
```

**5. Start and check.** Every source must say `ok`:

```bash
docker compose up -d
```

```bash
docker compose exec awas awas doctor
```

```bash
docker compose exec awas awas test-notify
```

Is a file not readable? Look at its group with `ls -ln /var/log/nginx`, and add that number to
`group_add` in `docker-compose.yml`.

| | |
| --- | --- |
| What it found | `docker compose exec awas awas status` |
| After changing `awas.yaml` | `docker compose restart awas` |
| After changing `.env` or `docker-compose.yml` | `docker compose up -d` |
| Update | `docker compose pull`, then `docker compose up -d` |
| Remove awas and its data | `docker compose down -v` |

## Several servers

One **main server** scores, alerts and has the keys. Every other server is an **agent** that sends it
what it finds. They don't have to be in one network: this works over the internet, between different
providers.

```mermaid
flowchart LR
    a["<b>web-1</b>, agent<br/>198.51.100.20<br/>no open port"]
    b["<b>db-1</b>, agent<br/>198.51.100.30<br/>no open port"]
    fw{{"<b>Firewall</b><br/>TCP 7676, only from<br/>198.51.100.20 and .30"}}
    m["<b>Main server</b><br/>203.0.113.10"]
    s["Slack, Telegram<br/>or webhook"]
    a -->|"encrypted"| fw
    b -->|"encrypted"| fw
    fw --> m
    m --> s
```

| | Main server | Agent |
| --- | --- | --- |
| Incoming | TCP 7676, from the agents only | Nothing |
| Outgoing | HTTPS to Slack, Telegram or your webhook | TCP 7676 to the main server |
| Needs a fixed public address | Yes, or a host name | No, but without one you need a VPN or a wider rule |
| Keys and channels | Here | None |

**What travels:** findings with secrets removed, and the names and errors of log files. Never whole
logs. **How it is protected:** TLS 1.3. The join code holds the main server's fingerprint, so an agent
talks to that server and no other. Nobody can report without a code.

Strangers who reach the port can do little, but there is no reason to let them try. We strongly
recommend one of these:

| | |
| --- | --- |
| **Firewall** | Allow port 7676 only from the public addresses of your agents. Steps below |
| **VPN** | Best if addresses change or you have many servers. [What is different](#with-a-vpn) |

### 1. Find the addresses

On **each agent**. This is the address the main server will see:

```bash
curl -4 https://ifconfig.me
```

A server behind a NAT gateway or load balancer shows the gateway's address, and that is the right one
for the firewall. Run the same on the main server: agents will connect to that address.

### 2. Prepare the main server

Add this to `awas.yaml`:

```yaml
agents:
  address: 203.0.113.10   # the main server's public address, or a host name
```

> **A host name behind Cloudflare** must be set to *DNS only* (grey cloud). Cloudflare's proxy does
> not pass port 7676.

With systemd, restart it and check that it listens:

```bash
sudo systemctl restart awas && sleep 2 && sudo ss -ltn | grep 7676
```

With Docker, first remove the `#` in front of `ports: ["7676:7676"]` in `docker-compose.yml`, then:

```bash
docker compose up -d && docker compose restart awas
```

### 3. Open the port for your agents only

**First at your provider**, if it has a firewall (AWS, DigitalOcean, Hetzner, Google Cloud and most
others do). Add an incoming rule for each agent:

| Protocol | Port | Source |
| --- | --- | --- |
| TCP | 7676 | `198.51.100.20/32` |

Not `0.0.0.0/0`, which means everybody.

**Then on the server**, if it has its own firewall. With `ufw`:

```bash
sudo ufw allow from 198.51.100.20 to any port 7676 proto tcp
```

With `firewalld`:

```bash
sudo firewall-cmd --permanent --add-rich-rule='rule family=ipv4 source address=198.51.100.20 port port=7676 protocol=tcp accept' && sudo firewall-cmd --reload
```

> **Docker goes around `ufw` and `firewalld`:** a port in `ports:` is open to everybody, whatever they
> say. With Docker, use your provider's firewall or a VPN.

### 4. Test the port

On the **agent**:

```bash
nc -vz -w 5 203.0.113.10 7676
```

| Answer | Meaning |
| --- | --- |
| `succeeded` | Go on |
| `timed out` | A firewall is in the way. Check both firewalls of step 3, and the address of step 1 |
| `refused` | The firewall is fine, but awas doesn't listen. Repeat step 2 |

Also try it from a computer that is **not** an agent, such as your laptop. It must time out.

### 5. Connect each agent

On the **main server**, with one name per agent:

```bash
sudo awas agent add web-1
```

With Docker: `docker compose exec awas awas agent add web-1`. It prints a command that works once,
within a day. Treat it like a password.

On the **agent with systemd**, [install awas](../README.md#without-docker) and run that command. It
creates the configuration and finds the logs:

```bash
sudo awas join awas1-...
```

Then start the service:

```bash
sudo curl -fsSL https://raw.githubusercontent.com/indev-id/awas/main/packaging/awas.service -o /etc/systemd/system/awas.service
```

```bash
sudo systemctl daemon-reload && sudo systemctl enable awas && sudo systemctl restart awas
```

On the **agent with Docker**, do steps 1 to 3 of [one server with Docker](#one-server-with-docker),
without `notifications` and without opening a port. Then:

```bash
docker compose run --rm awas join awas1-...
```

```bash
docker compose up -d && docker compose restart awas
```

### 6. Check it

On the agent, `sudo awas status` must show this:

```
Reports to 203.0.113.10:7676 as web-1: last contact 5s ago
```

On the main server, `sudo awas agent list` must show this:

```
  web-1  online  last report 5s ago  0.1.0
```

The main server alerts you when an agent is silent for 5 minutes.

### When it doesn't connect

`sudo awas status` on the agent says why:

| Message | What to do |
| --- | --- |
| `did not answer in time` | A firewall, or a wrong address. Step 4 |
| `refused the connection` | awas isn't running on the main server, or has no `agents` section |
| `the host was not found` | The host name in `agents.address` is wrong or has no DNS record |
| `is not the main server that made the join code` | Something else answers at this address, or the main server lost its data. Connect again with a new code |
| `the join code was used already or is older than a day` | Run `agent add` again, with the same name |
| `this agent was removed` | The same, if you want it back |
| `its clock is off by … minutes`, on the main server | Turn on time synchronisation on the agent: `sudo timedatectl set-ntp true` |

Nothing is lost meanwhile: an agent keeps up to 50,000 findings and sends them later.

### With a VPN

With Tailscale, WireGuard or your provider's private network, the port is never public. Use the
main server's address **inside the VPN**, for both settings:

```yaml
agents:
  address: 100.64.0.10
  listen: 100.64.0.10:7676
```

With Docker, leave out `listen` and bind the port instead: `ports: ["100.64.0.10:7676:7676"]`.

Then skip step 3, and continue with step 4.

### Another port, or IPv6

Does the agent's network only allow outgoing port 443? Let the main server use that, if nothing else
does: `address: 203.0.113.10:443` and `listen: 0.0.0.0:443`. awas can't share it with a web server.
With Docker, `ports: ["443:7676"]` is enough, without `listen`. With systemd, allow the low port with
`sudo systemctl edit awas`, then restart:

```ini
[Service]
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
```

awas listens on IPv4. For IPv6 as well, set `listen: "[::]:7676"` and allow the agents' IPv6 addresses
in the firewall too.

### Two lists that are easy to confuse

| | What it does | Put there |
| --- | --- | --- |
| **The firewall's allowed addresses** | Who can reach port 7676 | Your agents |
| **`allowlist` in `awas.yaml`** | Whose requests are never scored, on all servers | Your office, uptime monitors, and servers that call each other |

An address in `allowlist` can attack you without an alert. Keep that list short, and use
[`ignore`](configuration.md#ignoring-findings) for something narrower, such as one path. Agents don't need
to be in it to report.

### Changing things later

| | |
| --- | --- |
| An agent gets a new address | Change the firewall rule. Nothing in awas |
| The main server gets a new address | Change `agents.address`, then connect every agent again: the address is in the join code |
| Remove an agent | `sudo awas agent remove web-1` on the main server, then `sudo awas leave` on the agent, and restart awas there |
| Update | The main server first, then the agents |

## Who watches awas?

If the server with awas is down, it can't tell you. Create a check at an uptime service that expects a
request every minute, and put its address in `awas.yaml`:

```yaml
alerts:
  ping_url: https://example.com/your-check
```

awas also alerts when it can't read a log or an agent goes silent.
