# awas

**Your server is attacked all day. awas tells you when it matters, and why.**

awas reads SSH, web and database logs, scores who is behind an attack, and stays quiet about the
noise. Alerts go to Slack, Telegram or a webhook. No account and no AI needed.

## Try it

```bash
docker run --rm --network none -u 0 -v /var/log:/var/log:ro indevid/awas scan /var/log/auth.log
```

Your logs are read-only, and without a network nothing can leave.

## Keep watching

Create `awas.yaml`:

```yaml
server: web-1
data_dir: /data
sources:
  - type: ssh
    path: /var/log/auth.log
  - type: web
    path: /var/log/nginx/*access.log
notifications:
  - type: slack
    webhook_url: ${SLACK_WEBHOOK_URL}
```

Put `SLACK_WEBHOOK_URL=…` into `.env`, then start it. Group 4 is `adm`, which may read logs on Debian
and Ubuntu:

```bash
docker run -d --name awas --restart unless-stopped --read-only --cap-drop ALL --group-add 4 --env-file .env -v "$PWD/awas.yaml:/etc/awas/awas.yaml:ro" -v /etc/localtime:/etc/localtime:ro -v /var/log:/var/log:ro -v awas-data:/data indevid/awas
```

```bash
docker exec awas awas doctor
```

## About the image

| | |
| --- | --- |
| Tags | A version such as `0.2.0`, `0.2` for its latest fixes, or `latest` |
| Platforms | `linux/amd64`, `linux/arm64` |
| Size | About 20 MB |
| Memory | About 20 MB |
| Security | No shell, runs as user 65532. Opens port 7676 only as a main server for other servers |

awas is at 0.x: commands and configuration can still change.

## Links

[Source and documentation](https://github.com/indev-id/awas) ·
[Deployment, also for several servers](https://github.com/indev-id/awas/blob/main/docs/deployment.md) ·
[Configuration](https://github.com/indev-id/awas/blob/main/docs/configuration.md) ·
[Report a problem](https://github.com/indev-id/awas/issues)

Free software under the GPL-3.0-or-later. Made by [Indev](https://indev.id/en), from Developer to
Developer.
