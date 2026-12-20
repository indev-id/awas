# How awas works

```
log files, journald -> parse -> detect -> score -> save -> alert
```

With [agents](configuration.md#agents), each server parses and detects, and the main server does
the rest.

## Incidents

Alerts are about incidents, not lines. Each source has at most one open incident: an address,
an attacked account (`account:root`) or a local user (`user:bob`).

**An incident is resolved** after 24 hours without new activity (`resolve_after_hours`), or when you
run `awas resolve <ID>`. Either way it is closed: if the source comes back, that is a new incident,
with its own alert. `awas status` shows open incidents, and `--all` also the resolved ones.

| Command | |
| --- | --- |
| `awas resolve 110 115 --note "blocked"` | Resolve these. The note appears in `awas explain` |
| `awas resolve --up-to low` | Resolve every open incident of level low |
| `awas reopen 110` | Undo `resolve`. New activity is still a new incident |

IPv6 addresses are grouped by /64, because one customer owns that whole range.

With agents, the same address on several servers is one incident. Accounts are kept apart:
`user:bob@web-1`.

## The score

| Level | Score | Meaning |
| --- | --- | --- |
| low | 0 to 19 | A probe or two |
| medium | 20 to 49 | Random scanning and password guessing, however varied. Nothing suggests it works |
| high | 50 to 79 | A possible exposure, or somebody who keeps attacking your app |
| critical | 80 to 100 | **Evidence that something worked** |

1. Every hit adds the rule's points, and double when the server answered 2xx.
2. Each rule has a cap, so a thousand identical attempts are not a thousand times worse.
3. Points halve every hour. The incident keeps its highest score.
4. Random scanning and password guessing stop at 49, because every server on the internet gets
   them all day. It takes **100 attacks on the input of pages that exist**, such as SQL
   injection in `/item?id=`, to make it high. Lists of files and paths don't count for this: scanners
   send hundreds of them to everybody. Your own rules, and what happens on the server itself, are not limited to 49.
5. Attempts alone stop at 79.
6. Evidence sets a minimum score: a password login after 10 or more failures, a new user after
   such a login, a web shell in use after an exploit attempt, a new account with UID 0.

`awas explain <ID>` shows this for one incident.

## What it detects

| Where | What |
| --- | --- |
| Web requests | SQL and NoSQL injection, cross-site scripting, path traversal, command injection, server-side request forgery, Log4Shell, Shellshock, other known exploit paths, and databases or tools that should not be public |
| Web behaviour | Sensitive files, CMS probes, scanners, bursts of missing pages, web shells, login brute force and a login that follows it |
| SSH | Brute force, many usernames, one account from many addresses, success after failures, root with a password, a new address |
| Databases | Failed logins and success after them, takeover of Redis, deleted databases, missing access control. [Each logs only a part](configuration.md#databases) |
| Accounts | Denied sudo, first sudo, new users, administrator activity after a suspicious login |

`awas rules` lists them with their MITRE ATT&CK technique.

## What it cannot see

- **POST bodies.** Access logs don't contain them, so most injection through forms is invisible.
- **A failed web login that looks like a success.** awas knows 4xx answers and WordPress. A site
  that answers a wrong password with 200 or a redirect hides brute force.
- **Which page was sent.** Some sites answer every address with the same page. awas recognises that
  by its size, but the first one or two probes may look like a leaked file.
- **Whether an attack inside a parameter worked.** Sites ignore parameters they don't know, so
  `/?id=...` is answered with 200 either way. It adds points, but never counts as a success.
- **Shell commands, new SSH keys, cron jobs, processes.** Planned.
- **Queries in a database, and wrong passwords for Redis.** They are not logged.
- **Mail, FTP, message queues, Elasticsearch's own log, IIS.** Not supported.
- **Unknown exploits, abuse of business logic, phishing**, and theft through valid accounts.
- **Anything after an attacker has root.** They can stop awas or edit the logs.

awas is an early warning, not a firewall and not a replacement for updates.

## Safety

- It runs without root and sends nothing except your alerts. It opens a port only on a main server.
- Secrets and personal data are removed by fixed code, before anything is stored, sent to the main
  server, shown in an alert or given to an AI. An AI never does this, because it would have to see
  the secret first.
  - **Web requests:** every value becomes `[redacted]`, unless it contains attack code or has a
    harmless name such as `id` or `file`.
  - **Everywhere:** passwords, tokens, known key formats, random-looking text, email addresses, and
    long numbers such as phone and card numbers are removed.
  - **sudo:** only the program is shown, never its arguments.
  - **What can still get through:** a secret that looks like an ordinary word, inside attack code. Samples are also cut at 200 characters.
- Unknown SSH usernames are not stored: people sometimes type their password there.
- Control characters are removed, and addresses in alerts can't be clicked.
- Lines, memory and the number of remembered sources are limited.
- Positions and incidents are saved together, so a restart neither skips nor repeats lines.
- With a full disk, awas keeps watching and alerting from memory, and tells you about the disk.
