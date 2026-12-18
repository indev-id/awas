#!/bin/sh
# Attacks real servers in containers and checks what awas says about it.
#   sh tests/lab/run.sh          run and clean up
#   KEEP=1 sh tests/lab/run.sh   leave everything running
set -eu
cd "$(dirname "$0")"
dc() { docker compose --profile agents "$@"; }
[ -n "${KEEP:-}" ] || trap 'dc down -v --timeout 2 >/dev/null 2>&1' EXIT
failed=0
on() { who=$1; shift; dc exec -T "$who" sh -c "$*" </dev/null >/dev/null 2>&1 || true; }
check() { # name, expected, actual
    if [ "$2" = "$3" ]; then echo "  ok    $1: $3"; else echo "  FAIL  $1: expected '$2', got '$3'"; failed=1; fi
}
ask() { dc exec -T "${from:-awas}" awas status --json </dev/null | python3 -c "
import json, sys
d = json.load(sys.stdin); ip = '172.31.99.$1'
i = next((i for i in d['incidents'] if i['source'] == ip), None)
print($2)"; }
level() { ask "$1" "i['level'] if i else 'none'"; }
SSH="-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o PreferredAuthentications=password -o NumberOfPasswordPrompts=1"

dc down -v --timeout 2 >/dev/null 2>&1 || true
dc build -q
dc up -d --quiet-pull ssh nginx apache caddy hook awas main visitor maya scanner prober intruder guesser late >/dev/null 2>&1
sleep 4
for name in agent-ssh agent-web; do
    code=$(dc exec -T main awas agent add "$name" </dev/null | grep -o 'awas1-.*')
    dc run --rm -T "$name" join "$code" </dev/null 2>/dev/null
done
dc up -d agent-ssh agent-web >/dev/null 2>&1
sleep 4

echo "Ordinary people"
on visitor 'for i in $(seq 15); do for h in nginx apache caddy; do curl -s "http://$h/" "http://$h/?q=student+union+select+committee&page=$i"; done; done; curl -s http://nginx/favicon.ico'
on maya "for p in oops oops2 correct-horse; do sshpass -p \$p ssh $SSH maya@ssh true 2>/dev/null; done"

echo "Attackers"
on scanner 'for p in "/.env" "/?id=1%27%20UNION%20SELECT%201,2--" "/?f=../../../../etc/passwd" "/?password=hunter2&x=%3Cscript%3E" "/?c=%24(id)"; do curl -s -A sqlmap/1.8 "http://nginx$p"; done'
on prober 'for p in /.env /.git/config /backup.sql /uploads/x.php; do curl -s "http://caddy$p"; done; curl -s http://apache/wp-login.php'
on guesser "for u in admin oracle test pi git S3cretTyped; do sshpass -p x ssh $SSH \$u@ssh true 2>/dev/null; done"
on guesser 'for i in $(seq 25); do curl -s -X POST http://nginx/login; done'
on intruder "for i in \$(seq 12); do sshpass -p wrong\$i ssh $SSH deploy@ssh true 2>/dev/null; done; sshpass -p letmein ssh $SSH deploy@ssh 'sudo useradd -m support2' 2>/dev/null"
sleep 4

check "visitor" none "$(level 10)"
check "maya, who mistyped twice" low "$(level 11)"
check "scanner, who got a real .env" high "$(level 66)"
check "scanner's evidence" "/.env" "$(ask 66 "i['evidence'][0].split()[0]")"
check "prober of a single-page app" medium "$(level 67)"
check "guesser at two doors, SSH and web" medium "$(level 78)"
check "intruder" critical "$(level 77)"
check "intruder's new user is linked" True "$(ask 77 "any('support2' in e for e in i['evidence'])")"
check "intruder's sudo is linked" True "$(ask 77 "any('ran sudo' in e for e in i['evidence'])")"
check "lines not understood" 0 "$(ask 0 "sum(s['unknown'] for s in d['sources'].values())")"
check "sources with an error" 0 "$(ask 0 "sum(s['error'] is not None for s in d['sources'].values())")"
check "secrets stored" 0 "$(dc exec -T awas awas status --json </dev/null | grep -c -E 'hunter2|S3cretTyped' || true)"

echo "The same attacks, seen by two agents and scored on the main server"
for i in 10 11 66 67 77 78; do
    check "172.31.99.$i: same level as without agents" "$(level $i)" "$(from=main level $i)"
done
check "intruder was seen on" "agent-ssh" "$(from=main ask 77 "','.join(i['servers'])")"
check "guesser was seen on" "agent-ssh,agent-web" "$(from=main ask 78 "','.join(i['servers'])")"
check "agents online" 2 "$(from=main ask 0 "sum(a['online'] for a in d['agents'])")"
check "secrets stored on the main server" 0 "$(dc exec -T main awas status --json </dev/null | grep -c -E 'hunter2|S3cretTyped' || true)"
dc stop --timeout 5 agent-ssh >/dev/null 2>&1
stopped=$(date +%s)

echo "Log rotation while running"
on nginx 'mv /logs/access.log /logs/access.log.1 && nginx -s reopen 2>/dev/null'
on late 'curl -s "http://nginx/?id=1%27%20UNION%20SELECT%201,2--"'
sleep 4
check "attack after rotation" 1 "$(ask 79 "i['events'] if i else 0")"

echo "awas is down during an attack and a rotation"
before=$(ask 77 "i['events']")
dc stop --timeout 5 awas >/dev/null 2>&1
on late 'curl -s "http://nginx/?id=2%27%20UNION%20SELECT%201,2--"'
on nginx 'mv /logs/access.log /logs/access.log.1 && nginx -s reopen 2>/dev/null'
on late 'curl -s "http://nginx/?id=3%27%20UNION%20SELECT%201,2--"'
dc start awas >/dev/null 2>&1
sleep 5
check "nothing missed" 3 "$(ask 79 "i['events'] if i else 0")"
check "nothing counted twice" "$before" "$(ask 77 "i['events']")"

echo "awas is killed"
dc kill -s KILL awas >/dev/null 2>&1
on late 'curl -s "http://nginx/?id=4%27%20UNION%20SELECT%201,2--"'
dc start awas >/dev/null 2>&1
sleep 5
check "nothing missed or repeated" 4 "$(ask 79 "i['events'] if i else 0")"

echo "The main server is down"
dc stop --timeout 5 main >/dev/null 2>&1
before=$(level 79 >/dev/null; ask 79 "i['events']")
on late 'curl -s "http://nginx/?id=5%27%20UNION%20SELECT%201,2--"'
sleep 3
dc kill -s KILL agent-web >/dev/null 2>&1
on late 'curl -s "http://nginx/?id=6%27%20UNION%20SELECT%201,2--"'
dc start agent-web main >/dev/null 2>&1
sleep 20
check "nothing missed or repeated, as without agents" "$((before + 2)) $((before + 2))" "$(ask 79 "i['events']") $(from=main ask 79 "i['events']")"
while [ $(($(date +%s) - stopped)) -lt 150 ]; do sleep 2; done
# The main server restarted, so it gives agents two new minutes.
sleep 60
check "stopped agent is noticed" 1 "$(dc logs --no-log-prefix hook | grep -c '^MAIN Awas .SILENT. agent-ssh')"

check "every message says Awas" 0 "$(dc logs --no-log-prefix hook | grep -c '^UNBRANDED' || true)"

echo "Alerts"
alerts=$(dc logs --no-log-prefix hook | grep '^ALERT' | sort)
check "each sent once" "critical 172.31.99.77, high 172.31.99.66" "$(echo "$alerts" | sed 's/ALERT //' | paste -sd, - | sed 's/,/, /g')"

alerts=$(dc logs --no-log-prefix hook | grep '^MAIN [a-z]' | sort)
check "each sent once by the main server" "critical 172.31.99.77, high 172.31.99.66" "$(echo "$alerts" | sed 's/MAIN //' | paste -sd, - | sed 's/,/, /g')"

echo; dc exec -T main awas status </dev/null || true
echo; dc exec -T agent-web awas status </dev/null || true
[ "$failed" = 0 ] && echo "All checks passed" || { echo "Some checks FAILED"; exit 1; }
