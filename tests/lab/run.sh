#!/bin/sh
# Attacks real servers in containers and checks what awas says about it.
#   sh tests/lab/run.sh          run and clean up
#   KEEP=1 sh tests/lab/run.sh   leave everything running
set -eu
cd "$(dirname "$0")"
dc() { docker compose "$@"; }
[ -n "${KEEP:-}" ] || trap 'dc down -v --timeout 2 >/dev/null 2>&1' EXIT
failed=0
on() { who=$1; shift; dc exec -T "$who" sh -c "$*" </dev/null >/dev/null 2>&1 || true; }
check() { # name, expected, actual
    if [ "$2" = "$3" ]; then echo "  ok    $1: $3"; else echo "  FAIL  $1: expected '$2', got '$3'"; failed=1; fi
}
ask() { dc exec -T awas awas status --json </dev/null | python3 -c "
import json, sys
d = json.load(sys.stdin); ip = '172.31.99.$1'
i = next((i for i in d['incidents'] if i['source'] == ip), None)
print($2)"; }
level() { ask "$1" "i['level'] if i else 'none'"; }
SSH="-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o PreferredAuthentications=password -o NumberOfPasswordPrompts=1"

dc down -v --timeout 2 >/dev/null 2>&1 || true
dc build -q
dc up -d --quiet-pull >/dev/null 2>&1
sleep 5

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
check "guesser at two doors, SSH and web" high "$(level 78)"
check "intruder" critical "$(level 77)"
check "intruder's new user is linked" True "$(ask 77 "any('support2' in e for e in i['evidence'])")"
check "intruder's sudo is linked" True "$(ask 77 "any('ran sudo' in e for e in i['evidence'])")"
check "lines not understood" 0 "$(ask 0 "sum(s['unknown'] for s in d['sources'].values())")"
check "sources with an error" 0 "$(ask 0 "sum(s['error'] is not None for s in d['sources'].values())")"
check "secrets stored" 0 "$(dc exec -T awas awas status --json </dev/null | grep -c -E 'hunter2|S3cretTyped' || true)"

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

echo "Alerts"
alerts=$(dc logs --no-log-prefix hook | grep '^ALERT' | sort)
check "each sent once" "critical 172.31.99.77, high 172.31.99.66, high 172.31.99.78" "$(echo "$alerts" | sed 's/ALERT //' | paste -sd, - | sed 's/,/, /g')"

echo; dc exec -T awas awas status </dev/null || true
[ "$failed" = 0 ] && echo "All checks passed" || { echo "Some checks FAILED"; exit 1; }
