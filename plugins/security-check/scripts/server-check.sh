#!/usr/bin/env bash
# security-check: server checklist. READ-ONLY. Changes nothing, prints no secrets (file paths only).
# Run it on a Linux server you own:
#   ssh user@your-server 'sudo bash -s' < server-check.sh
# (Without sudo some lines say "needs sudo"; that is fine.)
export LC_ALL=C
say() { printf '\n== %s\n' "$1"; }
have() { command -v "$1" >/dev/null 2>&1; }

say "SYSTEM"
. /etc/os-release 2>/dev/null && echo "os: $PRETTY_NAME"
echo "kernel: $(uname -r)  uptime: $(uptime -p 2>/dev/null || uptime)"

say "RESTART WAITING (security updates are installed but not active until a reboot)"
if [ -f /var/run/reboot-required ]; then echo "YES: reboot required"; cat /var/run/reboot-required.pkgs 2>/dev/null | head -10; else echo "no"; fi

say "UPDATES WAITING"
if have apt; then
  apt list --upgradable 2>/dev/null | grep -c upgradable | sed 's/^/packages waiting: /'
  apt list --upgradable 2>/dev/null | grep -i security | wc -l | sed 's/^/of which security: /'
  if systemctl is-enabled unattended-upgrades >/dev/null 2>&1; then echo "automatic security updates: on"; else echo "automatic security updates: OFF"; fi
elif have dnf; then dnf -q check-update --security 2>/dev/null | wc -l | sed 's/^/security updates waiting: /'
fi

say "OPEN PORTS (listening on all addresses = reachable from the internet unless a firewall blocks it)"
if have ss; then ss -tulnpH 2>/dev/null | awk '{print $1, $5, $7}' | sed 's/users:((//; s/,pid=.*//' | sort -u
else netstat -tulnp 2>/dev/null; fi

say "SSH LOGIN SETTINGS"
if have sshd; then
  sshd -T 2>/dev/null | grep -Ei '^(port|permitrootlogin|passwordauthentication|kbdinteractiveauthentication|pubkeyauthentication|maxauthtries|x11forwarding) ' \
    || echo "needs sudo to read the effective sshd settings"
fi
for f in /root/.ssh/authorized_keys /home/*/.ssh/authorized_keys; do
  [ -f "$f" ] && echo "authorized keys in $f: $(grep -cv '^\s*#' "$f" 2>/dev/null)"
done

say "FIREWALL"
if have ufw; then ufw status verbose 2>/dev/null | head -30 || echo "ufw: needs sudo"; fi
if have nft; then nft list ruleset 2>/dev/null | grep -c . | sed 's/^/nftables rule lines: /'; fi
if have iptables; then iptables -S INPUT 2>/dev/null | head -5; fi
if have firewall-cmd; then firewall-cmd --state 2>/dev/null; fi

say "BRUTE-FORCE PROTECTION"
if have fail2ban-client; then fail2ban-client status 2>/dev/null || echo "fail2ban installed, needs sudo"; else echo "fail2ban: NOT installed"; fi

say "LEFTOVER SECRET FILES (names only: .env copies, backups, dumps in web/app folders)"
for d in /opt /srv /var/www /root /home; do
  [ -d "$d" ] || continue
  find "$d" -maxdepth 5 \( -path '*/node_modules' -o -path '*/.git' -o -path '*/venv' -o -path '*/.venv' \) -prune -o \
    -type f \( -name '.env.*' -o -name '*.env.bak' -o -name '.env~' -o -name '*.sql' -o -name '*.sql.gz' -o -name '*.dump' \
    -o -name 'backup*.zip' -o -name '*.tar.gz' -o -name 'id_rsa' -o -name '*.pem' -o -name '*.key' \) -print 2>/dev/null \
    | grep -Ev '\.env\.(example|sample|template)$' | head -60
done

say "SECRET FILES READABLE BY EVERYONE (should be chmod 600)"
for d in /opt /srv /var/www /root /home; do
  [ -d "$d" ] || continue
  find "$d" -maxdepth 5 -path '*/node_modules' -prune -o -type f -name '.env*' -perm -o=r -print 2>/dev/null | head -30
done

say "SERVICES RUNNING AS ROOT (an app bug then owns the whole server)"
if have systemctl; then
  for u in $(systemctl list-units --type=service --state=running --no-legend 2>/dev/null | awk '{print $1}'); do
    frag=$(systemctl show -p FragmentPath --value "$u" 2>/dev/null)
    case "$frag" in /etc/systemd/system/*) ;; *) continue ;; esac   # only services someone added by hand
    user=$(systemctl show -p User --value "$u" 2>/dev/null)
    [ -z "$user" ] || [ "$user" = "root" ] && echo "root: $u ($frag)"
  done
fi
ps -eo user=,comm= 2>/dev/null | awk '$1=="root" && $2 ~ /^(node|python|python3|uvicorn|gunicorn|php|ruby|java|deno|bun)$/' | sort | uniq -c

say "WEB ADDRESSES THIS SERVER ANSWERS FOR (look for old ones nobody uses)"
if [ -d /etc/nginx/sites-enabled ]; then
  grep -h -E '^\s*server_name' /etc/nginx/sites-enabled/* 2>/dev/null | sed 's/server_name//; s/;//' | tr -s ' ' '\n' | grep -v '^$' | sort -u
fi
[ -d /etc/apache2/sites-enabled ] && grep -h -E 'Server(Name|Alias)' /etc/apache2/sites-enabled/* 2>/dev/null | awk '{print $2}' | sort -u
[ -f /etc/caddy/Caddyfile ] && grep -E '^[a-z0-9.*-]+\.[a-z]{2,}' /etc/caddy/Caddyfile

say "BACKUPS"
crontab -l 2>/dev/null | grep -iE 'backup|dump|rclone|restic|borg' | sed 's/[A-Za-z0-9_]*\(KEY\|TOKEN\|PASS\)[A-Za-z0-9_]*=[^ ]*/<hidden>/g' | head -10
ls /etc/cron.d 2>/dev/null | head -20
echo "(No backup job above = ask: if this server died today, what is lost?)"

say "DONE (read-only, nothing was changed)"
