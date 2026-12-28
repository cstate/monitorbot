#!/bin/sh
# cState server report. Read only: it changes nothing on this server.
# It prints versions, listening ports, SSH settings, key fingerprints and names. It never prints file contents, keys, logs or environment variables.
LC_ALL=C; export LC_ALL; PATH=$PATH:/usr/sbin:/sbin:/usr/local/sbin; export PATH
has() { command -v "$1" >/dev/null 2>&1; }
row() { k=$1; shift; printf '%s' "$k"; for v in "$@"; do printf '|%s' "$(printf '%s' "$v" | tr -d '\000-\037|')"; done; echo; }
row v 1
if [ -r /etc/os-release ]; then ( . /etc/os-release; row os "$ID" "$VERSION_ID" "$PRETTY_NAME" "${VERSION_CODENAME:-}" ); else row os "$(uname -s | tr A-Z a-z)" "$(uname -r)" "$(uname -sr)" ""; fi
row kernel "$(uname -r)"
[ -r /proc/uptime ] && row up "$(cut -d. -f1 /proc/uptime)"
[ -f /var/run/reboot-required ] && row reboot 1
[ "$(id -u)" = 0 ] && row root 1

if has dpkg-query; then dpkg-query -W -f='${db:Status-Abbrev}|${source:Package}|${source:Version}\n' 2>/dev/null | awk -F'|' '$1 ~ /^ii/ && !s[$2 FS $3]++ {print "pkg|" $2 "|" $3}'
elif has apk; then apk info -v 2>/dev/null | sed -E 's/^(.+)-([0-9][^-]*-r[0-9]+)$/pkg|\1|\2/' | grep '^pkg'
elif has rpm; then rpm -qa --qf 'pkg|%{NAME}|%{EPOCHNUM}:%{VERSION}-%{RELEASE}\n' 2>/dev/null; fi
[ -d /var/lib/apt/lists ] && row lists "$(( $(date +%s) - $(stat -c %Y /var/lib/apt/lists 2>/dev/null || date +%s) ))"
has apt-get && row pending "$(apt-get -s -o Debug::NoLocking=1 upgrade 2>/dev/null | grep -c '^Inst')"

for c in nginx apache2 httpd caddy node redis-server valkey-server memcached mysqld mariadbd postgres docker frankenphp haproxy traefik; do has "$c" || continue
  case $c in nginx) v=$(nginx -v 2>&1);; apache2|httpd) v=$($c -v 2>/dev/null | head -1);; caddy|traefik) v=$($c version 2>/dev/null | head -2 | tr '\n' ' ');; memcached) v=$(memcached -V 2>/dev/null);; haproxy) v=$(haproxy -v 2>/dev/null | head -1);; *) v=$($c --version 2>/dev/null | head -1);; esac
  row run "$c" "$(printf '%s' "$v" | grep -oE '[0-9]+\.[0-9]+(\.[0-9]+)*' | head -1)"; done
for p in /usr/bin/php[0-9]* /usr/sbin/php-fpm[0-9]* /usr/local/bin/php /usr/local/sbin/php-fpm; do [ -x "$p" ] && row run php "$($p -v 2>/dev/null | head -1 | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1)"; done | sort -u
for p in /usr/lib/postgresql/*/bin/postgres; do [ -x "$p" ] && row run postgres "$($p --version 2>/dev/null | grep -oE '[0-9]+(\.[0-9]+)+' | head -1)"; done
# A process that still runs a deleted program was updated on disk but not restarted.
[ -d /proc/1 ] && for p in /proc/[0-9]*; do l=$(readlink "$p/exe" 2>/dev/null) || continue; case $l in *' (deleted)') echo "stale|$(basename "${l% (deleted)}" | tr -d '|')";; esac; done | sort | uniq -c | awk '{print $2 "|" $1}' | head -40

if has docker && docker ps -q >/dev/null 2>&1; then docker ps --format '{{.Names}}|{{.Image}}|{{.Ports}}' 2>/dev/null | head -100 | sed 's/^/ctr|/'
  for i in $(docker ps -q 2>/dev/null | head -100); do docker inspect -f '{{.Name}}{{range .Config.Env}} {{.}}{{end}}' "$i" 2>/dev/null | awk '{n=substr($1,2); for(i=2;i<=NF;i++) if ($i ~ /^(PHP|NGINX|NODE|REDIS|VALKEY|PG|MYSQL|MARIADB|CADDY|PYTHON|GOLANG)_VERSION=[0-9][0-9A-Za-z.+~:-]*$/) {split($i,a,"_VERSION="); print "ctrver|" n "|" tolower(a[1]) "|" a[2]}}'; done; fi

has ip && ip -o addr show scope global 2>/dev/null | awk '{sub(/\/.*/,"",$4); print "addr|" $4}' | sort -u | head -20
if has ss; then ss -H -tulnp 2>/dev/null | awk '{proc=$7; sub(/.*\(\("/,"",proc); sub(/".*/,"",proc); print "listen|" $1 "|" $5 "|" proc}' | sort -u | head -300; fi
has sshd && sshd -T 2>/dev/null | awk '/^(passwordauthentication|permitrootlogin|kbdinteractiveauthentication|port|permitemptypasswords|x11forwarding|kexalgorithms) /{print "ssh|" $1 "|" $2}'
getent passwd 2>/dev/null | awk -F: '$7 !~ /(nologin|false|sync|halt|shutdown)$/ {print $1 "|" $3 "|" $6}' | head -200 | while IFS='|' read -r u i h; do row user "$u" "$i"
  for f in "$h/.ssh/authorized_keys" "$h/.ssh/authorized_keys2"; do [ -r "$f" ] && has ssh-keygen && ssh-keygen -lf "$f" 2>/dev/null | awk -v u="$u" '{print "key|" u "|" $2 "|" $NF}'; done; done
for f in /etc/crontab /etc/cron.d/* /etc/cron.hourly/* /etc/cron.daily/* /etc/cron.weekly/* /etc/cron.monthly/* /var/spool/cron/crontabs/* /var/spool/cron/* /etc/systemd/system/*.service /etc/systemd/system/*.timer /etc/ld.so.preload /etc/rc.local; do [ -f "$f" ] && [ ! -L "$f" ] && [ -r "$f" ] && row job "$f" "$(sha256sum "$f" 2>/dev/null | cut -c1-16)"; done

# Programs in places that hold uploads and temporary files. Names and times only.
for d in /var/www /srv /home /opt; do [ -d "$d" ] || continue
  timeout 40 find "$d" -xdev \( -name node_modules -o -name vendor -o -name .git -o -name cache -o -path '*/storage/app/private' \) -prune -o -type f \( -iname '*.php' -o -iname '*.phtml' -o -iname '*.phar' -o -iname '*.jsp' \) \( -path '*/uploads/*' -o -path '*/upload/*' -o -path '*/storage/app/*' -o -path '*/public/storage/*' -o -path '*/tmp/*' \) -printf 'drop|%p|%TY-%Tm-%TdT%TH:%TM|%s|%u\n' 2>/dev/null | head -50; done
find /tmp /var/tmp /dev/shm -xdev -maxdepth 3 -type f -perm /111 -printf 'drop|%p|%TY-%Tm-%TdT%TH:%TM|%s|%u\n' 2>/dev/null | head -30
# A program without the right to run hides as a plain file. The first two or four bytes tell it; they are not printed.
find /tmp /var/tmp /dev/shm -xdev -maxdepth 3 -type f ! -perm /111 -size -40960k -printf '%p|%TY-%Tm-%TdT%TH:%TM|%s|%u\n' 2>/dev/null | head -500 | while IFS='|' read -r p t s u; do [ -f "$p" ] && [ -r "$p" ] || continue
  case $(timeout 2 head -c 4 "$p" 2>/dev/null | od -An -tx1 | tr -d ' \n') in 7f454c46|2321*) echo "drop|$p|$t|$s|$u|x";; esac; done | head -30

if has journalctl; then journalctl -q -t sshd -t sshd-session --since '-24 hours' -o cat 2>/dev/null | awk '/^Accepted/{a++; for(i=1;i<NF;i++) if($i=="from") ip[$(i+1)]=1} /^(Failed|Invalid user|Connection closed by (invalid|authenticating))/{f++} END{n=0; for(x in ip) n++; print "login|" a+0 "|" n "|" f+0}'; fi
if has apt-config; then row auto "$(systemctl is-enabled apt-daily-upgrade.timer 2>/dev/null)" "$(apt-config dump APT::Periodic::Unattended-Upgrade 2>/dev/null | grep -oE '"[^"]*"' | tr -d '"')" "$(apt-config dump 2>/dev/null | grep -E 'Unattended-Upgrade::(Allowed-Origins|Origins-Pattern)::' | grep -oE '"[^"]+"' | tr -d '"' | tr '\n' ' ')"; elif has dnf; then row auto "$(systemctl is-enabled dnf-automatic.timer 2>/dev/null)" "" ""; fi
if has ufw; then row fw ufw "$(ufw status 2>/dev/null | head -1 | cut -d' ' -f2)"; elif has firewall-cmd; then row fw firewalld "$(firewall-cmd --state 2>/dev/null)"; elif has nft; then row fw nftables "$(nft list ruleset 2>/dev/null | grep -c 'hook input')"; fi
has ufw && ufw status 2>/dev/null | awk '/ALLOW/{sub(/ +ALLOW( IN)? +/,"|"); sub(/ +#.*/,""); print "allow|" $0}' | head -100
row end
