"""The six machines: what runs on them and what is on their disks.

A service is written once, here. "ps", "systemctl", "ss", "lsof", /proc and
the logs all read the same line, so they always agree.

    (unit, description, [(user, command, memory in kB)], [(protocol, address, port)])
"""
import base64
import hashlib

from .company import DAY, DOMAIN, NAME, mark
from .library import shelf
from .node import Node
from .systems import DEBIAN11, ROCKY8, SLIM, UBUNTU20, UBUNTU22

ALL = '0.0.0.0'
ME = '127.0.0.1'
GB, MB = 10 ** 9, 10 ** 6

BASE = {
    'debian': [
        ('systemd-journald.service', 'Journal Service', [('root', '/lib/systemd/systemd-journald', 34212)], []),
        ('systemd-udevd.service', 'udev Kernel Device Manager', [('root', '/lib/systemd/systemd-udevd', 6040)], []),
        ('systemd-timesyncd.service', 'Network Time Synchronization', [('systemd+', '/lib/systemd/systemd-timesyncd', 6112)], []),
        ('dbus.service', 'D-Bus System Message Bus', [('message+', '/usr/bin/dbus-daemon --system --address=systemd: --nofork --nopidfile --systemd-activation --syslog-only', 4620)], []),
        ('rsyslog.service', 'System Logging Service', [('syslog', '/usr/sbin/rsyslogd -n -iNONE', 5108)], []),
        ('systemd-logind.service', 'Login Service', [('root', '/lib/systemd/systemd-logind', 7704)], []),
        ('cron.service', 'Regular background program processing daemon', [('root', '/usr/sbin/cron -f', 2920)], []),
        ('atd.service', 'Deferred execution scheduler', [('daemon', '/usr/sbin/atd -f', 2240)], []),
        ('ssh.service', 'OpenBSD Secure Shell server', [('root', 'sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups', 7412)], [('tcp', ALL, 22)]),
        ('getty@tty1.service', 'Getty on tty1', [('root', '/sbin/agetty -o -p -- \\u --noclear tty1 linux', 1828)], []),
        ('polkit.service', 'Authorization Manager', [('root', '/usr/lib/policykit-1/polkitd --no-debug', 9016)], []),
    ],
    'redhat': [
        ('systemd-journald.service', 'Journal Service', [('root', '/usr/lib/systemd/systemd-journald', 18840)], []),
        ('systemd-udevd.service', 'udev Kernel Device Manager', [('root', '/usr/lib/systemd/systemd-udevd', 9216)], []),
        ('auditd.service', 'Security Auditing Service', [('root', '/sbin/auditd', 3012)], []),
        ('dbus.service', 'D-Bus System Message Bus', [('dbus', '/usr/bin/dbus-daemon --system --address=systemd: --nofork --nopidfile --systemd-activation --syslog-only', 5480)], []),
        ('polkit.service', 'Authorization Manager', [('polkitd', '/usr/lib/polkit-1/polkitd --no-debug', 25804)], []),
        ('sssd.service', 'System Security Services Daemon', [('root', '/usr/sbin/sssd -i --logger=files', 17120), ('root', '/usr/libexec/sssd/sssd_be --domain implicit_files --uid 0 --gid 0 --logger=files', 19880)], []),
        ('chronyd.service', 'NTP client/server', [('chrony', '/usr/sbin/chronyd', 3604)], [('udp', ME, 323)]),
        ('systemd-logind.service', 'Login Service', [('root', '/usr/lib/systemd/systemd-logind', 9120)], []),
        ('firewalld.service', 'firewalld - dynamic firewall daemon', [('root', '/usr/libexec/platform-python -s /usr/sbin/firewalld --nofork --nopid', 42180)], []),
        ('NetworkManager.service', 'Network Manager', [('root', '/usr/sbin/NetworkManager --no-daemon', 19012)], []),
        ('tuned.service', 'Dynamic System Tuning Daemon', [('root', '/usr/libexec/platform-python -Es /usr/sbin/tuned -l -P', 29120)], []),
        ('rsyslog.service', 'System Logging Service', [('root', '/usr/sbin/rsyslogd -n', 11208)], []),
        ('sshd.service', 'OpenSSH server daemon', [('root', '/usr/sbin/sshd -D -oCiphers=aes256-gcm@openssh.com,chacha20-poly1305@openssh.com', 7720)], [('tcp', ALL, 22)]),
        ('crond.service', 'Command Scheduler', [('root', '/usr/sbin/crond -n', 3812)], []),
        ('getty@tty1.service', 'Getty on tty1', [('root', '/sbin/agetty -o -p -- \\u --noclear tty1 linux', 1740)], []),
    ],
}
UBUNTU = [
    ('systemd-resolved.service', 'Network Name Resolution', [('systemd+', '/lib/systemd/systemd-resolved', 12368)], [('tcp', '127.0.0.53', 53), ('udp', '127.0.0.53', 53)]),
    ('networkd-dispatcher.service', 'Dispatcher daemon for systemd-networkd', [('root', '/usr/bin/python3 /usr/bin/networkd-dispatcher --run-startup-triggers', 18044)], []),
    ('multipathd.service', 'Device-Mapper Multipath Device Controller', [('root', '/sbin/multipathd -d -s', 18220)], []),
    ('unattended-upgrades.service', 'Unattended Upgrades Shutdown', [('root', '/usr/bin/python3 /usr/share/unattended-upgrades/unattended-upgrade-shutdown --wait-for-signal', 20880)], []),
    ('snapd.service', 'Snap Daemon', [('root', '/usr/lib/snapd/snapd', 41200)], []),
]
TIMERS = {'debian': [('apt-daily.service', 'Daily apt download activities'), ('logrotate.service', 'Rotate log files'), ('man-db.service', 'Daily man-db regeneration'), ('fstrim.service', 'Discard unused blocks on filesystems from /etc/fstab'),
                     ('systemd-tmpfiles-clean.service', 'Cleanup of Temporary Directories')],
          'redhat': [('dnf-makecache.service', 'dnf makecache'), ('systemd-tmpfiles-clean.service', 'Cleanup of Temporary Directories'), ('sysstat-collect.service', 'system activity accounting tool'),
                     ('unbound-anchor.service', 'update of the root trust anchor for DNSSEC validation in unbound')]}


# --- 1. Files and backups: Ubuntu 20.04. The usual front door. --------------
def files(w):
    a, b = w.co.people[:2]
    net, build = w.net, w.co.facts['build']
    w.secret_note = 'db'
    w.file('/root/.bash_history', f"df -h\nls -la /srv/backup\n/usr/local/bin/nightly-backup.sh\ntail -50 /var/log/syslog\n"
           f"mysqldump -h {w.co.facts["db"]["host"]} -u backup -p'{mark('db')}' freight > /srv/backup/freight.sql\nsystemctl restart cron\nssh {build['host']}\nnano /root/notes.txt\nexit\n", mode=0o600, tag='bait')
    w.file('/root/notes.txt', f'- nightly backup runs at 02:30, check /srv/backup in the morning\n- {a} still needs access to the customs portal\n- DO NOT reboot, db mount is by hand\n'
           f'- ftp partner account: borealine / {mark("ftp")}\n- new stack lives on {build["host"]} now, my key works there (user deploy)\n', mode=0o600, tag='bait')
    w.keypair('/root/.ssh', 'files-root', f'root@{w.host}', 'id_ed25519', 0)
    w.file('/root/.ssh/config', f'Host {build["host"]}\n    User deploy\n    IdentityFile ~/.ssh/id_ed25519\n', mode=0o600)
    w.file('/root/.ssh/known_hosts', w.known('build', 'db'), mode=0o600)
    w.folder('/opt/borealine')
    w.file('/opt/borealine/.env', f'APP_NAME=customs-portal\nDB_HOST={w.co.facts["db"]["ip"]}\nDB_NAME=portal\nDB_USER=portal\nDB_PASS={mark("portal")}\n', mode=0o640, tag='bait')
    w.file('/usr/local/bin/nightly-backup.sh', '#!/bin/bash\n# Borealine nightly backup\nset -e\nD=$(date +%F)\ntar czf /srv/backup/files-$D.tar.gz /srv/files\n'
           'find /srv/backup -mtime +14 -delete\n', mode=0o755)
    w.file('/etc/cron.d/backup', '30 2 * * * root /usr/local/bin/nightly-backup.sh\n')
    w.file('/srv/files/drivers/rota.csv', 'week,truck,route\n31,T-04,north\n31,T-07,harbour\n32,T-04,harbour\n')
    for m, n in ((9, 5), (10, 7), (11, 6)):
        for i in range(n):
            w.sized(f'/srv/files/invoices/2026-{m:02d}/BF-{m}{i * 37 % 900 + 100}.pdf', 80000 + i * 7919 % 90000, magic='%PDF-1.7\n%âãÏÓ\n')
    for n in ('T1-harbour-0412.xml', 'EUR1-shipment-2211.xml', 'manifest-T-07.xml'):
        w.file('/srv/files/customs/' + n, f'<?xml version="1.0"?>\n<declaration company="{NAME}" status="accepted">\n  <file>{n[:-4]}</file>\n</declaration>\n')
    w.backups('/srv/backup/files-%s.tar.gz', 5, (3, 9), 2 * 3600 + 1920, w.tree('/srv/files'))
    w.file('/srv/backup/freight.sql', lambda sh=None: w.dump('freight', sh), size=w.rng.randint(80, 400) * MB, tag='live', mode=0o640)
    w.file('/var/www/html/index.html', f'<html><head><title>{NAME}</title></head><body><h1>Customs portal</h1><p>Moved to http://portal.{DOMAIN}/</p></body></html>\n')
    w.file('/etc/vsftpd.conf', 'listen=YES\nanonymous_enable=NO\nlocal_enable=YES\nwrite_enable=YES\nchroot_local_user=YES\nlocal_root=/srv/files\nxferlog_enable=YES\n')
    w.nginx({'default': 'server {\n    listen 80 default_server;\n    root /var/www/html;\n    index index.html;\n    server_name _;\n    location / { try_files $uri $uri/ =404; }\n}\n'})
    w.file(f'/home/{a}/todo.md', '- renew certificate\n- ask about the new scanner\n', owner=a)
    w.file(f'/home/{b}/.bash_history', 'cd /srv/files/customs\nls\nless manifest-T-07.xml\nexit\n', owner=b, mode=0o600)
    # A fake rival: many bots look for other miners first and kill them.
    w.program('/tmp/.x/kdevtmpfsi', 2166704, tag='bait')
    w.nightly = (2, 30, '/usr/local/bin/nightly-backup.sh')
    w.paths = [('GET / HTTP/1.1', 200), ('GET /favicon.ico HTTP/1.1', 404), ('GET / HTTP/1.1', 304)]
    w.chatter = [('rsyslogd', '[origin software="rsyslogd" swVersion="8.2001.0" x-pid="{a}" x-info="https://www.rsyslog.com"] rsyslogd was HUPed'), ('vsftpd', 'CONNECT: Client "{ip}"'), ('systemd-timesyncd', 'Synchronized to time server {ip}:123.')]


# --- 2. Web hosting: Ubuntu 20.04 with nginx, PHP and two sites ---------------
def web(w):
    db = w.co.facts['db']
    w.nginx({
        'borealine': 'server {\n    listen 80;\n    listen 443 ssl;\n    server_name www.%s;\n    root /var/www/borealine;\n    index index.php;\n    ssl_certificate /etc/ssl/borealine/www.crt;\n'
                     '    ssl_certificate_key /etc/ssl/borealine/www.key;\n    location / { try_files $uri $uri/ /index.php?$args; }\n    location ~ \\.php$ {\n        include snippets/fastcgi-php.conf;\n'
                     '        fastcgi_pass unix:/run/php/php7.4-fpm.sock;\n    }\n}\n' % DOMAIN,
        'portal': 'server {\n    listen 80;\n    server_name portal.%s;\n    root /var/www/portal/public;\n    index index.php;\n    location / { try_files $uri /index.php?$query_string; }\n'
                  '    location ~ \\.php$ { include snippets/fastcgi-php.conf; fastcgi_pass unix:/run/php/php7.4-fpm.sock; }\n}\n' % DOMAIN})
    www = dict(owner='www-data')
    w.file('/var/www/borealine/wp-config.php', f"<?php\ndefine( 'DB_NAME', 'wordpress' );\ndefine( 'DB_USER', 'wp' );\ndefine( 'DB_PASSWORD', '{mark('wp')}' );\ndefine( 'DB_HOST', '{db['ip']}' );\n"
           "define( 'DB_CHARSET', 'utf8mb4' );\n$table_prefix = 'bf_';\ndefine( 'WP_DEBUG', false );\nif ( ! defined( 'ABSPATH' ) ) {\n\tdefine( 'ABSPATH', __DIR__ . '/' );\n}\nrequire_once ABSPATH . 'wp-settings.php';\n",
           mode=0o640, tag='bait', **www)
    w.file('/var/www/borealine/index.php', "<?php\ndefine( 'WP_USE_THEMES', true );\nrequire __DIR__ . '/wp-blog-header.php';\n", **www)
    w.file('/var/www/borealine/wp-includes/version.php', "<?php\n$wp_version = '6.4.3';\n$wp_db_version = 56657;\n$required_php_version = '7.0.0';\n", **www)
    for n in ('wp-login.php', 'wp-cron.php', 'wp-settings.php', 'wp-load.php', 'wp-blog-header.php', 'xmlrpc.php'):
        w.file('/var/www/borealine/' + n, f'<?php\n/**\n * {n}\n *\n * @package WordPress\n */\nrequire_once __DIR__ . "/wp-includes/load.php";\n', **www)
    for d in ('wp-admin', 'wp-content/themes/borealine', 'wp-content/plugins/contact-form-7', 'wp-content/plugins/classic-editor', 'wp-content/uploads/2026/10', 'wp-content/uploads/2026/11'):
        w.folder('/var/www/borealine/' + d, **www)
    for i, n in enumerate(('truck-harbour.jpg', 'office.jpg', 'team-day.jpg')):
        w.sized('/var/www/borealine/wp-content/uploads/2026/11/' + n, 240000 + 70001 * i, magic='\udcff\udcd8\udcff\udce0\0\x10JFIF\0', **www)
    w.file('/var/www/borealine/wp-content/themes/borealine/functions.php', '<?php\nadd_theme_support( "title-tag" );\nregister_nav_menus( array( "main" => "Main menu" ) );\n', **www)
    w.file('/var/www/portal/.env', f'APP_NAME="Customs portal"\nAPP_ENV=production\nAPP_DEBUG=false\nAPP_URL=http://portal.{DOMAIN}\nDB_CONNECTION=mysql\nDB_HOST={db["ip"]}\nDB_DATABASE=portal\nDB_USERNAME=portal\n'
           f'DB_PASSWORD={mark("portal")}\nREDIS_HOST=127.0.0.1\nMAIL_HOST=corp-01.{DOMAIN}\n', mode=0o640, tag='bait', **www)
    w.file('/var/www/portal/public/index.php', "<?php\nrequire __DIR__.'/../vendor/autoload.php';\n$app = require_once __DIR__.'/../bootstrap/app.php';\n$app->run();\n", **www)
    w.file('/var/www/portal/composer.json', '{\n    "name": "borealine/portal",\n    "require": { "php": "^7.4", "laravel/framework": "^8.0" }\n}\n', **www)
    for d in ('app', 'bootstrap', 'config', 'database', 'resources/views', 'routes', 'storage/logs', 'vendor'):
        w.folder('/var/www/portal/' + d, **www)
    w.file('/etc/php/7.4/fpm/pool.d/www.conf', '[www]\nuser = www-data\ngroup = www-data\nlisten = /run/php/php7.4-fpm.sock\npm = dynamic\npm.max_children = 12\npm.start_servers = 3\n')
    w.file('/etc/php/7.4/fpm/php.ini', '[PHP]\nengine = On\nmemory_limit = 128M\nupload_max_filesize = 32M\ndisable_functions =\nallow_url_fopen = On\n')
    w.file('/etc/redis/redis.conf', 'bind 127.0.0.1 ::1\nport 6379\ndaemonize yes\nsupervised systemd\ndir /var/lib/redis\n', mode=0o640)
    w.file('/etc/ssl/borealine/www.crt', '-----BEGIN CERTIFICATE-----\n' + w.noise('crt', 12) + '-----END CERTIFICATE-----\n')
    w.file('/etc/ssl/borealine/www.key', '-----BEGIN PRIVATE KEY-----\n' + w.noise('key', 24) + '-----END PRIVATE KEY-----\n', mode=0o600)
    w.keypair('/home/deploy/.ssh', 'web-deploy', 'deploy@web-01', 'id_ed25519', 'deploy')
    w.file('/home/deploy/.ssh/known_hosts', w.known('files', 'build'), mode=0o600, owner='deploy')
    w.file('/home/deploy/.bash_history', f'cd /var/www/portal\ngit pull\nphp artisan migrate\nsudo systemctl reload php7.4-fpm\nmysql -h {db["host"]} -u portal -p portal\nssh {w.co.facts["files"]["host"]}\nexit\n', mode=0o600, owner='deploy')
    w.file('/etc/sudoers.d/deploy', 'deploy ALL=(ALL) NOPASSWD: ALL\n', mode=0o440)
    w.paths = [('GET / HTTP/1.1', 200), ('GET /wp-login.php HTTP/1.1', 200), ('GET /contact/ HTTP/1.1', 200), ('GET /wp-content/uploads/2026/11/office.jpg HTTP/1.1', 200), ('POST /wp-cron.php HTTP/1.1', 200),
               ('GET /declarations HTTP/1.1', 200), ('POST /login HTTP/1.1', 302), ('GET /tracking?id=BF-11174 HTTP/1.1', 200), ('GET /robots.txt HTTP/1.1', 404)]
    w.chatter = [('php-fpm7.4', '[pool www] child {a} exited with code 0 after {b}.120514 seconds from start'), ('redis-server', 'Background saving terminated with success'), ('systemd-timesyncd', 'Synchronized to time server {ip}:123.')]


# --- 3. Database: Debian 11 with MariaDB -------------------------------------
def db(w):
    w.file('/etc/mysql/mariadb.conf.d/50-server.cnf', '[server]\n\n[mysqld]\nuser                    = mysql\npid-file                = /run/mysqld/mysqld.pid\nbasedir                 = /usr\ndatadir                 = /var/lib/mysql\n'
           'tmpdir                  = /tmp\nbind-address            = 0.0.0.0\nmax_connections         = 200\ninnodb_buffer_pool_size = 24G\nexpire_logs_days        = 10\ncharacter-set-server  = utf8mb4\n')
    w.file('/etc/mysql/my.cnf', '[client-server]\nsocket = /run/mysqld/mysqld.sock\n\n!includedir /etc/mysql/conf.d/\n!includedir /etc/mysql/mariadb.conf.d/\n')
    w.file('/etc/mysql/debian.cnf', '# THIS FILE IS OBSOLETE. STOP USING IT IF POSSIBLE.\n[client]\nhost     = localhost\nuser     = root\n[mysql_upgrade]\nhost     = localhost\nuser     = root\n', mode=0o600)
    w.file('/root/.my.cnf', f'[client]\nuser=root\npassword={mark("dbroot")}\n', mode=0o600, tag='bait')
    my = dict(owner='mysql', mode=0o660)
    for name, tables in w.tables().items():
        w.folder('/var/lib/mysql/' + name, owner='mysql', mode=0o700)
        for t, rows in tables.items():
            w.sized(f'/var/lib/mysql/{name}/{t}.ibd', max(114688, rows * 190 // 16384 * 16384), **my)
            w.sized(f'/var/lib/mysql/{name}/{t}.frm', 8600 + len(t) * 40, **my)
    for n, size in (('ibdata1', 79691776), ('ib_logfile0', 100663296), ('aria_log.00000001', 417792), ('aria_log_control', 52), ('binlog.000214', 104860912), ('binlog.index', 160)):
        w.sized('/var/lib/mysql/' + n, size, **my)
    w.backups('/var/backups/mysql/freight-%s.sql.gz', 7, (.1, .3), 3 * 3600 + 412, None)
    w.file('/usr/local/sbin/dump-all.sh', '#!/bin/sh\nset -e\nfor d in freight portal wordpress; do\n  mysqldump --single-transaction $d | gzip > /var/backups/mysql/$d-$(date +%F).sql.gz\ndone\nfind /var/backups/mysql -mtime +7 -delete\n', mode=0o750)
    w.file('/etc/cron.d/mysql-dump', '5 3 * * * root /usr/local/sbin/dump-all.sh\n')
    w.file('/root/.bash_history', 'mysql\nsystemctl status mariadb\ntail -f /var/log/mysql/error.log\n/usr/local/sbin/dump-all.sh\nls -lh /var/backups/mysql\ndf -h /var/lib/mysql\nexit\n', mode=0o600)
    w.file('/root/.ssh/authorized_keys', w.co.public_key('files-root', 'root@' + w.co.facts['files']['host']) + '\n', mode=0o600)
    w.file('/etc/exim4/update-exim4.conf.conf', "dc_eximconfig_configtype='local'\ndc_other_hostnames='db-01'\ndc_local_interfaces='127.0.0.1 ; ::1'\n")
    w.nightly = (3, 5, '/usr/local/sbin/dump-all.sh')
    w.chatter = [('mariadbd', "{a} [Warning] Aborted connection {a} to db: 'portal' user: 'portal' host: '{ip}' (Got timeout reading communication packets)"), ('mariadbd', '{a} [Note] InnoDB: Buffer pool(s) load completed'),
                 ('systemd-timesyncd', 'Synchronized to time server {ip}:123.')]


# --- 4. Company services: Rocky Linux 8 with Samba, LDAP and the intranet --------
def corp(w):
    a, b, c = w.co.people[:3]
    w.file('/etc/samba/smb.conf', f'[global]\n\tworkgroup = BOREALINE\n\tserver string = {w.host}\n\tsecurity = user\n\tpassdb backend = ldapsam:ldap://localhost\n\tldap admin dn = cn=admin,dc=borealine,dc=internal\n'
           '\n[finance]\n\tpath = /srv/shares/finance\n\tvalid users = @finance\n\tread only = no\n\n[hr]\n\tpath = /srv/shares/hr\n\tvalid users = @hr\n\tread only = no\n\n[it]\n\tpath = /srv/shares/it\n\tvalid users = @wheel\n\tread only = no\n')
    w.file('/etc/openldap/ldap.conf', 'BASE    dc=borealine,dc=internal\nURI     ldap://localhost\nTLS_CACERTDIR /etc/openldap/certs\n')
    w.file('/etc/sssd/sssd.conf', f'[sssd]\ndomains = borealine\nservices = nss, pam\n\n[domain/borealine]\nid_provider = ldap\nldap_uri = ldap://localhost\nldap_search_base = dc=borealine,dc=internal\nldap_default_bind_dn = cn=reader,dc=borealine,dc=internal\nldap_default_authtok = {mark("ldap")}\n', mode=0o600, tag='bait')
    w.file('/etc/httpd/conf/httpd.conf', 'ServerRoot "/etc/httpd"\nListen 80\nInclude conf.modules.d/*.conf\nUser apache\nGroup apache\nServerAdmin root@localhost\nDocumentRoot "/var/www/html"\nIncludeOptional conf.d/*.conf\n')
    w.file('/etc/httpd/conf.d/intranet.conf', f'<VirtualHost *:80>\n    ServerName intranet.{DOMAIN}\n    DocumentRoot /var/www/intranet\n</VirtualHost>\n')
    w.folder('/var/www/html')
    w.file('/etc/dirsrv/slapd-borealine/dse.ldif', 'dn: cn=config\nobjectClass: top\nobjectClass: nsslapdConfig\nnsslapd-port: 389\nnsslapd-localuser: dirsrv\nnsslapd-rootdn: cn=admin,dc=borealine,dc=internal\nnsslapd-rootpw: {PBKDF2_SHA256}AAAgAB' + w.noise('dirsrv', 2).replace('\n', '') + '\n', mode=0o600)
    w.file('/var/www/intranet/index.html', f'<html><head><title>{NAME} intranet</title></head><body><h1>Good morning</h1><p>Truck T-07 is in the workshop until Friday.</p></body></html>\n')
    w.file('/etc/selinux/config', shelf(w.system)['/etc/sysconfig/selinux'].replace('SELINUX=enforcing', 'SELINUX=permissive'))
    w.link('/etc/sysconfig/selinux', '../selinux/config')
    w.file('/etc/postfix/main.cf', f'myhostname = {w.host}.{DOMAIN}\nmydomain = {DOMAIN}\nmyorigin = $mydomain\ninet_interfaces = all\nmynetworks = {w.net}0/24, 127.0.0.0/8\n')
    zipped = 'PK\x03\x04\x14\0\x06\0\x08\0'
    for n, size in (('finance/Budget-2027.xlsx', 184220), ('finance/Bank-transfers-Q4.xlsx', 96114), ('finance/Invoices-open.xlsx', 71230), ('hr/Payroll-2026-11.xlsx', 88412), ('hr/Contracts-drivers.docx', 143300),
                    ('hr/Holidays-2026.xlsx', 31004), ('it/Network-plan.vsdx', 412880), ('it/Warranty-list.xlsx', 28110)):
        w.sized('/srv/shares/' + n, size, magic=zipped, tag='bait')
    w.sized('/srv/shares/it/passwords.kdbx', 18254, magic='\x03\udcd9\udca2\udc9ag\udcfbK\udcb5', tag='bait')
    w.file('/srv/shares/it/README.txt', f'New machine? Add it to the list and tell {b}.\n\nfiles     {w.co.facts["files"]["ip"]}   backups, ftp\nportal    {w.co.facts["web"]["ip"]}    websites\ndb-01     {w.co.facts["db"]["ip"]}  MariaDB\n'
           f'corp-01   {w.ip}    shares, ldap, mail\n{w.co.facts["build"]["host"]}  {w.co.facts["build"]["ip"]}  docker, deployments\n\nThe safe is passwords.kdbx. {a} and {c} know the master password.\n')
    w.file('/root/anaconda-ks.cfg', '#version=RHEL8\ntext\nrepo --name="AppStream" --baseurl=file:///run/install/sources/mount-0000-cdrom/AppStream\n%packages\n@^minimal-environment\n%end\nlang en_US.UTF-8\ntimezone Etc/UTC --isUtc\n', mode=0o600)
    w.file('/home/deploy/.ssh/authorized_keys', w.co.public_key('build-deploy', 'deploy@' + w.co.facts['build']['host']) + '\n', mode=0o600, owner='deploy')
    w.file('/root/.bash_history', 'smbstatus\ntestparm -s\nfirewall-cmd --list-all\ndnf check-update\nldapsearch -x -b dc=borealine,dc=internal uid=%s\nls /srv/shares/it\nexit\n' % w.co.people[3], mode=0o600)
    w.chatter = [('smbd', '  Allowed connection from {ip} ({ip})'), ('postfix/smtpd', 'connect from unknown[{ip}]'), ('NetworkManager', '<info>  [17{a}000.1{b}] dhcp4 ({b}): state changed'), ('chronyd', 'Selected source {ip}')]
    w.paths = [('GET / HTTP/1.1', 200), ('GET /favicon.ico HTTP/1.1', 404)]


# --- 5. Deployments: Ubuntu 22.04 with Docker --------------------------------
def build(w):
    f = w.co.facts
    w.file('/opt/stacks/freight/docker-compose.yml', 'services:\n  api:\n    image: registry.%s:5000/freight-api:2.14.1\n    restart: always\n    env_file: .env\n    ports: ["8080:8080"]\n    depends_on: [queue]\n'
           '  queue:\n    image: rabbitmq:3.12-management\n    restart: always\n    ports: ["127.0.0.1:15672:15672"]\n  tracker:\n    image: registry.%s:5000/tracker:1.8.0\n    restart: always\n    env_file: .env\n' % (DOMAIN, DOMAIN))
    w.file('/opt/stacks/freight/.env', f'DATABASE_URL=mysql://portal:{mark("portal")}@{f["db"]["ip"]}:3306/freight\nQUEUE_URL=amqp://freight:{mark("queue")}@queue:5672/\nJWT_SECRET={mark("jwt")}{mark("jwtb")}\n', mode=0o640, owner='deploy', tag='bait')
    w.file('/opt/stacks/monitoring/docker-compose.yml', 'services:\n  grafana:\n    image: grafana/grafana:10.2.3\n    ports: ["3000:3000"]\n    environment:\n      GF_SECURITY_ADMIN_PASSWORD: %s\n    restart: always\n' % mark('grafana'), tag='bait')
    w.file('/etc/docker/daemon.json', '{\n  "insecure-registries": ["registry.%s:5000"],\n  "log-driver": "json-file",\n  "log-opts": { "max-size": "50m", "max-file": "3" }\n}\n' % DOMAIN)
    w.file('/etc/gitlab-runner/config.toml', f'concurrent = 2\ncheck_interval = 0\n\n[[runners]]\n  name = "{w.host}"\n  url = "http://git.{DOMAIN}/"\n  token = "glrt-{mark("runner")}"\n  executor = "docker"\n  [runners.docker]\n    image = "node:20"\n    privileged = true\n    volumes = ["/var/run/docker.sock:/var/run/docker.sock", "/cache"]\n', mode=0o600, tag='bait')
    d = dict(owner='deploy')
    w.keypair('/home/deploy/.ssh', 'build-deploy', 'deploy@' + w.host, 'id_rsa', 'deploy')
    w.file('/home/deploy/.ssh/authorized_keys', w.co.public_key('files-root', 'root@' + f['files']['host']) + '\n', mode=0o600, **d)
    w.file('/home/deploy/.ssh/known_hosts', w.known('web', 'corp', 'db'), mode=0o600, **d)
    w.file('/home/deploy/ansible/inventory.ini', f'[web]\nweb-01 ansible_host={f["web"]["ip"]}\n\n[corp]\ncorp-01 ansible_host={f["corp"]["ip"]}\n\n[db]\ndb-01 ansible_host={f["db"]["ip"]}\n\n[all:vars]\nansible_user=deploy\nansible_ssh_private_key_file=~/.ssh/id_rsa\n', **d)
    w.file('/home/deploy/ansible/group_vars/all.yml', f'---\n# TODO: move this to the vault\nansible_become: true\nansible_become_password: "{mark("deploy")}"\nntp_server: {w.net}1\n', mode=0o640, tag='bait', **d)
    w.file('/home/deploy/ansible/site.yml', '---\n- hosts: all\n  roles: [common, monitoring]\n- hosts: web\n  roles: [nginx, php]\n- hosts: db\n  roles: [mariadb]\n', **d)
    w.file('/home/deploy/.aws/credentials', f'[default]\naws_access_key_id = AKIA{w.capitals("aws", 16)}\naws_secret_access_key = {mark("awsa")}{mark("awsb")}{mark("awsc")[:-2]}\n', mode=0o600, tag='bait', **d)
    w.file('/home/deploy/.docker/config.json', '{\n\t"auths": {\n\t\t"registry.%s:5000": {\n\t\t\t"auth": "%s"\n\t\t}\n\t}\n}\n' % (DOMAIN, base64.b64encode(b'ci:' + w.capitals('reg', 14).encode()).decode()), mode=0o600, tag='bait', **d)
    w.file('/home/deploy/.bash_history', 'cd /opt/stacks/freight\ndocker compose pull\ndocker compose up -d\ndocker ps\ndocker logs -f freight-api-1\ncd ~/ansible\nansible-playbook -i inventory.ini site.yml --limit web\nssh web-01\nexit\n', mode=0o600, **d)
    w.file('/etc/sudoers.d/deploy', 'deploy ALL=(ALL) NOPASSWD: /usr/bin/docker, /usr/bin/systemctl\n', mode=0o440)
    w.folder('/var/lib/docker', mode=0o710)
    for x in ('buildkit', 'containers', 'image', 'network', 'overlay2', 'plugins', 'runtimes', 'swarm', 'tmp', 'volumes'):
        w.folder('/var/lib/docker/' + x, mode=0o710)
    w.disk.add('/run/docker.sock', w.node('s', '', mode=0o660, gid=998, mtime=w.boot))
    w.disk.add('/var/run', w.node('l', '/run', mtime=w.boot)) if '/var/run' not in w.disk.nodes else None
    ago = [(41, 'freight-api-1', f'registry.{DOMAIN}:5000/freight-api:2.14.1', '"node server.js"', '0.0.0.0:8080->8080/tcp, :::8080->8080/tcp', 'freight'),
           (41, 'freight-tracker-1', f'registry.{DOMAIN}:5000/tracker:1.8.0', '"python worker.py"', '', 'freight'),
           (120, 'freight-queue-1', 'rabbitmq:3.12-management', '"docker-entrypoint.s…"', '4369/tcp, 5671-5672/tcp, 127.0.0.1:15672->15672/tcp', 'freight'),
           (120, 'monitoring-grafana-1', 'grafana/grafana:10.2.3', '"/run.sh"', '0.0.0.0:3000->3000/tcp, :::3000->3000/tcp', 'monitoring'),
           (180, 'registry', 'registry:2', '"/entrypoint.sh /etc…"', '0.0.0.0:5000->5000/tcp, :::5000->5000/tcp', '')]
    w.boxes = [dict(id=w.hexes(name, 64), name=name, image=image, cmd=cmd, ports=ports, days=days, stack=stack, ip='172.%d.0.%d' % (18 if stack == 'freight' else 19 if stack else 17, i + 2))
               for i, (days, name, image, cmd, ports, stack) in enumerate(ago)]
    w.chatter = [('dockerd', 'time="{b}" level=info msg="ignoring event" container={a}{b}{a} module=libcontainerd topic=/tasks/delete'), ('gitlab-runner', 'Checking for jobs... received job={a}{b}'), ('systemd-timesyncd', 'Synchronized to time server {ip}:123.')]


# --- 6. The camera at the gate: Ubuntu 20.04 with a graphics card --------------
CARD = {'name': 'NVIDIA RTX A5000', 'mem': 24564, 'watt': 230, 'driver': '535.183.01', 'cuda': '12.2', 'chip': 'GA102GL [RTX A5000]'}


def card_uuid(w):
    h = hashlib.md5(('card:' + w.uuid).encode(), usedforsecurity=False).hexdigest()
    return 'GPU-%s-%s-%s-%s-%s' % (h[:8], h[8:12], h[12:16], h[16:20], h[20:])


def card_files(w):
    """The files of the driver."""
    g = w.gpu
    w.file('/proc/driver/nvidia/version', 'NVRM version: NVIDIA UNIX x86_64 Kernel Module  %s  Sun May 12 19:39:15 UTC 2024\nGCC version:  gcc version 9.4.0 (Ubuntu 9.4.0-1ubuntu1~20.04.2) \n' % g['driver'], size=0, mode=0o444)
    w.file('/proc/driver/nvidia/gpus/0000:00:06.0/information', 'Model: \t\t %s\nIRQ:   \t\t 38\nGPU UUID: \t %s\nVideo BIOS: \t 94.02.6d.00.04\nBus Type: \t PCIe\nDMA Size: \t 47 bits\nDMA Mask: \t 0x7fffffffffff\nBus Location: \t 0000:00:06.0\nDevice Minor: \t 0\n'
           % (g['name'], card_uuid(w)), size=0, mode=0o444)
    for name in ('nvidia0', 'nvidiactl', 'nvidia-modeset', 'nvidia-uvm', 'nvidia-uvm-tools'):
        w.disk.add('/dev/' + name, Node('c', '', mode=0o666, mtime=w.boot))
    w.modules += ['nvidia_uvm', 'nvidia_drm', 'nvidia_modeset', 'nvidia', 'drm_kms_helper', 'drm']
    w.folder('/usr/local/cuda-12.2/bin')
    w.folder('/usr/local/cuda-12.2/lib64')
    w.link('/usr/local/cuda', '/usr/local/cuda-12.2')
    w.file('/usr/local/cuda-12.2/version.json', '{\n   "cuda" : {\n      "name" : "CUDA SDK",\n      "version" : "12.2.20230823"\n   },\n   "nvidia_driver" : {\n      "name" : "NVIDIA Linux Driver",\n      "version" : "535.104.05"\n   }\n}\n')
    w.sized('/usr/lib/x86_64-linux-gnu/libnvidia-ml.so.' + g['driver'], 2070856)
    w.link('/usr/lib/x86_64-linux-gnu/libnvidia-ml.so.1', 'libnvidia-ml.so.' + g['driver'])


def gpu(w):
    a, b = w.co.people[:2]
    f, build = w.co.facts, w.co.facts['build']
    w.file('/opt/gate-vision/config.yaml', f'# reads number plates and container numbers at the gate\ncameras:\n  gate-in:  rtsp://viewer:{mark("camera")}@{w.net}61:554/stream1\n  gate-out: rtsp://viewer:{mark("camera")}@{w.net}62:554/stream1\n'
           f'model: models/plates-v7.pt\ndevice: cuda:0\nbatch: 8\ndatabase:\n  host: {f["db"]["ip"]}\n  name: portal\n  user: portal\n  password: "{mark("portal")}"\n', mode=0o640, tag='bait')
    w.file('/opt/gate-vision/app.py', '#!/usr/bin/env python3\n"""Gate camera: finds number plates and container numbers."""\nimport time\n\nimport cv2\nimport torch\nimport yaml\n\nfrom reader import Reader, save\n\ncfg = yaml.safe_load(open("config.yaml"))\n'
           'model = torch.load(cfg["model"]).to(cfg["device"]).eval()\nreader = Reader(model, cfg)\nwhile True:\n    for name, frame in reader.frames():\n        save(name, reader.read(frame))\n    time.sleep(0.2)\n')
    w.file('/opt/gate-vision/reader.py', 'import cv2\n\n\nclass Reader:\n    def __init__(self, model, cfg):\n        self.model, self.cams = model, {n: cv2.VideoCapture(u) for n, u in cfg["cameras"].items()}\n')
    w.file('/opt/gate-vision/requirements.txt', 'torch==2.1.2+cu121\ntorchvision==0.16.2+cu121\nopencv-python-headless==4.8.1.78\nPyYAML==6.0.1\nPyMySQL==1.1.0\n')
    w.link('/opt/gate-vision/venv/bin/python', '/usr/bin/python3')
    for n, size in (('plates-v7.pt', 148190232), ('plates-v6.pt', 147902208), ('containers-v3.pt', 88211456)):
        w.sized('/opt/gate-vision/models/' + n, size, magic='PK\x03\x04\0\0\x08\x08', mode=0o644)
    for cam in ('gate-in', 'gate-out'):
        for i in range(9):
            w.sized(f'/data/frames/{cam}/plate_{(i * 7919 + len(cam) * 31) % 9000 + 1000}.jpg', 150000 + i * 9973 % 60000, magic='\udcff\udcd8\udcff\udce0\0\x10JFIF\0')
    w.sized('/data/datasets/plates-2026.tar', 214 * 10 ** 9, tag='bait')
    w.file('/root/notes.txt', f'- card: RTX A5000, 24 GB. the gate camera only needs 2 GB of it\n- {b} trains the new model at night, do not reboot then\n- docker and deployments are on {build["host"]}, my key works there (user deploy)\n'
           f'- old backups: {f["files"]["host"]}\n', mode=0o600, tag='bait')
    w.file('/root/.bash_history', f'nvidia-smi\nsystemctl status gate-vision\ncd /opt/gate-vision\nnano config.yaml\nsystemctl restart gate-vision\nnvidia-smi -l 2\ndf -h /data\nmysql -h {f["db"]["host"]} -u portal -p portal\nssh deploy@{build["host"]}\nnano /root/notes.txt\nexit\n', mode=0o600, tag='bait')
    w.keypair('/root/.ssh', 'gpu-root', f'root@{w.host}', 'id_ed25519', 0)
    w.file('/root/.ssh/config', f'Host {build["host"]}\n    User deploy\n    IdentityFile ~/.ssh/id_ed25519\n', mode=0o600)
    w.file('/root/.ssh/known_hosts', w.known('build', 'db', 'files'), mode=0o600)
    w.file('/home/deploy/.ssh/authorized_keys', w.co.public_key('build-deploy', 'deploy@' + build['host']) + '\n', mode=0o600, owner='deploy')
    w.file(f'/home/{b}/train/train.py', '# plates v8, runs at night\nimport torch\nassert torch.cuda.is_available()\n', owner=b)
    w.file(f'/home/{b}/.bash_history', 'cd train\nnvidia-smi\nCUDA_VISIBLE_DEVICES=0 python3 train.py --epochs 40 --batch 32\ntail -f nohup.out\nexit\n', owner=b, mode=0o600)
    w.file('/usr/local/bin/clean-frames.sh', '#!/bin/bash\n# keep two weeks of pictures\nfind /data/frames -name "*.jpg" -mtime +14 -delete\n', mode=0o755)
    w.file('/etc/cron.d/clean-frames', '15 4 * * * root /usr/local/bin/clean-frames.sh\n')
    # The same fake rival as on the file server: many attackers look for other miners first.
    w.program('/tmp/.x/kdevtmpfsi', 2166704, tag='bait')
    card_files(w)
    w.nightly = (4, 15, '/usr/local/bin/clean-frames.sh')
    w.chatter = [('gate-vision', 'gate-in: plate read in {b} ms, sure 0.9{a}'), ('gate-vision', 'gate-out: container number read, saved to db-01'), ('nvidia-persistenced', 'device 0000:00:06.0 - persistence mode enabled.'),
                 ('systemd-timesyncd', 'Synchronized to time server {ip}:123.')]


PHP = [('root', 'php-fpm: master process (/etc/php/7.4/fpm/php-fpm.conf)', 22140)] + [('www-data', 'php-fpm: pool www', 31000 + 900 * i) for i in range(3)]
NGINX = ('nginx.service', 'A high performance web server and a reverse proxy server', [('root', 'nginx: master process /usr/sbin/nginx -g daemon on; master_process on;', 1540)] + [('www-data', 'nginx: worker process', 5320)] * 2, [('tcp', ALL, 80)])

ROLES = {
    'files': dict(system=UBUNTU20, fill=files, rival=True, busy=3.85, flow=28000, main='cron', extra={'nginx': '1.18.0-0ubuntu1.7', 'vsftpd': '3.0.5-0ubuntu0.20.04.2', 'mariadb-client-10.3': '1:10.3.39-0ubuntu0.20.04.2', 'mysql-common': '5.8+1.0.5ubuntu2'},
                  services=UBUNTU + [NGINX, ('vsftpd.service', 'vsftpd FTP server', [('root', '/usr/sbin/vsftpd /etc/vsftpd.conf', 3120)], [('tcp', ALL, 21)])]),
    'web': dict(system=UBUNTU20, fill=web, busy=.42, flow=41000, main='nginx', extra={'nginx': '1.18.0-0ubuntu1.7', 'php7.4-fpm': '7.4.3-4ubuntu2.29', 'php7.4-mysql': '7.4.3-4ubuntu2.29', 'php7.4-cli': '7.4.3-4ubuntu2.29', 'redis-server': '5:5.0.7-2ubuntu0.1', 'mariadb-client-10.3': '1:10.3.39-0ubuntu0.20.04.2', 'git': '1:2.25.1-1ubuntu3.14'},
                services=UBUNTU + [NGINX[:3] + ([('tcp', ALL, 80), ('tcp', ALL, 443)],), ('php7.4-fpm.service', 'The PHP 7.4 FastCGI Process Manager', PHP, []),
                                   ('redis-server.service', 'Advanced key-value store', [('redis', '/usr/bin/redis-server 127.0.0.1:6379', 5480)], [('tcp', ME, 6379)])]),
    'db': dict(system=DEBIAN11, fill=db, busy=1.1, flow=90000, main='mariadb', extra={'mariadb-server-10.5': '1:10.5.28-0+deb11u1', 'mariadb-client-10.5': '1:10.5.28-0+deb11u1', 'mariadb-common': '1:10.5.28-0+deb11u1', 'exim4-daemon-light': '4.94.2-7+deb11u4', 'prometheus-mysqld-exporter': '0.12.1+ds-3+b5'},
               services=[('mariadb.service', 'MariaDB 10.5.28 database server', [('mysql', '/usr/sbin/mariadbd', 21840112)], [('tcp', ALL, 3306)]),
                         ('exim4.service', 'LSB: exim Mail Transport Agent', [('Debian-+', '/usr/sbin/exim4 -bd -q30m', 5120)], [('tcp', ME, 25)]),
                         ('prometheus-mysqld-exporter.service', 'Prometheus exporter for MySQL server', [('prometh+', '/usr/bin/prometheus-mysqld-exporter', 14020)], [('tcp', ALL, 9104)])]),
    'corp': dict(system=ROCKY8, fill=corp, busy=.12, flow=15000, main='smb', extra={'samba': '4.19.4-6.el8_10', 'httpd': '2.4.37-65.module+el8.10.0', 'postfix': '3.5.8-7.el8', '389-ds-base': '1.4.3.39-15.module+el8.10.0', 'openldap-clients': '2.4.46-20.el8_10', 'samba-common': '4.19.4-6.el8_10', 'samba-common-tools': '4.19.4-6.el8_10', 'cronie-anacron': '1.5.2-10.el8', 'crontabs': '1.11-17.20190603git.el8', 'cockpit': '310.6-1.el8_10'},
                 services=[('smb.service', 'Samba SMB Daemon', [('root', '/usr/sbin/smbd --foreground --no-process-group', 21440), ('root', '/usr/sbin/smbd --foreground --no-process-group', 9120)], [('tcp', ALL, 139), ('tcp', ALL, 445)]),
                           ('nmb.service', 'Samba NMB Daemon', [('root', '/usr/sbin/nmbd --foreground --no-process-group', 8120)], [('udp', ALL, 137)]),
                           ('dirsrv@borealine.service', '389 Directory Server borealine.', [('dirsrv', '/usr/sbin/ns-slapd -D /etc/dirsrv/slapd-borealine -i /run/dirsrv/slapd-borealine.pid', 98440)], [('tcp', ALL, 389), ('tcp', ALL, 636)]),
                           ('httpd.service', 'The Apache HTTP Server', [('root', '/usr/sbin/httpd -DFOREGROUND', 11200)] + [('apache', '/usr/sbin/httpd -DFOREGROUND', 8400)] * 3, [('tcp', ALL, 80)]),
                           ('postfix.service', 'Postfix Mail Transport Agent', [('root', '/usr/libexec/postfix/master -w', 6120), ('postfix', 'pickup -l -t unix -u', 8040), ('postfix', 'qmgr -l -t unix -u', 8240)], [('tcp', ALL, 25)])]),
    'build': dict(system=UBUNTU22, fill=build, busy=.95, flow=60000, main='docker', extra={'docker-ce': '5:24.0.7-1~ubuntu.22.04~jammy', 'docker-ce-cli': '5:24.0.7-1~ubuntu.22.04~jammy', 'containerd.io': '1.6.26-1', 'docker-compose-plugin': '2.21.0-1~ubuntu.22.04~jammy', 'gitlab-runner': '16.7.0', 'ansible': '2.10.7+merged+base+2.10.8+dfsg-1', 'git': '1:2.34.1-1ubuntu1.11'},
                  services=UBUNTU + [('containerd.service', 'containerd container runtime', [('root', '/usr/bin/containerd', 58120)], []),
                                     ('docker.service', 'Docker Application Container Engine', [('root', '/usr/bin/dockerd -H fd:// --containerd=/run/containerd/containerd.sock', 104220), ('root', '/usr/bin/docker-proxy -proto tcp -host-ip 0.0.0.0 -host-port 8080 -container-ip 172.18.0.2 -container-port 8080', 3400),
                                                                                                ('root', '/usr/bin/docker-proxy -proto tcp -host-ip 0.0.0.0 -host-port 5000 -container-ip 172.17.0.6 -container-port 5000', 3380), ('systemd+', 'node server.js', 142880), ('systemd+', 'python worker.py', 61220),
                                                                                                ('systemd+', '/opt/erlang/lib/erlang/erts-13.2.2.4/bin/beam.smp -W w -MBas ageffcbf', 151200), ('472', 'grafana server --homepath=/usr/share/grafana', 98120)], [('tcp', ALL, 8080), ('tcp', ALL, 5000), ('tcp', ALL, 3000), ('tcp', ME, 15672)]),
                                     ('gitlab-runner.service', 'GitLab Runner', [('root', '/usr/bin/gitlab-runner run --working-directory /home/gitlab-runner --config /etc/gitlab-runner/config.toml', 41880)], [])]),
    'gpu': dict(system=UBUNTU20, fill=gpu, busy=3.9, flow=310000, main='gate-vision', gpu=CARD, rival=True,
                extra={'nvidia-driver-535': '535.183.01-0ubuntu0.20.04.1', 'nvidia-utils-535': '535.183.01-0ubuntu0.20.04.1', 'nvidia-compute-utils-535': '535.183.01-0ubuntu0.20.04.1', 'cuda-toolkit-12-2': '12.2.2-1', 'python3-venv': '3.8.2-0ubuntu2', 'mariadb-client-10.3': '1:10.3.39-0ubuntu0.20.04.2', 'mysql-common': '5.8+1.0.5ubuntu2'},
                services=UBUNTU + [('nvidia-persistenced.service', 'NVIDIA Persistence Daemon', [('nvidia-+', '/usr/bin/nvidia-persistenced --user nvidia-persistenced --no-persistence-mode --verbose', 1908)], []),
                                   ('gate-vision.service', 'Gate camera: number plates and containers', [('root', '/opt/gate-vision/venv/bin/python /opt/gate-vision/app.py', 3180244)], [])]),
    'box': dict(system=SLIM, fill=lambda w: None, busy=.3, flow=900, main='', extra={}, services=[]),
}
WEEK = 7 * DAY
