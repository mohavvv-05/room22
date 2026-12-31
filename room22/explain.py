"""Says in plain words what a command is for.

Each rule has a short name, a pattern, a goal, the MITRE ATT&CK technique and
a sentence (techniques checked on attack.mitre.org on 28 and 31 December 2026).
No AI and no guessing: if no rule fits, we say nothing. Text that was packed
with base64 is unpacked and read too. It is only read, never run.
"""
import base64
import re
import zlib

TECHNIQUES = {
    'T1110.001': 'Password Guessing', 'T1078': 'Valid Accounts', 'T1082': 'System Information Discovery',
    'T1033': 'System Owner/User Discovery', 'T1057': 'Process Discovery', 'T1016': 'System Network Configuration Discovery',
    'T1049': 'System Network Connections Discovery', 'T1083': 'File and Directory Discovery', 'T1105': 'Ingress Tool Transfer',
    'T1053.003': 'Cron', 'T1098': 'Account Manipulation', 'T1098.004': 'SSH Authorized Keys', 'T1136.001': 'Create a Local Account',
    'T1222.002': 'Linux File Permissions Modification', 'T1070.003': 'Clear Command History', 'T1070.004': 'File Deletion',
    'T1685': 'Disable or Modify Tools', 'T1685.006': 'Clear Linux System Logs', 'T1686': 'Disable or Modify System Firewall',
    'T1489': 'Service Stop', 'T1059.004': 'Unix Shell', 'T1059.008': 'Network Device CLI', 'T1602.002': 'Network Device Configuration Dump', 'T1140': 'Decode Files or Information', 'T1552.001': 'Credentials In Files',
    'T1552.003': 'Shell History', 'T1552.004': 'Private Keys', 'T1003.008': '/etc/passwd and /etc/shadow', 'T1497.001': 'Sandbox Check',
    'T1496.001': 'Compute Hijacking', 'T1090': 'Proxy', 'T1548.003': 'Sudo', 'T1543.002': 'Systemd Service',
    'T1546.004': 'Shell Configuration Change', 'T1485': 'Data Destruction', 'T1021.004': 'SSH', 'T1611': 'Escape to Host', 'T1609': 'Container Administration Command',
    'T1613': 'Container and Resource Discovery', 'T1213.006': 'Databases', 'T1560.001': 'Archive via Utility', 'T1046': 'Network Service Discovery',
    'T1018': 'Remote System Discovery', 'T1529': 'System Shutdown/Reboot', 'T1040': 'Network Sniffing',
}

# goal: trap, look, hide, stay, bring, fight, steal, money, break, test, move
START = r'(?:^|[;&|(\n]\s*|\bsudo\s+)'               # where a command begins
RULES = [(key, re.compile(p, re.I | re.S), goal, tech, say) for key, p, goal, tech, say in [
    ('trap', r'__SSHB_\d+__|NOTICE TO AI|honeypot|cowrie', 'trap', 'T1497.001', 'Asks many questions at once, to find out if this server is a trap.'),
    ('key', r'(>|\btee\b)[^;|&\n]*authorized_keys', 'stay', 'T1098.004', 'Leaves a key, to come back without a password.'),
    ('passwd', r'(?<!/etc/)(?<!getent )\b(ch)?passwd\b', 'stay', 'T1098', 'Changes the password, to lock out the owner and other attackers.'),
    ('user', r'\b(useradd|adduser)\b', 'stay', 'T1136.001', 'Creates a new user, a second way in.'),
    ('rights', r'/etc/sudoers', 'stay', 'T1548.003', 'Gives a user all the rights of the administrator.'),
    ('uncron', r'crontab\s+-r', 'fight', 'T1489', 'Deletes every planned task, so other attackers do not come back.'),
    ('cron', r'crontab(?!\s+-[lr])|/etc/cron|/var/spool/cron', 'stay', 'T1053.003', 'Plans a task, so the program starts again by itself.'),
    ('crons', r'crontab\s+-l', 'look', 'T1053.003', 'Reads the planned tasks, often to find another attacker.'),
    ('service', r'systemctl\s+enable|/etc/systemd/system|/etc/init\.d|rc\.local|\bSYSTEMD_UNIT', 'stay', 'T1543.002', 'Installs a service that starts with the machine.'),
    ('profile', r'>>?\s*\S*(\.bashrc|\.profile|/etc/profile)|(>|\bmv\b)[^;|&\n]*(\.ssh/rc\b|/etc/ssh/sshrc)', 'stay', 'T1546.004', 'Changes a file that runs at every login.'),
    ('whose', r'ipinfo\.io|ifconfig\.(me|co)|icanhazip|ipify|ip-api', 'look', 'T1016', 'Asks a website who owns this internet address.'),
    ('escape', r'docker\s+run\b[^;|&]*(-v\s*/:|--privileged)|\bnsenter\b', 'move', 'T1611', 'Starts a container that sees the whole disk, to own the machine.'),
    ('inside', r'docker\s+exec\b', 'move', 'T1609', 'Goes inside a container.'),
    ('docker', START + r'docker\b|\bkubectl\b', 'look', 'T1613', 'Looks at the containers.'),
    ('ssh', START + r'ssh(pass\s.*\bssh)?\s+(?!-V)[^;|&]*[\w@.]', 'move', 'T1021.004', 'Goes on to another machine of the company.'),
    ('dump', r'\b(mysqldump|pg_dump)\b', 'steal', 'T1213.006', 'Copies a whole database.'),
    ('database', START + r'(mysql|mariadb|redis-cli|psql|mongo(sh)?)\b', 'steal', 'T1213.006', 'Looks inside a database.'),
    ('pack', START + r'(tar\s+-?[a-z]*c[a-z]*\s|zip\s)', 'steal', 'T1560.001', 'Packs files together, to take them away.'),
    ('scan', r'\b(nmap|masscan|zmap)\b', 'look', 'T1046', 'Looks for open doors on other machines.'),
    ('spread', r'-p\s*22\b[^;|&\n]*\s(192\.168|172\.(1[6-9]|2\d|3[01])|10)\b', 'move', 'T1046', 'Looks for more machines in the inner network, to try the same password there.'),
    ('sniff', r'\btcpdump\b', 'steal', 'T1040', 'Listens to the traffic on the network.'),
    ('ping', START + r'(ping|arp|traceroute)\b', 'look', 'T1018', 'Looks for other machines nearby.'),
    ('restart', START + r'(reboot|shutdown|poweroff|halt)\b', 'break', 'T1529', 'Restarts or stops the machine.'),
    ('get', r'\b(wget|curl|tftp|ftpget|lwp-download)\b(?![^;|&]*(ipinfo|ifconfig\.|icanhazip|ipify|ip-api))', 'bring', 'T1105', 'Downloads a file from another machine.'),
    ('upload', r'\bscp\s+-\w*t', 'bring', 'T1105', 'Tries to upload a file into this folder.'),
    ('unpack', r'base64\s+(-d|--decode)|\bH4sI[\w+/]{80}|\\x[0-9a-f]{2}\\x|xxd\s+-r', 'hide', 'T1140', 'Unpacks hidden text, so simple filters do not see it.'),
    ('chmod', r'chmod\s+(-R\s+)?(\+x|a\+x|u\+x|0?7[0-7]{2})', 'bring', 'T1222.002', 'Makes a file ready to run.'),
    ('lock', r'\bch(attr|own)\b|\blockr\b', 'stay', 'T1222.002', 'Locks or unlocks files, so others cannot change them.'),
    ('rival', START + r'(wc|ls|cat|file|head|strings|stat|md5sum|sha256sum)\b[^;|&\n]*(kdevtmpfsi|kinsing|xmrig)', 'look', 'T1083', 'Examines the coin miner of another attacker.'),
    ('tune', r'\b(wr|rd)msr\b|nr_hugepages', 'money', 'T1496.001', 'Prepares the processor and the memory for a coin miner.'),
    ('miner', r'xmrig|minerd|stratum\+|kdevtmpfsi|kinsing|cryptonight|\bminer\b|\[Mm\]iner|nanopool|supportxmr', 'money', 'T1496.001', 'Looks for coin miners, or starts one.'),
    ('gpu', r'nvidia-smi|lspci.*(VGA|3D)|(VGA|3D).*lspci', 'money', 'T1082', 'Looks for a graphics card, which is worth money for mining.'),
    ('kill', r'\b(pkill|killall|kill)\b', 'fight', 'T1489', 'Stops other programs, often those of a rival attacker.'),
    ('firewall', r'hosts\.deny|iptables|\bufw\b|firewalld', 'fight', 'T1686', 'Changes the rules about who may connect.'),
    ('before', START + r'(history\s*(\d+\s*)?($|[;|&\n])|(cat|less|more|head|tail|grep)\b[^;|&\n]*\.bash_history)', 'steal', 'T1552.003', 'Reads what others typed here before.'),
    ('history', r'history\s+-c|HISTFILE|HISTSIZE|\b(rm|ln|shred|truncate|unlink)\b[^;|&\n]*\.bash_history|>\s*\S*\.bash_history', 'hide', 'T1070.003', 'Hides or cleans the list of typed commands.'),
    ('logs', r'(\brm\b|>|\btruncate\b|\bshred\b)[^;|&]*(/var/log|/var/run/utmp|wtmp|btmp|lastlog)', 'hide', 'T1685.006', 'Cleans the logs to remove its traces.'),
    ('shield', r'setenforce|apparmor|aegis|cloudmonitor|qcloud|fail2ban', 'hide', 'T1685', 'Tries to turn off protection tools.'),
    ('destroy', r'rm\s+-\w*r\w*\s+(-\w+\s+)*/\*?(\s|$)|mkfs|dd\s.*of=/dev/[sv]d', 'break', 'T1485', 'Tries to destroy the data.'),
    ('tmp', r'\brm\s+-\w*r\w*\s[^;|&]*/tmp/\*', 'fight', 'T1070.004', 'Empties the temporary folders, where other attackers keep their programs.'),
    ('delete', r'\brm\b', 'hide', 'T1070.004', 'Deletes files, often its own leftovers.'),
    ('shadow', r'\b(cat|cp|head|tail|less|more|grep|base64|awk|sed)\b[^;|&\n]*/etc/shadow', 'steal', 'T1003.008', 'Reads the encrypted passwords of all users.'),
    ('keys', r'id_(rsa|ed25519|ecdsa|dsa)|known_hosts', 'steal', 'T1552.004', 'Looks for keys that open other servers.'),
    ('secrets', r'\.env\b|\.aws|credentials|tdata|TelegramDesktop|wallet|\.git-credentials|password', 'steal', 'T1552.001', 'Looks for saved passwords, accounts or wallets.'),
    ('modem', r'ttyGSM|smsd|modem|qmuxd', 'steal', 'T1082', 'Looks for a phone modem that can send paid text messages.'),
    ('config', r'^\s*(do\s+)?sh(o|ow)?\s+(run|start)[\w-]*(?![\w.])|^\s*(cat|more)\s+\S*startup\.conf', 'steal', 'T1602.002', 'Reads the settings of the router, with the passwords in them.'),
    ('router', r'^\s*(en(able)?|conf(ig(ure)?)?(\s+t\w*)?|start|system|shell|linuxshell|start-shell|sho?\s+(run|start|ip|ver|vlan|arp|int|mac|log|clock|users|\?)[\w-]*(?![\w.])[^;&]*|show\s+[a-z?][^;&]*)\s*$', 'look', 'T1059.008', 'Tries the command line of a router.'),
    ('nonsense', r'busybox\s+[A-Za-z]{4,}\s*$', 'test', 'T1497.001', 'Calls a word that does not exist, to see if a real shell answers.'),
    ('echo', r'(^|[;&|]\s*)echo\s+(-e\s+)?["\']?[\w\\ ]{1,24}["\']?\s*($|[;&|])', 'test', 'T1497.001', 'Checks that the machine answers like a real one.'),
    ('write', r'\btouch\s+\S+[^;]*&&\s*echo', 'test', 'T1083', 'Checks if it may write files here.'),
    ('note', r'^\s*(echo|printf)\s+[^;|&]+>\s*(/var)?/tmp/\S+\s*$', 'stay', 'T1059.004', 'Writes a small note into a file.'),
    ('elf', r'dd\s+.*if=/bin/|cat\s+/bin/|/proc/self/exe', 'look', 'T1082', 'Reads the start of a program to learn the processor type.'),
    ('name', r'\bhostname\b|\buname\s+-n\b', 'look', 'T1082', 'Asks the name of the machine.'),
    ('system', r'\b(uname(?!\s+-n\b)|lsb_release|os-release|osrelease|hostnamectl|arch)\b|/etc/issue|/proc/version|debian_version', 'look', 'T1082', 'Asks which system and version this is.'),
    ('age', r'\b(uptime|loadavg)\b', 'look', 'T1082', 'Asks how long it has been running and how busy it is.'),
    ('power', r'\b(nproc|lscpu|cpuinfo|meminfo|free)\b', 'look', 'T1082', 'Asks how strong the machine is.'),
    ('machine', r'\b(dmidecode|df|lsblk|lspci|mounts)\b', 'look', 'T1082', 'Looks at the hardware and the disks.'),
    ('who', r'\b(whoami|id|who|w|last|lastlog)\b', 'look', 'T1033', 'Checks which user it is, and who else is here.'),
    ('where', r'\bpwdx\b|/proc/\d+/(exe|cwd)\b', 'look', 'T1057', 'Asks in which folder a program is running.'),
    ('ps', r'\b(ps|top|htop|pgrep|pidof)\b', 'look', 'T1057', 'Lists the running programs.'),
    ('ports', r'\b(netstat|ss)\b', 'look', 'T1049', 'Lists the open connections.'),
    ('network', r'\b(ifconfig|ip\s+(a|r|addr|route|link)|arp|route|resolv\.conf|/etc/hosts)\b', 'look', 'T1016', 'Looks at the network around the machine.'),
    ('users', r'/etc/passwd', 'look', 'T1033', 'Reads the list of users.'),
    ('sudo', r'(?:^|[;&|(\n]\s*)sudo\b', 'look', 'T1548.003', 'Tries to use administrator rights.'),
    ('files', r'\b(ls|find|locate|cat|cd|pwd|du|which)\b', 'look', 'T1083', 'Looks around in the files.'),
    ('run', r'(^|[;&|(]\s*|\b(nohup|exec|sudo|sh|bash)\s+)(\./|/tmp/|/dev/shm/|/var/tmp/)\S+|(?<![\w./])(ba|da)?sh\b(?!\s*/|\s+(run|start|ip|ver|vlan|arp|int|mac|log|clock|users|\?)[\w-]*(?![\w.])(\s|$))|\bperl\b|\bpython\d?\b', 'bring', 'T1059.004', 'Runs a script or a program it brought.'),
]]


KEYS = {say: key for key, _, _, _, say in RULES}


def unpacked(command):
    """The text inside base64, also when it was made smaller with gzip."""
    out = []
    for blob in re.findall(r'[A-Za-z0-9+/]{80,}={0,2}', command[:20000])[:3]:
        try:
            data = base64.b64decode(blob[:len(blob) // 4 * 4])
            if data[:2] == b'\x1f\x8b':
                data = zlib.decompressobj(31).decompress(data, 8000)          # never more than this
            text = data[:8000].decode('utf-8', 'ignore')
        except (ValueError, zlib.error):
            continue
        if len(text) > 20 and sum(c.isprintable() or c in '\n\t' for c in text) > len(text) * .97:
            out.append(text)
    return '\n'.join(out)


def explain(command, limit=4):
    """[(goal, technique number, technique name, sentence), ...]"""
    out, seen = [], set()
    command = command[:4000]
    command += '\n' + unpacked(command)
    for _, rx, goal, tech, say in RULES:
        if say not in seen and rx.search(command):
            seen.add(say)
            out.append((goal, tech, TECHNIQUES[tech], say))
            if goal == 'trap':            # one long exam: the single questions say nothing more
                return out
    if any(KEYS[x[3]] == 'rival' for x in out):
        out = [x for x in out if KEYS[x[3]] != 'miner']
    # "Looks around in the files" says little when something bigger is there.
    dull = {'files', 'machine'} if any(KEYS[x[3]] == 'gpu' for x in out) else {'files'}
    if len(out) > 1:
        out = [x for x in out if KEYS[x[3]] not in dull] or out
    return out[:limit]
