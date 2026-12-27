"""Says in plain words what a command is for.

Each rule has a pattern, a sentence, a goal and the MITRE ATT&CK technique
(names and numbers checked on attack.mitre.org on 27 December 2026).
No AI and no guessing: if no rule fits, we say nothing.
"""
import re

TECHNIQUES = {
    'T1110.001': 'Password Guessing', 'T1078': 'Valid Accounts', 'T1082': 'System Information Discovery',
    'T1033': 'System Owner/User Discovery', 'T1057': 'Process Discovery', 'T1016': 'System Network Configuration Discovery',
    'T1049': 'System Network Connections Discovery', 'T1083': 'File and Directory Discovery', 'T1105': 'Ingress Tool Transfer',
    'T1053.003': 'Cron', 'T1098': 'Account Manipulation', 'T1098.004': 'SSH Authorized Keys', 'T1136.001': 'Create a Local Account',
    'T1222.002': 'Linux File Permissions Modification', 'T1070.003': 'Clear Command History', 'T1070.004': 'File Deletion',
    'T1685': 'Disable or Modify Tools', 'T1685.006': 'Clear Linux System Logs', 'T1686': 'Disable or Modify System Firewall',
    'T1489': 'Service Stop', 'T1059.004': 'Unix Shell', 'T1140': 'Decode Files or Information', 'T1552.001': 'Credentials In Files',
    'T1552.004': 'Private Keys', 'T1003.008': '/etc/passwd and /etc/shadow', 'T1497.001': 'Sandbox Check',
    'T1496.001': 'Compute Hijacking', 'T1090': 'Proxy', 'T1548.003': 'Sudo', 'T1543.002': 'Systemd Service',
    'T1546.004': 'Shell Configuration Change', 'T1485': 'Data Destruction',
}

# goal: look, hide, stay, bring, fight, steal, money, break, test
RULES = [(re.compile(p, re.I | re.S), goal, tech, say) for p, goal, tech, say in [
    (r'authorized_keys', 'stay', 'T1098.004', 'Leaves its own key, so it can come back without a password.'),
    (r'(?<!/etc/)\b(ch)?passwd\b', 'stay', 'T1098', 'Changes the password to lock out the owner and other bots.'),
    (r'\b(useradd|adduser)\b', 'stay', 'T1136.001', 'Creates a new user, a second way in.'),
    (r'crontab(?!\s+-l)|/etc/cron|/var/spool/cron', 'stay', 'T1053.003', 'Plans a task, so its program starts again by itself.'),
    (r'crontab\s+-l', 'look', 'T1053.003', 'Reads the planned tasks, often to find another attacker.'),
    (r'systemctl\s+enable|/etc/systemd/system|/etc/init\.d|rc\.local', 'stay', 'T1543.002', 'Installs a service that starts with the machine.'),
    (r'>>?\s*\S*(\.bashrc|\.profile|/etc/profile)', 'stay', 'T1546.004', 'Changes a file that runs at every login.'),
    (r'\b(wget|curl|tftp|ftpget|lwp-download)\b', 'bring', 'T1105', 'Downloads a file from another machine.'),
    (r'base64\s+(-d|--decode)|\\x[0-9a-f]{2}\\x|xxd\s+-r', 'hide', 'T1140', 'Unpacks hidden text, so simple filters do not see it.'),
    (r'chmod\s+(-R\s+)?(\+x|a\+x|u\+x|0?7[0-7]{2})', 'bring', 'T1222.002', 'Makes a file ready to run.'),
    (r'\bch(attr|own)\b|\blockr\b', 'stay', 'T1222.002', 'Locks or unlocks files, so others cannot change them.'),
    (r'xmrig|minerd|stratum\+|kdevtmpfsi|kinsing|cryptonight|\bminer\b|\[Mm\]iner|nanopool|supportxmr', 'money', 'T1496.001', 'Looks for coin miners, or starts one.'),
    (r'nvidia-smi|lspci.*VGA|VGA.*lspci', 'money', 'T1082', 'Looks for a graphics card, which is worth money for mining.'),
    (r'\b(pkill|killall|kill)\b', 'fight', 'T1489', 'Stops programs, often those of a rival bot.'),
    (r'hosts\.deny|iptables|\bufw\b|firewalld', 'fight', 'T1686', 'Changes the rules about who may connect.'),
    (r'history\s+-c|HISTFILE|HISTSIZE|\.bash_history', 'hide', 'T1070.003', 'Hides or cleans the list of typed commands.'),
    (r'(\brm\b|>|\btruncate\b|\bshred\b)[^;|&]*(/var/log|/var/run/utmp|wtmp|btmp|lastlog)', 'hide', 'T1685.006', 'Cleans the logs to remove its traces.'),
    (r'setenforce|apparmor|aegis|cloudmonitor|qcloud|fail2ban', 'hide', 'T1685', 'Tries to turn off protection tools.'),
    (r'rm\s+-\w*r\w*\s+(-\w+\s+)*/\*?(\s|$)|mkfs|dd\s.*of=/dev/[sv]d', 'break', 'T1485', 'Tries to destroy the data.'),
    (r'\brm\b', 'hide', 'T1070.004', 'Deletes files, often its own leftovers.'),
    (r'/etc/shadow', 'steal', 'T1003.008', 'Reads the encrypted passwords of all users.'),
    (r'id_(rsa|ed25519|ecdsa|dsa)|known_hosts', 'steal', 'T1552.004', 'Looks for keys that open other servers.'),
    (r'\.env\b|\.aws|credentials|tdata|TelegramDesktop|wallet|\.git-credentials|password', 'steal', 'T1552.001', 'Looks for saved passwords, accounts or wallets.'),
    (r'ttyGSM|smsd|modem|qmuxd', 'steal', 'T1082', 'Looks for a phone modem that can send paid text messages.'),
    (r'busybox\s+[A-Za-z]{4,}\s*$', 'test', 'T1497.001', 'Calls a word that does not exist, to see if a real shell answers.'),
    (r'(^|[;&|]\s*)echo\s+(-e\s+)?["\']?[\w\\ ]{1,24}["\']?\s*($|[;&|])', 'test', 'T1497.001', 'Checks that the machine answers like a real one.'),
    (r'dd\s+.*if=/bin/|cat\s+/bin/|/proc/self/exe', 'look', 'T1082', 'Reads the start of a program to learn the processor type.'),
    (r'\b(uname|nproc|lscpu|cpuinfo|meminfo|lsb_release|os-release|/etc/issue|hostnamectl|dmidecode|arch|free|df|uptime|/proc/version|lsblk|lspci|mounts)\b', 'look', 'T1082', 'Checks what kind of machine this is and how strong it is.'),
    (r'\b(whoami|id|who|w|last|lastlog)\b', 'look', 'T1033', 'Checks who it is, and who else is here.'),
    (r'\b(ps|top|htop|pgrep|pidof)\b', 'look', 'T1057', 'Lists the running programs.'),
    (r'\b(netstat|ss)\b', 'look', 'T1049', 'Lists the open connections.'),
    (r'\b(ifconfig|ip\s+(a|r|addr|route|link)|arp|route|resolv\.conf|/etc/hosts)\b', 'look', 'T1016', 'Looks at the network around the machine.'),
    (r'/etc/passwd', 'look', 'T1033', 'Reads the list of users.'),
    (r'\bsudo\b', 'look', 'T1548.003', 'Tries to use administrator rights.'),
    (r'\b(ls|find|locate|cat|cd|pwd|du|which)\b', 'look', 'T1083', 'Looks around in the files.'),
    (r'(\./|/tmp/|/dev/shm/|/var/tmp/)\S+|\b(ba|da)?sh\b|\bperl\b|\bpython\d?\b', 'bring', 'T1059.004', 'Runs a script or a program it brought.'),
]]


def explain(command, limit=4):
    """[(goal, technique number, technique name, sentence), ...]"""
    out, seen = [], set()
    for rx, goal, tech, say in RULES:
        if say not in seen and rx.search(command[:4000]):
            seen.add(say)
            out.append((goal, tech, TECHNIQUES[tech], say))
    # "Looks around in the files" says little when something bigger is there.
    if len(out) > 1:
        out = [x for x in out if x[1] != 'T1083'] or out
    return out[:limit]
