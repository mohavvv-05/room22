# Room 22

An SSH and Telnet honeypot: a fake company with six servers. It lets attackers in, records what they do, and explains it in plain words. They all share the same servers, so they also meet each other.

![The fake company: attackers enter a file server on port 22. Fake keys lead them on to a build server, a database, a web server and a company server.](docs/company.svg)

SSH uses port 22, Telnet uses port 23. In [my portfolio](https://portfolio.mohamedbrhir.com/) every skill has a room, so this one is Room 22: the room only attackers enter.

**Status:** version 3.3. Room 22 has been open to the internet since 28 December 2026. The first real visitor came 12 seconds later. The Telnet door opened one day after that.

## The ring: attackers against attackers

On a real hacked server, attackers fight. One brings a coin miner, the next one deletes it and starts another. In Room 22 they can do that too, and we watch.

- **What one leaves, the next one finds:** the program, the key, the extra user, the planned task.
- **They can throw each other out.** `kill`, `rm`, `crontab -r`, a new password: all of it works on what others left. A killed program comes back by itself when its owner planned that.
- **The server has an owner.** It belongs to whoever still has something there. `room22 ring` shows who holds it and who threw out whom.
- **The score is honest.** A win counts only when somebody really removed something of another attacker. The same gang with a new address does not count.
- **A new password counts for everybody.** `passwd`, `chpasswd`, `useradd` and `userdel` change who gets in, also from another address and on another day. One attacker can only change a few, so nobody can shut the door for all the others.
- **A fair score.** Many scripts begin with "kill everything". So a win gives points for what was taken, and fewer points or none for a blind sweep, the same network or the same loser again.
- **Nobody can hurt anybody with it.** Others never see a file, a key or a text that an attacker brought. They see a harmless copy that Room 22 made itself: the same name (cleaned), the same size, other content.

## Built for programs and for people

Most attackers are programs: they try server after server and leave in seconds. Version 1 was made for them. Version 2 is also made for the person who comes back and looks around.

- **The answers of a real Linux.** Almost 500 lines were typed in a real Linux first. Room 22 has to give the same answer, letter by letter, mistakes included.
- **A real keyboard.** Arrows, Tab, Ctrl+R, `history`, `!!`. The programs that fill the screen work too: `nano`, `vi`, `top`, `less`, `man`, `mysql`, `python3`.
- **Their own tools seem to work.** Room 22 looks inside the archive they upload, runs the scripts in its own fake shell, and lets the programs *look* alive: they show up in `ps` and `top`, use the processor, print their usual lines. The program file itself never runs.
- **Very small programs give a real answer.** Some attackers send a program of a few hundred bytes that only says one word. No word means a trap, and they leave. Room 22 reads such a program instruction by instruction, with a small processor written in Python, and gives the right answer. The file is still never started, and when it calls its server, nobody is called.
- **Their exams.** Some attackers test the server first: does `top` really take three seconds, is every size the same in `ls`, `stat` and `wc`, what is process number 1? Two of these exams, 29 and 22 questions, are automatic tests now.
- **Long scripts run to the end.** "Wait eight minutes, then start the miner" is a usual trick. The fake shell has its own clock, so we see all stages at once.
- **Big files.** Up to 64 MB for each file. The free space in `df`, in `sftp` and what they wrote always fit together.
- **A graphics card.** `nvidia-smi` was one of the first things real attackers asked for. One machine has a card now, and it gets hot when somebody mines on it.
- **Six machines that fit together.** Each one has its own Linux version, kernel, packages, users, services, logs and network. What one machine says about another is true.
- **A way through the company.** Keys and passwords in one place open the next one. We see the whole route.
- **Time passes.** The load moves, the logs grow, a killed program stays dead, and `reboot` really disconnects you.
- **Somebody else is there.** When a person stays long, an administrator logs in and asks who they are.
- **It knows who is typing.** From the rhythm of the keys, Room 22 decides if a visitor is a person or a program.

## The six machines

| Machine | System | What is there |
|---|---|---|
| File server (the entrance) | Ubuntu 20.04 | shares, backups, notes, a fake rival coin miner |
| Web server | Ubuntu 20.04 | nginx, PHP, WordPress, a customer portal, Redis |
| Database | Debian 11 | MariaDB with trucks, shipments and invoices, nightly dumps |
| Company server | Rocky Linux 8 | user directory, mail, intranet, SELinux |
| Build server | Ubuntu 22.04 | Docker with containers you can enter, pipelines, Ansible, cloud keys |
| Gate cameras | Ubuntu 20.04 | an NVIDIA RTX A5000 that reads number plates, models, training data |

A random seed decides the names, addresses, passwords and hardware, so no two companies are the same. You can also put the web server, the database or the machine with the graphics card at the entrance (`front` in `room22.toml`). On my own server, attackers enter the machine with the graphics card: it gives them something to fight over.

## What it records

| What | Details |
|---|---|
| Login | user, password or key, the SSH program, worked or not |
| Command | the exact text, the time, the machine |
| File access | the path, and what was done: read, list, change, delete, take away |
| Upload | name, size, MD5, SHA-1, SHA-256, type and processor, by `sftp`, `scp`, `cat` or `base64` |
| Download attempt | the full address and the file name |
| Looking around | what they wanted to know: system, users, network, processes, protection |
| Moving on | from which machine to which, and with what |
| Their tools | what kind (miner, scanner, bot), and the pool, wallet, chat and links written inside |
| Tunnels | where they wanted to go through us: the website, or how many mails to how many people |
| Fights | who removed what of whom, and who holds the server |
| Goodbye | how long it took, and why it ended |
| What was missing | commands and options that Room 22 only acts out, so I know what to build next |

![A recorded test visit: the commands on the left, what each one means on the right. The person follows a key to the build server, enters a container and opens the database.](docs/replay.svg)

**Marked passwords.** Every visitor reads different passwords in the fake files. When one of them comes back from another address, we know who passed it on.

**Nobody can fill the log.** In one night a single Telnet program came 52,000 times, always with the same ten lines, and filled the log of the day. Nobody else was written down until midnight. Now every network has its own part of the log. After that, Room 22 writes down only visits that do something new, and counts the rest. The last quarter of the log is for quiet addresses. The Telnet door counts sooner: from each address only the first visits are written down, then only a new password, command or link.

**Uploads are never started.** Normally Room 22 keeps only the hashes. With `keep_samples = true` the files stay too: packed, scrambled, without the right to run, and with a limit per file, per day and in total.

Each command also gets a plain sentence and its MITRE ATT&CK technique. Attackers with the same habits become a family. Rules only, no AI.

## Work with it

| Command | What it does |
|---|---|
| `room22 live` | shows what happens at this moment, with explanations |
| `room22 ring` | who holds the server, and the last fights |
| `room22 visits`, `replay`, `timeline`, `families`, `report` | look at what was recorded |
| `room22 why`, `why ID` | why they left, with the proof and how sure that is: wrong password, their own clock ran out, another attacker, a limit, only an exam |
| `room22 gaps` | what attackers asked for and Room 22 cannot do yet, the most wanted first. Your own visits do not count |
| `room22 cowrie 7` | the last 7 days in the JSON format of Cowrie, so tools made for Cowrie can read them |
| `room22 abuse 1` | a list of attackers for AbuseIPDB. Each line says how sure we are. Weak proof, old addresses, addresses from your last list, Tor exits (when you add a list of them) and your own addresses stay out. It is only printed: you decide if you send it |
| `room22 iocs 7` | files, links, mining pools, wallets and keys of attackers, each with how sure we are |

**A bell for your phone.** `room22-bell` can send one short message when a person comes in. It is off until you give it an address. It is the only part with a way to the internet, so it knows only a time and a visit number.

**Telnet.** The second door is off until you open it with `room22 telnet on`. Behind it is not a server but the router of a branch office: `enable`, `show running-config`, `show vlan`, `configure terminal`. Below it is a tiny Linux with BusyBox, like in a real router, because that is what the programs on this door look for. No way leads from there to the six servers. Visitors who come at the same time share this router, so they can fight on it too.

**Tunnels.** Many attackers only want to go through a server, to send spam or to attack somebody else. Room 22 says yes, answers like a website or a mail server, and sends nothing anywhere.

## Try it

You need Linux and Python 3.11 or newer. I tested it on Ubuntu with Python 3.14. On Ubuntu, `sudo apt install python3-venv libnettle8` gives you the two extra pieces.

```bash
git clone https://github.com/mohavvv-05/room22.git && cd room22
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
```

Look at recorded visits:

```bash
.venv/bin/python -m room22 visits --data demo
.venv/bin/python -m room22 replay 81ef6d0400 --data demo
.venv/bin/python -m room22 timeline 81ef6d0400 --data demo
```

Open your own room. It listens on 127.0.0.1 port 2222, so only your computer can enter:

```bash
.venv/bin/python -m room22 serve
```

Then, in another terminal, try the password `123456` until it lets you in:

```bash
ssh -p 2222 root@127.0.0.1
```

Lost inside? `.venv/bin/python -m room22 company` shows who can go where.

The visits in `demo/` were made by the tests. They are not real attacks.

## Safety

There is no real shell. Almost 500 commands are imitated in Python, and nothing a visitor types or uploads is ever run.

But every program can have a hole, so Room 22 is built as if somebody will find one. It is two programs that share nothing but a pipe:

```
attacker ──> systemd ──> front door ──────> pipe ──> storage
             opens       no network                  never talks
             the doors   no files                    to a visitor
                         no programs                 checks every line
```

- **The front door** talks to visitors. It has no network of its own, cannot open a file, cannot start a program and cannot see what is stored.
- **The storage** only reads the pipe. It trusts nothing: it checks names and sizes, and uses its own clock.
- **Two locks.** systemd builds the locked rooms (`deploy/`). Then each program locks itself in with Landlock, a lock in the Linux kernel that nobody can open again.
- **Limits** on memory, processor, time, visitors, files and everything that is written.

`tests/probe.py` plays an attacker who already controls the program. It tries 67 ways out of the two rooms, and all of them are closed. While I built version 1 it found three real holes: the front door could be reset and used to call out, TCP Fast Open could do the same, and the program could talk to D-Bus.

```bash
tests/run.sh       # 147 tests, about nine minutes
tests/escape.sh    # the ways out, needs sudo and systemd
```

Do not open it to the internet without the locked rooms, and only on a server you own.

## How far does it go?

I will not claim that nobody can tell. One thing is always different from a real server, on purpose: a program that a visitor brings never really runs. It must not: a real scanner would attack other people from your address. Room 22 only acts as if it runs, and an expert with enough time can notice that. By then, everything they did is already written down.

## What I built, what I used

| Built for this project | Used |
|---|---|
| The six machines: disks, logs, processes, network, database, containers | [AsyncSSH](https://github.com/ronf/asyncssh) for the SSH protocol and encryption (EPL-2.0 or GPL-2.0+) |
| The shell, the commands, the keyboard, the screen programs and the small processor | [MITRE ATT&CK](https://attack.mitre.org/) names and numbers |
| Telnet, `sftp` and `scp` | systemd and Landlock |
| The ring, and the tools that seem to run | [DB-IP](https://db-ip.com) for the countries on my website, not in this repository |
| Recorder, storage, replay, explanations, families | [asciicast v2](https://docs.asciinema.org/manual/asciicast/v2/), an open format for recordings |
| The locked rooms and the escape tests | Claude Code, as a coding assistant |

The idea of an SSH honeypot is not new: [Cowrie](https://github.com/cowrie/cowrie) is the reference. No Cowrie code is used here. Cowrie still does three things that Room 22 leaves out: it downloads the files attackers ask for, it can pass them on to a real virtual machine, and it sends events directly to many databases and services.

[How it works](docs/how-it-works.md) explains each file and answers the usual questions.

## Next

1. Run it next to Cowrie for two weeks and publish the numbers.
2. Learn from the first real fight, and from the first person who walks through the whole company.

## Licence

[MIT](LICENSE). AsyncSSH is installed separately and keeps its own licence.
