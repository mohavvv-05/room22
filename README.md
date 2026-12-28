# Room 22

An SSH honeypot: a fake company with five servers. It lets attackers in, records what they do, and explains it in plain words.

![The fake company: attackers enter a file server on port 22. Fake keys lead them on to a build server, a database, a web server and a company server.](docs/company.svg)

SSH uses port 22. In [my portfolio](https://portfolio.mohamedbrhir.com/) every skill has a room, so this one is Room 22: the room only attackers enter.

**Status:** version 2.0. Room 22 has been open to the internet since 28 December 2026. The first real visitor came 12 seconds later.

## Built for programs and for people

Most attackers are programs: they try server after server and leave in seconds. Version 1 was made for them. Version 2 is also made for the person who comes back and looks around.

- **The answers of a real Linux.** Almost 500 lines were typed in a real Linux first. Room 22 has to give the same answer, letter by letter, mistakes included.
- **A real keyboard.** Arrows, Tab, Ctrl+R, `history`, `!!`. The programs that fill the screen work too: `nano`, `vi`, `top`, `less`, `man`, `mysql`, `python3`.
- **Five machines that fit together.** Each one has its own Linux version, kernel, packages, users, services, logs and network. What one machine says about another is true.
- **A way through the company.** Keys and passwords in one place open the next one. We see the whole route.
- **Time passes.** The load moves, the logs grow, a killed program stays dead, and `reboot` really disconnects you.
- **Somebody else is there.** When a person stays long, an administrator logs in and asks who they are.
- **It knows who is typing.** From the rhythm of the keys, Room 22 decides if a visitor is a person or a program.

## The five machines

| Machine | System | What is there |
|---|---|---|
| File server (the entrance) | Ubuntu 20.04 | shares, backups, notes, a fake rival coin miner |
| Web server | Ubuntu 20.04 | nginx, PHP, WordPress, a customer portal, Redis |
| Database | Debian 11 | MariaDB with trucks, shipments and invoices, nightly dumps |
| Company server | Rocky Linux 8 | user directory, mail, intranet, SELinux |
| Build server | Ubuntu 22.04 | Docker with containers you can enter, pipelines, Ansible, cloud keys |

A random seed decides the names, addresses, passwords and hardware, so no two companies are the same. You can also put the web server or the database at the entrance (`front` in `room22.toml`).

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
| Goodbye | how long it took, and why it ended |

![A recorded test visit: the commands on the left, what each one means on the right. The person follows a key to the build server, enters a container and opens the database.](docs/replay.svg)

**Marked passwords.** Every visitor reads different passwords in the fake files. When one of them comes back from another address, we know who passed it on.

**Uploads are never started.** Normally Room 22 keeps only the hashes. With `keep_samples = true` the files stay too: packed, scrambled, without the right to run, and with a limit per file, per day and in total.

Each command also gets a plain sentence and its MITRE ATT&CK technique. Attackers with the same habits become a family. Rules only, no AI.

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

There is no real shell. About 350 commands are imitated in Python, and nothing a visitor types or uploads is ever run.

But every program can have a hole, so Room 22 is built as if somebody will find one. It is two programs that share nothing but a pipe:

```
attacker ──> systemd ──> front door ──────> pipe ──> storage
             opens       no network                  never talks
             port 22     no files                    to a visitor
                         no programs                 checks every line
```

- **The front door** talks to visitors. It has no network of its own, cannot open a file, cannot start a program and cannot see what is stored.
- **The storage** only reads the pipe. It trusts nothing: it checks names and sizes, and uses its own clock.
- **Two locks.** systemd builds the locked rooms (`deploy/`). Then each program locks itself in with Landlock, a lock in the Linux kernel that nobody can open again.
- **Limits** on memory, processor, time, visitors, files and everything that is written.

`tests/probe.py` plays an attacker who already controls the program. It tries 67 ways out of the two rooms, and all of them are closed. While I built version 1 it found three real holes: the front door could be reset and used to call out, TCP Fast Open could do the same, and the program could talk to D-Bus.

```bash
tests/run.sh       # 36 tests, two to three minutes
tests/escape.sh    # the ways out, needs sudo and systemd
```

Do not open it to the internet without the locked rooms, and only on a server you own.

## How far does it go?

I will not claim that nobody can tell. One thing is always different from a real server, on purpose: a program that a visitor brings never really runs. Room 22 answers with an error that a real server could give, or acts as if the program had started. An expert with enough time can use that. By then, everything they did is already written down.

## What I built, what I used

| Built for this project | Used |
|---|---|
| The five machines: disks, logs, processes, network, database, containers | [AsyncSSH](https://github.com/ronf/asyncssh) for the SSH protocol and encryption (EPL-2.0 or GPL-2.0+) |
| The shell, the commands, the keyboard and the screen programs | [MITRE ATT&CK](https://attack.mitre.org/) names and numbers |
| `sftp` and `scp` | systemd and Landlock |
| Recorder, storage, replay, explanations, families | [asciicast v2](https://docs.asciinema.org/manual/asciicast/v2/), an open format for recordings |
| The locked rooms and the escape tests | Claude Code, as a coding assistant |

The idea of an SSH honeypot is not new: [Cowrie](https://github.com/cowrie/cowrie) is the reference. No Cowrie code is used here.

[How it works](docs/how-it-works.md) explains each file and answers the usual questions.

## Next

1. Run it next to Cowrie for two weeks and publish the numbers.
2. Learn from the first person who walks through the whole company.

## Licence

[MIT](LICENSE). AsyncSSH is installed separately and keeps its own licence.
