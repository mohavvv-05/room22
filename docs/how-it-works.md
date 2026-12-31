# How Room 22 works

## The path of one visit

```
attacker ──> systemd ──> door.py ──> room.py ──> shell.py ──> commands.py, apps.py, ...
                                        │            │
                                        │         company.py ──> six machines
                                        │            │
                                        │         ring.py: what other attackers left
                                        │
                                    record.py ──> pipe ──> vault.py ──> disk
                                                                         │
                                              explain.py, families.py, story.py
```

**The fake company**

| File | Its job in one sentence |
|---|---|
| `company.py` | Decides who works there, which machines exist and which key opens what. |
| `systems.py` | The facts of each Linux: kernel, versions, paths, SSH version. |
| `machines.py` | What makes each of the six machines special. |
| `gpu.py` | The graphics card: `nvidia-smi`, and how hot it is. |
| `world.py`, `furniture.py`, `library.py` | Everything a normal Linux has: users, groups, `/etc`, `/var`, `/dev`, and the settings files people open. |
| `node.py`, `disk.py` | A disk in memory. Each visitor writes on their own layer. |
| `living.py` | What moves: load, memory, processes, logs. |
| `containers.py`, `database.py`, `network.py`, `packages.py` | Docker, MariaDB, the local network, `apt` and `dnf`. |
| `directory.py` | The company server: the user directory (LDAP) and the shares (Samba). |

**The shell**

| File | Its job in one sentence |
|---|---|
| `parse.py` | Reads a line like `a && b > c` and turns it into a tree. |
| `shell.py` | Walks through the tree and calls the fake commands. |
| `own.py`, `sums.py`, `patterns.py` | The words of the shell itself (`if`, `read`, `trap`), its arithmetic, and `*` and `[a-z]`. |
| `texts.py`, `awk.py` | `grep`, `sed`, `sort`, `awk` and the other tools for text. |
| `files.py`, `archives.py` | `ls`, `cp`, `find`, `chmod`, and real `tar` and `gzip` archives. |
| `commands.py`, `system.py`, `languages.py`, `lookat.py` | The other commands, one small function for each. |
| `people.py`, `accounts.py` | `passwd`, `useradd`, `chattr` and the rest; and which passwords count for everybody. |
| `procfs.py` | The files in `/proc`, which every exam reads. |
| `small.py`, `stubs.py` | Commands that nearly nobody uses. The second one only acts as if, and notes who asked. |
| `manners.py` | What the tools say to `--help` and to an option that does not exist. |
| `keyboard.py` | Arrows, Tab, history and Ctrl+R. Also measures the rhythm of the keys. |
| `apps.py` | Programs that fill the screen: `nano`, `vi`, `top`, `less`. |
| `greet.py` | What a machine says after the login. |
| `kits.py` | Looks inside an archive somebody uploaded, in memory, with limits. |
| `tools.py` | Acts as if the programs they brought were running. |
| `tiny.py` | Reads very small programs instruction by instruction and gives their real answer, without starting them. |

**The room around it**

| File | Its job in one sentence |
|---|---|
| `door.py` | The SSH server: who gets in, and what is refused. |
| `telnet.py` | The second door. Makes a Telnet visit look like an SSH visit for the rest of the program. |
| `router.py` | What is behind the second door: the command line of a router, and a tiny Linux (BusyBox) below it. It has its own disk and knows none of the servers. |
| `tunnel.py` | The other end of every tunnel: a website and a mail server that do not exist. |
| `ring.py` | What attackers leave for each other, who removed what, and who holds the server. |
| `room.py` | One visit from the first key to the last. |
| `transfer.py` | `sftp` and `scp`, on the fake disk. |
| `lock.py` | The program locks itself in. |
| `record.py`, `vault.py` | One writes lines into the pipe, the other checks and stores them. |
| `crowd.py` | Keeps one loud attacker from filling the log: new things are written down, repeats are counted. |
| `log.py` | Reads the log line by line, so the commands also answer after a night with 350,000 lines. |
| `explain.py`, `families.py`, `story.py` | Explain, group and show the visits. |
| `why.py` | Why they left, and what they asked for that is missing. |
| `export.py` | Gives the events to other programs: Cowrie format, a list for AbuseIPDB, and files, links and wallets for a block list. |
| `bell.py` | A separate small program that can ring your phone. |

## Questions and answers

**What happens when an attacker types `rm -rf /`?**
Nothing real. `rm` is a Python function here. It marks files as deleted on that visitor's layer. Other visitors still see them. There is one exception: what another *attacker* left can be deleted for everybody. That is the ring.

**Can one attacker use the ring to harm another one?**
No. A real file, key or text never goes from one visitor to the next. The next one sees a copy that Room 22 made: the same name with only simple letters, the same size, the same type, but other content. An SSH key from the ring opens nothing, and nobody sees the real address of somebody else.

**Can somebody fill the ring?**
There is a limit for each address and one for all together. The oldest things go first, and everything is gone after ten days.

**How do you know nothing real is touched?**
Python can report every file, program and connection a script uses. `tests/test_safety.py` turns that on, runs hundreds of lines on all of the machines, and the list must stay empty.

**How do you know the commands answer like a real Linux?**
`tests/linux.json` holds almost 500 lines with the answers of a real Linux, errors included. `tests/test_like_linux.py` types the same lines in Room 22 and compares every letter.

`tests/attacks.py` holds what real attackers sent: two exams, a chain that plants a key, a hidden user, a kit in five stages and more than 50 broken lines. The addresses, keys and passwords in it are invented. `tests/test_attacks.py` plays all of it again after every change.

**What if somebody finds a bug and takes over the program?**
Then they sit in a locked room with no network, no shell and no files. `tests/probe.py` starts exactly there and tries 67 ways out. They also cannot read old recordings: those belong to the storage program, and the pipe goes one way only.

**Why two programs?**
The program that talks to attackers is the one that can be attacked. So it must not own anything worth stealing. The storage program owns the recordings, but no attacker ever talks to it.

**How can it accept visitors with no network?**
systemd opens the port and gives the open door to the program. This is called socket activation. The program can only answer people who come in.

**How do six machines fit in 60 MB?**
A fake disk is only a list: name, size, owner, date. The text inside a file is written at the moment somebody reads it, and a 4 GB backup is just a number until then. All visitors look at the same list. Each visitor only adds a thin layer with their own changes.

**How do you see if a person or a program is typing?**
A program sends a whole line at once. A person sends one key after another, with pauses, mistakes and the Tab key. Room 22 measures that, and it also changes what the visitor gets: a person may stay longer.

**What are marked passwords?**
Every password in the fake files is made for one visitor. If it comes back from another address, the first visitor passed it on or uses two addresses.

**What happens to a file somebody uploads?**
It stays in memory, so they can look at it, copy it and download it again. The storage writes down its size, type and hashes. The file itself is only kept if the owner of Room 22 asks for it, and then it is packed and scrambled, so nobody can start it by accident.

**What if they start their program?**
It never runs, but it looks as if it does. Room 22 looks at the name, the first bytes and the options and decides what it is: a miner, a scanner, a bot. Then it appears in `ps` and `top`, uses the processor or the graphics card, and prints what such a program prints. A scanner "finds" the other machines of the fake company.

**Why not let it really run, in a strong cage?**
The cage would protect this server, but not the rest of the world. These programs attack other people, and it would look as if I did it. So their scripts work in the fake shell, and their programs only pretend.

**But some programs do answer. How, if nothing is started?**
Programs up to 8 KB are read, not run. `tiny.py` is a processor written in Python: it takes one instruction, does the sum, and goes to the next. When the program wants something from the system, like "write this" or "open that file", Python answers from the fake world. "Connect to my server" is written down, and nobody is called. There is a limit for the instructions, the memory and the time. The tests compare it with a real processor: thousands of random sums, and every register must be the same.

**What was the hardest bug?**
The line `for x in (` made the reader loop for ever and fill the memory. One short line could stop everything. Random testing found it. Now the reader has a time limit too.

**How do you decide that two attackers are the same family?**
The program replaces what changes every time: addresses, links, keys, numbers. Then it compares the words that are left, and their order. If at least 60% is the same, it is one family.

**Why not use Cowrie?**
Cowrie is older and used everywhere. I wanted to understand how a honeypot works by building one, and then compare the two with real numbers.
