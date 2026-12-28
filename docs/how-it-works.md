# How Room 22 works

## The path of one visit

```
attacker ──> systemd (front door) ──> door.py ──> shell.py ──> commands.py
                                         │            │
                                     record.py     disk.py + world.py
                                         │
                          explain.py, families.py, story.py
```

| File | Its job in one sentence |
|---|---|
| `world.py` | Invents the company: people, files, passwords, processor. |
| `disk.py` | A fake disk in memory. Each visitor writes on their own layer. |
| `parse.py` | Reads a line like `a && b > c` and turns it into a tree. |
| `shell.py` | Walks through the tree and calls the fake commands. |
| `commands.py` | One small function per command: `ls`, `ps`, `wget`... |
| `door.py` | The SSH server: who gets in, and what is refused. |
| `record.py` | Writes events and recordings, with a daily limit. |
| `explain.py` | Says what a command is for. |
| `families.py` | Groups attackers with the same habits. |
| `story.py` | Shows visits, replays and reports in the terminal. |

## Questions and answers

**What happens when an attacker types `rm -rf /`?**
Nothing real. `rm` is a Python function here. It marks files as deleted on that visitor's layer. Other visitors still see them.

**How do you know nothing real is touched?**
Python can report every file, program and connection a script uses. `tests/test_safety.py` turns that on, runs about 300 lines, and the list must stay empty.

**What if somebody finds a bug and takes over the program?**
Then they are in a locked room: no network, no shell, no rights. `tests/probe.py` tries 27 ways out.

**How can it accept visitors with no network?**
systemd opens the port and gives the open door to the program. This is called socket activation. The program can only answer people who come in.

**What was the hardest bug?**
The line `for x in (` made the reader loop for ever and fill the memory. One short line could stop everything. Random testing found it. Now the reader has a time limit too.

**How could someone recognise a honeypot?**
By its default names, by a password that works at once, or by small differences in how it speaks SSH. One test compares Room 22 with a real OpenSSH. It showed names that only the library used, and they are gone now.

**How do you decide that two attackers are the same family?**
The program replaces what changes every time: addresses, links, keys, numbers. Then it compares the words that are left, and their order. If at least 60% is the same, it is one family.

**Why not use Cowrie?**
Cowrie knows more. I wanted to understand how a honeypot works by building one, and then compare the two with real numbers.
