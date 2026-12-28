# Room 22

An SSH honeypot: a fake company server that lets attackers in, records what they do, and explains it in plain words.

![Replay of a test attack: the attacker finds a fake rival coin miner, deletes it, and tries to install another one](docs/replay.svg)

SSH uses port 22. In [my portfolio](https://portfolio.mohamedbrhir.com/) every skill has a room, so this one is Room 22: the room only attackers enter.

**Status:** version 0.1, open to the internet since 28 December 2026. The first real visitor came 12 seconds later.

## What it does

- **Lets attackers in slowly.** Weak passwords work after 1 to 3 tries. A strange random password never works, because some attackers use one to test for traps.
- **Shows a different company every time.** Names, files, passwords and hardware come from a random seed.
- **Never runs anything.** About 180 commands are imitated in Python. There is no real shell behind them.
- **Remembers.** An attacker who leaves an SSH key can come back with it. One who changes the password must use the new one.
- **Explains.** Commands get a plain sentence and their MITRE ATT&CK technique. Rules only, no AI.
- **Groups attackers into families** by their habits, not their address. Most are bots: programs that try server after server.
- **Offers bait:** a fake password file, fake backups and a fake rival coin miner, to see who takes it.

## Try it

You need Linux and Python 3.11 or newer. I tested it on Ubuntu with Python 3.14. On Ubuntu, `sudo apt install python3-venv libnettle8` gives you the two extra pieces.

```bash
git clone https://github.com/mohavvv-05/room22.git && cd room22
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
```

Look at the recorded visits:

```bash
.venv/bin/python -m room22 visits --data demo
.venv/bin/python -m room22 replay 8b3a733f28 --data demo
.venv/bin/python -m room22 families --data demo
```

Open your own room. It listens on 127.0.0.1 port 2222, so only your computer can enter:

```bash
.venv/bin/python -m room22 serve
```

Then, in another terminal, try the password `123456` until it lets you in:

```bash
ssh -p 2222 root@127.0.0.1
```

The visits in `demo/` were made by the test bots in `tests/bots.py`. They are not real attacks.

## Safety

The program is made to run in a locked room built with systemd (`deploy/room22.service`). It has no network of its own, no shell, no rights and 180 MB of memory at most. systemd holds the front door and hands each visitor in.

`tests/probe.py` plays an attacker who already controls the program and tries 27 ways out. It found three real holes while I was building this:

1. The front door could be reset and used to call out.
2. TCP Fast Open could do the same without the usual system call.
3. The program could talk to D-Bus.

All three are closed. To run the checks yourself:

```bash
tests/run.sh       # 15 tests, about a minute and a half
tests/escape.sh    # the 27 ways out, needs sudo and systemd
```

Do not open it to the internet without the locked room, and only on a server you own.

## What I built, what I used

| Built for this project | Used |
|---|---|
| Fake disk, company, shell and commands | [AsyncSSH](https://github.com/ronf/asyncssh) for the SSH protocol and encryption (EPL-2.0 or GPL-2.0+) |
| Recorder, replay, explanations, attacker families | [MITRE ATT&CK](https://attack.mitre.org/) names and numbers |
| Locked room and escape tests | systemd |
| | [asciicast v2](https://docs.asciinema.org/manual/asciicast/v2/), an open format for recordings |
| | Claude Code, as a coding assistant |

The idea of an SSH honeypot is not new: [Cowrie](https://github.com/cowrie/cowrie) is the reference. No Cowrie code is used here.

[How it works](docs/how-it-works.md) explains each file and answers the usual questions.

## Known limits

- Files sent by SFTP or SCP are refused, so they are not recorded.
- Downloads are only imitated. The address is recorded, the malware is not.
- A patient human will notice it is fake. It is made for bots.

## Next

1. Publish what real attackers do in it.
2. Run it next to Cowrie for two weeks and publish the numbers.
3. Build the room on my portfolio, with replays.

## Licence

[MIT](LICENSE). AsyncSSH is installed separately and keeps its own licence.
