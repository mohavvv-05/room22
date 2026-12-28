"""The program locks itself in.

systemd already keeps Room 22 in a small box. This is a second lock, from the
Linux kernel (Landlock), and the program turns it on itself after it has
started: from then on it cannot open any file, start any program, open any
connection or send a signal to another program. There is no way to turn it
off again, not even for us.

On a computer without Landlock nothing happens and lock() returns 0.
"""
import ctypes
import os
import struct

CREATE, ADD_RULE, RESTRICT = 444, 445, 446      # system call numbers, the same on every processor
NO_NEW_PRIVS = 38
READ = 0b1100                        # read files, list folders


def lock(folder=None):
    """Forbid everything. With a folder: only that folder may still be used.
    Returns the version of Landlock, or 0 when this kernel has none."""
    libc = ctypes.CDLL(None, use_errno=True)
    call = libc.syscall
    call.restype = ctypes.c_long
    version = call(CREATE, None, ctypes.c_size_t(0), 1)
    if version < 1:
        return 0
    files = (1 << 13) - 1
    for since, bit in ((2, 13), (3, 14), (5, 15)):          # newer kernels can forbid more
        files |= (version >= since) << bit
    rules = struct.pack('QQQ', files, 3, 3)[:24 if version >= 6 else 16 if version >= 4 else 8]
    box = call(CREATE, rules, ctypes.c_size_t(len(rules)), 0)
    if box < 0:
        return 0
    try:
        if folder:
            place = os.open(folder, os.O_PATH | os.O_CLOEXEC)
            allowed = (READ | 1 << 1 | 1 << 4 | 1 << 5 | 1 << 7 | 1 << 8 | (version >= 2) << 13 | (version >= 3) << 14)
            done = call(ADD_RULE, box, 1, struct.pack('=Qi', allowed, place), 0)
            os.close(place)
            if done < 0:
                return 0
        if libc.prctl(NO_NEW_PRIVS, 1, 0, 0, 0) or call(RESTRICT, box, 0) < 0:
            return 0
    finally:
        os.close(box)
    return version
