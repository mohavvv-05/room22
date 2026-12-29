"""The rest of /proc: the files that only careful visitors look at.

A test program counted them, measured them and compared them with a real
server. So /proc has the same names as a real one here, and the numbers grow
with the time since the last start.
"""
import random

# What a process has in its folder (Linux 5.4). living.py answers the ones people read.
IN_A_PROCESS = ('arch_status attr autogroup auxv cgroup clear_refs cmdline comm coredump_filter cpuset cwd environ exe fd fdinfo gid_map io limits loginuid map_files maps mem mountinfo mounts mountstats net ns numa_maps '
                'oom_adj oom_score oom_score_adj pagemap patch_state personality projid_map root sched schedstat sessionid setgroups smaps smaps_rollup stack stat statm status syscall task timers timerslack_ns uid_map wchan').split()
FOLDERS = {'attr': ('current', 'exec', 'fscreate', 'keycreate', 'prev', 'sockcreate'), 'fdinfo': ('0', '1', '2', '255'), 'map_files': (), 'ns': ('cgroup', 'ipc', 'mnt', 'net', 'pid', 'pid_for_children', 'user', 'uts')}
V1 = ('hugetlb', 'cpuset', 'rdma', 'memory', 'net_cls,net_prio', 'pids', 'perf_event', 'cpu,cpuacct', 'freezer', 'blkio', 'devices')
IDS = dict(cgroup=4026531835, ipc=4026531839, mnt=4026531840, net=4026531992, pid=4026531836, pid_for_children=4026531836, user=4026531837, uts=4026531838)


def cgroup(sh, p):
    """In which box of the kernel a process lives. The old way has twelve lines, the new way one."""
    if sh.world.box:
        return '0::/\n'
    mine, kernel = p.get('own') and p['pid'] >= sh.pid - 60, p['cmd'][:1] == '['
    place = '' if kernel else '/init.scope' if p['pid'] == 1 else '/user.slice/user-%d.slice/session-%d.scope' % (sh.uid, sh.session) if mine else '/system.slice/' + (p.get('unit') or 'cron.service')
    if sh.world.system.id not in ('ubuntu20', 'rocky8'):
        return '0::%s\n' % (place or '/')
    short = '/' + place.split('/')[1] if place and p['pid'] != 1 else '/'       # user.slice or system.slice
    out = ''
    for i, name in enumerate(V1):
        deep = {'pids': place or '/', 'memory': place or '/', 'devices': place if mine or not place else place, 'cpu,cpuacct': short, 'blkio': short}.get(name, '/')
        out += '%d:%s:%s\n' % (12 - i, name, deep if p['pid'] != 1 or name in ('memory', 'pids') else '/')
    return out + '1:name=systemd:%s\n0::%s\n' % (place or '/', place or '/')


def small(what, sh, p, owner, kernel):
    """The files of a process that are always nearly the same. None: we do not have it."""
    seconds = max(1, sh.now() - p.get('t', sh.boot()))
    ran = int(seconds * p['cpu'] * 1e7) + 1200000
    where, _, name = what.partition('/')
    if where == 'ns' and name in IDS:
        return ('l', '%s:[%d]' % (name.replace('pid_for_children', 'pid'), IDS[name] + (90 if sh.world.box else 0)))
    if where == 'attr' and name in FOLDERS['attr']:
        return 'unconfined\n' if name == 'current' else ''
    if where == 'fdinfo' and name.isdigit():
        return 'pos:\t0\nflags:\t0102002\nmnt_id:\t26\n'
    return {
        'arch_status': '', 'autogroup': '/autogroup-%d nice 0\n' % (p['pid'] % 900 + 20), 'auxv': '', 'clear_refs': '', 'coredump_filter': '00000033\n', 'cpuset': '/\n', 'gid_map': '         0          0 4294967295\n', 'uid_map': '         0          0 4294967295\n',
        'projid_map': '         0          0 4294967295\n', 'io': 'rchar: %d\nwchar: %d\nsyscr: %d\nsyscw: %d\nread_bytes: %d\nwrite_bytes: %d\ncancelled_write_bytes: 0\n' % (ran // 40, ran // 900, ran // 90000, ran // 400000, p['rss'] * 512, ran // 4096 * 4096 // 700),
        'loginuid': '%d' % (owner if p.get('own') else 4294967295), 'sessionid': '%d' % (sh.session if p.get('own') else 4294967295), 'mem': '', 'mountstats': ''.join('device %s mounted on %s with fstype %s\n' % m[:3] for m in sh.world.mounts),
        'mountinfo': ''.join('%d %d 0:%d / %s %s shared:%d - %s %s rw\n' % (22 + i, 28 if m[1] != '/' else 1, 20 + i, m[1], m[3].split(',errors')[0], 2 + i, m[2], m[0]) for i, m in enumerate(sh.world.mounts)),
        'numa_maps': '', 'oom_adj': '0\n', 'oom_score_adj': '0\n', 'pagemap': '', 'patch_state': '-1\n', 'personality': '00000000\n',
        'sched': '%s (%d, #threads: 1)\n-------------------------------------------------------------------\nse.exec_start                                : %18.6f\nse.vruntime                                  : %18.6f\nse.sum_exec_runtime                          : %18.6f\nnr_switches                                  : %11d\n'
                 % ('systemd' if p['pid'] == 1 and not sh.world.box else p['cmd'].split()[0].rsplit('/', 1)[-1][:15] if p['cmd'] else '', p['pid'], (sh.now() - sh.boot()) * 1000, ran / 1e6, ran / 1e6, ran // 90000),
        'schedstat': '%d %d %d\n' % (ran, ran // 70, ran // 90000), 'setgroups': 'allow\n', 'smaps': '', 'smaps_rollup': '' if kernel else '55d0c4a00000-7ffd0c211000 ---p 00000000 00:00 0                          [rollup]\nRss:            %8d kB\nPss:            %8d kB\n' % (p['rss'], p['rss'] // 2),
        'stack': '[<0>] do_wait+0x1c8/0x230\n[<0>] kernel_wait4+0xaf/0x150\n[<0>] do_syscall_64+0x57/0x190\n[<0>] entry_SYSCALL_64_after_hwframe+0x5c/0xc1\n', 'syscall': '61 0xffffffff 0x7ffd0c20f0d0 0xa 0x0 0x0 0x1 0x7ffd0c20f0b0 0x7f1e5c0dbc3a\n', 'timers': '', 'timerslack_ns': '50000\n',
        'wchan': 'do_wait' if p.get('own') else 'ep_poll'}.get(what)


def fill(w, live, fixed, booted):
    """Put them on the disk of a machine."""
    s, r, n = w.system, random.Random('proc:' + w.uuid), w.cores
    age = lambda t, sh: max(1, int(t - booted(sh)))
    columns = ''.join('%11s' % ('CPU%d' % i) for i in range(n))
    LINES = [('0', 0, 'IO-APIC   2-edge      timer', 0), ('1', 0, 'IO-APIC   1-edge      i8042', 0), ('8', 0, 'IO-APIC   8-edge      rtc0', 0), ('9', 0, 'IO-APIC   9-fasteoi   acpi', 0), ('24', 0, 'PCI-MSI 65536-edge      virtio0-config', 0), ('25', 40, 'PCI-MSI 65537-edge      virtio0-input.0', 1),
             ('26', 31, 'PCI-MSI 65538-edge      virtio0-output.0', 2), ('27', 0, 'PCI-MSI 81920-edge      virtio1-config', 0), ('28', 12, 'PCI-MSI 81921-edge      virtio1-req.0', 0), ('NMI', 0, 'Non-maskable interrupts', 9), ('LOC', 250, 'Local timer interrupts', 9), ('SPU', 0, 'Spurious interrupts', 9), ('PMI', 0, 'Performance monitoring interrupts', 9),
             ('IWI', .02, 'IRQ work interrupts', 9), ('RES', 14, 'Rescheduling interrupts', 9), ('CAL', 1.6, 'Function call interrupts', 9), ('TLB', .9, 'TLB shootdowns', 9), ('TRM', 0, 'Thermal event interrupts', 9), ('MCE', 0, 'Machine check exceptions', 9), ('MCP', .0033, 'Machine check polls', 9)]
    live('/proc/interrupts', lambda t, sh: '    ' + columns + '\n' + ''.join('%4s: ' % name + ' '.join('%10d' % (age(t, sh) * rate * (1 - i / 40) if on == 9 or i == on % n else 9 * (i == 0) * (name in '0189')) for i in range(n)) + ('   ' if on == 9 else '  ') + text + '\n' for name, rate, text, on in LINES) + ' ERR:          0\n MIS:          0\n')
    live('/proc/softirqs', lambda t, sh: '          ' + columns + '\n' + ''.join('%12s:' % k + ''.join(' %10d' % (age(t, sh) * v * (1 - i / 50)) for i in range(n)) + '\n' for k, v in (('HI', .001), ('TIMER', 98), ('NET_TX', .4), ('NET_RX', 61), ('BLOCK', 12), ('IRQ_POLL', 0), ('TASKLET', .3), ('SCHED', 91), ('HRTIMER', .001), ('RCU', 72))))
    live('/proc/diskstats', lambda t, sh: ''.join(' %3d %7d %s %d %d %d %d %d %d %d %d 0 %d %d 0 0 0 0\n' % (a, b, name, 41233 + age(t, sh) * f, 8122, 3911042 + age(t, sh) * f * 40, 30211, age(t, sh) * f * 6, age(t, sh) * f * 4, age(t, sh) * f * 190, age(t, sh) * f * 9, age(t, sh) * f * 5, age(t, sh) * f * 4)
                                                  for a, b, name, f in [(7, i, 'loop%d' % i, 0) for i in range(8)] + [(252, 0, 'vda', 1.7), (252, 1, 'vda1', 1.7), (252, 16, 'vdb', 2.3), (252, 17, 'vdb1', 2.3)]))
    pages = w.mem_kb // 4
    still = {k: int(pages * f) for k, f in (('nr_free_pages', .11), ('nr_zone_inactive_anon', .02), ('nr_zone_active_anon', .29), ('nr_zone_inactive_file', .28), ('nr_zone_active_file', .13), ('nr_inactive_anon', .02), ('nr_active_anon', .29), ('nr_inactive_file', .28), ('nr_active_file', .13), ('nr_unevictable', .001),
                                            ('nr_slab_reclaimable', .03), ('nr_slab_unreclaimable', .02), ('nr_anon_pages', .3), ('nr_mapped', .04), ('nr_file_pages', .48), ('nr_dirty', .00002), ('nr_writeback', 0), ('nr_shmem', .0001), ('nr_kernel_stack', .0008), ('nr_page_table_pages', .001))}
    grow = (('pgpgin', 21), ('pgpgout', 190), ('pswpin', .01), ('pswpout', .02), ('pgalloc_dma', 0), ('pgalloc_dma32', 88), ('pgalloc_normal', 1900), ('pgfree', 1990), ('pgactivate', 9), ('pgdeactivate', 3), ('pgfault', 2400), ('pgmajfault', .2), ('pgsteal_kswapd', 11), ('pgscan_kswapd', 12), ('oom_kill', 0), ('numa_hit', 1890), ('numa_miss', 0),
            ('numa_local', 1890), ('thp_fault_alloc', .01), ('thp_collapse_alloc', .002), ('compact_stall', 0), ('balloon_inflate', 0))
    live('/proc/vmstat', lambda t, sh: ''.join('%s %d\n' % x for x in still.items()) + ''.join('%s %d\n' % (k, age(t, sh) * v) for k, v in grow))
    live('/proc/schedstat', lambda t, sh: 'version 15\ntimestamp %d\n' % (4294892296 + age(t, sh) * 250) + ''.join('cpu%d 0 0 0 0 0 0 %d %d %d\n' % (i, age(t, sh) * 9e8 * min(.95, w.busy / n), age(t, sh) * 2e6, age(t, sh) * 700) for i in range(n)))
    for k, f in (('cpu', .4), ('io', .1), ('memory', 0)):
        live('/proc/pressure/' + k, lambda t, sh, f=f, k=k: 'some avg10=%.2f avg60=%.2f avg300=%.2f total=%d\n' % (f, f * .9, f * .8, age(t, sh) * f * 9000) + ('' if k == 'cpu' else 'full avg10=0.00 avg60=0.00 avg300=0.00 total=%d\n' % (age(t, sh) * f * 6000)))
    fixed('/proc/buddyinfo', ''.join('Node 0, zone %8s ' % z + ' '.join('%6d' % (r.randrange(1, 9 + (size >> i))) for i in range(11)) + ' \n' for z, size in (('DMA', 2), ('DMA32', 4000), ('Normal', 90000))))
    fixed('/proc/cgroups', '#subsys_name\thierarchy\tnum_cgroups\tenabled\n' + ''.join('%s\t%d\t%d\t1\n' % (k, h if s.id in ('ubuntu20', 'rocky8') else 0, c) for k, h, c in (('cpuset', 11, 1), ('cpu', 5, 71), ('cpuacct', 5, 71), ('blkio', 3, 71), ('memory', 9, 118), ('devices', 2, 71), ('freezer', 4, 2), ('net_cls', 8, 1), ('perf_event', 6, 1), ('net_prio', 8, 1), ('hugetlb', 12, 1), ('pids', 7, 76), ('rdma', 10, 1))))
    fixed('/proc/consoles', 'tty0                 -WU (EC p  )    4:7\n')
    fixed('/proc/crypto', ''.join('name         : %s\ndriver       : %s\nmodule       : kernel\npriority     : %d\nrefcnt       : 1\nselftest     : passed\ninternal     : no\ntype         : %s\n\n' % x for x in (('crc32c', 'crc32c-intel', 200, 'shash'), ('sha256', 'sha256-generic', 100, 'shash'), ('sha1', 'sha1-generic', 100, 'shash'), ('aes', 'aes-generic', 100, 'cipher'), ('ghash', 'ghash-generic', 100, 'shash'))))
    fixed('/proc/dma', ' 4: cascade\n')
    fixed('/proc/execdomains', '0-0\tLinux           \t[kernel]\n')
    fixed('/proc/fb', '0 bochs-drmdrmfb\n' if s.id != 'ubuntu20' else '0 cirrusdrmfb\n')
    ram = w.mem_kb * 1024
    fixed('/proc/iomem', '00000000-00000fff : Reserved\n00001000-0009fbff : System RAM\n0009fc00-0009ffff : Reserved\n000a0000-000bffff : PCI Bus 0000:00\n000f0000-000fffff : Reserved\n  000f0000-000fffff : System ROM\n00100000-bffdffff : System RAM\nbffe0000-bfffffff : Reserved\n'
          'fd000000-fdffffff : 0000:00:02.0\nfec00000-fec003ff : IOAPIC 0\nfee00000-fee00fff : Local APIC\nfffc0000-ffffffff : Reserved\n100000000-%x : System RAM\n' % (0x100000000 + max(0, ram - 0xc0000000) - 1), 0o400)
    fixed('/proc/ioports', '0000-0cf7 : PCI Bus 0000:00\n  0000-001f : dma1\n  0020-0021 : pic1\n  0040-0043 : timer0\n  0060-0060 : keyboard\n  0064-0064 : keyboard\n  0070-0071 : rtc0\n  00a0-00a1 : pic2\n  03c0-03df : vga+\n  0cf8-0cff : PCI conf1\nc000-ffff : PCI Bus 0000:00\n  c000-c0ff : virtio-pci\n')
    fixed('/proc/kallsyms', ''.join('%016x %s %s\n' % (0, k, name) for k, name in (('A', 'fixed_percpu_data'), ('A', '__per_cpu_start'), ('A', 'cpu_debug_store'), ('A', 'irq_stack_backing_store'), ('T', '_stext'), ('T', '_text'), ('T', 'startup_64'), ('T', 'do_syscall_64'), ('T', 'commit_creds'), ('T', 'prepare_kernel_cred'), ('D', 'init_task'), ('D', 'sys_call_table'))))
    fixed('/proc/keys', '2d2b1c1e I--Q---     1 perm 1f3f0000     0 65534 keyring   _uid_ses.0: 1\n36f7a2c5 I--Q---     3 perm 1f3f0000     0 65534 keyring   _uid.0: empty\n')
    fixed('/proc/key-users', '    0:    68 67/67 38/1000000 791/25000000\n')
    fixed('/proc/locks', ''.join('%d: %s  ADVISORY  WRITE %d 00:%02x:%d 0 EOF\n' % (i + 1, k, p, 24, 600 + 31 * i) for i, (k, p) in enumerate((('FLOCK', 712), ('POSIX', 688), ('FLOCK', 655), ('POSIX', 431)))))
    fixed('/proc/mdstat', 'Personalities : [linear] [multipath] [raid0] [raid1] [raid6] [raid5] [raid4] [raid10] \nunused devices: <none>\n' if s.name == 'Ubuntu' else 'Personalities : \nunused devices: <none>\n')
    fixed('/proc/misc', ' 57 vhost-vsock\n 58 rfkill\n 59 udmabuf\n227 mcelog\n236 device-mapper\n223 uinput\n  1 psaux\n200 tun\n237 loop-control\n183 hw_random\n228 hpet\n229 fuse\n231 snapshot\n')
    fixed('/proc/mtrr', 'reg00: base=0x0c0000000 ( 3072MB), size= 1024MB, count=1: uncachable\n')
    fixed('/proc/pagetypeinfo', 'Page block order: 9\nPages per block:  512\n\nFree pages count per migrate type at order       0      1      2      3      4      5      6      7      8      9     10 \n', 0o400)
    fixed('/proc/sched_debug', 'Sched Debug Version: v0.11, %s %s\n' % (s.kernel, s.build.split()[0]))
    slabs = (('ext4_inode_cache', 1088, 30, 8), ('ext4_groupinfo_4k', 144, 28, 1), ('nf_conntrack', 320, 51, 4), ('kvm_vcpu', 17152, 1, 8), ('sock_inode_cache', 832, 39, 8), ('proc_inode_cache', 680, 48, 8), ('inode_cache', 608, 53, 8), ('dentry', 192, 42, 2), ('buffer_head', 104, 39, 1), ('vm_area_struct', 208, 39, 2), ('mm_struct', 1088, 30, 8),
             ('task_struct', 5952, 5, 8), ('filp', 256, 64, 4), ('radix_tree_node', 584, 56, 8), *(('kmalloc-%s' % k, b, 32, 4) for k, b in (('8k', 8192), ('4k', 4096), ('2k', 2048), ('1k', 1024), ('512', 512), ('256', 256), ('128', 128), ('64', 64), ('32', 32))))
    fixed('/proc/slabinfo', 'slabinfo - version: 2.1\n# name            <active_objs> <num_objs> <objsize> <objperslab> <pagesperslab> : tunables <limit> <batchcount> <sharedfactor> : slabdata <active_slabs> <num_slabs> <sharedavail>\n'
          + ''.join('%-17s %6d %6d %6d %4d %4d : tunables    0    0    0 : slabdata %6d %6d      0\n' % (k, c * per - c // 3, c * per, size, per, pg, c, c) for k, size, per, pg in slabs for c in [r.randrange(9, 2600)]), 0o400)
    fixed('/proc/swaps', w.disk.nodes['/proc/swaps'].data)
    fixed('/proc/timer_list', 'Timer List Version: v0.8\nHRTIMER_MAX_CLOCK_BASES: 8\nnow at %d nsecs\n' % 8812441200311, 0o400)
    fixed('/proc/vmallocinfo', ''.join('0x%016x-0x%016x %7d %s pages=%d vmalloc N0=%d\n' % (0, 0, 4096 * (k + 1), name, k, k) for k, name in ((1, 'hpet_enable+0x36/0x39f'), (2, 'acpi_os_map_iomem+0x17c/0x1b0'), (4, '_do_fork+0x7c/0x340'), (8, 'pcpu_create_chunk+0x14b/0x200'))), 0o400)
    fixed('/proc/zoneinfo', ''.join('Node 0, zone %8s\n  pages free     %d\n        min      %d\n        low      %d\n        high     %d\n        spanned  %d\n        present  %d\n        managed  %d\n' % (z, k // 9, k // 900, k // 700, k // 600, k, k, k * 49 // 50) for z, k in (('DMA', 4095), ('DMA32', 782304), ('Normal', max(4096, pages - 786400)))))
    if s.name == 'Ubuntu':
        a, b = s.kernel.split('-')[:2]
        fixed('/proc/version_signature', 'Ubuntu %s-%s.%d-generic %s\n' % (a, b, int(b) + (20 if s.id == 'ubuntu20' else 10), '5.4.292' if s.id == 'ubuntu20' else '5.15.178'))
    fixed('/proc/kcore', '', 0o400)
    w.disk.nodes['/proc/kcore'].size = 140737477881856
    for k, mode in (('kmsg', 0o400), ('kpagecgroup', 0o400), ('kpagecount', 0o400), ('kpageflags', 0o400), ('sysrq-trigger', 0o200)):
        fixed('/proc/' + k, '', mode)
    for k in ('acpi', 'bus/input', 'bus/pci', 'fs/ext4/vda1', 'fs/jbd2', 'scsi', 'sysvipc', 'driver', 'irq/0', 'irq/1', 'irq/8', 'tty/driver', 'dynamic_debug'):
        w.folder('/proc/' + k)
    for k, text in (('scsi/scsi', 'Attached devices:\n'), ('sysvipc/msg', '       key      msqid perms      cbytes       qnum lspid lrpid   uid   gid  cuid  cgid      stime      rtime      ctime\n'), ('sysvipc/sem', '       key      semid perms      nsems   uid   gid  cuid  cgid      otime      ctime\n'),
                    ('sysvipc/shm', '       key      shmid perms                  size  cpid  lpid nattch   uid   gid  cuid  cgid      atime      dtime      ctime                   rss                  swap\n'), ('tty/drivers', '/dev/tty             /dev/tty        5       0 system:/dev/tty\n/dev/console         /dev/console    5       1 system:console\n/dev/ptmx            /dev/ptmx       5       2 system\npty_slave            /dev/pts      136 0-1048575 pty:slave\n')):
        fixed('/proc/' + k, text)
    # the network, as the kernel counts it
    live('/proc/net/sockstat', lambda t, sh: 'sockets: used %d\nTCP: inuse %d orphan 0 tw %d alloc %d mem 4\nUDP: inuse 3 mem 2\nUDPLITE: inuse 0\nRAW: inuse 0\nFRAG: inuse 0 memory 0\n' % (171 + int(t) % 9, len(w.ports) + 3, int(t / 7) % 6, len(w.ports) + 6))
    live('/proc/net/snmp', lambda t, sh: 'Ip: Forwarding DefaultTTL InReceives InHdrErrors InAddrErrors ForwDatagrams InUnknownProtos InDiscards InDelivers OutRequests\nIp: 2 64 %d 0 %d 0 0 0 %d %d\nTcp: RtoAlgorithm RtoMin RtoMax MaxConn ActiveOpens PassiveOpens AttemptFails EstabResets CurrEstab InSegs OutSegs RetransSegs InErrs OutRsts\nTcp: 1 200 120000 -1 %d %d %d %d 3 %d %d %d 0 %d\n'
         'Udp: InDatagrams NoPorts InErrors OutDatagrams\nUdp: %d %d 0 %d\n' % tuple(age(t, sh) * f for f in (61, .01, 60, 48, .04, .4, .01, .02, 58, 47, .1, .3, .9, .01, .9)))
    for k, text in {'udp': '  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops\n', 'tcp6': '  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n',
                    'udp6': '  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops\n', 'raw': '  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops\n',
                    'unix': 'Num       RefCount Protocol Flags    Type St Inode Path\n' + ''.join('0000000000000000: 00000002 00000000 00010000 0001 01 %d %s\n' % (15000 + 13 * i, p) for i, p in enumerate(('/run/systemd/private', '/run/systemd/journal/stdout', '/run/dbus/system_bus_socket', '/run/udev/control'))),
                    'if_inet6': '00000000000000000000000000000001 01 80 10 80       lo\nfe80000000000000505400fffe%s 02 40 20 80     %s\n' % (w.mac.replace(':', '')[-6:], s.iface), 'packet': 'sk       RefCnt Type Proto  Iface R Rmem   User   Inode\n', 'protocols': 'protocol  size sockets  memory press maxhdr  slab module     cl co di ac io in de sh ss gs se re sp bi br ha uh gp em\n',
                    'psched': '000003e8 00000040 000f4240 3b9aca00\n', 'igmp': 'Idx\tDevice    : Count Querier\tGroup    Users Timer\tReporter\n1\tlo        :     1      V3\n\t\t\t\t010000E0     1 0:00000000\t\t0\n', 'netlink': 'sk               Eth Pid        Groups   Rmem     Wmem     Dump  Locks    Drops    Inode\n'}.items():
        if '/proc/net/' + k not in w.disk.nodes:
            fixed('/proc/net/' + k, text)
