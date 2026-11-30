# RECORD.md: project knowledge that must survive

Working notes for whoever picks this project up next (including Claude after
a context reset). DESIGN.md explains the mechanisms; this file keeps the
**facts, decisions, measurements and traps** in one place. Keep it current.

This file: goal, environment, files, and the **record side**. The replay
side (sysrr_replay, ADDFD, cross-machine restore) is in **REPLAY.md**.

Project dir: `~/src/ebpf-dev/syscall-rr` (it was `~/ebpf-dev/syscall-rr`
before 2026-11; old notes and the guide may still say that).
Walkthrough for newcomers (interactive): `docs/index.html` at the repo root,
published at https://wlog106.github.io/sysrr/ (it replaced `docs/tour.html`).
Study guides: the recorder guide https://claude.ai/artifact/6ZebwgVF4vFLJRKdhWRsFA, the replay guide
https://claude.ai/artifact/BrqbnVeMN3qqisG1nxenKb and the code tree
https://claude.ai/artifact/BnBvEMxnq7uR17txvfNkwG (private artifacts; their HTML is no longer
kept in the repo, so to update one, read it back from its artifact first).

## Goal

Record a container process's syscalls with eBPF, `podman container checkpoint
--leave-running`, restore the tarball elsewhere, then make the restored
process reach the live process's later state by feeding it the recorded
syscall results. The user's purpose: **find what made the original target
fail** (including race bugs). The user wants to understand the concepts, not
just get code, so explain mechanisms.

## Environment

Debian 13 VM, kernel 6.12 (`CONFIG_FUNCTION_ERROR_INJECTION` **off**, so no
`bpf_override_return` / fmod_ret on syscalls; `CONFIG_BPF_LSM=y`,
`CONFIG_SECCOMP_FILTER=y`), libbpf 1.5, clang 19, bpftool in /usr/sbin,
podman 5.4.2 + crun 1.21, criu 4.1.1. User xuanhh, passwordless sudo.
`grep` is aliased to ugrep (no PCRE lookahead). No gdb installed.

## Files

| file | what |
|---|---|
| `sysrr.bpf.c`, `sysrr.c` | recorder (BPF side, loader/writer) |
| `sysrr_dump.c` | decoder: `-g GEN`, `-s` integrity summary, `-r` races, `-x` hex |
| `sysrr_replay.c` | replayer (seccomp user notification supervisor) |
| `sysrr.h` | log format shared by all |
| `tests/run_all.sh` | **the test suite: start here.** Every target, one results table (`REMOTE=`, `ROUNDS=`, name filters) |
| `tests/targets/sc_target.c`, `tests/lib/sc_known.txt` | syscall conformance: about 100 cases, one line + output hash each; a gap names its syscall; known limits listed in the txt |
| `tests/targets/fork_target.c`, `thread_target.c` | hundreds of new processes / threads inside a generation |
| `tests/targets/rand_target.c` | glibc getrandom via the vDSO: not in the log (known limit) |
| `tests/targets/exit_target.c`, `signal_target.c` | target ends or crashes inside the recording; async signal (must be reported) |
| `tests/targets/sh_target.sh`, `py_target.py` | dash script (SIGCHLD timing: may diverge, must end by itself); single-threaded Python (subprocess, late dlopen, SQLite) |
| `tests/test_ckpt.sh` | record across a checkpoint (old, record-only) |
| `tests/test_race.sh`, `race_target.c` | race check (`sysrr -r`) |
| `tests/test_replay.sh`, `tamper_log.py` | record → checkpoint → restore → replay, plus tampered-log negative test |
| `tests/targets/mt_target.c` | 2-thread target for `-S` (strict order) |
| `tests/targets/fd_target.c` | creates fds after the checkpoint and mmaps one (needs ADDFD; `-N` shows the failure) |
| `tests/test_nginx.sh`, `tests/servers/nginx.conf` | nginx master + 2 workers recorded with `-f`, replayed with `-T`, access/error logs compared |
| `tests/targets/net_target.c`, `file_target.c` | TCP/UDP over loopback with epoll; a file tree with big reads, listings, rename, links |
| `tests/targets/reexec_target.c`, `sigsync_target.c` | execve of itself every few rounds; signals a program sends itself (raise, SIGPIPE, SIGSEGV, sigqueue, sigwaitinfo) |
| `tests/targets/sigext_target.c` | signals from outside (test_replay.sh `KICK=USR1+TERM` sends them with podman kill) |
| `tests/targets/pool_target.c` | thread pool (mutex + condition variable); `burst` argument wakes all workers at once |
| `tests/targets/perl_target.pl`, `py_async_target.py`, `py_threads_target.py`, `py_mp_target.py` | Perl; Python asyncio; Python threads (GIL); multiprocessing |
| `tests/test_memcached.sh`, `mc_client.pl` | memcached 1.6, 4 worker threads, 4 parallel clients, dataset compared (`MODE=race`: clients share keys) |
| `tests/test_redis.sh` | redis 7: record, checkpoint, redis-benchmark, restore, replay -S -e live, compare DEBUG DIGEST (REMOTE= supported) |
| `docs/DESIGN.md`, `docs/RECORD.md`, `docs/REPLAY.md` | how it works; record-side and replay-side notes (this file) |

## Record side: key facts

* Tracepoints `tp_btf/sys_enter` + `sys_exit`, filtered by tgid (or a
  `targets` map with `-f`). Per-thread state in TASK_STORAGE `tstate`.
  Records go to a RINGBUF; user space (`sysrr.c`) just copies the ring to the
  file (it is a dumb pipe).
* Log = 128 B file header + records. `REC_SYSCALL` (120 B, commits a seq),
  `REC_DATA` (32 B header + ≤16 KiB chunk, via PERCPU `scratch` +
  `bpf_ringbuf_output` because size is variable), `REC_MARKER` (CRIU events),
  `REC_STATS`. DATA records of a seq come **before** its SYSCALL record.
* `seq` is a global counter taken at sys_enter → total order of syscall
  **entries** across threads. Replay strict mode relies on this.
* Inputs (`D_IN`, `D_STR`) copied at **entry**, outputs (`D_OUT`) at
  **exit**, in/out args at both. Entry copy faults on non-resident pages
  → re-copied at exit (`DF_EXIT`). `-r` re-copies all inputs at exit to
  detect buffers changed mid-syscall (race check). A write to /dev/null of a
  never-touched page stays `F_FAULT`.
* Data piece addressing: `arg` (which syscall arg), `idx` (iovec number;
  0xffff = the iovec array, 0xfffe = msghdr itself, 0xfffd = msg_name,
  0xfffc = msg_control), `offset` inside the buffer.
* CRIU detection: ptrace(SEIZE/ATTACH/DETACH) aimed at a target thread.
  While seized, its syscalls get `F_DUMP` (parasite, ~350 syscalls, never
  replay them). Last DETACH → `gen++` and an `M_GEN` marker.
  **Generation N = what a restore of checkpoint N must replay.**
* The syscall in flight at checkpoint: -ERESTARTSYS-like → re-run by both
  live and restored (first record of gen N); -ERESTART_RESTARTBLOCK (-516,
  nanosleep) → CRIU saves it as -EINTR, both continue with the next syscall.
* Records carry host tid and `ns_tid` (container pid namespace). CRIU
  restores ns pids, so replay matches threads on `ns_tid`.
* **`-f` (follow)**: the targets map holds every tgid of the tree. At start
  `add_descendants()` adds the processes that *already* exist under `-p`
  (nginx's workers; before 2026-11-03 only later forks were added, by the
  `sched_process_fork` hook). CRIU detection works across processes:
  `seized_cnt` counts seized threads of all targets.
* **Generation boundary is per thread (fixed 2026-11-03)**: CRIU detaches
  threads one by one and `gen` moves at the last detach. A thread detached
  earlier already runs; its syscalls in that window (seen: redis main
  thread, 8 syscalls in ~0.1 ms) were stamped gen 0 and lost to the replay
  ("expected openat, actual clock_gettime" at the first record). Now each
  thread gets `gen_min = gen + 1` at its own DETACH and records
  `max(gen, gen_min)`.
* **Empty string quirk (fixed 2026-11-03)**: `bpf_probe_read_user_str()`
  returns 0, not 1, for `""` (strncpy_from_user_nofault adds the NUL only
  when ret > 0). The recorder took 0 as a fault: every
  `newfstatat(fd, "", buf, AT_EMPTY_PATH)` (glibc < 2.39 `fstat`, e.g. the
  nginx image's Debian 12) was F_FAULT and the log "incomplete". Now ""
  is recorded as 1 byte.
* **Syscall number at exit (fixed 2026-11-06)**: `rt_sigreturn` restores
  `orig_ax` to -1, so its exit looked like "syscall_-1". sys_enter now saves
  `st->nr`; sys_exit uses it when the entry was seen.
* **`F_NOENTER` has two more meanings in gen >= 1**: a new thread/process's first
  record is `clone = 0` (it never entered the call), and a call refused by the
  container's seccomp profile skips the entry tracepoint but not the exit one.
  Neither reaches a seccomp listener; replay skips all of them at load.
* **Output table (extended 2026-11-06)**: about 40 calls were missing from
  `capture_exit`: statfs, xattr, F_GETLK, sendfile/copy_file_range/splice
  offsets, timers, SysV/POSIX IPC, getgroups, capget, sched_get*, mincore,
  recvmmsg/sendmmsg, plus generic `_IOR` ioctls. `tests/targets/sc_target` checks them.
  recvmmsg tags pieces of message i with arg = 8 + i. Still missing:
  `semctl(GETALL)` (size known only in the kernel).
* **recvmsg's input msghdr uses idx 0xfffe (fixed 2026-11-06)**: it had idx 0,
  which replay read as "iovec 0" and compared with the wrong memory.
* Overhead (dd bs=1, worst case): ~2.8× (was 5.6× in the original
  prototype; the fix was not waking user space per record:
  `BPF_RB_NO_WAKEUP` until ¼ full + 10 ms poll). `-r` adds ~11%. Unrelated
  processes pay ~0.03 µs/syscall.
* **vDSO gap**: clock_gettime/gettimeofday/time don't enter the kernel.
  Workaround for experiments: `echo acpi_pm > .../clocksource0/current_clocksource`
  (restore `kvm-clock` afterwards). Needed on **both** record and replay
  machines. Tests switch it themselves.
  **It does not cover `time()` or the `*_COARSE` clocks** (seen 2026-11-12 with
  Perl's `time`): the vDSO answers those from its data page whatever the
  clock source, so they are never in the log and the replay gets the real
  time. glibc's `time()` is that vDSO call; Python's `time.time()` uses
  clock_gettime and is fine.
* **vDSO getrandom**: the same gap for random bytes, and no clocksource trick
  helps (REPLAY.md, limitations).
* Race check answer given to the user: comparing entry vs exit copies does
  **not** catch 99.99% of race failures; only buffers changed while a
  syscall uses them. Misses races with no syscall, ABA, output-buffer races.

## Commands

```
make
sudo ./sysrr -C CTR [-r] -o rec.log               # record a container (implies -f)
sudo ./sysrr -p PID [-f] [-r] -o rec.log          # record (Ctrl-C stops)
sudo podman container checkpoint --leave-running -e ckpt.tar.gz CTR
./sysrr_dump -s rec.log                             # integrity
sudo ./sysrr -f -p MASTER -o rec.log                # a process tree (nginx)
tests/test_race.sh                                  # race check
tests/test_ckpt.sh                                  # record across a checkpoint
# replay commands: REPLAY.md
tests/run_all.sh                                    # the whole suite
```

**Checkpoint trap**: with `--leave-running`, a file the target keeps growing on
the container's writable layer makes the restore fail (`File x has bad size`):
CRIU notes the size during the dump, podman archives the file afterwards. CRIU
also refuses an open POSIX message queue, a non-empty mqueue filesystem, and an
inotify watch on overlayfs.

## Signals and exits (2026-11-06)

`tp_btf/signal_deliver` and `tp_btf/sched_process_exit` write REC_SIGNAL records
(`sig == SIG_EXIT` for an exit, `code` = status). sysrr_dump prints them as `==== thread N
got signal ...` and `==== thread N ended: status ...`. The siginfo pointer in the tracepoint
is a scalar to the verifier, so it needs bpf_core_read. Default-action fatal async signals
skip delivery: threads get SIGKILL and the real signal is only in the exit status. PID 1 of a
pid namespace ignores default-action signals sent from inside.

## Only criu's ptrace counts (2026-11-13)

handle_ptrace used to treat any PTRACE_SEIZE/ATTACH/DETACH aimed at a target
thread as CRIU: one second of `strace -p` marked 163 of the target's own
syscalls F_DUMP and started a generation no checkpoint belongs to.  It now
returns unless bpf_get_current_comm() of the caller is exactly "criu".
`sysrr -t` restores the old rule (any tracer), for a criu binary that runs
under another name.  (Closed 2026-11-20: a failed SEIZE is no longer counted, see "Recorder review fixes".)


## Container names, overhead vs crr (2026-11-20)

`-C NAME` (podman_pid.h: runs `podman inspect --type container -f
{{.State.Pid}} -- NAME`, no shell) records the container's first process and
sets follow, so every process in it is recorded.  Trap found on the way: podman
writes the pid and the newline in two writes; closing the pipe after the first
read killed podman with SIGPIPE and lost a good answer (read to EOF now).

Overhead compared with Gemini's crr (a rewrite of the same tool made with Gemini for comparison, kept outside this repo; REPLAY.md, "Compared with Gemini's crr"):
the namespace ids are now looked up once per thread and kept in task storage
(`ns_ok`, cleared after a successful execve, since a non-leader thread that
execs takes the leader's id), and a buffer that fits one chunk skips bpf_loop.
dd bs=1 (1M syscalls): 299 -> 293 ms, baseline 109, crr 272.  What is left is
the copy of write() input at sys_enter (98 vs 62 ns per sys_enter); crr does
not record it and cannot check writes.  Measure a program's own cost with
`sysctl kernel.bpf_stats_enabled=1` and `bpftool prog show` (run_time_ns /
run_cnt).

## Follow mode forgets ended processes (2026-11-20)

`targets` (hash, 4096) used to keep every process ever forked: after 4096
processes, new ones were not added and went unrecorded with `lost=0`.  on_exit
now deletes the process at its last thread's exit (`p->signal->live.counter ==
0`; do_exit decrements live before trace_sched_process_exit), on_fork counts a
failed insert as lost, and the user side stops when the map is empty (every
recorded process has ended).  sysrr exits 3 when the log could not be written
(fwrite or the final fclose), 2 when records were lost.

## Recorder review fixes (2026-11-20, after the reset)

* SEIZE/ATTACH by criu are counted at sys_exit, only when ptrace returned 0
  (DETACH stays at sys_enter: the thread runs as soon as it is done).  A failed
  SEIZE used to stay counted for good: `seized_cnt` never reached 0 again, the
  generation stopped moving, and the thread's syscalls were F_DUMP.  This closes
  the "still open" note under "Only criu's ptrace counts".
* A thread that dies while CRIU has it seized releases its count in on_exit
  (no DETACH will come); the last one moves the generation (M_GEN).
* on_fork copies `gen_min` to the child (threads and processes) when the parent
  was let go by CRIU while others are still held: the child's first syscalls
  belong to the next generation too.
* on_exit decides "target" by the thread's task storage as well as the map, so
  the last threads of a process (the map entry is deleted when `signal->live`
  drops, before they reach the tracepoint) keep their exit records; the user
  side stops after the map has been empty for three polls in a row.
* sysrr attaches before scanning the existing descendants (a fork in between
  was missed by both); -C help text: `podman exec` processes are not children
  of the container's first process, so not recorded.
* Capture sizes: recvfrom's address is min(*addrlen, 128) (it overwrote up to
  112 bytes next to a 16-byte sockaddr_in); getxattr/listxattr/getgroups with
  size 0 write nothing; select/pselect6/ppoll write the time left back (now
  recorded and replayed).
Also 2026-11-20 (user asked to look into the dump's missing seqs): sysrr_dump
called complete logs incomplete. Two causes, both fixed. (1) At attach,
sys_enter was attached before sys_exit: a syscall in that window took a seq at
entry and exited unseen, and the next entry overwrote it (gaps at the start of
the log: seq 2, 3, 5). sys_exit is now attached first, so a call under way is
committed as a no-entry record. (2) At stop, the mirror image: sys_enter is now
detached first (then 20 ms, then the rest), and threads still inside a syscall
get an M_INFLIGHT marker (h.seq = the uncommitted seq; struct task_state moved
to sysrr.h so the user side reads it through a thread pidfd). pool_target
recorded with -p and stopped with Ctrl-C: 8 of 8 logs complete; before, about half the runs reported 1 to 5 missing seqs.
Open: the 0x89xx ioctls copy a 40-byte ifreq also for SIOCGSTAMP(NS)/SIOCATMARK/
FIOGETOWN/SIOCGPGRP (smaller outputs); sysrr_dump counts a syscall still blocked
at Ctrl-C as a missing seq; -C does not follow processes moved into a sub-cgroup.
