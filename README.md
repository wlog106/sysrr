# sysrr: record syscalls, replay them after a checkpoint

sysrr records every syscall a container process makes, using eBPF. You
checkpoint the container while it keeps running, then restore the checkpoint,
on the same machine or another one. The replayer then feeds the restored copy
the recorded syscall results, so it follows the same path the live process
took. The goal is to find out what made a program fail, including race bugs.

```
machine A                               machine B
container --sysrr--> rec.log ---------> sysrr_replay -g N rec.log
    |  checkpoint N (--leave-running)          ^ seccomp listener
    v                                          |
ckpt.tar.gz -----------------------------> restore (leave-stopped) -> pid
```

## Layout

```
docs/index.html        interactive tour of the tool (GitHub Pages)
syscall-rr/
  sysrr.bpf.c sysrr.c  the recorder (kernel side, user side)
  sysrr_dump.c         log decoder
  sysrr_replay.c       the replayer
  sysrr.h podman_pid.h shared headers
  sysrr_restore.sh     restore a checkpoint left stopped
  sysrr_search.sh      search for a thread order that fits the log
  Makefile
  bench/               overhead benchmarks and raw_sysrr, the bare recorder they compare against
  docs/                DESIGN.md (how it works), RECORD.md and REPLAY.md (notes, results, limits)
  tests/               run_all.sh, run_crashes.sh and the test_*.sh scripts they run
    targets/           programs that get recorded and replayed (C, Python, Perl, shell,
                       lang/: C++, Go, Rust crashes, real/: pbzip2)
    servers/           nginx.conf and the clients for memcached and httpd
    lib/               helpers: tampered-log maker, CRIU action script, known syscall differences
```

## What you need

- Linux x86_64 with BTF (`/sys/kernel/btf/vmlinux` must exist). Tested on
  Debian 13, kernel 6.12.
- clang, libbpf-dev, bpftool, make, pkg-config
- podman and criu (podman's checkpoint and restore use criu)
- root (sudo) to record and to replay

On Debian:

```
sudo apt install clang libbpf-dev bpftool make pkg-config podman criu
```

## Build

```
cd syscall-rr
make
```

This creates `vmlinux.h` from your kernel and builds the tools, the test
targets in `tests/targets/` and `bench/raw_sysrr`:

| tool | what it does |
|---|---|
| `sysrr` | records a process's syscalls into a log |
| `sysrr_dump` | prints a log in readable form |
| `sysrr_replay` | replays a log into a restored process |
| `sysrr_restore.sh` | restores a checkpoint left stopped, ready for a replay |
| `sysrr_search.sh` | when a replay of threads diverges, searches for an order of threads that fits the whole log |

If bpftool isn't in `/usr/sbin`, run `make BPFTOOL=$(which bpftool)`.

## Run

### 1. Record (machine A)

```
# make clock reads real syscalls, so they get recorded (see the notes below)
echo acpi_pm | sudo tee /sys/devices/system/clocksource/clocksource0/current_clocksource

sudo ./sysrr -C CTR -o rec.log         # CTR: the container's name
```

`-C` records every process in the container, including new ones. To record a
single process instead, give its host pid: `sudo ./sysrr -p PID -o rec.log`
(add `-f` to follow the processes it forks).

Leave it running. In another terminal, checkpoint the container without
stopping it:

```
sudo podman container checkpoint --leave-running -e ckpt.tar.gz CTR
```

Let the container run as long as you want to record, then press Ctrl-C to stop
`sysrr` (it also stops by itself when the recorded processes have ended; exit
status 2 means records were lost, 3 that the log could not be written). Everything recorded after checkpoint N is "generation N", and that's
what a restore of checkpoint N needs.

Check the log:

```
./sysrr_dump -s rec.log         # summary: is anything missing?
./sysrr_dump -g 1 rec.log       # every syscall in generation 1
```

### 2. Restore and replay (machine B, or the same machine)

Copy `ckpt.tar.gz`, `rec.log` and the tools over first. The checkpoint belongs to root,
so copy it as root (`sudo cat ckpt.tar.gz | ssh B 'cat > ckpt.tar.gz'`). The
container's image must exist on B too (`podman pull`, or `podman save | ssh B
podman load`), and so must any directory the container mounts. Then:

```
# once per boot: makes podman load its AppArmor profile
sudo podman run --rm docker.io/library/debian:trixie-slim true

# restore as container NEW, stopped, so it can't make any syscall yet
sudo ./sysrr_restore.sh ckpt.tar.gz NEW

# replay
sudo ./sysrr_replay -C NEW -g 1 rec.log
```

`sysrr_restore.sh` does three things podman can't: it tells CRIU to leave the
restored process stopped (by adding `leave-stopped` to
`/etc/criu/default.conf` for the restore only, then putting the file back as
it was), it switches the clock source to `acpi_pm` like on machine A, and it
checks that the process really is stopped. For a checkpoint taken with
`--tcp-established`, pass that on: `sysrr_restore.sh -c --tcp-established
ckpt.tar.gz` (podman then keeps the original name).

`sysrr_replay` prints each syscall it answers. It reports "diverged" as soon
as the restored process asks for something different from the recording.

With threads, the log doesn't always say which of two threads touched shared
memory first, and `-T` has to guess. If a replay with `-T` diverges, let
`sysrr_search.sh` try the other guesses (it restores the checkpoint again for
each attempt):

```
./sysrr_search.sh -i ckpt.tar.gz -g 1 rec.log      # prints e.g. FOUND -F 4104,4174
sudo ./sysrr_restore.sh ckpt.tar.gz NEW
sudo ./sysrr_replay -T -F 4104,4174 -C NEW -g 1 rec.log
```

The flips it needed mark the places where the program depended on which
thread came first.

Useful options:

| option | meaning |
|---|---|
| `-C NAME` / `-p PID` | the restored container, by name or by its first process's host pid |
| `-g N` | which generation to replay (match the checkpoint you restored) |
| `-S` | keep the recorded order of syscalls across threads |
| `-T` | run threads one at a time in recorded order (use this when threads share memory or locks) |
| `-F SEQ,...` | with `-T`: use another order at these records (what `sysrr_search.sh` finds) |
| `-e stop\|live\|kill` | what to do at the end of the log: stop the process (default), let it go on for real, or kill it |
| `-w FILE` | save what the process writes to stdout/stderr (those writes are faked during replay) |
| `-c` | keep going when a syscall's input differs from the recording |
| `-v` | more detail |
| `-N` | don't install new file descriptors (only for testing) |

## Tests

```
cd syscall-rr
tests/run_all.sh                # whole suite: record, checkpoint, restore, replay, compare
tests/run_all.sh fork redis     # only tests whose name contains these words
ROUNDS=5 tests/run_all.sh fork  # repeat to catch flaky results
REMOTE=host SSH="ssh -i KEY" tests/run_all.sh   # restore and replay on another machine
tests/run_crashes.sh            # catalogue of crashing programs
```

Some tests pull container images (debian, python, redis, nginx, memcached).

`REMOTE=` needs passwordless sudo on the other machine; the tests copy
themselves to the same path there.

`run_crashes.sh` needs more than `make` builds: the C++, Go and Rust crash
programs in `tests/targets/lang/` and pbzip2 in `tests/targets/real/pbzip2/`
must be built by hand (g++, go, rustc, libbz2), and pbzip2 needs a large input
file at `tests/targets/real/pbzip2/big.txt`, which isn't in the repo (45 MB; any
large file works). Rows whose binary is missing fail.

## Benchmarks

```
cd syscall-rr
bench/bench_overhead.sh 5 2000000               # dd, 4M one-byte syscalls: no recorder, raw_sysrr, sysrr
bench/exp_overhead_to_other_process.sh          # cost for processes that are not recorded
```

`bench/raw_sysrr` is the first prototype: a bare recorder kept only as a
baseline for these measurements. The results are in `syscall-rr/docs/DESIGN.md`
("Overhead") and on the tour's Results branch.

## Notes and limits

- Start `sysrr` before you checkpoint. A restore can only replay syscalls
  recorded after its checkpoint.
- vDSO calls (`clock_gettime`, glibc's `getrandom`) don't enter the kernel, so
  they aren't recorded. The `acpi_pm` clock source forces clock calls through
  a real syscall on both machines.
- Signals are replayed: the ones a program sends itself, timer signals and
  signals sent from outside. A signal that interrupted a syscall comes back at
  exactly that syscall, and so does one that landed while the checkpoint was
  being taken (at the exact instruction). One that arrived in the middle of a
  computation comes back at the thread's previous syscall, which is a little
  early. `SIGCHLD`
  from child processes still arrives at its own time.
- Threads that take the same lock within a few hundred nanoseconds of each
  other can't always be put back in order: the log only has syscalls. `-T`
  gets most programs through; when it can't, `sysrr_replay` says so.
- A checkpoint taken while the program has a TCP connection open fails
  ("CRIU checkpointing failed -52") unless you add `--tcp-established` to both
  the checkpoint and the restore command. Podman doesn't accept that option
  with `--name`, so restore without `--name`.
- Checkpointing while running fails if the program keeps growing a file in
  the container's own writable layer. Write such files to a volume instead.
- A checkpoint that catches a `vfork` before its `exec` (Python's `subprocess`
  uses vfork) fails after 10 seconds with "Unseizable non-zombie ... state D".
  Just checkpoint again. Every attempt, failed or not, starts a generation, so
  replay the generation of the attempt that worked (`sysrr_replay` without
  `-g` takes the last one; `sysrr_dump -s` lists them).

More detail:

- `docs/index.html` (published at https://wlog106.github.io/sysrr/): the
  interactive tour. Start here: a map of the whole tool, then one diagram per part.
- `syscall-rr/docs/DESIGN.md`: how everything works
- `syscall-rr/docs/RECORD.md`: the recording side
- `syscall-rr/docs/REPLAY.md`: the replay side, test results and known limits
