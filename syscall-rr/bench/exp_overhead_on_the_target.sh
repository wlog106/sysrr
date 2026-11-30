#!/bin/bash
# Cost of raw_sysrr on the process it records: dd, 4M one-byte syscalls.
# The shell stops itself and exec()s dd in place, so the traced pid is dd's own
# (wrapping dd in `time` would trace time instead: it forks dd as a child).
cd "$(dirname "$0")"   # raw_sysrr is built here
bash -c 'kill -STOP $$; exec taskset -c 2 dd if=/dev/zero of=/dev/null bs=1 count=2000000 status=none' &
DD_PID=$!
sleep 0.5
sudo ./raw_sysrr $DD_PID -q &
sleep 1
t0=$(date +%s%N)
kill -CONT $DD_PID
wait $DD_PID
t1=$(date +%s%N)
echo "dd under raw_sysrr: $(( (t1 - t0) / 1000000 )) ms"
sleep 0.3
sudo pkill -INT -x raw_sysrr
wait
