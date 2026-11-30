#!/bin/bash
# Cost of a running recorder for processes it does not record: it watches a
# sleep, and dd runs beside it.
cd "$(dirname "$0")"   # raw_sysrr is built here, sysrr one level up
sleep 100000 &
SLEEP_PID=$!

run_dd() {
  for i in 1 2 3 4 5; do
    taskset -c 2 /usr/bin/time -f '%e s' dd if=/dev/zero of=/dev/null bs=1 count=2000000 status=none 2>&1
  done
}

echo "== baseline (nothing attached) =="
run_dd

echo "== tp_btf version =="
sudo ./raw_sysrr $SLEEP_PID -q &
TRACER=$!
sleep 1
run_dd
sudo kill -INT $TRACER; wait $TRACER 2>/dev/null

echo "== sysrr =="
sudo ../sysrr -p $SLEEP_PID -o /dev/null &
TRACER=$!
sleep 1
run_dd
sudo kill $TRACER; wait $TRACER 2>/dev/null
kill $SLEEP_PID
