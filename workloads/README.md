# Demo workloads

Both QNX demos send 300 synchronous messages using `MsgSend`, followed by
a `quit` handshake. They also run a mutex scenario and a third worker task.

## `demo_bad`

- `srv_slow` is configured at priority 10 and delays each task reply by about
  2 ms. The `cli_high` client is configured at priority 25.
- `worker_low` holds a mutex through about 300 ms of busy work while the
  higher-priority `mutex_high` thread waits for the same lock.
- `poller` calls `sched_yield` 20,000 times in a tight loop, sampling
  `ClockCycles` on each iteration.

## `demo_fixed`

- `srv_fast` uses the client's priority and replies immediately.
- `worker_low` uses short critical sections and keeps the busy work outside
  the mutex.
- `waiter` makes one blocking `TimerTimeout` wait in place of the polling loop.

## Build and run

Source `qnxsdp-env.sh` for QNX SDP 8.0 and run these commands from `workloads/`.

```sh
qcc -V gcc_ntox86_64 -Wall -o demo_bad demo_bad.c
qcc -V gcc_ntox86_64 -Wall -o demo_fixed demo_fixed.c
```

Run the binaries inside the QNX guest. On success, `demo_bad` prints
`DEMO_BAD_DONE: ipc=300`, `demo_fixed` prints `DEMO_FIXED_DONE: ipc=300`,
and both exit `0`. The workloads directory ships source only. The
[reproduction guide](../docs/REPRODUCE.md) covers image setup and capture.
