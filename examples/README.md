# kevscope example traces — demo_bad vs demo_fixed

Real QNX 8.0.0 kernel traces captured under QEMU (procnto-smp-instr,
`tracelogger` + `traceprinter`). These two traces are the before/after
fixture for kevscope: the same 300-message IPC workload, once with three
planted anomalies and once fixed.

## Capture environment

- Host: Linux x86-64, QEMU 8.2.2 (`-accel tcg,thread=multi -cpu max -m 512`)
- Guest: QNX 8.0.0 (2026/10/30-09:10:05EDT), x86pc, 1 CPU, TRACE_CYCLES_PER_SEC 1,497,960,943
- Workloads: `../workloads/demo_bad.c`, `../workloads/demo_fixed.c`
  (built with `qcc -V gcc_ntox86_64 -Wall`, run from `/system/bin`)
- Capture command (the buffer flags matter — see below):

```sh
tracelogger -k 128 -b 128 -s 120 -f /tmp/bad.kev &
demo_bad            # prints DEMO_BAD_DONE: ipc=300, exit 0
slay tracelogger
cp /tmp/bad.kev /dev/shmem/tracebuffer.kev
traceprinter > /tmp/bad.txt
```

## Files

| file | bytes | md5 | contents |
| --- | --- | --- | --- |
| `bad.kev` | 1,236,611 | `250bf9cf476b6092c2a50d559a17c39d` | raw kernel trace, bad demo |
| `bad.txt` | 6,486,487 | `4c76b791985357b3cb9935899ff0c21f` | `traceprinter` dump, 78,822 lines |
| `fixed.kev` | 335,879 | `e6c0615746c9efe23a204e34d4d8acd8` | raw kernel trace, fixed demo |
| `fixed.txt` | 1,542,991 | `678a930d5af176c5860873c96c833450` | `traceprinter` dump, 21,712 lines |

## What the demos do

Both run one process with 6 threads (main + 5 workers) doing 300
`MsgSend` round-trips plus a mutex scenario plus a third thread:

- `demo_bad`: server replies after a ~2 ms delay at priority 10 while the
  client runs at priority 25; a low-priority thread holds a mutex for
  ~300 ms of busy work while a high-priority thread waits on it; a poller
  thread does 20,000 tight `sched_yield`/`ClockCycles` iterations.
- `demo_fixed`: same 300 messages, server at the client's priority with no
  delay, the 300 ms of work done outside the lock in short critical
  sections, and the poller replaced by a thread blocking on
  `TimerTimeout`.

Thread names in the traces (via `pthread_setname_np`): bad =
`srv_slow`, `cli_high`, `mutex_high`, `worker_low`, `poller`;
fixed = `srv_fast`, `cli_high`, `mutex_high`, `worker_low`, `waiter`.

## Measured results (from the `.txt` dumps)

| metric | bad | fixed |
| --- | --- | --- |
| IPC pairs (`COMM SND_MESSAGE` / `REC_MESSAGE` to the demo) | 301 / 301 | 301 / 301 |
| `COMM REPLY_MESSAGE` from the demo | 361 | 361 |
| `KER_CALL SCHED_YIELD` (poller storm) | 20,000 | 0 |
| `THMUTEX` events for the demo (mutex block) | 1 | 0 |
| Reply latency, median (SND_MESSAGE → REPLY_MESSAGE) | 2.047 ms | 0.012 ms |
| Reply latency, mean / p95 / max | 4.942 / 8.100 / 82.218 ms | 0.016 / 0.021 / 0.213 ms |

So the fixed run is ~170x faster at the median, the yield storm is gone,
and the mutex block disappears. (The 301st message is the `quit`
handshake; the 361 replies include 60 startup replies from the demo
process itself.)

## Parser notes (learned the hard way)

- `traceprinter` ignores its filename arguments and environment variables:
  it only reads `/dev/shmem/tracebuffer.kev`. Copy the `.kev` there first,
  then run bare `traceprinter`. The same quirk applies to the host
  `traceprinter` (`~/qnx800/host/linux/x86_64/usr/bin/traceprinter`,
  needs `QNX_HOST` set and a `/dev/shmem` directory on Linux).
- Kernel-call vocabulary is `KER_CALL :MSG_SENDV/11`,
  `KER_CALL :MSG_RECEIVEV/14`, `KER_CALL :MSG_REPLYV/15` — plain
  `MsgSend` never appears as `MSG_SEND` (it is the vectored form), and
  there is no `_KER_*` spelling. Message pairing uses
  `COMM :SND_MESSAGE` / `:REC_MESSAGE` / `:REPLY_MESSAGE`.
- `KER_CALL` / `KER_EXIT` lines carry **no pid/tid**. Attribute them to
  a thread via the most recent `THRUNNING` event on that CPU.
- **Ring-buffer loss is real.** With default `tracelogger` buffers the
  first capture kept only 63 of the 300 IPC pairs: the poller's 20,000
  yields flooded the small kernel ring and evicted the demo's own events
  (oldest first — only the last-created thread's name survived). Use
  `-k 128 -b 128` (128 kernel buffers per CPU, 128 tracelogger buffers)
  and stop the logger with `slay tracelogger` after the demo exits; then
  verify the pair count is 301 before trusting the file.
- Do not trust a `.kev` file's size until `tracelogger` has exited: it
  keeps flushing after the demo ends.

## Reproducing

1. Build a QEMU image with both demo binaries included (e.g.
   `mkqnximage --type=qemu --arch=x86_64 --build=all` with the binaries
   listed in `system_files.custom`); the image build places them under
   `/system/bin` (the `system_files.custom` entries land in `/system/bin`,
   not `/bin`).
2. Boot QEMU with the image as the first IDE drive.
3. Run the capture commands above for each demo.
4. Extract: attach a FAT16 image as a second IDE drive, mount it in the
   guest (`mount -t dos /dev/hd1 /fat` — `mount` creates the mountpoint;
   `mkdir` on the IFS root fails), copy the files, `umount`, then read
   the FAT image on the host with `mtools` (`mcopy -i <fat-image> …`).
