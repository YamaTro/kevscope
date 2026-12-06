> Demo video: https://www.youtube.com/watch?v=ZrHZ0PRjzxw (2:16, unlisted)

# kevscope

**Tagline** · Diagnose QNX 8.0 scheduling and IPC anomalies from kernel traces on your host.

## What it does

kevscope takes the text dump from a QNX kernel trace and shows where your
workload spent time. It summarizes thread states and kernel calls, measures
IPC reply latency, and flags kernel-call storms, slow replies, long mutex
waits, and possible thread starvation. You can run a trace through `check`
in CI and fail the job when an error-level finding appears. `compare` measures
what changed between a baseline capture and a fix, and `report` generates an
offline HTML file you can share. The bundled QNX captures let you try the
whole workflow with Python alone. In the bundled QNX 8.0 captures, both runs
complete the same workload of **301 IPC pairs** (300 client requests plus a
final `quit` handshake, matching the guest output `ipc=300`). Across
`demo_bad` → `demo_fixed`, median reply latency drops from **2.047 ms to
0.012 ms** (~170× faster; p95/max **8.100/82.218 ms → 0.021/0.213 ms**),
`poller` `SCHED_YIELD` calls drop from **20,000 to 0**, longest `MUTEX` block
drops from **300.402 ms to 0 ms**, and `kevscope check` transitions from
**3 error findings (exit 1) to 0 (exit 0)**.

## How we built it

We built two C workloads (`demo_bad.c`, `demo_fixed.c`) with QNX SDP 8.0
(`qcc -V gcc_ntox86_64`) and ran them on an instrumented QNX 8.0.0
microkernel (`procnto-smp-instr`) under QEMU. Both workloads exercise QNX
native message passing (`MsgSend` / `MsgReceive` / `MsgReply`), mutex
synchronization, `ClockCycles`, and scheduling primitives (`sched_yield`
vs. blocking `TimerTimeout`). We captured `.kev` traces with `tracelogger`
and decoded them on the host with `traceprinter`. Using only the Python 3
standard library, `kevscope` parses QNX `KER_CALL`, `COMM`, and `THREAD`
kernel events, computes per-thread state durations and send-to-reply IPC
latency distributions, enforces diagnostic rules for CI, and emits
standalone offline HTML reports.

## Challenges we ran into

The host `traceprinter` only read `/dev/shmem/tracebuffer.kev`, so each
capture had to be copied there before conversion. The first bad capture also
lost most IPC events because the poller's 20,000 yields filled the default
kernel ring. Enlarging both sets of trace buffers preserved the workload.
Finally, each demo emitted 60 startup replies before its first send. Pairing
by index gave negative latencies. We switched to matching each send to the
next unused reply at or after its timestamp for the same receiver.

## What we learned

A trace can show a scheduling symptom and the workload structure behind it.
Comparing two runs with the same message count made the effects of shorter
critical sections and immediate replies visible in the metrics. We also
learned to check capture completeness before treating a quiet trace as a
pass and to distinguish a READY-time warning from an error that fails CI.

## Built with

QNX SDP 8.0, QEMU, Python 3.
