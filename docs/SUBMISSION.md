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
whole workflow with Python alone. In the example, median reply latency falls
from 2.047 ms to 0.012 ms while both runs complete 301 IPC pairs.

## How we built it

We built two C workloads with QNX SDP 8.0 and ran them in an instrumented
QNX guest under QEMU. The first combines a priority-inversion-shaped mutex
stall with a delayed IPC server and a polling loop. The second keeps the
message count and moves the long work outside the mutex, restores immediate
replies at the client's priority, and blocks the waiting thread. We captured
both runs with `tracelogger` and decoded the resulting `.kev` files with
`traceprinter`. The host tool uses the Python standard library to parse
events, calculate intervals, apply diagnostic rules, and render standalone
HTML reports.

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
