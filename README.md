# kevscope

kevscope — a host-side kernel-trace analyser and anomaly diagnoser for QNX 8.0

Python 3.10+ · stdlib only · QNX SDP 8.0 · Apache-2.0

Demo video (2:16): https://www.youtube.com/watch?v=ZrHZ0PRjzxw

## What it does

kevscope reads `traceprinter` text dumps from QNX kernel captures. It shows
how long each thread spent in its recorded states, counts its kernel calls,
and measures reply latency across `MsgSend` → `MsgReceive` → `MsgReply`.
The findings point to the receiver or thread that triggered a rule and give
the measurement behind the finding.

| Finding | What it flags |
| --- | --- |
| Kernel-call storm | One thread repeatedly makes the same kernel call. |
| IPC reply latency | A receiver has slow replies or latency spikes. |
| Mutex block | A thread spends a long time waiting for a mutex. |
| Thread starvation | A thread spends a large part of its observed lifetime in READY or has a long READY stretch. |

- `analyze` prints thread statistics, IPC latency, and findings.
- `check` gates CI on error-severity findings with exit code `1`.
- `compare` shows which measurements improved, regressed, or stayed the same.
- `report` writes a single HTML file that opens offline in a browser.

## Quickstart

Use Python 3.10 or later. The tool uses the standard library and requires no
third-party packages. Run these commands from the repository root with the
bundled text dumps. You can run the analysis on a host without QNX.

```sh
python3 kevscope/kevscope.py analyze examples/bad.txt --process demo_bad
python3 kevscope/kevscope.py check examples/bad.txt --process demo_bad   # exit 1
python3 kevscope/kevscope.py check examples/fixed.txt --process demo_fixed  # exit 0
python3 kevscope/kevscope.py compare examples/bad.txt examples/fixed.txt --process demo
python3 kevscope/kevscope.py report examples/bad.txt --process demo_bad -o /tmp/bad-report.html
```

Open `/tmp/bad-report.html` in a browser to inspect the findings, thread state
timeline, and IPC reply latency histogram from the first capture.

### Inspect the findings

In the `analyze` output, find `poller` in the thread table and read its
`SCHED_YIELD` count. The `mutex_high` thread's `MUTEX` row gives the number
of waits, their total duration, and the longest wait, in milliseconds.
The IPC section gives the pair count and reply latency for the demo receiver.

`--process` matches a case-sensitive substring of the recorded process name.
The quickstart uses `demo` for the comparison because both process names
contain that substring. Omit the option to include all processes in a trace.
See the [CLI reference](kevscope/README.md) for rule thresholds and JSON fields.

### Use the check in CI

Run `check` on the text dump from a test workload. An error-level finding
returns `1`, which fails a typical CI command step. A clean trace or a trace
with warnings only returns `0`. Input and command-line errors return `2`.
The bad example intentionally returns `1`, so run the quickstart lines
individually if your shell stops on a nonzero exit status.

### Generate a comparison report

```sh
python3 kevscope/kevscope.py report --compare examples/bad.txt examples/fixed.txt --process demo -o /tmp/compare-report.html
```

The comparison report shows the metric deltas and findings side by side.
Add `--json` with an output path to `analyze` or `compare` when another tool
needs to read the measurements.

## Results

These measurements come from the bundled QNX 8.0.0 captures made under
QEMU. Both workloads send 300 requests and finish with a `quit` handshake,
which accounts for the 301st IPC pair in each capture.

| metric | bad (demo_bad) | fixed (demo_fixed) |
| --- | --- | --- |
| IPC pairs | 301 | 301 |
| median reply latency | 2.047 ms | 0.012 ms |
| p95 / max latency | 8.100 / 82.218 ms | 0.021 / 0.213 ms |
| SCHED_YIELD (poller) | 20,000 | 0 |
| longest mutex block | 300.402 ms | 0 |
| error findings | 3 | 0 |
| `check` exit code | 1 | 0 |

`demo_bad` introduces a server reply delay, holds a mutex through a long
busy wait, and runs a tight polling loop. `demo_fixed` removes the reply
delay, moves the long work outside the mutex, and uses a blocking wait.
See the [workload guide](workloads/README.md) for the build commands and
the roles of the individual threads.

The bad trace triggers errors for the kernel-call storm, IPC reply latency,
and mutex blocking. It also produces a READY-based thread-starvation warning.
The fixed trace produces no findings. The longest `MUTEX` interval is zero
because the fixed capture has no recorded `MUTEX` interval for that process.

In `compare`, the kernel-call measurement is the largest count among calls
flagged as storms. Here it comes from `SCHED_YIELD` on `poller`. The lock
measurement is the longest single `MUTEX` wait. The latency percentiles
measure elapsed time from send to reply for the matched IPC pairs.

## Screenshots

![Single-trace report for demo_bad](docs/screenshots/report-bad.png)

*The bad report shows the error findings, thread activity, and IPC reply latency.*

![Before-and-after report comparing demo_bad and demo_fixed](docs/screenshots/report-compare.png)

*The comparison report shows the change in reply latency, mutex wait, and findings.*

The [single-trace HTML](kevscope/examples-output/bad-report.html) and
[comparison HTML](kevscope/examples-output/compare-report.html) are bundled.
Open either file locally to inspect the full report.

## How it works

The parser reads `KER_CALL` events such as `MSG_SENDV`, `MSG_RECEIVEV`,
`MSG_REPLYV`, and `SCHED_YIELD`, plus `COMM` events `SND_MESSAGE`,
`REC_MESSAGE`, and `REPLY_MESSAGE` and states from `THREAD` events.
It uses the trace's cycle frequency to convert durations to milliseconds.
Each state lasts until the same thread's next `THREAD` event. Kernel calls
are attributed to the last `THRUNNING` thread on the same CPU.

For each receiver, the IPC pass matches each send to the next unused reply
at or after the send timestamp. The demo emits 60 startup replies before
its first send, so pairing sends and replies by index gives negative
latencies. The report counts these startup replies as unpaired.

## Reproducing the traces

Build the two workloads with QNX SDP 8.0, then boot an instrumented QNX
guest in QEMU. Capture each run with `tracelogger` using enlarged buffers
so the bad demo's yield loop fits in the kernel ring. Copy the `.kev` files
to the host and convert them with `traceprinter`. The full capture and host
analysis commands are in the [reproduction guide](docs/REPRODUCE.md).

## Project context

kevscope was built for the QNX Global Hackathon 2026 in the Developer
Tooling & Host Tools category. The example captures show how a developer
can diagnose an IPC or scheduling problem on the host and use the same
workload to check the effect of a fix.

## License

Apache-2.0. See [LICENSE](LICENSE).
