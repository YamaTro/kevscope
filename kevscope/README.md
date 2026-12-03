# kevscope

kevscope analyzes QNX 8.0 kernel traces on a host. It reads the text dump that
`traceprinter` produces from a `.kev` capture made with `tracelogger`, summarizes
thread states and kernel calls, measures IPC reply latency, and flags scheduling
and IPC anomalies. Use it to check a trace in CI or compare two captures.

## Usage

Run the Python file directly with Python 3.10 or later. It uses only the Python
standard library and requires no installation.

From the repository root, run the commands with the included example traces.

```sh
python3 kevscope/kevscope.py analyze examples/bad.txt --process demo_bad --json bad.json
python3 kevscope/kevscope.py check examples/bad.txt --process demo_bad
python3 kevscope/kevscope.py check examples/fixed.txt --process demo_fixed
python3 kevscope/kevscope.py compare examples/bad.txt examples/fixed.txt --process demo --json comparison.json
```

- `analyze` prints trace metadata, per-process thread statistics, IPC latency,
  and findings. Pass `--json` to save the analysis.
- `check` prints findings and exits `1` if any finding is an error. It exits `0`
  for traces with warnings only or no findings. An input or CLI error exits `2`.
- `compare` prints before and after values, the change, and a verdict of
  `improved`, `regressed`, or `unchanged` for each metric. Higher IPC pair counts
  and lower values for the other metrics are considered improvements. Pass
  `--json` to save both analyses and the comparison.

All three commands accept `--process TEXT` to scope statistics and findings to
process names containing that case-sensitive substring. Omit it to include all
processes.

Thread-state durations run from each state entry to the next state event for
that thread. Kernel calls are attributed to the most recent `THRUNNING` thread
on the same CPU. Each IPC send pairs with the next unused reply for the same
receiver PID at or after the send timestamp. Latency is the time from send to
reply, and leftover sends and replies are counted separately.

## Diagnosis rules

| Rule | Severity and threshold |
| --- | --- |
| `kernel-call-storm` | Error when one thread makes at least 1,000 calls of the same kind. Repeated kernel calls can consume CPU time. |
| `ipc-latency` | Applies to receivers with at least 10 pairs. A median of at least 1 ms or a maximum of at least 10 ms is an error. Otherwise, a p95 of at least 1 ms is a warning. |
| `mutex-block` | A single mutex wait of at least 50 ms is an error. Otherwise, total mutex wait of at least 50 ms is a warning. Such waits can indicate priority inversion. |
| `thread-starvation` | A warning requires one READY stretch of at least 200 ms, or at least 100 ms in READY representing at least half the thread's observed lifetime. The rule excludes threads with the highest observed running time when the trace records positive running time. |

## JSON output

| Analysis field | Contents |
| --- | --- |
| `tool`, `version` | Tool name (`kevscope`) and version. |
| `trace` | `file`, `sys_release`, `date`, `cycles_per_sec`, `duration_sec`, `event_count`, and `skipped_lines`. |
| `processes` | Array of `pid`, `name`, and `threads`. Each thread has `tid`, `name`, `states` keyed by state name, and `kernel_calls` keyed by call name. Each state reports `count`, `total_ms`, and `max_ms`. |
| `ipc` | Array of `receiver_pid`, `receiver_name`, `pairs`, `unpaired_snd`, `unpaired_reply`, and `latency_ms` with `median`, `mean`, `p95`, and `max`. |
| `findings` | Array of `rule`, `severity`, `process`, `thread`, `metric`, `message`, and rule-specific `evidence`. `thread` can be `null` for a process-level finding. |

Comparison JSON contains the complete `before` and `after` analysis objects
and a `deltas` object keyed by metric. Each delta has `label`, `before`, `after`,
`delta` (after minus before), and `verdict`.

## Example captures and tests

The bundled traces capture the same IPC workload with and without three
planted anomalies on QNX 8.0.0 under QEMU. See the capture commands and
reproduction steps in the [example trace README](../examples/README.md).

Run the synthetic fixture tests and the bundled-trace integration test from
the repository root.

```sh
python3 -m unittest discover -s kevscope/tests
```
