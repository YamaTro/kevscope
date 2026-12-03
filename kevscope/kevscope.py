"""Analyze QNX traceprinter dumps on a host with Python 3.10 or later."""

from __future__ import annotations

import argparse
import json
import re
from collections import Counter, defaultdict
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from heapq import nlargest
from html import escape
from math import ceil
from operator import itemgetter
from pathlib import Path
from statistics import fmean, median
from typing import Literal, TypedDict


VERSION = "0.1.0"
KERNEL_CALL_STORM_COUNT = 1000
IPC_MIN_PAIRS = 10
IPC_MEDIAN_ERROR_MS = 1.0
IPC_MAX_ERROR_MS = 10.0
IPC_P95_WARNING_MS = 1.0
MUTEX_STRETCH_ERROR_MS = 50.0
MUTEX_TOTAL_WARNING_MS = 50.0
READY_STRETCH_WARNING_MS = 200.0
READY_TOTAL_WARNING_MS = 100.0
READY_LIFETIME_WARNING_FRACTION = 0.5
MAX_TIMELINE_STRETCHES = 161

EVENT_LINE = re.compile(
    r"t:0[xX]([0-9a-fA-F]+)\s+CPU:([0-9]+)\s+([A-Z][A-Z_0-9]*)\s*:\s*(\S+)\s*(.*)"
)
HEADER_LINE = re.compile(r"(TRACE_[A-Z_0-9]+)::\s*(.*)")
CONTINUATION = re.compile(r"[^\s:]+:")
PID_FIELD = re.compile(r"(?:^|\s)pid:\s*([0-9]+)(?=\s|$)")
TID_FIELD = re.compile(r"(?:^|\s)tid:\s*([0-9]+)(?=\s|$)")
NAME_FIELD = re.compile(r"(?:^|\s)name:\s*(.+)$")
CALL_SUFFIX = re.compile(r"/[0-9]+$")
PROCESS_NAME_EVENTS = {"PROCCREATE_NAME", "PROCTHREAD_NAME"}
IPC_EVENTS = {"SND_MESSAGE", "REC_MESSAGE", "REPLY_MESSAGE"}
ThreadKey = tuple[int, int]
Severity = Literal["error", "warning"]
StateStretch = tuple[int, int, str]
TimelineInterval = tuple[float, float, str | None]


class TraceInfo(TypedDict):
    file: str
    sys_release: str
    date: str
    cycles_per_sec: int
    duration_sec: float
    event_count: int
    skipped_lines: int


class StateStats(TypedDict):
    count: int
    total_ms: float
    max_ms: float


class ThreadReportData(TypedDict, total=False):
    intervals: list[TimelineInterval]


class ThreadStats(ThreadReportData):
    tid: int
    name: str
    states: dict[str, StateStats]
    kernel_calls: dict[str, int]


class ProcessStats(TypedDict):
    pid: int
    name: str
    threads: list[ThreadStats]


class LatencyStats(TypedDict):
    median: float
    mean: float
    p95: float
    max: float


class IPCReportData(TypedDict, total=False):
    pair_latencies_ms: list[float]


class IPCStats(IPCReportData):
    receiver_pid: int
    receiver_name: str
    pairs: int
    unpaired_snd: int
    unpaired_reply: int
    latency_ms: LatencyStats


class Finding(TypedDict):
    rule: str
    severity: Severity
    process: str
    thread: str | None
    metric: int | float
    message: str
    evidence: dict[str, str | int | float]


class Analysis(TypedDict):
    tool: str
    version: str
    trace: TraceInfo
    processes: list[ProcessStats]
    ipc: list[IPCStats]
    findings: list[Finding]


class Delta(TypedDict):
    label: str
    before: int | float
    after: int | float
    delta: int | float
    verdict: Literal["improved", "regressed", "unchanged"]


class Comparison(TypedDict):
    before: Analysis
    after: Analysis
    deltas: dict[str, Delta]


@dataclass(slots=True)
class Event:
    cycles: int
    cpu: int
    category: str
    name: str
    fields: str


@dataclass
class ParsedTrace:
    header: dict[str, str] = field(default_factory=dict)
    process_names: dict[int, str] = field(default_factory=dict)
    thread_names: dict[ThreadKey, str] = field(default_factory=dict)
    thread_events: dict[ThreadKey, list[tuple[int, str]]] = field(
        default_factory=lambda: defaultdict(list)
    )
    kernel_calls: dict[ThreadKey, Counter[str]] = field(
        default_factory=lambda: defaultdict(Counter)
    )
    communications: dict[int, dict[str, list[int]]] = field(
        default_factory=lambda: defaultdict(lambda: defaultdict(list))
    )
    event_count: int = 0
    skipped_lines: int = 0
    first_cycle: int = 0
    last_cycle: int = 0


def read_number(value: str) -> int | None:
    try:
        return int(value, 10)
    except ValueError:
        return None


def number_field(pattern: re.Pattern[str], fields: str) -> int | None:
    match = pattern.search(fields)
    return read_number(match[1]) if match else None


def record_event(trace: ParsedTrace, event: Event, running: dict[int, ThreadKey]) -> bool:
    """Record the useful payload and return whether the event was valid."""
    if event.category == "THREAD" and event.name.startswith("TH") and len(event.name) > 2:
        pid = number_field(PID_FIELD, event.fields)
        tid = number_field(TID_FIELD, event.fields)
        if pid is None or tid is None:
            return False
        key = (pid, tid)
        trace.thread_events[key].append((event.cycles, event.name[2:]))
        if event.name == "THRUNNING":
            running[event.cpu] = key
    elif event.category == "PROCESS" and event.name in PROCESS_NAME_EVENTS:
        name = NAME_FIELD.search(event.fields)
        if name is None:
            return False
        identifiers = event.fields[:name.start()]
        pid = number_field(PID_FIELD, identifiers)
        if pid is None:
            return False
        if event.name == "PROCCREATE_NAME":
            trace.process_names[pid] = name[1]
        else:
            tid = number_field(TID_FIELD, identifiers)
            if tid is None:
                return False
            trace.thread_names[pid, tid] = name[1]
    elif event.category in {"KER_CALL", "KER_EXIT"}:
        key = running.get(event.cpu)
        if key is not None and event.category == "KER_CALL":
            call = CALL_SUFFIX.sub("", event.name)
            trace.kernel_calls[key][call] += 1
    elif event.category == "COMM" and event.name in IPC_EVENTS:
        pid = number_field(PID_FIELD, event.fields)
        if pid is None:
            return False
        trace.communications[pid][event.name].append(event.cycles)

    if trace.event_count == 0:
        trace.first_cycle = trace.last_cycle = event.cycles
    else:
        trace.first_cycle = min(trace.first_cycle, event.cycles)
        trace.last_cycle = max(trace.last_cycle, event.cycles)
    trace.event_count += 1
    return True


def parse_trace(lines: Iterable[str]) -> ParsedTrace:
    trace = ParsedTrace()
    running: dict[int, ThreadKey] = {}
    pending: Event | None = None
    for raw in lines:
        line = raw.strip()
        if not line:
            continue
        if pending and raw[0].isspace() and CONTINUATION.match(line) and not line.startswith("t:"):
            if pending.category == "PROCESS" and pending.name in PROCESS_NAME_EVENTS:
                pending.fields += " " + line
            continue
        if pending and not record_event(trace, pending, running):
            trace.skipped_lines += 1
        pending = None

        if match := EVENT_LINE.fullmatch(line):
            cpu = read_number(match[2])
            if cpu is None:
                trace.skipped_lines += 1
            else:
                pending = Event(int(match[1], 16), cpu, match[3], match[4], match[5])
        elif match := HEADER_LINE.fullmatch(line):
            if match[1] == "TRACE_CYCLES_PER_SEC" and (read_number(match[2]) or 0) <= 0:
                trace.skipped_lines += 1
            else:
                trace.header[match[1]] = match[2]
        elif not line.startswith(("TRACEPRINTER version ", "TRACEPARSER LIBRARY version ")) and line not in {
            "-- HEADER FILE INFORMATION --", "-- KERNEL EVENTS --"
        }:
            trace.skipped_lines += 1

    if pending and not record_event(trace, pending, running):
        trace.skipped_lines += 1
    return trace


def state_stretches(events: list[tuple[int, str]]) -> Iterator[StateStretch]:
    ordered = sorted(events, key=itemgetter(0))
    for index, (start, state) in enumerate(ordered):
        end = ordered[index + 1][0] if index + 1 < len(ordered) else start
        yield start, end, state


def summarize_states(events: list[tuple[int, str]], frequency: int) -> dict[str, StateStats]:
    stretches: dict[str, list[int]] = defaultdict(list)
    for start, end, state in state_stretches(events):
        stretches[state].append(end - start)
    return {
        state: {
            "count": len(durations),
            "total_ms": sum(durations) * 1000 / frequency,
            "max_ms": max(durations) * 1000 / frequency,
        }
        for state, durations in stretches.items()
    }


def timeline_intervals(
    events: list[tuple[int, str]], origin: int, frequency: int
) -> list[TimelineInterval]:
    stretches: list[StateStretch] = []
    for start, end, state in state_stretches(events):
        if end == start:
            continue
        if stretches and stretches[-1][2] == state:
            start = stretches.pop()[0]
        stretches.append((start, end, state))

    # Keep the longest stretches intact and combine each intervening run
    # of shorter stretches. N kept stretches leave at most N+1 merged runs.
    kept = set(range(len(stretches)))
    if len(stretches) > MAX_TIMELINE_STRETCHES:
        kept = set(nlargest(
            (MAX_TIMELINE_STRETCHES - 1) // 2, range(len(stretches)),
            key=lambda index: stretches[index][1] - stretches[index][0],
        ))
    compacted: list[tuple[int, int, str | None]] = []
    for index, (start, end, state) in enumerate(stretches):
        if compacted and index not in kept and index - 1 not in kept:
            compacted[-1] = (compacted[-1][0], end, None)
        else:
            compacted.append((start, end, state))
    return [
        ((start - origin) * 1000 / frequency, (end - origin) * 1000 / frequency, state)
        for start, end, state in compacted
    ]


def match_ipc(
    sends: list[int], receives: list[int], replies: list[int]
) -> Iterator[tuple[int, int | None, int]]:
    """Yield send, optional receive, and reply cycles in receiver FIFO order."""
    ordered_receives = iter(sorted(receives))
    ordered_replies = iter(sorted(replies))
    for send in sorted(sends):
        receive = next(ordered_receives, None)
        for reply in ordered_replies:
            if reply >= send:
                yield send, receive, reply
                break
        else:
            break


def summarize_ipc(
    pid: int, name: str, events: dict[str, list[int]], frequency: int, *,
    include_latencies: bool = False,
) -> IPCStats:
    sends = events.get("SND_MESSAGE", [])
    receives = events.get("REC_MESSAGE", [])
    replies = events.get("REPLY_MESSAGE", [])
    latencies = sorted((reply - send) * 1000 / frequency
                       for send, _, reply in match_ipc(sends, receives, replies))
    pairs = len(latencies)
    latency: LatencyStats = {"median": 0.0, "mean": 0.0, "p95": 0.0, "max": 0.0}
    if pairs:
        latency = {
            "median": float(median(latencies)),
            "mean": fmean(latencies),
            "p95": latencies[ceil(0.95 * pairs) - 1],
            "max": latencies[-1],
        }
    receiver: IPCStats = {
        "receiver_pid": pid,
        "receiver_name": name,
        "pairs": pairs,
        "unpaired_snd": len(sends) - pairs,
        "unpaired_reply": len(replies) - pairs,
        "latency_ms": latency,
    }
    if include_latencies:
        receiver["pair_latencies_ms"] = latencies
    return receiver


def diagnose_thread(
    process: str, thread: ThreadStats, duration_sec: float, busiest_ms: float
) -> Iterator[Finding]:
    name = thread["name"]
    for call, count in thread["kernel_calls"].items():
        if count >= KERNEL_CALL_STORM_COUNT:
            rate = count / duration_sec if duration_sec else 0.0
            yield {
                "rule": "kernel-call-storm", "severity": "error", "process": process,
                "thread": name, "metric": count,
                "message": f"{process} thread {name} made {count:,} {call} calls "
                           f"({rate:,.1f} per second). Repeated kernel calls can consume CPU time.",
                "evidence": {"call": call, "count": count, "calls_per_sec": rate},
            }

    states = thread["states"]
    mutex = states.get("MUTEX")
    if mutex and (mutex["max_ms"] >= MUTEX_STRETCH_ERROR_MS or
                  mutex["total_ms"] >= MUTEX_TOTAL_WARNING_MS):
        stretch, total = mutex["max_ms"], mutex["total_ms"]
        yield {
            "rule": "mutex-block",
            "severity": "error" if stretch >= MUTEX_STRETCH_ERROR_MS else "warning",
            "process": process, "thread": name, "metric": stretch,
            "message": f"{process} thread {name} waited on a mutex for {total:.3f} ms in total, "
                       f"with a longest wait of {stretch:.3f} ms. This can indicate priority inversion.",
            "evidence": {"blocked_thread": name, "stretch_ms": stretch, "total_ms": total},
        }

    ready = states.get("READY")
    running = states.get("RUNNING")
    running_ms = running["total_ms"] if running else 0.0
    if ready and (busiest_ms == 0.0 or running_ms < busiest_ms):
        stretch, total = ready["max_ms"], ready["total_ms"]
        lifetime = sum(state["total_ms"] for state in states.values())
        fraction = total / lifetime if lifetime else 0.0
        if stretch >= READY_STRETCH_WARNING_MS or (
            total >= READY_TOTAL_WARNING_MS and fraction >= READY_LIFETIME_WARNING_FRACTION
        ):
            yield {
                "rule": "thread-starvation", "severity": "warning", "process": process,
                "thread": name, "metric": stretch if stretch >= READY_STRETCH_WARNING_MS else total,
                "message": f"{process} thread {name} was ready for {total:.3f} ms ({fraction:.1%} of its "
                           f"observed lifetime), with a longest wait of {stretch:.3f} ms. "
                           "Scheduling delays can keep runnable work off the CPU.",
                "evidence": {"stretch_ms": stretch, "total_ms": total,
                             "lifetime_ms": lifetime, "ready_fraction": fraction},
            }


def diagnose_ipc(ipc: IPCStats) -> Finding | None:
    if ipc["pairs"] < IPC_MIN_PAIRS:
        return None
    latency = ipc["latency_ms"]
    severity: Severity
    if latency["median"] >= IPC_MEDIAN_ERROR_MS:
        severity, metric = "error", latency["median"]
    elif latency["max"] >= IPC_MAX_ERROR_MS:
        severity, metric = "error", latency["max"]
    elif latency["p95"] >= IPC_P95_WARNING_MS:
        severity, metric = "warning", latency["p95"]
    else:
        return None

    name = ipc["receiver_name"]
    return {
        "rule": "ipc-latency", "severity": severity, "process": name, "thread": None,
        "metric": metric,
        "message": f"{name} had {ipc['pairs']:,} IPC replies with a {latency['median']:.3f} ms median, "
                   f"{latency['p95']:.3f} ms p95, and {latency['max']:.3f} ms maximum latency. "
                   "Slow replies can hold up sending threads.",
        "evidence": {"pairs": ipc["pairs"], "median_ms": latency["median"],
                     "mean_ms": latency["mean"], "p95_ms": latency["p95"], "max_ms": latency["max"]},
    }


def analyze(
    path: str | Path, process: str | None = None, *, include_report_data: bool = False
) -> Analysis:
    """Read a traceprinter dump and return the JSON-ready analysis."""
    with Path(path).open(encoding="utf-8", errors="replace") as stream:
        parsed = parse_trace(stream)
    if "TRACE_CYCLES_PER_SEC" not in parsed.header:
        raise ValueError(f"{path} requires a positive TRACE_CYCLES_PER_SEC header value.")
    frequency = int(parsed.header["TRACE_CYCLES_PER_SEC"])
    duration = (parsed.last_cycle - parsed.first_cycle) / frequency

    threads: dict[int, list[ThreadStats]] = defaultdict(list)
    busiest_ms = 0.0
    for pid, tid in sorted(parsed.thread_events.keys() | parsed.thread_names.keys() |
                           parsed.kernel_calls.keys()):
        key = (pid, tid)
        states = summarize_states(parsed.thread_events.get(key, []), frequency)
        if running := states.get("RUNNING"):
            busiest_ms = max(busiest_ms, running["total_ms"])
        threads[pid].append({
            "tid": tid, "name": parsed.thread_names.get(key, f"TID {tid}"), "states": states,
            "kernel_calls": dict(sorted(parsed.kernel_calls.get(key, {}).items())),
        })

    processes: list[ProcessStats] = []
    ipc: list[IPCStats] = []
    findings: list[Finding] = []
    for pid in sorted(parsed.process_names.keys() | threads.keys() | parsed.communications.keys()):
        recorded_name = parsed.process_names.get(pid)
        if process is not None and (recorded_name is None or process not in recorded_name):
            continue
        name = recorded_name or f"PID {pid}"
        process_threads = threads.get(pid, [])
        processes.append({"pid": pid, "name": name, "threads": process_threads})
        for thread in process_threads:
            findings.extend(diagnose_thread(name, thread, duration, busiest_ms))
            if include_report_data:
                thread["intervals"] = timeline_intervals(
                    parsed.thread_events.get((pid, thread["tid"]), []),
                    parsed.first_cycle, frequency,
                )
        if pid in parsed.communications:
            receiver = summarize_ipc(
                pid, name, parsed.communications[pid], frequency,
                include_latencies=include_report_data,
            )
            ipc.append(receiver)
            if finding := diagnose_ipc(receiver):
                findings.append(finding)

    return {
        "tool": "kevscope", "version": VERSION,
        "trace": {
            "file": parsed.header.get("TRACE_FILE_NAME") or str(path),
            "sys_release": parsed.header.get("TRACE_SYS_RELEASE", ""),
            "date": parsed.header.get("TRACE_DATE", ""),
            "cycles_per_sec": frequency, "duration_sec": duration,
            "event_count": parsed.event_count, "skipped_lines": parsed.skipped_lines,
        },
        "processes": processes, "ipc": ipc, "findings": findings,
    }


def comparison_metrics(analysis: Analysis) -> dict[str, int | float]:
    ipc, findings = analysis["ipc"], analysis["findings"]
    mutex_stretches = (
        thread["states"]["MUTEX"]["max_ms"]
        for process in analysis["processes"] for thread in process["threads"]
        if "MUTEX" in thread["states"]
    )
    return {
        "ipc_pairs": sum(receiver["pairs"] for receiver in ipc),
        "ipc_latency_median_ms": max((row["latency_ms"]["median"] for row in ipc), default=0.0),
        "ipc_latency_mean_ms": max((row["latency_ms"]["mean"] for row in ipc), default=0.0),
        "ipc_latency_p95_ms": max((row["latency_ms"]["p95"] for row in ipc), default=0.0),
        "ipc_latency_max_ms": max((row["latency_ms"]["max"] for row in ipc), default=0.0),
        "kernel_call_storm_count": max((finding["metric"] for finding in findings
                                        if finding["rule"] == "kernel-call-storm"), default=0),
        "mutex_block_max_ms": max(mutex_stretches, default=0.0),
        "error_count": sum(finding["severity"] == "error" for finding in findings),
        "warning_count": sum(finding["severity"] == "warning" for finding in findings),
    }


COMPARISON_METRICS = {
    "ipc_pairs": "IPC pairs",
    "ipc_latency_median_ms": "IPC latency median (ms)",
    "ipc_latency_mean_ms": "IPC latency mean (ms)",
    "ipc_latency_p95_ms": "IPC latency p95 (ms)",
    "ipc_latency_max_ms": "IPC latency max (ms)",
    "kernel_call_storm_count": "Top kernel-call storm count",
    "mutex_block_max_ms": "Max mutex block (ms)",
    "error_count": "Error findings",
    "warning_count": "Warning findings",
}


def compare(before: Analysis, after: Analysis) -> Comparison:
    before_metrics, after_metrics = comparison_metrics(before), comparison_metrics(after)
    deltas: dict[str, Delta] = {}
    for key, label in COMPARISON_METRICS.items():
        old, new = before_metrics[key], after_metrics[key]
        delta = new - old
        verdict: Literal["improved", "regressed", "unchanged"] = "unchanged"
        if delta:
            improved = delta > 0 if key == "ipc_pairs" else delta < 0
            verdict = "improved" if improved else "regressed"
        deltas[key] = {"label": label, "before": old, "after": new, "delta": delta, "verdict": verdict}
    return {"before": before, "after": after, "deltas": deltas}


def print_findings(findings: list[Finding]) -> None:
    if not findings:
        print("No findings.")
    for finding in findings:
        print(f"[{finding['severity'].upper()}] {finding['rule']} | {finding['message']}")


def print_analysis(analysis: Analysis) -> None:
    trace = analysis["trace"]
    print(f"Trace file: {trace['file']}")
    print(f"QNX release: {trace['sys_release'] or 'unknown'} | Capture date: {trace['date'] or 'unknown'}")
    print(f"Cycles per second: {trace['cycles_per_sec']:,} | Duration: {trace['duration_sec']:.3f} s | "
          f"Events: {trace['event_count']:,} | Skipped lines: {trace['skipped_lines']:,}")
    if not analysis["processes"]:
        print("\nNo matching processes.")
    for process in analysis["processes"]:
        print(f"\nProcess {process['name']} (PID {process['pid']})")
        print(f"{'TID':>5}  {'Thread':<18}  {'States (entries / total ms / max ms)':<39}  Kernel calls")
        for thread in process["threads"]:
            states = [f"{state} ({stats['count']:,} / {stats['total_ms']:.3f} / {stats['max_ms']:.3f})"
                      for state, stats in thread["states"].items()] or ["-"]
            calls = ", ".join(f"{call}={count:,}" for call, count in thread["kernel_calls"].items())
            print(f"{thread['tid']:>5}  {thread['name']:<18}  {states[0]:<39}  {calls or '-'}")
            for state in states[1:]:
                print(f"{'':27}{state}")

    print("\nIPC reply latency")
    if not analysis["ipc"]:
        print("No IPC events in scope.")
    for ipc in analysis["ipc"]:
        latency = ipc["latency_ms"]
        print(f"{ipc['receiver_name']} (PID {ipc['receiver_pid']}): {ipc['pairs']:,} pairs, "
              f"{ipc['unpaired_snd']:,} unpaired sends, {ipc['unpaired_reply']:,} unpaired replies")
        print(f"  Median {latency['median']:.3f} ms | Mean {latency['mean']:.3f} ms | "
              f"p95 {latency['p95']:.3f} ms | Max {latency['max']:.3f} ms")
    print("\nFindings")
    print_findings(analysis["findings"])


def print_comparison(comparison: Comparison) -> None:
    print(f"Before: {comparison['before']['trace']['file']}")
    print(f"After:  {comparison['after']['trace']['file']}\n")
    print(f"{'Metric':<30} {'Before':>12} {'After':>12} {'Delta':>12}  Verdict")
    for row in comparison["deltas"].values():
        number_format = ",.3f" if isinstance(row["delta"], float) else ",d"
        print(f"{row['label']:<30} {format(row['before'], number_format):>12} "
              f"{format(row['after'], number_format):>12} {format(row['delta'], number_format):>12}  "
              f"{row['verdict']}")


REPORT_STYLE = """
:root { color-scheme: light; font: 16px/1.5 system-ui, sans-serif; color: #19293a;
        background: #f1f5f9; }
* { box-sizing: border-box; }
body { margin: 0 auto; max-width: 76rem; padding: 2rem 1rem 3rem; }
header, main > section { background: #fff; border: 1px solid #cbd5e1;
                         border-radius: .75rem; padding: 1.25rem; margin-bottom: 1rem; }
h1, h2, h3, h4, p, figure { margin: 0; }
h1 { font-size: 2.25rem; letter-spacing: -.04em; margin-bottom: .75rem; }
h2 { font-size: 1.3rem; margin-bottom: .75rem; }
h3 { font-size: 1rem; margin-bottom: .5rem; overflow-wrap: anywhere; }
h4 { font-size: .9rem; overflow-wrap: anywhere; }
.trace-heading { display: flex; align-items: center; gap: .65rem; margin-bottom: .5rem; }
.trace-heading h2 { margin: 0; }
.trace-meta { display: flex; flex-wrap: wrap; gap: .4rem 1.4rem; margin: 0; }
.trace-meta dt { font-size: .8rem; font-weight: 650; color: #475569; }
.trace-meta dd { margin: 0; overflow-wrap: anywhere; }
.columns { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 1rem; }
.badge, .chip { display: inline-block; padding: .12rem .55rem; border-radius: 1rem;
                font-size: .8rem; font-weight: 700; }
.pass, .improved { background: #dcfce7; color: #166534; }
.fail, .regressed { background: #fee2e2; color: #991b1b; }
.unchanged { background: #e2e8f0; color: #334155; }
.findings, .histograms { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 17rem), 1fr));
                         gap: .75rem; }
.finding { border: 1px solid #cbd5e1; border-left: .3rem solid; border-radius: .4rem;
           padding: .75rem 1rem; overflow-wrap: anywhere; }
.finding.error { border-left-color: #b91c1c; }
.finding.warning { border-left-color: #b45309; }
.severity, .muted { color: #475569; }
.severity { font-size: .75rem; font-weight: 700; text-transform: uppercase; }
.finding.error .severity { color: #991b1b; }
.finding.warning .severity { color: #92400e; }
.metric { display: block; font-size: 1.65rem; margin: .2rem 0; }
.metric, table, .trace-meta { font-variant-numeric: tabular-nums; }
.scroll { overflow-x: auto; }
table { width: 100%; border-collapse: collapse; text-align: left; font-size: .9rem; }
th, td { border-bottom: 1px solid #e2e8f0; padding: .5rem .6rem; vertical-align: top; }
thead { background: #f1f5f9; }
tbody th { font-weight: 600; overflow-wrap: anywhere; }
.number { text-align: right; white-space: nowrap; }
.cell-list { margin: 0; padding: 0; list-style: none; overflow-wrap: anywhere; }
.process + .process, .histograms { margin-top: 1rem; }
svg { display: block; width: 100%; height: auto; }
svg text { fill: #334155; font: 12px system-ui, sans-serif; }
.timeline { min-width: 40rem; }
.gridline { stroke: #cbd5e1; }
.legend { display: flex; flex-wrap: wrap; gap: .25rem 1rem; padding: 0; margin: 0 0 .75rem;
          list-style: none; font-size: .8rem; }
.legend svg { display: inline-block; width: .75rem; vertical-align: -.05rem; margin-right: .25rem; }
.histograms figure { max-width: 28rem; }
@media (max-width: 42rem) { .columns { grid-template-columns: 1fr; } }
@media print {
  :root { background: #fff; }
  body { max-width: none; padding: 0; }
  header, main > section { padding: .65rem; }
  h2, h3, h4 { break-after: avoid; }
  .finding, figure, tr { break-inside: avoid; }
  .finding, .badge, .chip, svg { print-color-adjust: exact; -webkit-print-color-adjust: exact; }
  .timeline { min-width: 0; }
  .scroll { overflow: visible; }
}
"""

STATE_COLORS = {
    "RUNNING": "#13787e", "READY": "#b56e06", "RECEIVE": "#3783bf",
    "SEND": "#306969", "REPLY": "#6751ae", "MUTEX": "#bf3434", "SEM": "#8f477c",
    "CONDVAR": "#4b6a2a", "NANOSLEEP": "#2859a0", "CREATE": "#2e9354",
    "JOIN": "#8a593c", "DEAD": "#394453", "DESTROY": "#755142",
    "INTR": "#ad5c2c", "SIGWAITINFO": "#955d9f", "SIGSUSPEND": "#934859",
    "TRACEBUFFER": "#40658a", "MGR_OPEN": "#267964", None: "#64748b",
}


def has_errors(findings: list[Finding]) -> bool:
    return any(finding["severity"] == "error" for finding in findings)


def report_text(value: str) -> str:
    # Keep URL-like trace text literal without emitting a URL in the source.
    return re.sub(r"(https?):(?=//)", r"\1&#58;", escape(value), flags=re.IGNORECASE)


def report_trace_header(analysis: Analysis, heading: str = "") -> str:
    trace = analysis["trace"]
    status = "FAIL" if has_errors(analysis["findings"]) else "PASS"
    title = f"<h2>{escape(heading)}</h2>" if heading else ""
    metadata = (
        ("Trace file", trace["file"]),
        ("QNX release", trace.get("sys_release") or "Unknown"),
        ("Capture date", trace.get("date") or "Unknown"),
        ("Duration", f"{trace['duration_sec']:,.3f} s"),
        ("Events", f"{trace['event_count']:,}"),
    )
    details = "".join(f"<div><dt>{label}</dt><dd>{report_text(value)}</dd></div>"
                      for label, value in metadata)
    return (f'<div><div class="trace-heading">{title}'
            f'<span class="badge {status.lower()}">{status}</span></div>'
            f'<dl class="trace-meta">{details}</dl></div>')


def report_findings(findings: list[Finding]) -> str:
    if not findings:
        return '<p class="muted">No findings.</p>'
    cards = []
    for finding in findings:
        severity = escape(finding["severity"])
        location = report_text(finding["process"])
        if finding["thread"]:
            location += f" · {report_text(finding['thread'])}"
        metric = finding["metric"]
        measurement = f"{metric:,.0f} calls" if finding["rule"] == "kernel-call-storm" else f"{metric:,.3f} ms"
        cards.append(
            f'<article class="finding {severity}"><span class="severity">{severity}</span>'
            f'<h4>{report_text(finding["rule"])}</h4><p class="muted">{location}</p>'
            f'<strong class="metric">{measurement}</strong><p>{report_text(finding["message"])}</p></article>'
        )
    return '<div class="findings">' + "\n".join(cards) + '</div>'


def report_table(headers: tuple[str, ...], rows: list[str], *, numeric_from: int | None = None) -> str:
    headings = "".join(
        f'<th scope="col" class="number">{header}</th>'
        if numeric_from is not None and index >= numeric_from else f'<th scope="col">{header}</th>'
        for index, header in enumerate(headers)
    )
    return (f'<div class="scroll"><table><thead><tr>{headings}</tr></thead>'
            f'<tbody>\n' + "\n".join(rows) + '\n</tbody></table></div>')


def report_threads(processes: list[ProcessStats]) -> str:
    tables = []
    for process in processes:
        rows = []
        for thread in process["threads"]:
            states = sorted(thread["states"].items(), key=lambda entry: entry[1]["total_ms"], reverse=True)
            calls = sorted(thread["kernel_calls"].items(), key=itemgetter(1), reverse=True)
            state_list = "".join(
                f'<li>{report_text(state)} · {stats["total_ms"]:.3f} / {stats["max_ms"]:.3f}</li>'
                for state, stats in states[:4]
            ) or "<li>—</li>"
            call_list = "".join(
                f'<li>{report_text(call)} · {count:,}</li>' for call, count in calls[:4]
            ) or "<li>—</li>"
            rows.append(
                f'<tr><th scope="row">{report_text(thread["name"])}</th><td>{thread["tid"]}</td>'
                f'<td><ul class="cell-list">{state_list}</ul></td>'
                f'<td><ul class="cell-list">{call_list}</ul></td></tr>'
            )
        if rows:
            table = report_table(("Thread", "TID", "State (total / max stretch, ms)", "Kernel calls"), rows)
            tables.append(f'<div class="process"><h3>{report_text(process["name"])} '
                          f'(PID {process["pid"]})</h3>{table}</div>')
    return "\n".join(tables) or '<p class="muted">No threads in scope.</p>'


def state_label(state: str | None) -> str:
    return report_text(state) if state is not None else "Mixed states"


def timeline_svg(threads: list[ThreadStats], duration_ms: float) -> str:
    plot_start, plot_width = 210, 690
    axis_y = 12 + len(threads) * 24
    scale = plot_width / (duration_ms or 1)
    shapes = ['<title>Thread state timeline</title>']
    for tick in range(6 if duration_ms else 1):
        x = plot_start + tick * plot_width // 5
        shapes.append(f'<line class="gridline" x1="{x}" x2="{x}" y1="4" y2="{axis_y}"/>'
                      f'<text x="{x}" y="{axis_y + 18}" text-anchor="middle">{tick * duration_ms / 5:,.5g}</text>')
    shapes.append(f'<text x="{plot_start + plot_width / 2:g}" y="{axis_y + 37}" '
                  'text-anchor="middle">Time from capture start (ms)</text>')
    for index, thread in enumerate(threads):
        y = 8 + index * 24
        name = thread["name"]
        short_name = name if len(name) <= 24 else name[:23] + "…"
        shapes.append(f'<text x="4" y="{y + 12}"><title>{report_text(name)} (TID {thread["tid"]})</title>'
                      f'{report_text(short_name)} · {thread["tid"]}</text>')
        for start, end, state in thread.get("intervals", []):
            duration = end - start
            shapes.append(
                f'<rect x="{plot_start + start * scale:.8g}" y="{y}" width="{duration * scale:.8g}" '
                f'height="15" fill="{STATE_COLORS.get(state, "#808b96")}">'
                f'<title>{state_label(state)} · {duration:.4g} ms</title></rect>'
            )
    return (f'<svg class="timeline" role="img" viewBox="0 0 935 {axis_y + 44}">\n'
            + "\n".join(shapes) + "\n</svg>")


def report_timeline(processes: list[ProcessStats], duration_ms: float) -> str:
    states = {state for process in processes for thread in process["threads"]
              for _, _, state in thread.get("intervals", [])}
    legend = "".join(
        f'<li><svg viewBox="0 0 10 10" aria-hidden="true"><rect width="10" height="10" rx="1" '
        f'fill="{STATE_COLORS.get(state, "#808b96")}"/></svg>{state_label(state)}</li>'
        for state in sorted(states, key=lambda state: (state is None, state or ""))
    )
    charts = [
        f'<figure class="process"><h3>{report_text(process["name"])} (PID {process["pid"]})</h3>'
        f'<div class="scroll">{timeline_svg(process["threads"], duration_ms)}</div></figure>'
        for process in processes if process["threads"]
    ]
    if not charts:
        return '<p class="muted">No threads in scope.</p>'
    return (f'<ul class="legend" aria-label="State legend">{legend}</ul>' if legend else "") + "\n".join(charts)


def latency_histogram(latencies: list[float]) -> str:
    bucket_count = 10
    upper = max(latencies) or 1.0
    counts = [0] * bucket_count
    for latency in latencies:
        counts[min(bucket_count - 1, int(latency / upper * bucket_count))] += 1
    max_count = max(counts)
    bars = []
    for index, count in enumerate(counts):
        height = count / max_count * 88
        low, high = index * upper / bucket_count, (index + 1) * upper / bucket_count
        unit = "pair" if count == 1 else "pairs"
        bars.append(
            f'<rect x="{44 + index * 34}" y="{114 - height:.3f}" width="30" height="{height:.3f}" fill="#13787e">'
            f'<title>{low:.4g}–{high:.4g} ms · {count:,} {unit}</title></rect>'
        )
    return ('<svg class="histogram" role="img" viewBox="0 0 400 157"><title>IPC reply latency histogram</title>'
            '<text x="4" y="15">Pairs</text>'
            f'<text x="38" y="30" text-anchor="end">{max_count:,}</text>'
            '<path class="gridline" d="M42 26V114H384" fill="none"/>'
            + "".join(bars) + '<text x="42" y="132">0</text>'
            f'<text x="384" y="132" text-anchor="end">{upper:.4g}</text>'
            '<text x="213" y="151" text-anchor="middle">Reply latency (ms)</text></svg>')


def report_ipc(receivers: list[IPCStats]) -> str:
    if not receivers:
        return '<p class="muted">No IPC events in scope.</p>'
    rows, charts = [], []
    for receiver in receivers:
        name = f'{report_text(receiver["receiver_name"])} (PID {receiver["receiver_pid"]})'
        latency = receiver["latency_ms"]
        values = [f'{receiver[key]:,}' for key in ("pairs", "unpaired_snd", "unpaired_reply")]
        values.extend(f'{latency[key]:,.3f}' for key in ("median", "mean", "p95", "max"))
        cells = "".join(f'<td class="number">{value}</td>' for value in values)
        rows.append(f'<tr><th scope="row">{name}</th>{cells}</tr>')
        if latencies := receiver.get("pair_latencies_ms"):
            charts.append(f'<figure><h4>{name}</h4>{latency_histogram(latencies)}</figure>')
    table = report_table(("Receiver", "Pairs", "Unpaired sends", "Unpaired replies",
                          "Median (ms)", "Mean (ms)", "p95 (ms)", "Max (ms)"), rows, numeric_from=1)
    return table + ('<div class="histograms">' + "\n".join(charts) + '</div>' if charts else "")


def report_comparison_table(comparison: Comparison) -> str:
    rows = []
    for key, row in comparison["deltas"].items():
        if key == "ipc_latency_mean_ms":
            continue
        number_format = ",.3f" if isinstance(row["delta"], float) else ",d"
        verdict = row["verdict"]
        rows.append(
            f'<tr><th scope="row">{escape(row["label"])}</th>'
            f'<td class="number">{format(row["before"], number_format)}</td>'
            f'<td class="number">{format(row["after"], number_format)}</td>'
            f'<td class="number">{format(row["delta"], "+" + number_format if row["delta"] else number_format)}</td>'
            f'<td class="number"><span class="chip {verdict}">{verdict}</span></td></tr>'
        )
    return report_table(("Metric", "Before", "After", "Delta", "Verdict"), rows, numeric_from=1)


def render_report(analysis: Analysis, after: Analysis | None = None) -> str:
    """Render a single-trace report or a before/after report as offline HTML."""
    if after is None:
        metadata = report_trace_header(analysis)
        sections = (
            ("Findings", report_findings(analysis["findings"])),
            ("Threads", report_threads(analysis["processes"])),
            ("State timeline", report_timeline(analysis["processes"], analysis["trace"]["duration_sec"] * 1000)),
            ("IPC reply latency", report_ipc(analysis["ipc"])),
        )
    else:
        metadata = ('<div class="columns">' + report_trace_header(analysis, "Before")
                    + report_trace_header(after, "After") + '</div>')
        sections = (
            ("Metric comparison", report_comparison_table(compare(analysis, after))),
            ("Findings", '<div class="columns"><div><h3>Before</h3>' + report_findings(analysis["findings"])
             + '</div><div><h3>After</h3>' + report_findings(after["findings"]) + '</div></div>'),
        )
    body = "\n".join(f'<section><h2>{title}</h2>{content}</section>' for title, content in sections)
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>kevscope report</title>
<style>{REPORT_STYLE}</style>
</head>
<body>
<header><h1>kevscope report</h1>{metadata}</header>
<main>
{body}
</main>
</body>
</html>
"""


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Analyze QNX kernel traces from traceprinter text dumps.")
    commands = parser.add_subparsers(dest="command", required=True)
    for command, help_text in (
        ("analyze", "Summarize a trace and diagnose anomalies."),
        ("check", "Print findings and exit 1 when any finding is an error."),
        ("compare", "Compare metrics from two traces."),
    ):
        subparser = commands.add_parser(command, help=help_text, description=help_text)
        if command == "compare":
            subparser.add_argument("before", type=Path, help="Before traceprinter dump.")
            subparser.add_argument("after", type=Path, help="After traceprinter dump.")
        else:
            subparser.add_argument("trace", type=Path, help="Traceprinter dump.")
        subparser.add_argument("--process", help="Only include process names containing this substring.")
        if command != "check":
            subparser.add_argument("--json", type=Path, metavar="OUT", help="Write the results as JSON.")
    report = commands.add_parser("report", help="Write an offline HTML report.")
    report_input = report.add_mutually_exclusive_group(required=True)
    report_input.add_argument("trace", type=Path, nargs="?", help="Traceprinter dump.")
    report_input.add_argument("--compare", type=Path, nargs=2, metavar=("BEFORE", "AFTER"),
                              help="Compare two traceprinter dumps.")
    report.add_argument("--process", help="Only include process names containing this substring.")
    report.add_argument("-o", dest="output", type=Path, default=Path("kevscope-report.html"),
                        help="Output file (default: kevscope-report.html).")
    args = parser.parse_args(argv)

    try:
        if args.command == "report":
            if args.compare is not None:
                before, after = args.compare
                document = render_report(analyze(before, args.process), analyze(after, args.process))
            else:
                document = render_report(analyze(args.trace, args.process, include_report_data=True))
            args.output.write_text(document, encoding="utf-8")
            print(args.output)
            return 0
        if args.command == "compare":
            comparison = compare(analyze(args.before, args.process), analyze(args.after, args.process))
            print_comparison(comparison)
            result: Analysis | Comparison = comparison
        else:
            analysis = analyze(args.trace, args.process)
            if args.command == "check":
                print_findings(analysis["findings"])
                return int(has_errors(analysis["findings"]))
            print_analysis(analysis)
            result = analysis
        if args.json is not None:
            with args.json.open("w", encoding="utf-8") as output:
                json.dump(result, output, indent=2)
                output.write("\n")
    except (OSError, ValueError) as error:
        parser.error(str(error))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
