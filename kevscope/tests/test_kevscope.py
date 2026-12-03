import io
import re
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from kevscope import kevscope


ROOT = Path(__file__).resolve().parents[2]
HEADER = """\
TRACEPRINTER version 1.02
TRACEPARSER LIBRARY version 1.02
 -- HEADER FILE INFORMATION --
            TRACE_DATE:: Wed Dec  2 01:06:57 2026
  TRACE_CYCLES_PER_SEC:: 1000000
     TRACE_SYS_RELEASE:: 8.0.0
       TRACE_FILE_NAME:: /tmp/fixture.kev
 -- KERNEL EVENTS --
"""


def event(cycles, category, name, fields="", *, cpu=0):
    return f"t:0x{cycles:010x} CPU:{cpu:02d} {category:<16}:{name:<18} {fields}".rstrip()


def thread_event(cycles, state, *, pid=41, tid=1, cpu=0):
    return event(cycles, "THREAD", f"TH{state}", f"pid:{pid} tid:{tid}", cpu=cpu)


def ipc_events(latencies_cycles):
    for index, latency in enumerate(latencies_cycles):
        send = index * 20_000
        yield event(send, "COMM", "SND_MESSAGE", "rcvid:0x81 pid:41")
        yield event(send, "COMM", "REC_MESSAGE", "rcvid:0x81 pid:41")
        yield event(send + latency, "COMM", "REPLY_MESSAGE", "tid:1 pid:41")


class SyntheticTraceTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.trace = Path(directory.name) / "fixture.txt"

    def write_trace(self, lines, header=HEADER):
        self.trace.write_text(header + "\n".join(lines) + "\n", encoding="utf-8")
        return self.trace

    def test_header_metadata_and_skipped_lines(self):
        path = self.write_trace([
            event(5_000, "CONTROL", "BUFFER", "sequence = 1, num_events = 2"),
            "unrecognized text",
            event(6_000, "THREAD", "THRUNNING", "pid:41"),
            event(9_000, "SYSTEM", "FUTURE_EVENT"),
        ])
        self.assertEqual(kevscope.analyze(path)["trace"], {
            "file": "/tmp/fixture.kev",
            "sys_release": "8.0.0",
            "date": "Wed Dec  2 01:06:57 2026",
            "cycles_per_sec": 1_000_000,
            "duration_sec": 0.004,
            "event_count": 2,
            "skipped_lines": 2,
        })

    def test_frequency_must_be_positive(self):
        for frequency in ("0", "invalid"):
            with self.subTest(frequency=frequency):
                path = self.write_trace([], HEADER.replace("1000000", frequency))
                with self.assertRaisesRegex(ValueError, "positive TRACE_CYCLES_PER_SEC"):
                    kevscope.analyze(path)

    def test_thread_states_use_next_event_for_same_thread_in_timestamp_order(self):
        path = self.write_trace([
            event(0, "PROCESS", "PROCCREATE_NAME"),
            "    ppid:1",
            "    pid:41",
            "    name:system/bin/demo_fixture",
            event(0, "PROCESS", "PROCTHREAD_NAME"),
            "    pid:41",
            "    tid:1",
            "    name:worker",
            thread_event(2_000, "REPLY"),
            thread_event(0, "RUNNING"),
            thread_event(4_000, "RUNNING"),
            thread_event(5_000, "READY", tid=2),
            thread_event(8_000, "READY"),
            thread_event(8_000, "DEAD"),
            thread_event(10_000, "RUNNING", tid=2),
        ])
        analysis = kevscope.analyze(path, process="demo_fixture")
        process, = analysis["processes"]
        self.assertEqual((process["pid"], process["name"]), (41, "system/bin/demo_fixture"))
        worker, other_thread = process["threads"]
        self.assertEqual((worker["tid"], worker["name"]), (1, "worker"))
        self.assertEqual(worker["states"], {
            "RUNNING": {"count": 2, "total_ms": 6.0, "max_ms": 4.0},
            "REPLY": {"count": 1, "total_ms": 2.0, "max_ms": 2.0},
            "READY": {"count": 1, "total_ms": 0.0, "max_ms": 0.0},
            "DEAD": {"count": 1, "total_ms": 0.0, "max_ms": 0.0},
        })
        self.assertEqual(other_thread["states"]["READY"]["total_ms"], 5.0)

    def test_kernel_calls_follow_most_recent_running_thread_on_each_cpu(self):
        path = self.write_trace([
            thread_event(0, "RUNNING"),
            event(1, "KER_CALL", "SCHED_YIELD/90", cpu=1),
            thread_event(2, "RUNNING", tid=2, cpu=1),
            thread_event(3, "READY", tid=3),
            event(4, "KER_CALL", "SCHED_YIELD/90"),
            event(5, "KER_EXIT", "SCHED_YIELD/90"),
            event(6, "KER_CALL", "MSG_SENDV/11", cpu=1),
            thread_event(7, "RUNNING", tid=3),
            event(8, "KER_CALL", "MSG_RECEIVEV/14"),
            event(9, "KER_CALL", "MSG_SENDV/11", cpu=1),
        ])
        process, = kevscope.analyze(path)["processes"]
        self.assertEqual({thread["tid"]: thread["kernel_calls"] for thread in process["threads"]}, {
            1: {"SCHED_YIELD": 1},
            2: {"MSG_SENDV": 2},
            3: {"MSG_RECEIVEV": 1},
        })

    def test_ipc_uses_next_unused_same_pid_reply_at_or_after_send(self):
        path = self.write_trace([
            event(2_000, "COMM", "REPLY_MESSAGE", "tid:1 pid:41"),
            event(10_000, "COMM", "SND_MESSAGE", "rcvid:0x81 pid:41"),
            event(11_000, "COMM", "REC_MESSAGE", "rcvid:0x81 pid:41"),
            event(12_000, "COMM", "SND_MESSAGE", "rcvid:0x82 pid:41"),
            event(13_000, "COMM", "REPLY_MESSAGE", "tid:1 pid:41"),
            event(15_000, "COMM", "REPLY_MESSAGE", "tid:1 pid:41"),
            event(17_000, "COMM", "REPLY_MESSAGE", "tid:1 pid:41"),
            event(20_000, "COMM", "SND_MESSAGE", "rcvid:0x83 pid:41"),
            event(20_000, "COMM", "REPLY_MESSAGE", "tid:1 pid:41"),
            event(30_000, "COMM", "SND_MESSAGE", "rcvid:0x84 pid:41"),
            event(31_000, "COMM", "REPLY_MESSAGE", "tid:1 pid:42"),
        ])
        receivers = {row["receiver_pid"]: row for row in kevscope.analyze(path)["ipc"]}
        self.assertEqual(receivers[41], {
            "receiver_pid": 41,
            "receiver_name": "PID 41",
            "pairs": 3,
            "unpaired_snd": 1,
            "unpaired_reply": 2,
            "latency_ms": {"median": 3.0, "mean": 2.0, "p95": 3.0, "max": 3.0},
        })
        self.assertEqual(receivers[42]["pairs"], 0)
        self.assertEqual(receivers[42]["unpaired_reply"], 1)

    def test_kernel_call_storm_requires_1000_calls_of_one_kind_on_one_thread(self):
        for count, expected in ((999, []), (1_000, [("kernel-call-storm", "error", 1_000)])):
            with self.subTest(count=count):
                lines = [thread_event(0, "RUNNING")]
                lines.extend(event(cycle, "KER_CALL", "SCHED_YIELD/90") for cycle in range(1, count + 1))
                lines.extend([
                    event(2_000, "KER_CALL", "MSG_SENDV/11"),
                    thread_event(3_000, "RUNNING", tid=2),
                    event(4_000, "KER_CALL", "SCHED_YIELD/90"),
                    thread_event(1_000_000, "DEAD", tid=2),
                ])
                findings = kevscope.analyze(self.write_trace(lines))["findings"]
                self.assertEqual([(f["rule"], f["severity"], f["metric"]) for f in findings], expected)
                if expected:
                    self.assertEqual(findings[0]["evidence"], {
                        "call": "SCHED_YIELD", "count": 1_000, "calls_per_sec": 1_000.0,
                    })

    def test_ipc_latency_thresholds(self):
        cases = (
            ("too few pairs", [10_000] * 9, []),
            ("below threshold", [999] * 10, []),
            ("median error", [1_000] * 10, [("ipc-latency", "error", 1.0)]),
            ("max error", [250] * 19 + [10_000], [("ipc-latency", "error", 10.0)]),
            ("p95 warning", [250] * 18 + [1_000, 1_250], [("ipc-latency", "warning", 1.0)]),
        )
        for label, latencies, expected in cases:
            with self.subTest(case=label):
                findings = kevscope.analyze(self.write_trace(ipc_events(latencies)))["findings"]
                self.assertEqual([(f["rule"], f["severity"], f["metric"]) for f in findings], expected)

    def test_mutex_block_thresholds(self):
        cases = (
            (24, 25, []),
            (25, 25, [("mutex-block", "warning", 25.0)]),
            (50, 0, [("mutex-block", "error", 50.0)]),
        )
        for first_ms, second_ms, expected in cases:
            with self.subTest(first_ms=first_ms, second_ms=second_ms):
                path = self.write_trace([
                    thread_event(0, "MUTEX"),
                    thread_event(1_000 * first_ms, "RUNNING"),
                    thread_event(60_000, "MUTEX"),
                    thread_event(60_000 + 1_000 * second_ms, "DEAD"),
                ])
                findings = kevscope.analyze(path)["findings"]
                self.assertEqual([(f["rule"], f["severity"], f["metric"]) for f in findings], expected)

    def test_thread_starvation_thresholds_and_busiest_thread_exclusion(self):
        cases = (
            ("long stretch", 200, 0, 300, 400, [("thread-starvation", "warning", 200.0)]),
            ("half of lifetime", 55, 45, 100, 400, [("thread-starvation", "warning", 100.0)]),
            ("too little READY", 49, 50, 20, 400, []),
            ("less than half of lifetime", 55, 45, 101, 400, []),
            ("busiest thread", 200, 0, 300, 299, []),
        )
        for label, first_ms, second_ms, running_ms, other_ms, expected in cases:
            with self.subTest(case=label):
                path = self.write_trace([
                    event(0, "PROCESS", "PROCCREATE_NAME"),
                    "    ppid:1",
                    "    pid:41",
                    "    name:system/bin/demo_fixture",
                    thread_event(0, "READY"),
                    thread_event(1_000 * first_ms, "RUNNING"),
                    thread_event(1_000 * (first_ms + running_ms), "READY"),
                    thread_event(1_000 * (first_ms + running_ms + second_ms), "DEAD"),
                    thread_event(0, "RUNNING", pid=42, cpu=1),
                    thread_event(1_000 * other_ms, "DEAD", pid=42, cpu=1),
                ])
                findings = kevscope.analyze(path, process="demo_fixture")["findings"]
                self.assertEqual([(f["rule"], f["severity"], f["metric"]) for f in findings], expected)

    def test_check_only_fails_on_an_error(self):
        cases = (
            ("clean", [250] * 20, 0, "No findings."),
            ("warning only", [250] * 18 + [1_000, 1_250], 0, "[WARNING] ipc-latency"),
            ("error", [1_000] * 20, 1, "[ERROR] ipc-latency"),
        )
        for label, latencies, expected_code, expected_text in cases:
            with self.subTest(case=label):
                path = self.write_trace(ipc_events(latencies))
                output = io.StringIO()
                with redirect_stdout(output):
                    code = kevscope.main(["check", str(path)])
                self.assertEqual(code, expected_code)
                self.assertIn(expected_text, output.getvalue())

    def test_compare_verdicts_follow_metric_direction(self):
        before = kevscope.analyze(self.write_trace(ipc_events([2_000] * 10)))
        after = kevscope.analyze(self.write_trace(ipc_events([250] * 11)))
        for old, new, verdict, sign in ((before, after, "improved", 1), (after, before, "regressed", -1)):
            with self.subTest(verdict=verdict):
                deltas = kevscope.compare(old, new)["deltas"]
                self.assertEqual((deltas["ipc_pairs"]["verdict"], deltas["ipc_pairs"]["delta"]), (verdict, sign))
                median = deltas["ipc_latency_median_ms"]
                self.assertEqual((median["verdict"], median["delta"]), (verdict, -1.75 * sign))
                storm = deltas["kernel_call_storm_count"]
                self.assertEqual((storm["verdict"], storm["delta"]), ("unchanged", 0))


class ExampleTraceTests(unittest.TestCase):
    def test_bad_and_fixed_capture_acceptance(self):
        for name, check_code in (("bad", 1), ("fixed", 0)):
            with self.subTest(trace=name):
                path = ROOT / "examples" / f"{name}.txt"
                process_name = f"demo_{name}"
                analysis = kevscope.analyze(path, process=process_name)
                ipc, = analysis["ipc"]
                self.assertEqual(ipc["pairs"], 301)
                median = ipc["latency_ms"]["median"]
                process, = analysis["processes"]
                threads = {thread["name"]: thread for thread in process["threads"]}
                errors = {f["rule"]: f for f in analysis["findings"] if f["severity"] == "error"}
                if name == "bad":
                    self.assertEqual(threads["poller"]["kernel_calls"]["SCHED_YIELD"], 20_000)
                    self.assertGreaterEqual(median, 1.5)
                    self.assertLessEqual(median, 2.5)
                    self.assertLessEqual({"kernel-call-storm", "ipc-latency", "mutex-block"}, errors.keys())
                    mutex = errors["mutex-block"]
                    self.assertEqual(mutex["thread"], "mutex_high")
                    self.assertGreaterEqual(mutex["evidence"]["stretch_ms"], 100.0)
                else:
                    self.assertEqual(sum(t["kernel_calls"].get("SCHED_YIELD", 0) for t in threads.values()), 0)
                    self.assertLessEqual(median, 0.05)
                    self.assertEqual(errors, {})

                check = subprocess.run(
                    [sys.executable, str(ROOT / "kevscope" / "kevscope.py"), "check",
                     str(path), "--process", process_name],
                    capture_output=True, text=True, check=False,
                )
                self.assertEqual(check.returncode, check_code, check.stdout + check.stderr)


class ReportTests(unittest.TestCase):
    def synthetic_analysis(self, thread_name="poller"):
        return {
            "tool": "kevscope",
            "version": "0.1.0",
            "trace": {
                "file": "fixture.kev", "sys_release": "8.0.0", "date": "Wed Dec 2 01:06:57 2026",
                "cycles_per_sec": 1_000_000, "duration_sec": 0.010,
                "event_count": 20_012, "skipped_lines": 0,
            },
            "processes": [{
                "pid": 41, "name": "demo_fixture", "threads": [{
                    "tid": 7, "name": thread_name,
                    "states": {"RUNNING": {"count": 1, "total_ms": 4.0, "max_ms": 4.0}},
                    "kernel_calls": {"SCHED_YIELD": 20_000},
                    "intervals": [(1.0, 5.0, "RUNNING")],
                }],
            }],
            "ipc": [{
                "receiver_pid": 41, "receiver_name": "demo_fixture", "pairs": 3,
                "unpaired_snd": 2, "unpaired_reply": 1,
                "latency_ms": {"median": 2.0, "mean": 2.0, "p95": 3.0, "max": 3.0},
                "pair_latencies_ms": [1.0, 2.0, 3.0],
            }],
            "findings": [{
                "rule": "kernel-call-storm", "severity": "error", "process": "demo_fixture",
                "thread": thread_name, "metric": 20_000,
                "message": f"{thread_name} made 20,000 SCHED_YIELD calls.",
                "evidence": {"count": 20_000},
            }],
        }

    def assert_self_contained(self, document):
        self.assertEqual(document.count("<style>"), 1)
        self.assertLessEqual(document.count("<script"), 1)
        self.assertIn("@media print", document)
        self.assertNotRegex(document, r'https?://')
        self.assertNotRegex(document, r'(?:src|href)="http')

    def test_report_renders_synthetic_analysis(self):
        document = kevscope.render_report(self.synthetic_analysis())
        for expected in (
            "<h1>kevscope report</h1>", 'class="badge fail">FAIL', "fixture.kev", "8.0.0",
            "Wed Dec 2 01:06:57 2026", "0.010 s", "20,012", 'class="finding error"',
            "kernel-call-storm", "20,000 calls", "poller", "SCHED_YIELD", "RUNNING · 4.000 / 4.000",
            '<svg class="timeline"', 'aria-label="State legend"', "<title>RUNNING · 4 ms</title>",
            "Unpaired sends", "Unpaired replies", "Median (ms)", "Mean (ms)", "p95 (ms)", "Max (ms)",
        ):
            with self.subTest(expected=expected):
                self.assertIn(expected, document)
        histogram = re.search(r'<svg class="histogram".*?</svg>', document, re.DOTALL)
        self.assertIsNotNone(histogram)
        self.assertEqual(histogram[0].count("<rect "), 10)
        self.assert_self_contained(document)

    def test_report_escapes_trace_strings(self):
        malicious = "<script>alert(1)</script>"
        analysis = self.synthetic_analysis(malicious)
        analysis["trace"]["file"] = '<bad&"trace">'
        analysis["trace"]["date"] = "https://example.invalid/"
        document = kevscope.render_report(analysis)
        escaped = "&lt;script&gt;alert(1)&lt;/script&gt;"
        self.assertIn(f'<th scope="row">{escaped}</th>', document)
        self.assertIn(f"<title>{escaped} (TID 7)</title>", document)
        self.assertIn(f"demo_fixture · {escaped}</p>", document)
        self.assertIn(f"<p>{escaped} made 20,000", document)
        self.assertIn("&lt;bad&amp;&quot;trace&quot;&gt;", document)
        self.assertIn("https&#58;//example.invalid/", document)
        self.assertNotIn(malicious, document)
        self.assertNotIn("<script", document)
        self.assert_self_contained(document)

    def test_timeline_caps_stretches_and_keeps_long_wait(self):
        events = [(1_000, "MUTEX")]
        events.extend(
            (51_000 + index, state)
            for index, state in enumerate(("READY", "RUNNING") * kevscope.MAX_TIMELINE_STRETCHES)
        )
        intervals = kevscope.timeline_intervals(events, 1_000, 1_000_000)
        self.assertEqual(intervals[0], (0.0, 50.0, "MUTEX"))
        self.assertLessEqual(len(intervals), kevscope.MAX_TIMELINE_STRETCHES)
        self.assertIn(None, [state for _, _, state in intervals])
        self.assertEqual(intervals[-1][1], (events[-1][0] - 1_000) / 1_000)
        self.assertTrue(all(left[1] == right[0] for left, right in zip(intervals, intervals[1:])))

    def test_warning_only_passes_and_optional_chart_data_can_be_absent(self):
        analysis = self.synthetic_analysis()
        analysis["findings"][0]["severity"] = "warning"
        del analysis["processes"][0]["threads"][0]["intervals"]
        del analysis["ipc"][0]["pair_latencies_ms"]
        document = kevscope.render_report(analysis)
        self.assertIn('class="badge pass">PASS', document)
        self.assertIn('class="finding warning"', document)
        self.assertNotIn('class="finding error"', document)
        self.assertNotIn('<svg class="histogram"', document)

    def test_report_cli_example_acceptance(self):
        bad = str(ROOT / "examples" / "bad.txt")
        fixed = str(ROOT / "examples" / "fixed.txt")
        with tempfile.TemporaryDirectory() as directory:
            documents = []
            for args, filename in (
                ([bad, "--process", "demo_bad"], "kevscope-report.html"),
                ([fixed, "--process", "demo_fixed", "-o", "fixed.html"], "fixed.html"),
                (["--compare", bad, fixed, "--process", "demo", "-o", "compare.html"], "compare.html"),
            ):
                completed = subprocess.run(
                    [sys.executable, str(ROOT / "kevscope" / "kevscope.py"), "report", *args],
                    cwd=directory, capture_output=True, text=True, check=False,
                )
                self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
                self.assertEqual(completed.stdout, f"{filename}\n")
                path = Path(directory) / filename
                self.assertLess(path.stat().st_size, 500_000)
                document = path.read_text(encoding="utf-8")
                self.assert_self_contained(document)
                documents.append(document)

        bad_report, fixed_report, compare_report = documents
        for expected in ('class="badge fail">FAIL', "kernel-call-storm", "20,000 calls",
                         "poller", '<svg class="timeline"'):
            self.assertIn(expected, bad_report)
        ipc = re.search(r'system/bin/demo_bad \(PID \d+\)</th>'
                        r'(?:<td class="number">[\d,]+</td>){3}<td class="number">([\d.]+)</td>', bad_report)
        self.assertIsNotNone(ipc)
        self.assertGreaterEqual(float(ipc[1]), 1.5)
        self.assertLessEqual(float(ipc[1]), 2.5)

        self.assertIn('class="badge pass">PASS', fixed_report)
        self.assertNotIn('class="finding error"', fixed_report)
        self.assertIn('<h2>Before</h2><span class="badge fail">FAIL', compare_report)
        self.assertIn('<h2>After</h2><span class="badge pass">PASS', compare_report)
        self.assertIn("<h3>Before</h3>", compare_report)
        self.assertIn("<h3>After</h3>", compare_report)
        self.assertRegex(compare_report, r'IPC latency median \(ms\)</th>'
                         r'(?:<td class="number">[^<]+</td>){3}<td class="number">'
                         r'<span class="chip improved">improved</span>')
