# Reproduce the analysis and captures

## Reproduce the analysis (about 2 minutes)

Use Python 3.10 or later from the repository root. The bundled `traceprinter`
dumps let you run the analysis without QNX or third-party Python packages.

```sh
python3 kevscope/kevscope.py analyze examples/bad.txt --process demo_bad
python3 kevscope/kevscope.py check examples/bad.txt --process demo_bad   # exit 1
python3 kevscope/kevscope.py check examples/fixed.txt --process demo_fixed  # exit 0
python3 kevscope/kevscope.py compare examples/bad.txt examples/fixed.txt --process demo
python3 kevscope/kevscope.py report examples/bad.txt --process demo_bad -o /tmp/bad-report.html
python3 -m unittest discover -s kevscope/tests
```

Run the intentional `check` failure separately if your shell stops on a
nonzero status. The report opens from `/tmp/bad-report.html` in a browser.
The test suite runs 17 tests. The bundled inputs give the following results.

| metric | bad (demo_bad) | fixed (demo_fixed) |
| --- | --- | --- |
| IPC pairs | 301 | 301 |
| median reply latency | 2.047 ms | 0.012 ms |
| p95 / max latency | 8.100 / 82.218 ms | 0.021 / 0.213 ms |
| SCHED_YIELD (poller) | 20,000 | 0 |
| longest mutex block | 300.402 ms | 0 |
| error findings | 3 | 0 |
| `check` exit code | 1 | 0 |

## Reproduce the traces (QNX SDP 8.0 and QEMU)

### Build the workloads and boot the guest

On a Linux x86-64 host, use QNX SDP 8.0, `qemu-system-x86_64`, `mkfs.vfat`
from dosfstools, and `mcopy` from mtools. Check `qemu-system-x86_64 --version`,
the path to `qnxsdp-env.sh`, and the available disk space before building.
The following commands start from the repository root and keep the image
and capture files in a sibling working directory.

```sh
source ~/qnx800/qnxsdp-env.sh
repo_root="$PWD"
mkdir -p ../kevscope-capture/image/local/snippets ../kevscope-capture/traces
cd ../kevscope-capture/image
qcc -V gcc_ntox86_64 -Wall -o demo_bad "$repo_root/workloads/demo_bad.c"
qcc -V gcc_ntox86_64 -Wall -o demo_fixed "$repo_root/workloads/demo_fixed.c"
file demo_bad demo_fixed
```

Check that both binaries are x86-64 ELF files. Add these entries to
`local/snippets/system_files.custom` in the working image directory.

```text
[perms=555] /bin/demo_bad = demo_bad
[perms=555] /bin/demo_fixed = demo_fixed
```

Build the x86-64 QEMU image with the instrumented kernel `procnto-smp-instr`.
The snippet places the binaries in the guest's `/system/bin`.
Create a 16 MiB FAT16 image for export and attach it as the second IDE drive.

```sh
mkqnximage --type=qemu --arch=x86_64 --build=all
dd if=/dev/zero of=../fat.img bs=1M count=16
mkfs.vfat -F 16 ../fat.img
qemu-system-x86_64 -accel tcg,thread=multi -cpu max -m 512 \
  -drive file=output/disk-qemu,format=raw,if=ide \
  -drive file=../fat.img,format=raw,if=ide,index=1 -nographic
```

### Capture both workloads in the QNX guest

```sh
tracelogger -k 128 -b 128 -s 120 -f /tmp/bad.kev &
demo_bad
slay tracelogger; sleep 3
ls -l /tmp/bad.kev

tracelogger -k 128 -b 128 -s 120 -f /tmp/fixed.kev &
demo_fixed
slay tracelogger; sleep 3
ls -l /tmp/fixed.kev
```

Check for `DEMO_BAD_DONE: ipc=300` and `DEMO_FIXED_DONE: ipc=300` from the
respective programs. Both programs exit `0` on success. Allow the logger
to finish flushing before checking the capture sizes.

The default buffers are too small for the poller's 20,000 yields. The small
kernel ring evicted the demo's own events, leaving only 63 of 301 IPC pairs
in an initial capture. `-k 128` sets 128 kernel buffers per CPU, and `-b 128`
sets 128 logger buffers. Stop the logger after each workload to finish the
capture without waiting for the full 120-second limit.

### Export and decode the captures

In the guest, stage the captures on `/data` and copy them to the FAT16 disk.
The guest sees it as `/dev/hd1`. The mount command creates `/fat`.

```sh
cp /tmp/bad.kev /tmp/fixed.kev /data/
mount -t dos /dev/hd1 /fat
cp /data/bad.kev /data/fixed.kev /fat/
sync
umount /fat
```

On the host, from the working image directory, use `mcopy` to read the files.
Compare their sizes to the guest's `ls -l` output.

```sh
mcopy -i ../fat.img ::bad.kev ::fixed.kev ../traces/
ls -l ../traces/bad.kev ../traces/fixed.kev
```

The host `traceprinter` needs `QNX_HOST` on Linux. Sourcing `qnxsdp-env.sh`
sets it and puts the host tool on `PATH`. If `/dev/shmem` is missing, create
it with the host privileges needed to write under `/dev`. Copy each file in
turn to `/dev/shmem/tracebuffer.kev`, the only path this `traceprinter` reads,
and run `traceprinter` with no arguments.

```sh
mkdir -p /dev/shmem
cp ../traces/bad.kev /dev/shmem/tracebuffer.kev
traceprinter > ../traces/bad.txt
cp ../traces/fixed.kev /dev/shmem/tracebuffer.kev
traceprinter > ../traces/fixed.txt
```

Check that each dump reports QNX 8.0.0. Back at the repository root,
compare the fresh captures and confirm that both have 301 IPC pairs.

```sh
cd "$repo_root"
python3 kevscope/kevscope.py compare ../kevscope-capture/traces/bad.txt ../kevscope-capture/traces/fixed.txt --process demo
```

QEMU timing jitter can change absolute latencies on a fresh capture. The
table gives the measurements for the bundled dumps.

## Known limitation

Each thread state uses the interval up to that thread's next state event.
This can over-attribute READY time when a thread has sparse events. The
bundled bad trace shows one extra thread-starvation warning for this reason.
The warning alone does not cause `check` to fail.
