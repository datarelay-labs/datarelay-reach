#!/usr/bin/env python3
"""Bounded offline load comparison; GNU time measures whole-process CPU/RSS."""
import json
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent
for size, count in ((128, 64000), (65536, 16000)):
    for workers in (1, 4, 16):
        for runtime, cmd in (("rust", [str(ROOT / "target/release/examples/load")]), ("node", ["node", str(ROOT / "load-reference.mjs")])):
            args = [str(x) for x in (workers, size, count)]
            r = subprocess.run(["/usr/bin/time", "-f", "%U %S %M", *cmd, *args], cwd=ROOT, capture_output=True, text=True, check=True, timeout=30)
            user, system, rss = map(float, r.stderr.strip().split())
            row = json.loads(r.stdout)
            row.update(runtime=runtime, cpu_seconds=user + system, peak_rss_kib=int(rss))
            print(json.dumps(row), flush=True)
