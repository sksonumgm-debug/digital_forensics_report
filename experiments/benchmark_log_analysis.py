"""Time log parsing, Isolation Forest scoring and the full analysis on synthetic files.

    python -m experiments.benchmark_log_analysis <work-dir> [--compare path/to/old_analyzer.py]
"""
import argparse
import importlib.util
import json
import os
import platform
import random
import time

import numpy as np
from sklearn.ensemble import IsolationForest

import analyzer
from experiments.synthetic_logs import generate, write

SIZES = (363, 600, 1067, 2013, 3808, 7250)


def dataset(size, seed=1):
    pool, extra = [], 0
    while len(pool) < size:
        pool += generate(seed + extra)
        extra += 1
    sample = random.Random(size).sample(pool, size)
    return sorted(sample, key=lambda event: event["timestamp"])


def timed(function, *args):
    started = time.perf_counter()
    result = function(*args)
    return result, time.perf_counter() - started


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("work_dir")
    parser.add_argument("--compare")
    args = parser.parse_args()
    os.makedirs(args.work_dir, exist_ok=True)
    old = None
    if args.compare:
        spec = importlib.util.spec_from_file_location("old_analyzer", args.compare)
        old = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(old)
    analyzer.analyze_evidence(analyzer.parse_evidence(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "sample_evidence.csv"), "s.csv"))
    rows = []
    for size in SIZES:
        path = os.path.join(args.work_dir, f"events_{size}.csv")
        write(dataset(size), path)
        events, parse_seconds = timed(analyzer.parse_evidence, path, os.path.basename(path))
        matrix = np.asarray([[float(e["bytes"]), float(e["port"])] for e in events])
        _, model_seconds = timed(lambda: (-IsolationForest(contamination=0.10, random_state=42).fit(matrix).score_samples(matrix)))
        findings, analysis_seconds = timed(analyzer.analyze_evidence, events)
        row = {"events": len(events), "parse_s": round(parse_seconds, 3), "model_s": round(model_seconds, 3),
               "analysis_s": round(analysis_seconds, 3)}
        if old:
            previous, old_seconds = timed(old.analyze_evidence, events)
            for record in findings:
                if record["details"].get("model"):
                    record["details"]["model"].pop("contamination", None)
            row["original_analysis_s"] = round(old_seconds, 3)
            row["identical_output"] = previous == findings
        rows.append(row)
        print(json.dumps(row), flush=True)
    print(json.dumps({"python": platform.python_version(), "machine": platform.machine(),
                      "processor": platform.processor(), "system": platform.platform()}))


if __name__ == "__main__":
    main()
