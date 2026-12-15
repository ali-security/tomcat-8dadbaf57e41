#!/usr/bin/env python3
# Summarises Tomcat's Ant JUnit plain reports (output/build/logs/TEST-*.txt):
# one line per failed/errored/skipped test case, the cause of every skip
# (JUnit message, or the @Ignore / Assume line in the test source when the
# message is empty or a bare hamcrest "got: ..." assumption), grouped skip
# reasons, and the totals as the last line.
import glob
import os
import re
import sys
from collections import Counter

LOGS = sys.argv[1] if len(sys.argv) > 1 else "output/build/logs"
SRC = sys.argv[2] if len(sys.argv) > 2 else "test"

files = sorted(glob.glob(os.path.join(LOGS, "TEST-*.txt")))
if not files:
    print("No test report files in " + LOGS)
    sys.exit(0)

_src_cache = {}


def source_lines(cls):
    if cls not in _src_cache:
        path = os.path.join(SRC, cls.split("$")[0].replace(".", "/") + ".java")
        try:
            with open(path, encoding="utf-8", errors="replace") as fh:
                _src_cache[cls] = fh.read().splitlines()
        except OSError:
            _src_cache[cls] = []
    return _src_cache[cls]


def source_cause(cls, method):
    lines = source_lines(cls)
    if not lines:
        return "source not found"
    base = re.sub(r"\[.*$", "", method)
    # Method-level @Ignore just above the method declaration.
    for i, line in enumerate(lines):
        if re.search(r"\bvoid\s+" + re.escape(base) + r"\s*\(", line):
            for j in range(max(0, i - 4), i):
                if "@Ignore" in lines[j]:
                    return "@Ignore: " + lines[j].strip()
            # First assumption inside the method body.
            for j in range(i, min(len(lines), i + 60)):
                if re.search(r"[Aa]ssume\w*\.|\bassume(True|False|NotNull|That)\s*\(", lines[j]):
                    return "assumption: " + lines[j].strip()
                if j > i and re.match(r"\s*(public|private|protected)\s.*\(", lines[j]):
                    break
            break
    # Class-level @Ignore or an assumption in @Before/@BeforeClass/helpers.
    for line in lines:
        if "@Ignore" in line:
            return "@Ignore: " + line.strip()
    for line in lines:
        if re.search(r"[Aa]ssume\w*\.|\bassume(True|False|NotNull|That)\s*\(", line):
            return "assumption: " + line.strip()
    return "no assumption/ignore found in source"


tot = Counter()
groups = Counter()
out = []
for fn in files:
    suite = os.path.basename(fn)[5:-4]
    cls = re.sub(r"\.(NIO2?|APR)$", "", suite)
    tot["suites"] += 1
    last = None
    with open(fn, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.rstrip("\n")
            m = re.match(r"Tests run: (\d+), Failures: (\d+), Errors: (\d+), Skipped: (\d+)", line)
            if m:
                tot["tests"] += int(m.group(1))
                tot["failures"] += int(m.group(2))
                tot["errors"] += int(m.group(3))
                tot["skipped"] += int(m.group(4))
                continue
            m = re.match(r"Testcase: (\S+)", line)
            if m:
                last = m.group(1)
                continue
            if line.startswith("\tSKIPPED"):
                msg = re.sub(r"^\tSKIPPED:? ?", "", line).strip()
                if not msg or msg.startswith("got:") or msg.startswith("Expected:"):
                    cause = source_cause(cls, last or "")
                    reason = (msg + " ; " if msg else "") + cause
                else:
                    reason = msg
                out.append("SKIPPED %s :: %s -- reason: %s" % (suite, last, reason))
                groups[re.sub(r"\.(NIO2?|APR)$", "", suite) + " -- " + reason] += 1
            elif line.startswith("\tFAILED"):
                out.append("FAILED %s :: %s" % (suite, last))
            elif line.startswith("\tCaused an ERROR"):
                out.append("ERROR %s :: %s" % (suite, last))

for line in out:
    print(line)
for key, n in sorted(groups.items()):
    print("SKIP-GROUP %d x %s" % (n, key))
passed = tot["tests"] - tot["failures"] - tot["errors"] - tot["skipped"]
print(
    "TOTALS: suites=%d tests=%d passed=%d failures=%d errors=%d skipped=%d"
    % (tot["suites"], tot["tests"], passed, tot["failures"], tot["errors"], tot["skipped"])
)
