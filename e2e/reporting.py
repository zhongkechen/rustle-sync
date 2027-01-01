# SPDX-License-Identifier: MPL-2.0

"""Machine-readable E2E outcomes without tracebacks, credentials, or endpoint commands."""

from collections import Counter
from html import escape
import json
from pathlib import Path
import sys
from time import perf_counter


# Only publish fixed prerequisite messages, never arbitrary skip diagnostics.
UNREADABLE_SOURCE_PRECONDITION = (
    "Mode-000 source is readable under the runner's credentials; use an unprivileged runner"
)


class CaseReport:
    def __init__(self, profile):
        self.profile = profile
        self.cases = {}

    def add(self, test, feature, name, kind, case, *, peer_fixture=None):
        row = {"name": name, "feature": feature, "kind": kind, "result": "not-run"}
        if kind == "catalog":
            for field in ("tier", "role", "share_format", "mode"):
                value = getattr(case, field, None)
                if value is not None:
                    row[field] = value
            if case.kind == "sync":
                if case.mode == "read-write":
                    row["directions"] = ["target-to-peer", "peer-to-target"]
                elif case.mode == "read-only" and case.role in {"target", "peer"}:
                    recipient = "peer" if case.role == "target" else "target"
                    row["directions"] = [f"{case.role}-to-{recipient}"]
        if peer_fixture is not None:
            row["peer_fixture"] = peer_fixture
            row["scope"] = f"Target against protocol fixture: {peer_fixture}"
        elif kind == "catalog" and case.kind == "sync" and case.mode == "read-only" and case.behavior is None:
            row["scope"] = ("Owner sends to a read-only peer" if case.role == "target"
                            else "Read-only target receives and does not publish local edits")
        self.cases[id(test)] = row

    def set_result(self, test, result):
        row = self.cases.get(id(test))
        if row is not None:
            row["result"] = result

    def set_duration(self, test, elapsed):
        row = self.cases.get(id(test))
        if row is not None:
            row["duration_seconds"] = round(elapsed, 3)

    def require_pass(self, *, allow_inapplicable=False):
        values = list(self.cases.values())
        # Explicitly scoped host cases are reported, not silently passed.
        # Ordinary skipped/failed cases still prevent a successful run.
        if allow_inapplicable:
            values = [row for row in values
                      if not (row.get("platforms") and row["result"] == "not-applicable")]
        return bool(values) and all(row["result"] == "passed" for row in values)

    def write(self, path):
        data = {"schema": 1, "profile": self.profile, "cases": list(self.cases.values())}
        path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def result_type(base, report):
    started = {}

    class RecordingResult(base):
        def startTest(self, test):
            report.set_result(test, "started")
            started[id(test)] = perf_counter()
            super().startTest(test)

        def stopTest(self, test):
            report.set_duration(test, perf_counter() - started.pop(id(test)))
            super().stopTest(test)

        def addSuccess(self, test):
            report.set_result(test, "passed")
            super().addSuccess(test)

        def addFailure(self, test, err):
            report.set_result(test, "failed")
            super().addFailure(test, err)

        def addError(self, test, err):
            report.set_result(test, "error")
            super().addError(test, err)

        def addSkip(self, test, reason):
            case = getattr(test, "test_case", test)
            report.set_result(case, "skipped")
            if reason == UNREADABLE_SOURCE_PRECONDITION and id(case) in report.cases:
                report.cases[id(case)]["precondition"] = UNREADABLE_SOURCE_PRECONDITION
            super().addSkip(test, reason)

        def addExpectedFailure(self, test, err):
            report.set_result(test, "expected-failure")
            super().addExpectedFailure(test, err)

        def addUnexpectedSuccess(self, test):
            report.set_result(test, "unexpected-success")
            super().addUnexpectedSuccess(test)

        def addSubTest(self, test, subtest, err):
            if err is not None:
                report.set_result(test, "failed" if issubclass(err[0], test.failureException) else "error")
            super().addSubTest(test, subtest, err)

    return RecordingResult


def _cell(value):
    return escape(" ".join(str(value).split()), quote=False).translate(str.maketrans(
        {char: f"&#{ord(char)};" for char in "|\\*_~`[]!"}
    ))


def render_summary(report):
    lines = ["### End-to-end case results", ""]
    if report is None:
        return "\n".join(lines + ["No case report was produced. See the job log for setup or runner details.", ""])

    rows = report["cases"]
    counts = Counter(row["result"] for row in rows)
    tally = " · ".join(f"{count} {_cell(result)}" for result, count in sorted(counts.items()))
    lines += [f"Profile: **{_cell(report['profile'])}** · {len(rows)} selected"
              + (f" · {tally}" if tally else ""), "",
              "| Case | Feature | Duration | Result | Scope |",
              "| --- | --- | ---: | --- | --- |"]
    for row in rows:
        seconds = row.get("duration_seconds")
        duration = f"{seconds:.3f} s" if seconds is not None else "—"
        values = (_cell(row["name"]), _cell(row["feature"]), duration, _cell(row["result"]),
                  _cell(row.get("precondition", row.get("scope", "—"))))
        lines.append("| " + " | ".join(values) + " |")
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    path = Path(sys.argv[1])
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        data = None
    print(render_summary(data), end="")
