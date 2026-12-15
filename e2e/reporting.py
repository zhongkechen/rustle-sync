# SPDX-License-Identifier: MPL-2.0

"""Machine-readable E2E outcomes without tracebacks, credentials, or endpoint commands."""

import json


class CaseReport:
    def __init__(self, profile):
        self.profile = profile
        self.cases = {}

    def add(self, test, feature, name, kind, case):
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
        self.cases[id(test)] = row

    def set_result(self, test, result):
        row = self.cases.get(id(test))
        if row is not None:
            row["result"] = result

    def require_pass(self):
        return bool(self.cases) and all(row["result"] == "passed" for row in self.cases.values())

    def write(self, path):
        data = {"schema": 1, "profile": self.profile, "cases": list(self.cases.values())}
        path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def result_type(base, report):
    class RecordingResult(base):
        def startTest(self, test):
            report.set_result(test, "started")
            super().startTest(test)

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
            report.set_result(getattr(test, "test_case", test), "skipped")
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
