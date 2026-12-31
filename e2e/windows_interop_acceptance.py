# SPDX-License-Identifier: MPL-2.0
"""Generate and validate a sanitized *manual* Windows interoperability report.

This is not an adapter, test runner or proof of endpoint participation.
Operators must independently observe real released client and Rustle endpoints.
"""
import argparse
from collections import Counter
import json
from pathlib import Path
import re
import sys

# All reference endpoints run on Windows; the first placement component is
# the Rustle endpoint. Report Windows-Windows cells separately from cross-OS
# cells (linux-windows, macos-windows), which are deferred beyond 0.7 (#563).
# The Windows target cannot be replaced by a fixture.
BACKENDS = ("python", "rust")
PLACEMENTS = ("windows-windows", "linux-windows", "macos-windows")
PLACEMENT_SCOPES = {
    "all": PLACEMENTS,
    "windows-windows": ("windows-windows",),
    "cross-os": ("linux-windows", "macos-windows"),
}
BASE_OBSERVATIONS = ("actual_route_observed", "exact_files", "rustle_index", "restart")
SCENARIOS = {
    "ab-rw": (True, "both", ("both_publish", "both_delete")),
    "ab-ro-rustle": (True, "reference-to-rustle", ("read_only_nonpublication",)),
    "ab-ro-reference": (True, "rustle-to-reference", ("read_only_nonpublication",)),
    "unicode-rename-delete": (True, "both", ("exact_unicode_names", "both_delete", "rename_convergence")),
    "interrupted-resume": (True, "both", ("interrupted", "verified_resume", "previous_bytes_preserved")),
    "de-encrypted": (False, "both", ("encryption_roles", "exact_unicode_names")),
    "f-replica-rustle": (False, "reference-to-rustle", ("ciphertext_only", "authorized_recovery")),
    "f-replica-reference": (False, "rustle-to-reference", ("ciphertext_only", "authorized_recovery")),
    "selective": (False, "both", ("eviction_not_deletion", "selected_bytes")),
    "advanced": (False, "both", ("role_approval", "revocation")),
    "linked-devices": (False, "both", ("linked_list_convergence", "local_disconnect")),
    "one-time-transfer": (False, "both", ("transfer_hash", "expiry")),
}
STATUS = {"not-run", "passed", "failed", "blocked", "unsupported",
          "fixture-only", "rustle-only"}
ROUTES = {"direct-tcp", "lan-tcp", "tracker-tcp", "relay", "utp", "mixed-observed"}
REASONS = {
    "not-run": {None},
    "passed": {None},
    "failed": {"wrong-bytes", "wrong-state", "timeout", "wrong-permissions",
               "unexpected-route", "unexpected-error", "other-assertion"},
    "blocked": {"native-runtime-unavailable", "authorized-build-unavailable",
                "lab-unavailable", "fixture-prerequisite", "other-prerequisite"},
    "unsupported": {"not-in-tested-release", "not-in-tested-entitlement"},
    "fixture-only": {"protocol-fixture"},
    "rustle-only": {"no-released-client"},
}
FIELDS = {"rustle_version", "reference_version", "reference_build",
          "reference_edition", "rustle_os_build", "reference_os_build",
          "rustle_fs", "reference_fs", "rustle_arch", "reference_arch"}


def expected_cases():
    for backend in BACKENDS:
        for placement in PLACEMENTS:
            for case, (required, direction, observations) in SCENARIOS.items():
                yield {
                    "case": f"{backend}/{placement}/{case}",
                    "backend": backend, "placement": placement, "scenario": case,
                    "required": required, "direction": direction,
                    "required_observations": list(BASE_OBSERVATIONS + observations),
                }


def template():
    return {"schema": 1, "scope": "manual-windows-released-client",
            "cases": [{**case, "status": "not-run", "reason": None,
                       "endpoint_evidence": "none", "route": None,
                       "versions": {}, "observations": []}
                      for case in expected_cases()]}


def fail(case, field):
    # Do not echo report content; operators can locate the fixed matrix row.
    raise ValueError(f"{case}: invalid or missing {field}")


def validate(data, *, placement_scope="all"):
    if placement_scope not in PLACEMENT_SCOPES:
        fail("report", "placement scope")
    selected_placements = set(PLACEMENT_SCOPES[placement_scope])
    if not isinstance(data, dict) or set(data) != {"schema", "scope", "cases"}:
        fail("report", "top-level fields")
    if type(data["schema"]) is not int or data["schema"] != 1 or data["scope"] != "manual-windows-released-client":
        fail("report", "schema/scope")
    if not isinstance(data["cases"], list):
        fail("report", "cases")
    cases = list(expected_cases())
    if len(data["cases"]) != len(cases):
        fail("report", "matrix cardinality")
    counts = Counter()
    incomplete = 0
    # Require the canonical order and exact row metadata. Reject arbitrary
    # additional fields (including endpoint commands, logs and identifiers).
    for expected, row in zip(cases, data["cases"], strict=True):
        case = expected["case"]
        extra = {"status", "reason", "endpoint_evidence", "route", "versions", "observations"}
        if not isinstance(row, dict) or set(row) != set(expected) | extra:
            fail(case, "row fields")
        if any(type(row[k]) is not type(v) or row[k] != v for k, v in expected.items()):
            fail(case, "fixed matrix metadata")
        status = row["status"]
        if not isinstance(status, str) or status not in STATUS:
            fail(case, "status")
        reason = row["reason"]
        if (reason is not None and not isinstance(reason, str)) or reason not in REASONS[status]:
            fail(case, "reason")
        if row["required"] and status == "unsupported":
            fail(case, "required scenario cannot be unsupported")
        evidence = row["endpoint_evidence"]
        if not isinstance(evidence, str) or evidence not in ("none", "both-real", "protocol-fixture", "rustle-only"):
            fail(case, "endpoint evidence")
        route = row["route"]
        if route is not None and (not isinstance(route, str) or route not in ROUTES):
            fail(case, "route")
        versions = row["versions"]
        # Only short, anonymous release/OS/architecture/filesystem labels;
        # no path, hostname, URL, key, license number, or free-form comments.
        if not isinstance(versions, dict) or not set(versions) <= FIELDS:
            fail(case, "version fields")
        for value in versions.values():
            if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9 ._+-]{0,39}", value):
                fail(case, "version label")
        for label in ("rustle_version", "reference_version"):
            if label in versions and not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:[-.][A-Za-z0-9.]+)?", versions[label]):
                fail(case, label)
        for label in ("rustle_arch", "reference_arch"):
            if label in versions and versions[label] not in ("x64", "arm64"):
                fail(case, label)
        observations = row["observations"]
        required = expected["required_observations"]
        if not isinstance(observations, list) or not all(isinstance(x, str) for x in observations):
            fail(case, "observations")
        if len(set(observations)) != len(observations) or not set(observations) <= set(required):
            fail(case, "observation names")
        if status == "passed":
            if evidence != "both-real" or route is None or set(versions) != FIELDS:
                fail(case, "real endpoint/route/version evidence")
            if set(observations) != set(required):
                fail(case, "required observations")
        elif status == "fixture-only" and evidence != "protocol-fixture":
            fail(case, "fixture classification")
        elif status == "rustle-only" and evidence != "rustle-only":
            fail(case, "Rustle-only classification")
        elif status == "not-run" and (evidence != "none" or route is not None
                                      or versions or observations):
            fail(case, "unrun row must contain no observations")
        elif status == "unsupported" and (
                set(versions) != FIELDS or evidence != "both-real"):
            fail(case, "unsupported requires observed version/entitlement")
        if row["placement"] not in selected_placements:
            continue
        counts[status] += 1
        # Feature-specific unsupported cases can be excluded only with named
        # release/entitlement evidence. No failed/blocked/fixture row passes.
        if status not in ("passed", "unsupported"):
            incomplete += 1
    return dict(sorted(counts.items())), incomplete


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--template", action="store_true", help="write all cases as not-run")
    mode.add_argument("--check", type=Path, help="validate declared fields, not actual evidence")
    parser.add_argument("--scope", choices=tuple(PLACEMENT_SCOPES), default="all",
                        help="placement subset to count and check for completion (default: all)")
    parser.add_argument("--require-complete", action="store_true",
                        help="return 1 unless the selected scope is accounted for")
    args = parser.parse_args(argv)
    if args.template:
        if args.require_complete or args.scope != "all":
            parser.error("--scope and --require-complete require --check")
        print(json.dumps(template(), indent=2))
        return 0
    try:
        counts, incomplete = validate(
            json.loads(args.check.read_text(encoding="utf-8")),
            placement_scope=args.scope,
        )
    except (OSError, ValueError) as error:
        # JSON decoding text can include paths/content. Emit fixed error or
        # our validator's fixed matrix message, not an input line.
        if isinstance(error, (OSError, json.JSONDecodeError, UnicodeError)):
            print("Cannot read a UTF-8 JSON acceptance report", file=sys.stderr)
        else:
            print(error, file=sys.stderr)
        return 2
    print(f"Manual declaration only ({args.scope}): {counts}; incomplete={incomplete}")
    return int(args.require_complete and incomplete != 0)


if __name__ == "__main__":
    sys.exit(main())
