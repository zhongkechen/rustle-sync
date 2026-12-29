# SPDX-License-Identifier: MPL-2.0

"""Strict CLI result checks and bounded readiness polling."""

from sync_scenarios import WaitTimeout, wait_for


SNAPSHOT_CHANGED = "Directory node hashes do not match the advertised snapshot"
# Rust's fallible main prints the exact verified-tree error with "Error: ".
# Keep a closed set, not a substring or generic manifest-error match.
SNAPSHOT_CHANGED_ERRORS = frozenset({
    SNAPSHOT_CHANGED,
    "Error: signed manifests differ from the advertised folder root",
})


class _SnapshotChanged(RuntimeError):
    """An unsuccessful list may be replaced by a fresh, verified list."""


def cli_output(result, *, protected_keys=(), polling=False, expected_error=None):
    """Return checked stdout; polling is reserved for read-only list readiness."""
    for secret in protected_keys:
        if secret and (secret in result.stdout or secret in result.stderr):
            raise AssertionError("CLI exposed share credentials")
    # The known keys have been checked above; keep unexpected diagnostics
    # bounded. Do not expose command argv or any stdout on failure.
    stderr = result.stderr.strip()
    diagnostic = stderr[:1024] or "(no stderr)"
    if expected_error is not None:
        if result.returncode != 1 or expected_error not in stderr.lower():
            raise AssertionError(
                f"CLI did not refuse the mutation as expected (exit {result.returncode}): {diagnostic}"
            )
    elif result.returncode != 0:
        # Only these exact, fail-closed snapshot errors are retryable,
        # and only inside a list readiness predicate. Never use partial stdout.
        if polling and result.returncode == 1 and not result.stdout and stderr in SNAPSHOT_CHANGED_ERRORS:
            raise _SnapshotChanged(stderr)
        raise AssertionError(f"CLI operation failed (exit {result.returncode}): {diagnostic}")
    return result.stdout


def wait_for_cli_list(description, timeout, predicate):
    """Keep the original wait deadline; retry only a rejected list snapshot."""
    last = None

    def check():
        nonlocal last
        try:
            return predicate()
        except _SnapshotChanged as error:
            last = str(error)
            return False

    try:
        wait_for(description, timeout, check)
    except WaitTimeout as error:
        if last is not None:
            raise WaitTimeout(f"{error}; last rejected CLI list: {last}") from None
        raise
