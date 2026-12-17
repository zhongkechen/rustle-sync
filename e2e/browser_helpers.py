# SPDX-License-Identifier: MPL-2.0

"""Browser prerequisites shared by every browser E2E workflow."""

from functools import wraps
import os
import shutil
import sys


def find_browser():
    if sys.platform == "darwin":
        for candidate in (
            "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
            "/Applications/Chromium.app/Contents/MacOS/Chromium",
        ):
            if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
                return os.path.realpath(candidate)
    for name in ("chromium", "google-chrome"):
        found = shutil.which(name)
        if found:
            return os.path.realpath(found) if sys.platform == "darwin" else found
    return None


def requires_browser(case):
    @wraps(case)
    def run(self):
        if not find_browser() or not shutil.which("node"):
            self.skipTest("Chromium or Google Chrome, and Node, are required")
        return case(self)

    return run
