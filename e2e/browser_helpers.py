# SPDX-License-Identifier: MPL-2.0

"""Browser prerequisites shared by every browser E2E workflow."""

from functools import wraps
import os
import ntpath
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
    if sys.platform == "win32":
        for name in ("chrome.exe", "chromium.exe", "msedge.exe"):
            found = shutil.which(name)
            if found:
                return found
        for base in (os.environ.get("ProgramFiles"), os.environ.get("ProgramFiles(x86)"),
                     os.environ.get("LOCALAPPDATA")):
            if not base or not ntpath.isabs(base):
                continue
            for relative in (r"Google\Chrome\Application\chrome.exe",
                             r"Chromium\Application\chrome.exe",
                             r"Microsoft\Edge\Application\msedge.exe"):
                candidate = ntpath.join(base, relative)
                if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
                    return candidate
        return None
    for name in ("chromium", "google-chrome"):
        found = shutil.which(name)
        if found:
            return os.path.realpath(found) if sys.platform == "darwin" else found
    return None


def requires_browser(case):
    @wraps(case)
    def run(self):
        if not find_browser() or not shutil.which("node"):
            self.skipTest("Chromium or Google Chrome (or Edge on Windows), and Node, are required")
        return case(self)

    return run
