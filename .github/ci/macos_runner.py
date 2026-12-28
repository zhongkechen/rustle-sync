"""Choose a native macOS runner without weakening the required CI checks."""

import json
import os
from urllib.error import URLError
from urllib.parse import quote
from urllib.request import Request, urlopen

HOSTED = "macos-15"
SELF_HOSTED = ["self-hosted", "macOS", "ARM64"]


def idle_runner(runners, labels):
    required = {label.casefold() for label in labels}
    for runner in runners:
        if not isinstance(runner, dict):
            continue
        if (runner.get("os", "").lower() != "macos"
                or runner.get("status") != "online" or runner.get("busy") is not False):
            continue
        available = {label["name"].casefold() for label in runner.get("labels", [])
                     if isinstance(label, dict) and isinstance(label.get("name"), str)}
        if required <= available:
            return True
    return False


def list_runners(repository, token):
    # This repository uses github.com. Keep the credential out of URLs and logs.
    url = "https://api.github.com/repos/" + quote(repository, safe="/") + "/actions/runners"
    for page in range(1, 11):
        request = Request(f"{url}?per_page=100&page={page}", headers={
            "Authorization": "Bearer " + token,
            "Accept": "application/vnd.github+json",
            "User-Agent": "rustle-sync-ci-runner-selection",
        })
        with urlopen(request, timeout=8) as response:
            payload = json.load(response)
        runners = payload["runners"]
        if not isinstance(runners, list):
            raise ValueError("Invalid runner response")
        yield from runners
        if len(runners) < 100:
            return


def choose_runner(mode, repository, token, custom_label="", fetch=list_runners):
    # Unset/unknown modes and API errors fail back to the hosted machine,
    # never to a skipped or artificially successful test.
    labels = SELF_HOSTED + ([custom_label] if custom_label else [])
    if mode == "self-hosted":
        return labels, "explicit self-hosted selection"
    if mode != "auto" or not token:
        return HOSTED, "hosted mode or no inventory credential"
    try:
        if idle_runner(fetch(repository, token), labels):
            return labels, "a matching self-hosted runner is online and idle"
    except (OSError, URLError, ValueError, KeyError, AttributeError, TypeError):
        return HOSTED, "runner inventory unavailable"
    return HOSTED, "no matching idle self-hosted runner"


def main():
    labels, reason = choose_runner(
        os.environ.get("MACOS_RUNNER_MODE", "auto"),
        os.environ["GITHUB_REPOSITORY"],
        os.environ.get("MACOS_RUNNER_READ_TOKEN", ""),
        os.environ.get("MACOS_RUNNER_LABEL", "").strip(),
    )
    print(f"macOS runner routing: {reason}")
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
        print("labels=" + json.dumps(labels), file=output)


if __name__ == "__main__":
    main()
