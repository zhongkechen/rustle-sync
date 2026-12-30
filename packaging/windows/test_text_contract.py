# SPDX-License-Identifier: MPL-2.0
"""Test real CLI text bytes over pipes and shell redirection (not sync runtime)."""

import base64
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory


def check(executable):
    with TemporaryDirectory(prefix="rustle-encoding-") as work:
        root = Path(work) / "配置 café"
        root.mkdir()
        config = root / "启动.jsonc"
        stdout = root / "stdout.bin"
        stderr = root / "stderr.bin"
        expected = {"device_name": "设备 café 🐉", "storage_path": str(root / "数据")}
        content = ("// 注释\r\n" + json.dumps(expected, ensure_ascii=False)).encode("utf-8")
        env = dict(os.environ, PYTHONUTF8="0", PYTHONIOENCODING="cp437",
                   RUSTLE_TEST_EXE=str(executable), RUSTLE_TEST_CONFIG=str(config),
                   RUSTLE_TEST_STDOUT=str(stdout), RUSTLE_TEST_STDERR=str(stderr))

        def invoke(mode):
            if mode == "pipe":
                result = subprocess.run([executable, "serve", "--config", config, "--print-config"],
                                        capture_output=True, env=env, check=False)
                return result.returncode, result.stdout, result.stderr
            stdout.unlink(missing_ok=True)
            stderr.unlink(missing_ok=True)
            shell, page = mode.split("-")
            # Hosted runners may not have an attached console; chcp and
            # Console.OutputEncoding need one. Use a disposable hidden console.
            startup = subprocess.STARTUPINFO()
            startup.dwFlags |= subprocess.STARTF_USESHOWWINDOW
            startup.wShowWindow = subprocess.SW_HIDE
            options = {"cwd": root, "creationflags": subprocess.CREATE_NEW_CONSOLE,
                       "startupinfo": startup}
            if shell == "cmd":
                # Environment expansion keeps the command itself ASCII and
                # passes NT Unicode paths independently of the active page.
                command = (f'chcp {page} >nul && "%RUSTLE_TEST_EXE%" serve --config '
                           '"%RUSTLE_TEST_CONFIG%" --print-config > stdout.bin 2> stderr.bin')
                # cmd /s /c strips the outer quotes. Pass one exact command
                # line: list2cmdline's CRT backslash-escaping is not cmd syntax.
                args = f'cmd.exe /d /s /c "{command}"'
            else:
                # Native redirection in PowerShell >=7.4 preserves stdout bytes.
                command = (f'[Console]::OutputEncoding = [Text.Encoding]::GetEncoding({page}); '
                           '$ErrorActionPreference = "Stop"; $PSNativeCommandUseErrorActionPreference = $false; '
                           '& $env:RUSTLE_TEST_EXE serve --config $env:RUSTLE_TEST_CONFIG --print-config '
                           '> stdout.bin 2> stderr.bin; exit $LASTEXITCODE')
                encoded = base64.b64encode(command.encode("utf-16-le")).decode("ascii")
                args = ["pwsh", "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded]
            result = subprocess.run(args, env=env, capture_output=True, check=False, **options)
            if not stdout.exists() or not stderr.exists():
                raise AssertionError(f"{mode} shell redirection failed ({result.returncode}): "
                                     f"{(result.stdout + result.stderr).decode('ascii', 'backslashreplace')}")
            return result.returncode, stdout.read_bytes(), stderr.read_bytes()

        modes = ["pipe"]
        if sys.platform == "win32":
            modes += ["cmd-437", "cmd-65001", "pwsh-437", "pwsh-65001"]
        for mode in modes:
            for payload in (content, b"\xef\xbb\xbf" + content):
                config.write_bytes(payload)
                status, out, err = invoke(mode)
                assert (status, err) == (0, b""), (mode, status)
                assert not out.startswith(b"\xef\xbb\xbf") and b"\r\n" not in out, mode
                assert json.loads(out.decode("utf-8")) == expected, mode
                assert expected["device_name"].encode("utf-8") in out, mode
            # Invalid bytes in discarded comments must be rejected too. Both
            # diagnostics must avoid including any input bytes or secret values.
            sensitive = b"DO-NOT-PRINT-TEST-MARKER"
            for payload in (b"// " + sensitive + b"\xff\n{}", b'{"device_name":"\xff"}',
                            content.decode("utf-8").encode("utf-16"), b"\xef\xbb\xbf\xef\xbb\xbf{}"):
                config.write_bytes(payload)
                status, out, err = invoke(mode)
                assert status != 0 and not out and err, (mode, status)
                assert sensitive not in err
                assert b"configuration" in err.lower(), mode

        sample = subprocess.run([executable, "serve", "--dump-sample-config"],
                                capture_output=True, env=env, check=True)
        assert not sample.stderr and b"\r\n" not in sample.stdout
        config.write_bytes(sample.stdout)
        status, out, err = invoke("pipe")
        assert status == 0 and not err and json.loads(out.decode("utf-8")) == {}


if __name__ == "__main__":
    check(Path(sys.argv[1]).resolve(strict=True))
