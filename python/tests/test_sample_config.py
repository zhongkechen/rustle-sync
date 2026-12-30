# SPDX-License-Identifier: MPL-2.0

import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from rustle_sync.startup_config import CONFIG_COMMENT, SAMPLE_CONFIG, validate_startup_config


class SampleConfigTests(unittest.TestCase):
    def test_sample_config_parses_and_validates(self):
        stripped = CONFIG_COMMENT.sub(lambda match: match[1] or " ", SAMPLE_CONFIG)
        parsed = json.loads(stripped)
        self.assertEqual(parsed, {})
        validate_startup_config(parsed)

    def test_cli_dump_sample_config_matches_constant(self):
        result = subprocess.run(
            [sys.executable, "-m", "rustle_sync", "serve", "--dump-sample-config"],
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertEqual(result.stdout, SAMPLE_CONFIG)

    def test_cli_print_config_strips_comments_and_validates(self):
        commented = """// top comment
{
  /* block comment */
  "listening_port": 40001,
  "sync_conf_url": "https://config.example.com/sync.conf",
  "webui": {
    "listen": "127.0.0.1:9123", // trailing comment
    "force_https": true
  }
}
"""
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "config.json"
            path.write_text(commented)
            result = subprocess.run(
                [sys.executable, "-m", "rustle_sync", "serve", "--config", str(path), "--print-config"],
                capture_output=True,
                text=True,
                check=True,
            )
            parsed = json.loads(result.stdout)
            self.assertEqual(parsed["listening_port"], 40001)
            self.assertEqual(parsed["sync_conf_url"], "https://config.example.com/sync.conf")
            self.assertEqual(parsed["webui"]["listen"], "127.0.0.1:9123")
            self.assertTrue(parsed["webui"]["force_https"])

    def test_text_inputs_ignore_locale_not_invalid_bytes(self):
        from rustle_sync.startup_config import read_config, read_key_file

        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "配置.jsonc"
            payload = '// 注释\r\n{"device_name":"设备"}'.encode("utf-8")
            for data in (payload, b"\xef\xbb\xbf" + payload):
                path.write_bytes(data)
                self.assertEqual(read_config(path), {"device_name": "设备"})
            for data in (b"// \xff\n{}", b"\xff", b"\xff\xfe{}",
                         b'{"device_name":"\\ud800"}'):
                path.write_bytes(data)
                with self.assertRaisesRegex(ValueError, "configuration"):
                    read_config(path)
            for data in (b"ExampleToken\r\n", b"\xef\xbb\xbfExampleToken\r\n"):
                path.write_bytes(data)
                self.assertEqual(read_key_file(path), b"ExampleToken")
            for data in (b"\xffExampleToken", "设备".encode("utf-8")):
                path.write_bytes(data)
                with self.assertRaisesRegex(ValueError, "key file"):
                    read_key_file(path)
