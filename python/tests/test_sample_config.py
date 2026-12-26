# SPDX-License-Identifier: MPL-2.0

import json
import subprocess
import sys
import unittest

from rustle_sync.daemon import CONFIG_COMMENT
from rustle_sync.startup_config import SAMPLE_CONFIG, validate_startup_config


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
