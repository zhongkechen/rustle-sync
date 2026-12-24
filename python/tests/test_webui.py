# SPDX-License-Identifier: MPL-2.0

"""Check the Web UI source assets before they are served."""

import re
import shutil
import subprocess
from tempfile import NamedTemporaryFile
import unittest

from rustle_sync.webui import APP_CSS, APP_JS, INDEX_HTML


class WebUIAssetIntegrityTests(unittest.TestCase):
    def test_dom_ids_csp_offline_and_js_syntax(self):
        html = INDEX_HTML.decode("utf-8")
        css = APP_CSS.decode("utf-8")
        js = APP_JS.decode("utf-8")

        # All DOM IDs referenced in JS exist in HTML
        html_ids = set(re.findall(r'id="([^"]+)"', html))
        js_ids = set(re.findall(r'\$\("([^"]+)"\)', js))
        self.assertEqual(js_ids - html_ids, set())

        key_modes = html.split('<select id="add-key-mode"', 1)[1].split("</select>", 1)[0]
        self.assertEqual(re.findall(r'<option value="(\w+)"', key_modes), ["D", "G", "A"])
        self.assertEqual(re.findall(r'<option value="(\w+)" selected>', key_modes), ["D"])
        self.assertNotIn('value="M"', key_modes)
        self.assertIn('if (mode === "G") payload.version = 4;', js)
        self.assertIn('if (mode === "A") payload.version = 2;', js)
        self.assertIn('if (mode === "D") payload.encrypted = true;', js)
        self.assertNotIn("payload.master", js)

        # No unsafe innerHTML or inline event handlers or external CDN URLs
        self.assertNotIn("innerHTML", js)
        self.assertNotIn("onclick=", html)
        self.assertNotIn("http://", html + css + js)
        self.assertNotIn("https://", html + css + js)

        if shutil.which("node"):
            with NamedTemporaryFile(suffix=".js", mode="wb") as handle:
                handle.write(APP_JS)
                handle.flush()
                subprocess.run(["node", "--check", handle.name], check=True)


if __name__ == "__main__":
    unittest.main()
