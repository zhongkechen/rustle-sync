# SPDX-License-Identifier: MPL-2.0

"""Startup accepts the same JSON types and names in either implementation."""

import json
import os
import subprocess

from client_adapters import LOOPBACK, cli_invocation
from compat import allocate_ports
from fixtures import DaemonTestCase
from profiles import requires_version


class StartupConfigTests(DaemonTestCase):
    @requires_version("v2", feature="management")
    def test_startup_config_reports_invalid_fields_before_opening_storage(self):
        port, = allocate_ports(1)
        cases = [
            ([], "config"),
            ({"device_name": 123}, "config.device_name"),
            ({"device_name": None}, "config.device_name"),
            ({"webui": []}, "config.webui"),
            ({"shared_folders": None}, "config.shared_folders"),
            ({"use_upnp": 0}, "config.use_upnp"),
            ({"listening_port": str(port)}, "config.listening_port"),
            ({"device_nam": "typo"}, "config.device_nam"),
            ({"webui": {"contxt": "typo"}}, "config.webui.contxt"),
            ({"webui": {"api_key": 123}}, "config.webui.api_key"),
            ({"webui": {"context": {}}}, "config.webui.context"),
            ({"webui": {"context": None}}, "config.webui.context"),
            ({"webui": {"context": 123}}, "config.webui.context"),
            ({"webui": {"force_https": "false"}}, "config.webui.force_https"),
            ({"storage_path": None}, "config.storage_path"),
            ({"listening_port": 65536}, "config.listening_port"),
            ({"download_limit": -1}, "config.download_limit"),
            ({"folder_rescan_interval": True}, "config.folder_rescan_interval"),
            ({"folder_defaults": {"use_dht": 0}}, "config.folder_defaults.use_dht"),
            ({"folder_config": {"trackers": [{"addr6": 1}]}}, "config.folder_config.trackers[0].addr6"),
            ({"tunnel_protocols": ["tcp", False]}, "config.tunnel_protocols[1]"),
            ({"dht_bootstrap_nodes": "127.0.0.1:5001"}, "config.dht_bootstrap_nodes"),
            ({"shared_folders": [{}]}, "config.shared_folders[0].dir"),
            ({"shared_folders": [{"dir": str(self.root)}]}, "config.shared_folders[0].secret"),
            ({"shared_folders": [{"dir": str(self.root), "secret": "unused",
                                 "selective_sync": "false"}]}, "config.shared_folders[0].selective_sync"),
            ({"upnp_ssdp_address": ["127.0.0.1", "1900"]}, "config.upnp_ssdp_address[1]"),
            ({"link_url": "https://example.invalid/link", "link_domain": "https://example.invalid/link"},
             "config.link_domain"),
        ]
        defaults = {"listening_address": LOOPBACK, "listening_port": 0, "lan_discovery": False,
                    "enable_utp": False, "enable_dht": False, "webui": {"listen": f"{LOOPBACK}:0"}}
        path = self.root / "config.json"
        for index, (data, field) in enumerate(cases):
            with self.subTest(field=field, value=data):
                storage = self.root / f"invalid-{index}"
                path.write_text(json.dumps({**defaults, **data} if isinstance(data, dict) else data))
                # No --listen override: test the explicit JSON port as received.
                command = cli_invocation(self.command, "serve", "--config", str(path),
                                         "--storage", str(storage))
                try:
                    refused = subprocess.run(command, cwd=self.root, text=True, capture_output=True, timeout=8)
                except subprocess.TimeoutExpired:
                    self.fail(f"Daemon started with invalid field {field}")
                self.assertEqual(refused.returncode, 1, refused.stderr)
                self.assertIn(field, refused.stderr)
                self.assertNotIn("Traceback", refused.stderr)
                self.assertFalse(storage.exists(), "Malformed startup JSON opened storage")
                self.assertNotIn("Management HTTP", refused.stdout)

    @requires_version("v2", feature="management")
    def test_startup_config_valid_types_and_cli_listener_precedence(self):
        # Both backends accept strings for enum-like protocol lists,
        # empty collections and Rustle-specific options, without treating
        # absence as null. CLI listeners continue to override valid JSON values.
        node = self.make_node(
            "valid-startup", device_name="valid",
            listening_port=0, webui={"listen": f"{LOOPBACK}:0"},
            folder_defaults={"use_dht": False, "lan_discovery_mode": 0},
            folder_config={"trackers": [], "relays": [], "dht_nodes": []},
            tunnel_protocols="tcp", tracker_protocols=["tcp"], dht_bootstrap_nodes=[],
            max_parallel_peers=4, posix_fs_acl_mode=0, shared_folders=[],
            use_upnp=False, enable_dht=False, enable_utp=False,
        )
        # Edit the fixture-generated configuration before launching the genuine
        # daemon: BOM, CRLF, Unicode literals and config filename must survive.
        launch = node.launch_command

        def encoded_launch():
            command = launch()
            config = node.root / "config.json"
            value = json.loads(config.read_text(encoding="utf-8"))
            value["device_name"] = "设备 café"
            path = node.root / "启动.jsonc"
            with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "wb") as out:
                out.write(("\ufeff// 注释\r\n" + json.dumps(value, ensure_ascii=False)).encode("utf-8"))
            command[command.index("--config") + 1] = str(path)
            return command

        node.launch_command = encoded_launch
        node.start(10)
        settings = node.http("GET", "client/settings")
        self.assertEqual(settings["devicename"], "设备 café")
        self.assertEqual(node.http("GET", "folders")["folders"], [])
