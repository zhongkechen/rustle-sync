# SPDX-License-Identifier: MPL-2.0

"""Tests for self-contained share links and the hub's HTTP landing service."""
import unittest
from urllib.parse import parse_qs, urlsplit
from urllib.request import ProxyHandler, Request, build_opener

from rustle_sync.jobs import encode_job_link, parse_job_link
from rustle_sync.protocol import StandardKey
from rustle_sync.share_links import encode_folder_link, normalize_link_domain, normalize_link_url, parse_folder_link


HTTP = build_opener(ProxyHandler({}))


class ShareLinkTests(unittest.TestCase):
    def test_domain_is_a_canonical_origin(self):
        self.assertIsNone(normalize_link_domain(None))
        self.assertEqual(normalize_link_domain("Links.Example.COM"), "https://links.example.com")
        self.assertEqual(normalize_link_domain("http://[::1]:8080/"), "http://[::1]:8080")
        for value in ("file:///tmp/link", "https://user@example.com", "https://example.com/a",
                      "https://example.com?", "https://example.com/#", "https://example.com:0",
                      "https://example.com:65536", "http://example.com\\@other.example", "a..b",
                      "http://[fe80::1%25eth0]/", "http://example.com:", "http://[::1]extra"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                normalize_link_domain(value)

    def test_complete_url_and_legacy_default(self):
        self.assertEqual(normalize_link_url("links.example.com"), "https://links.example.com/link")
        self.assertEqual(normalize_link_url("https://links.example.com/"), "https://links.example.com/")
        self.assertEqual(normalize_link_url("http://[::1]:8080/sync/open/"),
                         "http://[::1]:8080/sync/open/")
        self.assertEqual(normalize_link_url("https://links.example.com/资料/"),
                         "https://links.example.com/%E8%B5%84%E6%96%99/")
        for tail in ("//host", "/../link", "/%2e%2e/link", "/x%2fy", "/x%5Cy", "/x%0ay", "/x%25", "/x?y", "/x#y"):
            with self.subTest(tail=tail), self.assertRaises(ValueError):
                normalize_link_url("https://links.example.com" + tail)
        key = StandardKey.generate(version=4).read_key
        exact = encode_folder_link("https://links.example.com/other/path/", "name", key)
        self.assertTrue(exact.startswith("https://links.example.com/other/path/#"))
        self.assertTrue(encode_job_link(name="send", secret=key, job_id="42",
                                        link_domain="https://links.example.com/").startswith(
                                            "https://links.example.com/#"))

    def test_folder_fragments_are_not_queries_or_jobs(self):
        key = StandardKey.generate(version=4)
        link = encode_folder_link("links.example.com", "Δ & 零", key.read_key,
                                  hosts=("127.0.0.1:12345", "[::1]:12345"))
        url = urlsplit(link)
        self.assertEqual(url.query, "")
        self.assertEqual(url.path, "/link")
        self.assertEqual(parse_qs(url.fragment)["s"], [key.read_key])
        value, name, hosts = parse_folder_link(link)
        self.assertEqual(value.key.decode(), key.read_key)
        self.assertEqual(name, "Δ & 零")
        self.assertEqual(hosts, ("127.0.0.1:12345", "[::1]:12345"))
        with self.assertRaises(ValueError):
            parse_folder_link(link + "&s=" + key.key.decode())
        with self.assertRaises(ValueError):
            parse_folder_link(link.replace("#", "?", 1))
        with self.assertRaisesRegex(ValueError, "file transfer"):
            parse_job_link(link)

    def test_hosted_and_legacy_job_links(self):
        key = StandardKey.generate(version=4).read_key
        kwargs = dict(name="Report & notes", secret=key, job_id="12", expiration=1000, size=42)
        direct = encode_job_link(**kwargs)
        hosted = encode_job_link(**kwargs, link_domain="links.example.com")
        self.assertTrue(direct.startswith("rslsync://"))
        self.assertTrue(hosted.startswith("https://links.example.com/link#"))
        self.assertEqual(parse_job_link(hosted, now=5), parse_job_link(direct, now=5))
        self.assertTrue(parse_job_link(hosted, now=1001)["expired"])
        with self.assertRaises(ValueError):
            parse_folder_link(hosted)
