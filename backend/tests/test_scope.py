import unittest

from sfcore.scope import ScopeError, classify_ip, parse_ip_literal, validate_redirect, validate_target


def fake(mapping):
    def resolver(host):
        if host not in mapping:
            raise OSError("NXDOMAIN")
        return mapping[host]
    return resolver


PUBLIC = fake({"example.com": ["93.184.216.34"], "mixed.test": ["93.184.216.34", "10.0.0.5"],
               "evil.test": ["169.254.169.254"], "lab.test": ["10.1.2.3"], "localhost": ["127.0.0.1", "::1"]})


class ScopeTests(unittest.TestCase):
    def test_public_target_allowed(self):
        t = validate_target("https://example.com/app", resolver=PUBLIC)
        self.assertEqual((t.host, t.port, t.lab), ("example.com", 443, False))

    def test_loopback_and_private_blocked_by_default(self):
        for url in ("http://127.0.0.1/", "http://localhost:5000", "http://10.0.0.1/", "http://192.168.1.1/",
                    "http://[::1]/", "http://172.16.0.9/", "http://0.0.0.0/"):
            with self.assertRaises(ScopeError, msg=url):
                validate_target(url, resolver=PUBLIC)

    def test_metadata_blocked_even_in_lab_mode(self):
        for url in ("http://169.254.169.254/latest/meta-data/", "http://evil.test/", "http://[fd00:ec2::254]/"):
            with self.assertRaises(ScopeError, msg=url):
                validate_target(url, resolver=PUBLIC, lab_allowlist=["169.254.169.254", "evil.test", "169.254.0.0/16"])

    def test_legacy_ip_forms_blocked(self):
        for url in ("http://2130706433/", "http://0x7f000001/", "http://127.1/", "http://0177.0.0.1/",
                    "http://[::ffff:127.0.0.1]/", "http://[::ffff:10.0.0.1]/"):
            with self.assertRaises(ScopeError, msg=url):
                validate_target(url, resolver=PUBLIC)

    def test_mixed_dns_answers_blocked(self):
        with self.assertRaises(ScopeError):
            validate_target("http://mixed.test/", resolver=PUBLIC)

    def test_lab_allowlist_by_hostname_and_cidr(self):
        t = validate_target("http://localhost:5000/", resolver=PUBLIC, lab_allowlist=["localhost"])
        self.assertTrue(t.lab)
        self.assertEqual(t.port, 5000)
        t = validate_target("http://lab.test/", resolver=PUBLIC, lab_allowlist=["10.1.0.0/16"])
        self.assertTrue(t.lab)
        with self.assertRaises(ScopeError):
            validate_target("http://lab.test/", resolver=PUBLIC, lab_allowlist=["10.2.0.0/16"])

    def test_bad_inputs(self):
        for url in ("", "   ", "ftp://example.com/", "file:///etc/passwd", "http://user:pw@example.com/",
                    "http:///nohost", "http://example.com:99999/", "gopher://example.com", "javascript:alert(1)",
                    "http://nonexistent.invalid/"):
            with self.assertRaises(ScopeError, msg=url):
                validate_target(url, resolver=PUBLIC)

    def test_redirect_revalidated(self):
        with self.assertRaises(ScopeError):
            validate_redirect("https://example.com/", "http://169.254.169.254/", resolver=PUBLIC)
        with self.assertRaises(ScopeError):
            validate_redirect("https://example.com/", "//localhost/admin", resolver=PUBLIC)
        t = validate_redirect("https://example.com/a", "/b", resolver=PUBLIC)
        self.assertEqual(t.url, "https://example.com/b")

    def test_classify(self):
        import ipaddress
        self.assertEqual(classify_ip(ipaddress.ip_address("100.64.0.1")), "reserved")
        self.assertEqual(classify_ip(ipaddress.ip_address("8.8.8.8")), "public")
        self.assertIsNone(parse_ip_literal("example.com"))
        self.assertIsNone(parse_ip_literal("abc.def"))


if __name__ == "__main__":
    unittest.main()
