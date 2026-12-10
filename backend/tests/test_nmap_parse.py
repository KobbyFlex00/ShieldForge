import unittest

from sfcore.fingerprint import fingerprint
from sfcore.nmap_parse import NmapParseError, Service, finding_for, parse

XML = """<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<?xml-stylesheet href="file:///usr/share/nmap/nmap.xsl" type="text/xsl"?>
<nmaprun scanner="nmap" args="nmap -sT -Pn -n -sV 172.18.0.5">
<host><status state="up"/><address addr="172.18.0.5" addrtype="ipv4"/>
<ports>
<extraports state="closed" count="97"/>
<port protocol="tcp" portid="5000"><state state="open" reason="syn-ack"/>
  <service name="http" product="Werkzeug httpd" version="3.1.3" extrainfo="Python 3.12.13"/></port>
<port protocol="tcp" portid="3306"><state state="open" reason="syn-ack"/><service name="mysql"/></port>
<port protocol="tcp" portid="22"><state state="filtered" reason="no-response"/><service name="ssh"/></port>
</ports></host></nmaprun>"""


class NmapParseTests(unittest.TestCase):
    def test_open_ports_only(self):
        svcs = parse(XML, "demo-target")
        self.assertEqual([(s.host, s.port, s.service_name) for s in svcs], [("demo-target", 5000, "http"), ("demo-target", 3306, "mysql")])
        self.assertEqual(svcs[0].service_version, "Werkzeug httpd 3.1.3 Python 3.12.13")

    def test_findings(self):
        web, db = parse(XML, "demo-target")
        f = finding_for(db, expected_port=5000)
        self.assertEqual((f["severity"], f["cwe_id"], f["title"]), ("MEDIUM", "CWE-284", "Exposed MySQL port 3306/tcp"))
        self.assertEqual((f["endpoint_url"], f["parameter"]), ("tcp://demo-target:3306", "3306/tcp"))
        w = finding_for(web, expected_port=5000)
        self.assertEqual((w["severity"], w["cwe_id"]), ("INFO", ""))
        # the target's own port is never "unexpected", even if it is on the risky list
        self.assertEqual(finding_for(Service("h", 5432, "tcp", "open", "postgresql", ""), expected_port=5432)["severity"], "INFO")

    def test_each_port_is_a_distinct_finding(self):
        a, b = parse(XML, "demo-target")
        fa, fb = finding_for(a), finding_for(b)
        self.assertNotEqual(fingerprint(fa["cwe_id"], fa["endpoint_url"], fa["parameter"], ""),
                            fingerprint(fb["cwe_id"], fb["endpoint_url"], fb["parameter"], ""))

    def test_hostile_or_broken_output(self):
        with self.assertRaises(NmapParseError):
            parse('<!DOCTYPE x [<!ENTITY a "aaaa">]><nmaprun>&a;</nmaprun>', "h")
        with self.assertRaises(NmapParseError):
            parse("<nmaprun><host>", "h")
        with self.assertRaises(NmapParseError):
            parse("<a>" + "x" * (3 * 1024 * 1024) + "</a>", "h")
        self.assertEqual(parse('<nmaprun><port portid="99999" protocol="tcp"><state state="open"/></port></nmaprun>', "h"), [])


if __name__ == "__main__":
    unittest.main()
