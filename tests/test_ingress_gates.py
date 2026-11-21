"""Ingress gate scripts: DNS preflight, UFW gate and effective nginx vhost gate (offline).

No DNS query, firewall or nginx is touched: every input is synthetic text or a
synthetic DNS packet. Addresses are documentation ranges (RFC 5737, RFC 3849).
"""
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
FILES = ROOT / "roles/ingress_nginx/files"
CANARY = "echo-edge.example.com"
PRODUCTION = "echo.example.com"
EDGE = "198.51.100.30"
SERVER = "203.0.113.10"
SERVER_V6 = "2001:db8:10::10"


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, FILES / filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def run_script(filename, *arguments, text):
    with tempfile.NamedTemporaryFile("w", encoding="utf-8", suffix=".txt") as handle:
        handle.write(text)
        handle.flush()
        flag = "--answers-file" if filename == "dns-preflight.py" else "--status-file"
        result = subprocess.run([sys.executable, "-I", str(FILES / filename), *arguments, flag, handle.name],
                                text=True, capture_output=True, check=False)
    return result.returncode, json.loads(result.stdout)


class DnsPreflight(unittest.TestCase):
    def setUp(self):
        self.dns = load("ingress_dns_preflight", "dns-preflight.py")

    def test_answer_classification(self):
        cases = [
            ("edge-ok", f"{EDGE} STREAM\n", EDGE, "none", "false", 0),
            ("edge-unexpected-aaaa", f"{EDGE} STREAM\n{SERVER_V6} STREAM\n", EDGE, "none", "false", 1),
            ("edge-wrong-a", f"{SERVER} STREAM\n", EDGE, "none", "false", 1),
            ("edge-extra-a", f"{EDGE} STREAM\n203.0.113.9 STREAM\n", EDGE, "none", "false", 1),
            ("server-ok", f"{SERVER} STREAM\n2001:0db8:0010:0000:0000:0000:0000:0010 STREAM\n",
             SERVER, SERVER_V6, "true", 0),
            ("server-missing-aaaa", f"{SERVER} STREAM\n", SERVER, SERVER_V6, "true", 1),
        ]
        for name, text, ipv4, ipv6, allow, expect in cases:
            with self.subTest(name):
                code, payload = run_script("dns-preflight.py", "--expected-ipv4", ipv4, "--expected-ipv6", ipv6,
                                           "--allow-aaaa", allow, text=text)
                self.assertEqual(code, expect, payload)
                self.assertEqual(payload["ok"], expect == 0)
                if name == "server-ok":
                    self.assertEqual(payload["v6"], [SERVER_V6], "IPv6 must be normalized")

    def test_packets_keep_every_address_and_reject_truncation(self):
        dns = self.dns
        both = dns.parse_response(dns.build_response(CANARY, [EDGE], [SERVER_V6]))
        self.assertEqual((both["v4"], both["v6"]), ([EDGE], [SERVER_V6]))
        with self.assertRaises(dns.DnsError):
            dns.parse_response(dns.build_response(CANARY, [EDGE], [], truncated=True))

    def test_mismatched_responses_are_rejected(self):
        dns = self.dns
        valid_a = dns.build_response(CANARY, [EDGE], [], qtype=1)
        self.assertEqual(dns.parse_response(valid_a, CANARY, 1, 0x214E)["v4"], [EDGE])
        nodata = dns.build_response(CANARY, [], [], qtype=28)
        self.assertEqual(dns.parse_response(nodata, CANARY, 28, 0x214E)["rcode"], 0)
        for label, packet, qtype in (
            ("wrong-id", dns.build_response(CANARY, [EDGE], [], qid=17), 1),
            ("wrong-question", dns.build_response(PRODUCTION, [EDGE], []), 1),
            ("wrong-question-type", valid_a, 28),
            ("wrong-owner", dns.build_response(CANARY, [EDGE], [], owner=PRODUCTION), 1),
            ("wrong-class", dns.build_response(CANARY, [EDGE], [], answer_class=3), 1),
        ):
            with self.subTest(label), self.assertRaises(dns.DnsError):
                dns.parse_response(packet, CANARY, qtype, 0x214E)

    def test_spoofed_response_source_is_rejected(self):
        dns = self.dns
        valid_a = dns.build_response(CANARY, [EDGE], [], qtype=1)

        class SpoofSocket:
            def __init__(self, *_args):
                pass

            def settimeout(self, _timeout):
                pass

            def sendto(self, _query, _target):
                pass

            def recvfrom(self, _size):
                return valid_a, ("192.0.2.99", 53)

            def close(self):
                pass

        original = dns.socket.socket
        dns.socket.socket = SpoofSocket
        try:
            with self.assertRaises(dns.DnsError):
                dns.query_type(CANARY, 1, "192.0.2.53")
        finally:
            dns.socket.socket = original

    def test_query_id_is_randomized(self):
        dns = self.dns
        original = dns.secrets.randbits
        generated = iter((0x1234, 0x5678))
        dns.secrets.randbits = lambda bits: next(generated)
        try:
            self.assertNotEqual(dns.build_query(CANARY, 1)[:2], dns.build_query(CANARY, 1)[:2])
        finally:
            dns.secrets.randbits = original

    def test_explicit_aaaa_query_sees_what_getent_can_omit(self):
        dns = self.dns

        def fake_query(_name, qtype, _server):
            if qtype == 1:
                return {"rcode": 0, "v4": [EDGE], "v6": []}
            return {"rcode": 0, "v4": [], "v6": [SERVER_V6]}

        seen = dns.classify(dns.explicit_answers(CANARY, "nameserver 127.0.0.53\n", query=fake_query),
                            EDGE, "none", False)
        self.assertFalse(seen["ok"])
        self.assertEqual(seen["v6"], [SERVER_V6])
        self.assertTrue(dns.classify(f"{EDGE} STREAM\n", EDGE, "none", False)["ok"])

    def test_one_failing_resolver_fails_closed(self):
        dns = self.dns
        resolvers = "nameserver 192.0.2.53\nnameserver 192.0.2.54\n"
        for failing_type, label in ((28, "timeout"), (1, "truncated")):
            def query(_name, qtype, server, failing_type=failing_type, label=label):
                if server == "192.0.2.53" and qtype == failing_type:
                    raise dns.DnsError(label)
                return {"rcode": 0, "v4": [EDGE], "v6": []}

            with self.subTest(label), self.assertRaises(dns.DnsError):
                dns.explicit_answers(CANARY, resolvers, query=query)


def ufw(rows="", default="deny", ssh_port=22):
    return f"""Status: active
Default: {default} (incoming), allow (outgoing), disabled (routed)

To                         Action      From
--                         ------      ----
{ssh_port}/tcp                     ALLOW IN    Anywhere                   # ssh
41641/udp                  ALLOW IN    Anywhere                   # tailscale
{rows}"""


class UfwGate(unittest.TestCase):
    NAMED = ("--http-comment", "echo-canary-http", "--https-comment", "echo-canary-https")

    def check(self, text, expect, wanted, *arguments):
        code, payload = run_script("ufw-http-gate.py", *(arguments or self.NAMED), text=text)
        self.assertEqual(code, expect, payload)
        for key, value in wanted.items():
            self.assertIs(payload[key], value, key)

    def test_initial_and_rerun_states(self):
        named = ("80/tcp ALLOW IN 0.0.0.0/0 # echo-canary-http\n"
                 "443/tcp ALLOW IN 0.0.0.0/0 # echo-canary-https\n")
        self.check(ufw(), 0, {"http_denied": True, "ok_to_install_nginx": True})
        self.check(ufw(named), 0, {"http_both_allowed": True, "ok_to_install_nginx": True})
        self.check(ufw(named.replace("0.0.0.0/0", "Anywhere")), 0, {"http_both_allowed": True})

    def test_ports_and_comments_come_from_arguments(self):
        self.check(ufw(ssh_port=2222), 0, {"ssh_allowed": True},
                   "--ssh-port", "2222", *self.NAMED)
        self.check(ufw(ssh_port=2222), 1, {"ssh_allowed": False, "forbidden_rule": True})
        self.check(ufw("80/tcp ALLOW IN Anywhere # ingress-http\n443/tcp ALLOW IN Anywhere # ingress-https\n"),
                   0, {"http_both_allowed": True}, "--ssh-port", "22")

    def test_unsafe_states_fail_closed(self):
        cases = {
            "inactive": ("Status: inactive\nDefault: deny (incoming), allow (outgoing), disabled (routed)\n"
                         "22/tcp ALLOW IN Anywhere # ssh\n", {"active": False}),
            "no-ssh": ("Status: active\nDefault: deny (incoming), allow (outgoing), disabled (routed)\n"
                       "41641/udp ALLOW IN Anywhere # tailscale\n", {"ssh_allowed": False}),
            "partial": (ufw("80/tcp ALLOW IN 0.0.0.0/0 # echo-canary-http\n"), {"partial": True}),
            "nomad": (ufw("4646/tcp ALLOW IN Anywhere # nomad\n"), {"nomad_allowed": True}),
            "default-allow": (ufw(default="allow"), {"default_deny": False}),
            "untagged-http": (ufw("80/tcp ALLOW IN Anywhere\n443/tcp ALLOW IN Anywhere\n"), {"forbidden_rule": True}),
            "untagged-dual-stack": (ufw("80/tcp ALLOW IN Anywhere\n80/tcp (v6) ALLOW IN Anywhere (v6)\n"
                                        "443/tcp ALLOW IN Anywhere\n443/tcp (v6) ALLOW IN Anywhere (v6)\n"),
                                    {"forbidden_rule": True}),
            "app-profile": (ufw("Nginx Full ALLOW IN Anywhere\n"), {"parse_error": True}),
            "range": (ufw("80:443/tcp ALLOW IN Anywhere\n"), {"forbidden_rule": True}),
            "limit": (ufw("80/tcp LIMIT IN Anywhere\n"), {"forbidden_rule": True}),
            "named-ipv6": (ufw("80/tcp (v6) ALLOW IN 0.0.0.0/0 # echo-canary-http\n"
                               "443/tcp (v6) ALLOW IN 0.0.0.0/0 # echo-canary-https\n"), {"forbidden_rule": True}),
            "renamed-ssh": (ufw().replace("# ssh", "# other"), {"ssh_allowed": False}),
            "deny": (ufw("80/tcp DENY IN Anywhere # block-http\n"), {"forbidden_rule": True}),
            "reject-shadow": (ufw("80/tcp REJECT IN Anywhere # shadow-http\n"
                                  "80/tcp ALLOW IN 0.0.0.0/0 # echo-canary-http\n"
                                  "443/tcp ALLOW IN 0.0.0.0/0 # echo-canary-https\n"), {"forbidden_rule": True}),
        }
        for name, (text, wanted) in cases.items():
            with self.subTest(name):
                self.check(text, 1, {**wanted, "ok_to_install_nginx": False})


class NginxVhostGate(unittest.TestCase):
    def setUp(self):
        self.gate = load("ingress_nginx_vhost_gate", "nginx-vhost-gate.py")
        directory = tempfile.TemporaryDirectory(prefix="nginx-vhost-gate-")
        self.addCleanup(directory.cleanup)
        nginx = Path(directory.name) / "etc/nginx"
        available = nginx / "sites-available"
        self.sites, self.backends, self.conf_d = nginx / "sites-enabled", nginx / "backends.d", nginx / "conf.d"
        for path in (available, self.sites, self.backends, self.conf_d):
            path.mkdir(parents=True)
        self.default_file = available / "default-deny"
        self.default_file.write_text("")
        (self.sites / "default-deny").symlink_to(self.default_file)
        (self.backends / "keep.conf").write_text("# empty\n")
        self.echo_file = self.backends / "echo.conf"
        self.echo_file.write_text("")
        self.main_file = nginx / "nginx.conf"
        self.main_file.write_text("")
        mime = nginx / "mime.types"
        mime.write_text("")
        self.default_server = "server { listen 80 default_server; server_name _; return 444; }\n"
        self.echo_server = f"server {{ listen 80; server_name {CANARY}; return 200; }}\n"
        self.dump = (self.section(self.main_file, "events {}\nhttp {\n  include /etc/nginx/mime.types;\n}\n")
                     + self.section(mime, "types { text/plain txt; }")
                     + self.section(self.default_file, self.default_server)
                     + self.section(self.echo_file, self.echo_server))

    @staticmethod
    def section(source, body):
        return f"# configuration file {source}:\n{body}\n"

    def inspect(self, dump):
        self.gate.inspect_config(self.sites, self.backends, self.conf_d, CANARY, dump)

    def rejects(self, dump):
        with self.assertRaises(self.gate.GateError):
            self.inspect(dump)

    def test_pre_and_post_certificate_configs_pass(self):
        self.inspect(self.dump)
        self.inspect(self.dump + self.section(
            self.echo_file, f"server {{ listen 443 ssl; server_name {CANARY}; return 200; }}\n"))

    def test_extra_or_misnamed_server_blocks_fail(self):
        self.rejects(self.dump + self.section(self.main_file, "server { listen 80; return 200; }\n"))
        self.rejects(self.dump + self.section(self.conf_d / "other.conf",
                                              "server { listen 80; server_name _; return 200; }\n"))
        self.rejects(self.dump + self.section(self.default_file, self.default_server * 2))
        self.rejects(self.dump + self.section(self.echo_file, self.echo_server * 3))
        self.rejects(self.dump + self.section(self.echo_file,
                                              self.echo_server + "server { listen 80; return 200; }\n"))
        self.rejects(self.dump + self.section(self.echo_file,
                                              "server { listen 80; server_name other.example.net; }\n"))

    def test_unexpected_files_fail(self):
        legacy = self.backends / "legacy"
        legacy.write_text("server { listen 80; return 200; }\n")
        self.rejects(self.dump + self.section(legacy, "server { listen 80; return 200; }\n"))
        legacy.unlink()
        (self.sites / "unexpected").symlink_to("/nonexistent/other-site")
        self.rejects(self.dump)
        (self.sites / "unexpected").unlink()
        (self.backends / "other.conf").write_text("server_name other.example.net;\n")
        self.rejects(self.dump)


if __name__ == "__main__":
    unittest.main()
