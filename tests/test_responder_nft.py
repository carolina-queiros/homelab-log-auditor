import subprocess
import unittest
from unittest import mock

from engine.responder import NFT_TABLE, FirewallResponder


def _commands(run_mock):
    return [c.args[0] for c in run_mock.call_args_list]


class TestNftablesResponder(unittest.TestCase):
    """Checks the nft commands without touching a real firewall."""

    def setUp(self):
        self.responder = FirewallResponder(dry_run=False)
        self.responder.backend = "nftables"

    @mock.patch("engine.responder.subprocess.run")
    def test_block_then_unblock_uses_the_set(self, run):
        run.return_value = subprocess.CompletedProcess(args=[], returncode=0)

        self.assertTrue(self.responder.block_ip("203.0.113.50", "test"))
        self.assertTrue(self.responder.unblock_ip("203.0.113.50"))

        cmds = _commands(run)
        self.assertIn(["nft", "add", "element", "inet", NFT_TABLE, "banned_v4", "{", "203.0.113.50", "}"], cmds)
        self.assertIn(["nft", "delete", "element", "inet", NFT_TABLE, "banned_v4", "{", "203.0.113.50", "}"], cmds)

    @mock.patch("engine.responder.subprocess.run")
    def test_ipv6_goes_to_the_v6_set(self, run):
        run.return_value = subprocess.CompletedProcess(args=[], returncode=0)
        self.responder.block_ip("2001:db8::1", "test")
        self.assertIn(["nft", "add", "element", "inet", NFT_TABLE, "banned_v6", "{", "2001:db8::1", "}"], _commands(run))

    @mock.patch("engine.responder.subprocess.run")
    def test_table_is_created_only_when_missing(self, run):
        # "nft list table" fails -> table doesn't exist yet -> ruleset is loaded once
        run.return_value = subprocess.CompletedProcess(args=[], returncode=1)
        self.responder.block_ip("203.0.113.50", "test")
        self.responder.block_ip("203.0.113.51", "test")
        loads = [c for c in _commands(run) if c == ["nft", "-f", "-"]]
        self.assertEqual(len(loads), 1)

    @mock.patch("engine.responder.subprocess.run")
    def test_whitelisted_ip_is_never_sent_to_nft(self, run):
        responder = FirewallResponder(dry_run=False, whitelist_cidrs=["192.168.64.0/24"])
        responder.backend = "nftables"
        self.assertFalse(responder.block_ip("192.168.64.1", "test"))
        run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
