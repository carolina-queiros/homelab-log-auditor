import ipaddress
import logging
import shutil
import subprocess

logger = logging.getLogger("homelab-auditor.ips")

# Banned IPs go into two nftables sets, one per address family. The chain has a
# single rule per set, so blocking and unblocking is just adding or deleting an
# element. The old version added one "ip saddr X drop" rule per ban and never
# removed it, so bans never expired on nftables.
NFT_TABLE = "homelab_ips"
NFT_RULESET = f"""
table inet {NFT_TABLE} {{
    set banned_v4 {{ type ipv4_addr; }}
    set banned_v6 {{ type ipv6_addr; }}
    chain input {{
        type filter hook input priority 0; policy accept;
        ip saddr @banned_v4 drop
        ip6 saddr @banned_v6 drop
    }}
}}
"""


class FirewallResponder:
    """
    Active Intrusion Prevention (IPS) module supporting Linux nftables (default)
    and iptables fallback, with CIDR whitelisting to prevent self-lockout.
    """

    def __init__(self, dry_run: bool = True, whitelist_cidrs: list[str] | None = None):
        self.dry_run = dry_run
        self.whitelist = [
            ipaddress.ip_network("127.0.0.0/8"),
            ipaddress.ip_network("::1/128"),
        ]
        for cidr in whitelist_cidrs or []:
            try:
                self.whitelist.append(ipaddress.ip_network(cidr, strict=False))
            except ValueError:
                logger.warning(f"Invalid whitelist CIDR ignored: {cidr}")

        self.backend = self._detect_backend()
        self._nft_ready = False

    def _detect_backend(self) -> str:
        if shutil.which("nft"):
            return "nftables"
        if shutil.which("iptables"):
            return "iptables"
        return "none"

    def is_whitelisted(self, ip_str: str) -> bool:
        try:
            ip = ipaddress.ip_address(ip_str)
            return any(ip in net for net in self.whitelist)
        except ValueError:
            return True

    def _ensure_nft_table(self) -> None:
        """Create the table, sets and chain once. If the table is already there
        (for example after a restart) it is left alone, so rules aren't duplicated."""
        if self._nft_ready:
            return
        exists = subprocess.run(
            ["nft", "list", "table", "inet", NFT_TABLE],
            capture_output=True,
            check=False,
        )
        if exists.returncode != 0:
            subprocess.run(["nft", "-f", "-"], input=NFT_RULESET, text=True, check=True)
        self._nft_ready = True

    @staticmethod
    def _nft_set_for(ip_str: str) -> str:
        return "banned_v6" if ipaddress.ip_address(ip_str).version == 6 else "banned_v4"

    def block_ip(self, ip_str: str, reason: str) -> bool:
        if self.is_whitelisted(ip_str):
            logger.info(f"[WHITELIST] Block ignored for protected IP: {ip_str}")
            return False

        if self.dry_run or self.backend == "none":
            logger.warning(f"[DRY-RUN][IPS] Simulated block applied to {ip_str} | Reason: {reason}")
            return True

        try:
            if self.backend == "nftables":
                self._ensure_nft_table()
                subprocess.run(
                    ["nft", "add", "element", "inet", NFT_TABLE, self._nft_set_for(ip_str), "{", ip_str, "}"],
                    check=True,
                )
            elif self.backend == "iptables":
                subprocess.run(["iptables", "-I", "INPUT", "-s", ip_str, "-j", "DROP"], check=True)

            logger.warning(f"[ENFORCE][IPS] IP {ip_str} blocked via {self.backend} | Reason: {reason}")
            return True
        except subprocess.CalledProcessError as exc:
            logger.error(f"Failed to execute firewall rule for {ip_str}: {exc}")
            return False

    def unblock_ip(self, ip_str: str) -> bool:
        if self.dry_run or self.backend == "none":
            logger.info(f"[DRY-RUN][IPS] Simulated unblock for expired ban: {ip_str}")
            return True

        try:
            if self.backend == "nftables":
                self._ensure_nft_table()
                # check=False: if the element is already gone (manual cleanup,
                # reboot) there is nothing left to unblock
                subprocess.run(
                    ["nft", "delete", "element", "inet", NFT_TABLE, self._nft_set_for(ip_str), "{", ip_str, "}"],
                    check=False,
                )
            elif self.backend == "iptables":
                subprocess.run(["iptables", "-D", "INPUT", "-s", ip_str, "-j", "DROP"], check=False)
            logger.info(f"[ENFORCE][IPS] IP {ip_str} unblocked after TTL expiration.")
            return True
        except subprocess.CalledProcessError as exc:
            logger.error(f"Failed to unblock IP {ip_str}: {exc}")
            return False
