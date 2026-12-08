"""Optional offline IP/CIDR indicator list."""
import ipaddress
import logging
import os
from functools import lru_cache
from pathlib import Path

logger = logging.getLogger(__name__)
DEFAULT_PATH = Path(__file__).resolve().parents[2] / "data" / "known_bad_ips.txt"


@lru_cache(maxsize=4)
def _load(path_text, modified_ns):
    networks = []
    try:
        for line in Path(path_text).read_text(encoding="utf-8").splitlines():
            value = line.split("#", 1)[0].strip()
            if value:
                networks.append(ipaddress.ip_network(value, strict=False))
    except (OSError, ValueError) as error:
        logger.warning("Known bad IP list unavailable (%s).", type(error).__name__)
    return tuple(networks)


def is_known_bad_ip(address):
    path = Path(os.getenv("AUTHSHIELD_BAD_IP_LIST", str(DEFAULT_PATH))).expanduser()
    try:
        modified_ns = path.stat().st_mtime_ns
    except OSError:
        modified_ns = None
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    return any(ip.version == network.version and ip in network for network in _load(str(path), modified_ns))
