from functools import lru_cache
import ipaddress
import requests


def is_private_ip(ip_str: str) -> bool:
    """Return True for localhost or LAN IP addresses."""
    try:
        return ipaddress.ip_address(ip_str).is_private
    except ValueError:
        return True


@lru_cache(maxsize=2048)
def lookup_ip(ip_str: str) -> tuple[str, str]:
    """Return (country, isp) for a public IP address, cached in memory."""
    if is_private_ip(ip_str):
        return ("Local / Private Network", "Internal")

    try:
        resp = requests.get(
            f"http://ip-api.com/json/{ip_str}?fields=status,country,isp",
            timeout=2.0,
        )
        data = resp.json()
        if data.get("status") == "success":
            return (data.get("country", "Unknown"), data.get("isp", "Unknown"))
    except Exception:
        pass

    return ("Unknown", "Unknown")