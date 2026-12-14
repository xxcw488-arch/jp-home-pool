#!/usr/bin/env python3
"""Generate a small, strict Mihomo pool of Japan residential VPN Gate nodes.

Cleanliness is prioritized over redundancy: publish at most 8 nodes and
refuse to publish fewer than 5. A node must pass all of these gates:

* Japan, OpenVPN over TCP, not a public-vpn relay;
* a conservative OpenVPN directive/cipher/auth whitelist;
* IPQuery country=JP, risk_score=0, and mobile/VPN/Tor/proxy/datacenter
  flags all explicitly false;
* an ipapi.is reverse-DNS hostname matching a Japanese residential-broadband
  naming pattern, with a consistent ASN and no hosting-company signal.

Metadata lookup failure rejects the node. If fewer than five nodes pass,
the script exits without replacing the previous pool. These checks reduce
datacenter/proxy-flag risk; they cannot prove household ownership or future
IP reputation.

Each node carries dialer-proxy: "前置" so the OpenVPN handshake originates
from the client's airport front group.
"""
import base64
import collections
import csv
import hashlib
import io
import ipaddress
import json
import math
import os
import re
import sys
import time
import urllib.request

import yaml

ENDPOINTS = [
    "https://www.vpngate.net/api/iphone/",
    "https://cdn.jsdelivr.net/gh/GeorgeXie2333/vpngate-list-mirror@latest/data/vpngate.csv",
    "https://fastly.jsdelivr.net/gh/GeorgeXie2333/vpngate-list-mirror@latest/data/vpngate.csv",
    "https://raw.githubusercontent.com/GeorgeXie2333/vpngate-list-mirror/latest/data/vpngate.csv",
]

MAX_NODES = 8
MIN_NODES = 5
MAX_PER_ASN = 2
OUT = sys.argv[1] if len(sys.argv) > 1 else "pool.yaml"

ALLOWED_DIRECTIVES = {
    "auth", "cipher", "client", "comp-lzo", "data-ciphers",
    "data-ciphers-fallback", "dev", "keepalive", "key-direction",
    "mssfix", "mute", "nobind", "persist-key", "persist-tun", "ping",
    "ping-restart", "proto", "remote", "remote-cert-tls", "resolv-retry",
    "sndbuf", "rcvbuf", "tls-version-max", "tls-version-min", "tun-mtu",
    "verb",
}
ALLOWED_CIPHERS = {
    "AES-128-CBC", "AES-192-CBC", "AES-256-CBC",
    "AES-128-GCM", "AES-192-GCM", "AES-256-GCM",
    "CHACHA20-POLY1305",
}
ALLOWED_AUTHS = {"SHA1", "SHA224", "SHA256", "SHA384", "SHA512"}
INLINE_BLOCKS = {"ca", "cert", "key"}

HOSTING_WORDS = (
    "amazon", "google cloud", "microsoft", "oracle", "alibaba", "tencent",
    "cloudflare", "digitalocean", "linode", "vultr", "hetzner", "ovh",
    "hosting", "datacenter", "data center", "conoha", "sakura internet",
    "kagoya", "idc frontier", "gmo internet",
)

# Positive residential-broadband PTR evidence for Japanese ISPs. This is a
# hard gate for this small pool; empty or unrecognized PTRs are rejected.
RESIDENTIAL_PTR_PATTERNS = tuple(re.compile(p) for p in (
    r"\.dion\.ne\.jp$",
    r"\.ocn\.ne\.jp$",
    r"\.home\.ne\.jp$",
    r"\.so-net\.ne\.jp$",
    r"\.plala\.or\.jp$",
    r"\.mesh\.ad\.jp$",
    r"\.ucom\.ne\.jp$",
    r"\.eonet\.ne\.jp$",
    r"\.zaq\.ne\.jp$",
    r"\.biglobe\.ne\.jp$",
    r"\.bbtec\.net$",
    r"\.vectant\.ne\.jp$",
    r"\.ap\.nuro\.jp$",
    r"\.dynamic\.ppp\.asahi-net\.or\.jp$",
    r"\.client\.pikara\.ne\.jp$",
    r"\.area\d+c\.commufa\.jp$",
    r"\.ftth\.katch\.ne\.jp$",
    r"\.ppp\.wakwak\.ne\.jp$",
    r"\.bai\.ne\.jp$",
    r"\.dy\.bbexcite\.jp$",
    r"\.iij\.ad\.jp$",
    r"\.iij4u\.or\.jp$",
    r"\.flets-east\.jp$",
    r"\.flets-west\.jp$",
))


def fetch_csv():
    last = None
    for url in ENDPOINTS:
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
            with urllib.request.urlopen(req, timeout=45) as resp:
                data = resp.read()
            if b"*vpn_servers" in data[:200] and len(data) > 100_000:
                print(f"csv_source={url} bytes={len(data)}")
                return data.decode("utf-8", "replace")
            last = f"{url}: invalid csv ({len(data)} bytes)"
        except Exception as e:  # noqa: BLE001
            last = f"{url}: {e}"
    raise SystemExit(f"could not fetch VPN Gate CSV: {last}")


def parse_rows(text):
    lines = [ln for ln in text.splitlines()
             if ln and not ln.startswith("*") and not ln.startswith("#")]
    header = ["HostName", "IP", "Score", "Ping", "Speed", "CountryLong",
              "CountryShort", "NumVpnSessions", "Uptime", "TotalUsers",
              "TotalTraffic", "LogType", "Operator", "Message",
              "OpenVPN_ConfigData_Base64"]
    return list(csv.DictReader(io.StringIO("\n".join(lines)), fieldnames=header))


def block(cfg, tag):
    m = re.search(rf"<{tag}>\s*(.*?)\s*</{tag}>", cfg, re.S)
    return m.group(1).strip() if m else None


def directive(cfg, name):
    m = re.search(rf"^{re.escape(name)}\s+(\S+)", cfg, re.M)
    return m.group(1) if m else None


def audit_ovpn(cfg):
    """Reject unknown or unsafe directives instead of silently ignoring them."""
    cfg = cfg.removeprefix("\ufeff").replace("\r\n", "\n").replace("\r", "\n")
    if not cfg.strip() or re.search(r"[\x00-\x08\x0b-\x1f\x7f]", cfg):
        return "ovpn_malformed"
    inline = None
    seen_blocks = set()
    for raw in cfg.split("\n"):
        line = raw.strip()
        if inline:
            if line == f"</{inline}>":
                inline = None
            elif "<" in line or ">" in line:
                return "ovpn_malformed_inline"
            continue
        if not line or line[0] in "#;":
            continue
        if line.startswith("<") and line.endswith(">"):
            tag = line[1:-1].lower()
            if tag not in INLINE_BLOCKS or tag in seen_blocks:
                return "ovpn_unsupported_inline"
            inline = tag
            seen_blocks.add(tag)
            continue
        match = re.match(r"^([a-zA-Z0-9_-]+)(?:[ \t]|$)", line)
        if not match:
            return "ovpn_unsupported_syntax"
        key = match.group(1).lower()
        if key not in ALLOWED_DIRECTIVES:
            return f"ovpn_directive_{key}"
        if key == "comp-lzo":
            value = line.split(None, 1)[1].strip().lower() if len(line.split()) > 1 else ""
            if value not in ("no", "adaptive"):
                return "ovpn_comp_lzo"
    if inline or seen_blocks != INLINE_BLOCKS:
        return "ovpn_missing_blocks"
    return None


def valid_pem(value):
    lines = [ln.strip() for ln in value.splitlines() if ln.strip()]
    return (
        len(lines) >= 3
        and lines[0].startswith("-----BEGIN ")
        and lines[0].endswith("-----")
        and lines[-1].startswith("-----END ")
        and lines[-1].endswith("-----")
        and all(ln.isascii() and ln.isprintable() for ln in lines)
    )


def number(row, key, default=0.0):
    try:
        return float(str(row.get(key) or "").strip())
    except ValueError:
        return default


def to_proxy(row):
    ip = row["IP"].strip()
    try:
        addr = ipaddress.ip_address(ip)
        if not addr.is_global or addr.is_multicast or addr.is_reserved:
            return None, "non_public_ip"
        cfg = base64.b64decode(
            "".join(row["OpenVPN_ConfigData_Base64"].split()), validate=True
        ).decode("utf-8").replace("\r\n", "\n").replace("\r", "\n")
    except Exception:
        return None, "ovpn_decode_failed"

    audit_error = audit_ovpn(cfg)
    if audit_error:
        return None, audit_error

    proto = (directive(cfg, "proto") or "").lower()
    if not proto.startswith("tcp"):
        return None, "not_tcp"
    if (directive(cfg, "dev") or "").lower() != "tun":
        return None, "not_tun"

    remote = re.search(r"^remote\s+(\S+)\s+(\d+)", cfg, re.M)
    if not remote or remote.group(1) != ip:
        return None, "remote_ip_mismatch"
    port = int(remote.group(2))
    if not 1 <= port <= 65535:
        return None, "invalid_port"

    ca, cert, key = block(cfg, "ca"), block(cfg, "cert"), block(cfg, "key")
    if not all(valid_pem(v) for v in (ca, cert, key)):
        return None, "invalid_pem"

    cipher = (directive(cfg, "cipher") or "").upper()
    auth = (directive(cfg, "auth") or "").upper()
    if cipher not in ALLOWED_CIPHERS:
        return None, "unsupported_cipher"
    if auth not in ALLOWED_AUTHS:
        return None, "unsupported_auth"
    data_ciphers_raw = directive(cfg, "data-ciphers")
    if data_ciphers_raw:
        data_ciphers = [c.upper() for c in data_ciphers_raw.split(":") if c]
        if cipher not in data_ciphers or any(c not in ALLOWED_CIPHERS for c in data_ciphers):
            return None, "unsupported_data_ciphers"

    host = row["HostName"].strip()
    digest = hashlib.md5(ip.encode()).hexdigest()[:4]
    return {
        "name": f"JP-{host}-{digest}",
        "type": "openvpn",
        "server": ip,
        "port": port,
        "proto": "tcp",
        "udp": False,
        "username": "vpn",
        "password": "vpn",
        "cipher": cipher,
        "data-ciphers": [cipher],
        "data-ciphers-fallback": cipher,
        "auth": auth,
        "comp-lzo": (directive(cfg, "comp-lzo") or "no").lower(),
        "ca": ca,
        "cert": cert,
        "key": key,
        "dialer-proxy": "前置",
        "_score": int(number(row, "Score")),
        "_ping_ms": number(row, "Ping", 9999),
        "_speed_mbps": number(row, "Speed") / 1_000_000,
        "_sessions": number(row, "NumVpnSessions", 9999),
        "_uptime_ms": number(row, "Uptime"),
        "_total_users": number(row, "TotalUsers", 10**12),
    }, None


def fetch_json(url):
    last_error = None
    for attempt in range(3):
        try:
            req = urllib.request.Request(
                url, headers={"User-Agent": "jp-home-pool/strict-clean"}
            )
            with urllib.request.urlopen(req, timeout=15) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            if isinstance(data, dict):
                return data
            last_error = "non_object_json"
        except Exception as e:  # noqa: BLE001
            last_error = type(e).__name__
        if attempt < 2:
            time.sleep(1 + attempt)
    return {"_error": last_error or "lookup_failed"}


def metadata_gate(ip):
    """Return (ok, reason, info). Any missing evidence rejects the node."""
    query = fetch_json(f"https://api.ipquery.io/{ip}?format=json")
    if query.get("_error"):
        return False, "ipquery_unavailable", {}
    location = query.get("location") or {}
    isp_info = query.get("isp") or {}
    risk = query.get("risk") or {}
    if location.get("country_code") != "JP":
        return False, "ipquery_country", {}
    if risk.get("risk_score") != 0:
        return False, "ipquery_risk_score", {}
    for flag in ("is_mobile", "is_vpn", "is_tor", "is_proxy", "is_datacenter"):
        if risk.get(flag) is not False:
            return False, f"ipquery_{flag}", {}
    asn = str(isp_info.get("asn") or "").upper()
    isp = str(isp_info.get("isp") or "")
    org = str(isp_info.get("org") or "")
    if not re.fullmatch(r"AS\d+", asn) or not isp:
        return False, "ipquery_isp_missing", {}
    if any(word in f"{isp} {org}".lower() for word in HOSTING_WORDS):
        return False, "hosting_isp", {}

    ptr_data = fetch_json(f"https://api.ipapi.is/?q={ip}")
    if ptr_data.get("_error"):
        return False, "ptr_lookup_unavailable", {}
    hostname = str(ptr_data.get("hostname") or "").lower().strip(".")
    company = str(ptr_data.get("company") or "")
    ptr_asn = str(ptr_data.get("asn") or "").upper()
    if ptr_data.get("country") not in (None, "Japan"):
        return False, "ptr_country", {}
    if not ptr_asn.startswith(asn + " ") and ptr_asn != asn:
        return False, "asn_mismatch", {}
    if any(word in f"{company} {hostname}".lower() for word in HOSTING_WORDS):
        return False, "hosting_ptr", {}
    if not hostname or not any(p.search(hostname) for p in RESIDENTIAL_PTR_PATTERNS):
        return False, "ptr_not_residential", {}

    return True, "clean", {
        "asn": asn,
        "isp": isp,
        "hostname": hostname,
        "risk_score": 0,
    }


def quality_tier(proxy):
    uptime_hours = proxy["_uptime_ms"] / 3_600_000
    if (
        proxy["_speed_mbps"] >= 50
        and proxy["_ping_ms"] <= 50
        and proxy["_sessions"] <= 80
        and uptime_hours >= 6
    ):
        return 1
    if (
        proxy["_speed_mbps"] >= 20
        and proxy["_ping_ms"] <= 150
        and proxy["_sessions"] <= 100
        and uptime_hours >= 1
    ):
        return 2
    return 3


def rank_key(proxy):
    """Prefer less-shared exits, then stability and reported performance."""
    uptime_days = proxy["_uptime_ms"] / 86_400_000
    return (
        math.log10(proxy["_sessions"] + 1) * 2
        + math.log10(proxy["_total_users"] + 1)
        - math.log10(uptime_days + 1) * 0.7
        - math.log10(proxy["_speed_mbps"] + 1) * 0.3
        - math.log10(proxy["_score"] + 1) * 0.1
    )


def select_nodes(eligible):
    """Publish 5-8 nodes; do not fill the pool with lower tiers unnecessarily."""
    for tier in (eligible,):
        tier.sort(key=lambda p: (quality_tier(p), rank_key(p)))

    selected = []
    selected_names = set()

    def add_from(candidates, limit, max_per_asn):
        counts = collections.Counter(p["_asn"] for p in selected)
        for proxy in candidates:
            if len(selected) >= limit:
                break
            if proxy["name"] in selected_names:
                continue
            if counts[proxy["_asn"]] >= max_per_asn:
                continue
            selected.append(proxy)
            selected_names.add(proxy["name"])
            counts[proxy["_asn"]] += 1

    tier1 = [p for p in eligible if quality_tier(p) == 1]
    tier2 = [p for p in eligible if quality_tier(p) == 2]
    tier3 = [p for p in eligible if quality_tier(p) == 3]

    # If the best tier already gives a usable pool, publish only that tier.
    add_from(tier1, MAX_NODES, MAX_PER_ASN)
    if len(selected) < MIN_NODES:
        add_from(tier1, MIN_NODES, MAX_PER_ASN + 1)
    if len(selected) < MIN_NODES:
        add_from(tier2, MIN_NODES, MAX_PER_ASN)
    if len(selected) < MIN_NODES:
        add_from(tier2, MIN_NODES, MAX_PER_ASN + 1)
    if len(selected) < MIN_NODES:
        add_from(tier3, MIN_NODES, MAX_PER_ASN + 1)
    if len(selected) < MIN_NODES:
        add_from(eligible, MIN_NODES, 999)

    selected.sort(key=lambda p: (quality_tier(p), rank_key(p)))
    return selected


def main():
    rows = parse_rows(fetch_csv())
    candidates = []
    seen_ip = set()
    rejected = collections.Counter()

    for row in rows:
        if row["CountryShort"].strip() != "JP":
            continue
        if row["HostName"].strip().lower().startswith("public-vpn"):
            rejected["public_vpn"] += 1
            continue
        ip = row["IP"].strip()
        if ip in seen_ip:
            rejected["duplicate_ip"] += 1
            continue
        proxy, error = to_proxy(row)
        if error:
            rejected[error] += 1
            continue
        seen_ip.add(ip)
        candidates.append(proxy)

    print(f"jp_tcp_nonpublic_candidates={len(candidates)}")

    eligible = []
    # Sequential metadata checks are slower but avoid rate-limit false rejects.
    for proxy in candidates:
        ok, reason, info = metadata_gate(proxy["server"])
        if not ok:
            rejected[reason] += 1
            continue
        proxy["_asn"] = info["asn"]
        proxy["_isp"] = info["isp"]
        proxy["_hostname"] = info["hostname"]
        eligible.append(proxy)
        time.sleep(0.1)

    print(f"strict_clean_eligible={len(eligible)}")
    print("rejected=" + json.dumps(dict(sorted(rejected.items())), ensure_ascii=False))

    selected = select_nodes(eligible)
    if len(selected) < MIN_NODES:
        raise SystemExit(
            f"only {len(selected)} strict-clean nodes survived; refusing to publish"
        )

    for proxy in selected:
        print(
            "selected "
            f"{proxy['name']} tier={quality_tier(proxy)} asn={proxy['_asn']} "
            f"isp={proxy['_isp']} ptr={proxy['_hostname']} "
            f"sessions={proxy['_sessions']:.0f} users={proxy['_total_users']:.0f} "
            f"uptime_days={proxy['_uptime_ms'] / 86_400_000:.1f} "
            f"speed_mbps={proxy['_speed_mbps']:.1f} ping_ms={proxy['_ping_ms']:.0f}"
        )
        for key in list(proxy):
            if key.startswith("_"):
                del proxy[key]

    tmp_out = OUT + ".tmp"
    with open(tmp_out, "w", encoding="utf-8") as f:
        f.write("# Japan strict-clean residential VPN Gate pool (5-8 nodes).\n")
        f.write("# IPQuery risk_score=0, all risk flags false, residential PTR required.\n")
        f.write("# Auto-generated; public volunteer nodes rotate often.\n")
        yaml.safe_dump({"proxies": selected}, f, allow_unicode=True,
                       sort_keys=False, width=10 ** 9)
    os.replace(tmp_out, OUT)
    print(f"wrote {OUT} nodes={len(selected)}")


if __name__ == "__main__":
    main()
