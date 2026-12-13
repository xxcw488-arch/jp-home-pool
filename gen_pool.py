#!/usr/bin/env python3
"""Generate a Mihomo proxy-provider pool of Japan residential VPN Gate nodes.

Filters: Japan only, OpenVPN over TCP only, excludes public-vpn-* relays
(University of Tsukuba public relays, heavily shared/flagged), screens out
obvious hosting/cloud ASNs. Each node carries dialer-proxy: "前置" so the
OpenVPN handshake originates from the client's airport front group.

Data source: official VPN Gate CSV, falling back to a public mirror that
republishes the same CSV roughly every 30 minutes.
"""
import base64
import concurrent.futures
import csv
import hashlib
import io
import json
import re
import sys
import urllib.request

import yaml

ENDPOINTS = [
    "https://www.vpngate.net/api/iphone/",
    "https://cdn.jsdelivr.net/gh/GeorgeXie2333/vpngate-list-mirror@latest/data/vpngate.csv",
    "https://fastly.jsdelivr.net/gh/GeorgeXie2333/vpngate-list-mirror@latest/data/vpngate.csv",
    "https://raw.githubusercontent.com/GeorgeXie2333/vpngate-list-mirror/latest/data/vpngate.csv",
]
HOSTING_WORDS = (
    "amazon", "google", "microsoft", "oracle", "alibaba", "tencent",
    "cloudflare", "digitalocean", "linode", "vultr", "hetzner", "ovh",
    "softether", "hosting", "datacenter", "data center", "cloud",
    "server", "vps", "conoha", "sakura internet",
)
MAX_NODES = 20
MIN_NODES = 5
OUT = sys.argv[1] if len(sys.argv) > 1 else "pool.yaml"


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
    m = re.search(rf"^{name}\s+(\S+)", cfg, re.M)
    return m.group(1) if m else None


def to_proxy(row):
    try:
        cfg = base64.b64decode(row["OpenVPN_ConfigData_Base64"]).decode(
            "utf-8", "replace")
    except Exception:
        return None
    proto = (directive(cfg, "proto") or "").lower()
    if not proto.startswith("tcp"):
        return None
    m = re.search(r"^remote\s+(\S+)\s+(\d+)", cfg, re.M)
    if not m:
        return None
    ca, cert, key = block(cfg, "ca"), block(cfg, "cert"), block(cfg, "key")
    if not (ca and cert and key):
        return None
    cipher = directive(cfg, "cipher") or "AES-128-CBC"
    host = row["HostName"].strip()
    digest = hashlib.md5(row["IP"].encode()).hexdigest()[:4]
    return {
        "name": f"JP-{host}-{digest}",
        "type": "openvpn",
        "server": row["IP"].strip(),
        "port": int(m.group(2)),
        "proto": "tcp",
        "udp": False,
        "username": "vpn",
        "password": "vpn",
        "cipher": cipher,
        "data-ciphers": [cipher],
        "data-ciphers-fallback": cipher,
        "auth": directive(cfg, "auth") or "SHA1",
        "comp-lzo": directive(cfg, "comp-lzo") or "no",
        "ca": ca,
        "cert": cert,
        "key": key,
        "dialer-proxy": "前置",
        "_score": int(row["Score"] or 0),
    }


def asn_company(ip):
    try:
        req = urllib.request.Request(
            f"https://api.ipapi.is/?q={ip}",
            headers={"User-Agent": "Mozilla/5.0"})
        with urllib.request.urlopen(req, timeout=15) as resp:
            d = json.loads(resp.read().decode())
        return (d.get("company") or d.get("asn") or "")
    except Exception:
        return ""


def main():
    rows = parse_rows(fetch_csv())
    candidates, seen_ip = [], set()
    for row in rows:
        if row["CountryShort"].strip() != "JP":
            continue
        if row["HostName"].strip().lower().startswith("public-vpn"):
            continue
        if row["IP"].strip() in seen_ip:
            continue
        p = to_proxy(row)
        if p:
            seen_ip.add(row["IP"].strip())
            candidates.append(p)
    candidates.sort(key=lambda p: -p["_score"])
    print(f"jp_tcp_nonpublic={len(candidates)}")

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
        companies = list(ex.map(asn_company, [p["server"] for p in candidates]))
    kept, dropped = [], []
    for p, company in zip(candidates, companies):
        low = company.lower()
        if company and any(w in low for w in HOSTING_WORDS):
            dropped.append((p["name"], company))
        else:
            kept.append(p)
    for name, company in dropped:
        print(f"dropped_hosting {name} {company}")
    kept = kept[:MAX_NODES]
    if len(kept) < MIN_NODES:
        raise SystemExit(f"only {len(kept)} nodes survived; refusing to publish")
    for p in kept:
        del p["_score"]
    with open(OUT, "w", encoding="utf-8") as f:
        f.write("# Japan residential VPN Gate pool (TCP, non-public-vpn).\n")
        f.write("# Auto-generated; nodes are public volunteers, rotate often.\n")
        yaml.safe_dump({"proxies": kept}, f, allow_unicode=True,
                       sort_keys=False, width=10 ** 9)
    print(f"wrote {OUT} nodes={len(kept)}")


if __name__ == "__main__":
    main()
