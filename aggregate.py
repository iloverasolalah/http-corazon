#!/usr/bin/env python3
"""Collect public V2Ray-style share links from sources.txt, keep the servers
that accept a TCP connection, and write the subscription files into sub/.

Standard library only. Run from anywhere: paths are relative to this file.
"""
import base64
import collections
import concurrent.futures as cf
import html
import ipaddress
import json
import math
import os
import random
import re
import socket
import sys
import time
import urllib.parse
import urllib.request
from datetime import datetime, timezone

ROOT = os.path.dirname(os.path.abspath(__file__))
SOURCES_FILE = os.path.join(ROOT, "sources.txt")
SUB_DIR = os.path.join(ROOT, "sub")

FETCH_TIMEOUT = 15
FETCH_WORKERS = 32
MAX_BODY_BYTES = 30 * 1024 * 1024
TCP_TIMEOUT = 3
TCP_WORKERS = 200
TEST_CAP = 3000
USER_AGENT = "Mozilla/5.0 (compatible; http-corazon-aggregator)"

LITE_COUNT = 150
LITE_TYPE_COUNT = 100
LITE_MAX_BYTES = 60 * 1024
LITE_MAX_PER_HOST = 2
LITE_TYPES = ("vless", "vmess", "trojan")
COMMON_PORTS = {80, 443, 2052, 2053, 2082, 2083, 2086, 2087, 2095, 2096, 8080, 8443, 8880}
GOOD_NETWORKS = {"ws", "grpc", "h2", "httpupgrade"}
GOOD_SECURITY = {"tls", "reality"}

LINK_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:vmess|vless|trojan|ss|hysteria2|hy2)://[^\s\"'<>]+",
    re.IGNORECASE,
)
HOST_RE = re.compile(r"[A-Za-z0-9.\-:_\[\]]+")


def log(message):
    print(message, file=sys.stderr, flush=True)


def read_sources():
    urls = []
    with open(SOURCES_FILE, encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if line.startswith(("http://", "https://")) and line not in urls:
                urls.append(line)
    return urls


def fetch(url):
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(request, timeout=FETCH_TIMEOUT) as response:
        data = response.read(MAX_BODY_BYTES + 1)
    if len(data) > MAX_BODY_BYTES:
        raise ValueError("response too large")
    return data.decode("utf-8", errors="ignore")


def b64decode_loose(text):
    cleaned = re.sub(r"\s+", "", text).replace("-", "+").replace("_", "/")
    cleaned += "=" * (-len(cleaned) % 4)
    return base64.b64decode(cleaned).decode("utf-8", errors="ignore")


def extract_links(body):
    texts = [body]
    stripped = body.strip()
    if stripped and "://" not in stripped:
        try:
            texts.append(b64decode_loose(stripped))
        except Exception:
            pass
    links = []
    for text in texts:
        for match in LINK_RE.findall(html.unescape(text)):
            links.append(match.rstrip(",;)"))
    return links


def split_hostport(hostport):
    hostport = hostport.strip()
    if hostport.startswith("["):
        host, _, port = hostport[1:].partition("]")
        port = port.lstrip(":")
    else:
        host, _, port = hostport.rpartition(":")
    return host, port


def is_public_host(host):
    if not host or not HOST_RE.fullmatch(host):
        return False
    if host in ("localhost",) or host.endswith(".local"):
        return False
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return True
    return not (
        address.is_private
        or address.is_loopback
        or address.is_link_local
        or address.is_unspecified
        or address.is_reserved
        or address.is_multicast
    )


def parse_endpoint(link):
    """Return (host, port) for a share link, or None if it cannot be read."""
    scheme, _, rest = link.partition("://")
    scheme = scheme.lower()
    try:
        if scheme == "vmess":
            data = json.loads(b64decode_loose(rest.split("#")[0]))
            host, port = str(data.get("add", "")).strip(), data.get("port")
        elif scheme == "ss":
            body = rest.split("#")[0].split("?")[0]
            if "@" not in body:
                body = b64decode_loose(body)
            host, port = split_hostport(body.rsplit("@", 1)[1])
        else:
            netloc = urllib.parse.urlsplit(link).netloc
            host, port = split_hostport(netloc.rsplit("@", 1)[-1])
        port = int(str(port).strip())
        host = host.strip().lower()
        if not is_public_host(host) or not (0 < port < 65536):
            return None
        return host, port
    except Exception:
        return None


def tcp_latency_ms(endpoint):
    """Return the TCP connect time in milliseconds, or None if it fails."""
    host, port = endpoint
    started = time.monotonic()
    try:
        with socket.create_connection((host, port), timeout=TCP_TIMEOUT):
            return round((time.monotonic() - started) * 1000)
    except Exception:
        return None


def link_traits(link):
    """Return (network, security) for a share link, lowercase, or ("", "") if unknown."""
    scheme, _, rest = link.partition("://")
    scheme = scheme.lower()
    try:
        if scheme == "vmess":
            data = json.loads(b64decode_loose(rest.split("#")[0]))
            return str(data.get("net", "")).lower(), str(data.get("tls", "")).lower()
        if scheme in ("hysteria2", "hy2"):
            return "quic", "tls"
        query = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(link).query))
        return query.get("type", "tcp").lower(), query.get("security", "none").lower()
    except Exception:
        return "", ""


def lite_score(link, port, latency_ms):
    """Lower is better: measured latency, plus penalties for uncommon ports and plain transports."""
    network, security = link_traits(link)
    score = latency_ms
    if port != 443:
        score += 50 if port in COMMON_PORTS else 150
    if security not in GOOD_SECURITY and network not in GOOD_NETWORKS:
        score += 100
    return score


def encoded_size(raw_bytes):
    """Size of a base64 subscription (with its final newline) for this many raw bytes."""
    return math.ceil(raw_bytes / 3) * 4 + 1


def pick_lite(candidates, count, max_bytes):
    """Pick the best links from (score, host, link) tuples.

    At most one link per host in the first pass, then up to LITE_MAX_PER_HOST per host,
    so the list spreads across servers. Stops at count links or the encoded byte budget.
    """
    ordered = sorted(candidates)
    taken = set()
    per_host = collections.Counter()
    raw_size = 0
    for host_cap in (1, LITE_MAX_PER_HOST):
        for index, (_, host, link) in enumerate(ordered):
            if len(taken) >= count:
                break
            if index in taken or per_host[host] >= host_cap:
                continue
            size = len(link.encode("utf-8")) + 1
            if encoded_size(raw_size + size) > max_bytes:
                continue
            taken.add(index)
            per_host[host] += 1
            raw_size += size
    return [ordered[index][2] for index in sorted(taken)]


def write_text(name, text):
    path = os.path.join(SUB_DIR, name)
    tmp_path = path + ".tmp"
    with open(tmp_path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(text)
    os.replace(tmp_path, path)


def as_subscription(lines):
    if not lines:
        return ""
    payload = ("\n".join(lines) + "\n").encode("utf-8")
    return base64.b64encode(payload).decode("ascii") + "\n"


def main():
    urls = read_sources()
    log(f"sources listed: {len(urls)}")

    bodies = {}
    failed = 0
    with cf.ThreadPoolExecutor(max_workers=FETCH_WORKERS) as pool:
        futures = {pool.submit(fetch, url): url for url in urls}
        for future in cf.as_completed(futures):
            url = futures[future]
            try:
                bodies[url] = extract_links(future.result())
            except Exception as error:
                failed += 1
                log(f"fetch failed: {url} ({type(error).__name__})")
    fetched = len(bodies)
    log(f"sources fetched: {fetched}, failed: {failed}")
    if fetched == 0:
        log("no source could be fetched; existing files left unchanged")
        return 1

    found = []
    for url in urls:
        found.extend(bodies.get(url, []))

    unique = {}
    for link in found:
        unique.setdefault(link.split("#")[0], link)

    endpoints = {}
    for key, link in unique.items():
        endpoint = parse_endpoint(link)
        if endpoint is not None:
            endpoints.setdefault(endpoint, []).append((key, link))

    endpoint_list = list(endpoints)
    random.shuffle(endpoint_list)
    tested = endpoint_list[:TEST_CAP]
    with cf.ThreadPoolExecutor(max_workers=TCP_WORKERS) as pool:
        results = list(pool.map(tcp_latency_ms, tested))
    live_latency = {ep: ms for ep, ms in zip(tested, results) if ms is not None}
    live_endpoints = set(live_latency)

    live_links = []
    for key, link in unique.items():
        endpoint = parse_endpoint(link)
        if endpoint in live_endpoints:
            live_links.append(link)

    log(
        f"links found: {len(found)}, unique: {len(unique)}, "
        f"servers: {len(endpoints)}, tested: {len(tested)}, "
        f"live servers: {len(live_endpoints)}, live links: {len(live_links)}"
    )
    if not live_links:
        log("no live servers found; existing files left unchanged")
        return 1

    by_type = {"vless": [], "vmess": [], "trojan": [], "ss": []}
    scored = []
    scored_by_type = {scheme: [] for scheme in LITE_TYPES}
    for link in live_links:
        scheme = link.split("://", 1)[0].lower()
        if scheme in by_type:
            by_type[scheme].append(link)
        host, port = parse_endpoint(link)
        candidate = (lite_score(link, port, live_latency[(host, port)]), host, link)
        scored.append(candidate)
        if scheme in scored_by_type:
            scored_by_type[scheme].append(candidate)

    lite_all = pick_lite(scored, LITE_COUNT, LITE_MAX_BYTES)
    lite_by_type = {
        scheme: pick_lite(scored_by_type[scheme], LITE_TYPE_COUNT, LITE_MAX_BYTES)
        for scheme in LITE_TYPES
    }

    os.makedirs(SUB_DIR, exist_ok=True)
    write_text("mixed.txt", as_subscription(live_links))
    write_text("plain.txt", "".join(link + "\n" for link in live_links))
    for scheme, lines in by_type.items():
        write_text(f"{scheme}.txt", as_subscription(lines))
    write_text("lite.txt", as_subscription(lite_all))
    write_text("lite-plain.txt", "".join(link + "\n" for link in lite_all))
    for scheme, lines in lite_by_type.items():
        write_text(f"lite-{scheme}.txt", as_subscription(lines))
        write_text(f"lite-{scheme}-plain.txt", "".join(link + "\n" for link in lines))

    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    stats = [
        f"Updated: {now}",
        f"Sources listed: {len(urls)}",
        f"Sources that could be read: {fetched}",
        f"Sources that failed: {failed}",
        f"Links found: {len(found)}",
        f"Unique links: {len(unique)}",
        f"Unique servers: {len(endpoints)}",
        f"Servers tested (cap {TEST_CAP}): {len(tested)}",
        f"Live servers: {len(live_endpoints)}",
        f"Live links in mixed.txt and plain.txt: {len(live_links)}",
        "Live links by type:",
    ]
    stats += [f"  {scheme}: {len(lines)}" for scheme, lines in by_type.items()]
    stats.append(
        f"  hysteria2 and hy2 (in mixed/plain only): "
        f"{len(live_links) - sum(len(v) for v in by_type.values())}"
    )
    stats.append(
        f"Small files (lite.txt, lite-vless.txt, lite-vmess.txt, lite-trojan.txt, "
        f"each at most {LITE_MAX_BYTES // 1024} KB encoded):"
    )
    stats.append(f"  lite.txt: {len(lite_all)} links")
    stats += [f"  lite-{scheme}.txt: {len(lines)} links" for scheme, lines in lite_by_type.items()]
    write_text("updated.txt", "\n".join(stats) + "\n")
    log("\n".join(stats))
    return 0


if __name__ == "__main__":
    sys.exit(main())
