#!/usr/bin/env python3
"""Collect public V2Ray-style share links from sources.txt, keep the servers
that accept a TCP connection, and write the subscription files into sub/.

Standard library only. Run from anywhere: paths are relative to this file.
"""
import base64
import concurrent.futures as cf
import html
import ipaddress
import json
import os
import random
import re
import socket
import sys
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


def tcp_open(endpoint):
    host, port = endpoint
    try:
        with socket.create_connection((host, port), timeout=TCP_TIMEOUT):
            return True
    except Exception:
        return False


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
        results = list(pool.map(tcp_open, tested))
    live_endpoints = {ep for ep, ok in zip(tested, results) if ok}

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
    for link in live_links:
        scheme = link.split("://", 1)[0].lower()
        if scheme in by_type:
            by_type[scheme].append(link)

    os.makedirs(SUB_DIR, exist_ok=True)
    write_text("mixed.txt", as_subscription(live_links))
    write_text("plain.txt", "".join(link + "\n" for link in live_links))
    for scheme, lines in by_type.items():
        write_text(f"{scheme}.txt", as_subscription(lines))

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
    write_text("updated.txt", "\n".join(stats) + "\n")
    log("\n".join(stats))
    return 0


if __name__ == "__main__":
    sys.exit(main())
