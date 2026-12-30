#!/usr/bin/env python3
"""Collect public V2Ray-style share links from sources.txt, test them end to end, and
write the subscription files into sub/.

Steps:
1. Download every source and remove duplicate links.
2. Cheap TCP pre-check on a prioritised sample of servers (TLS, WebSocket, gRPC, Reality on 443 first).
3. Real test through Xray-core: each server gets two requests to a 204 URL, and the median
   time is its latency. Servers from the last run (state/good.json) are tested first, and
   the rest rotate by how long ago they were tested (state/tested.json).
4. Speed and exit country for the fastest servers.
5. Write the lists. Only servers that passed step 3 are written.

Standard library only, plus checker.py next to this file. Paths are relative to this file.
"""
import base64
import collections
import concurrent.futures as cf
import hashlib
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

import checker

ROOT = os.path.dirname(os.path.abspath(__file__))
SOURCES_FILE = os.path.join(ROOT, "sources.txt")
SUB_DIR = os.path.join(ROOT, "sub")
STATE_DIR = os.path.join(ROOT, "state")
GOOD_FILE = os.path.join(STATE_DIR, "good.json")
TESTED_FILE = os.path.join(STATE_DIR, "tested.json")

FETCH_TIMEOUT = 15
FETCH_WORKERS = 32
MAX_BODY_BYTES = 30 * 1024 * 1024
TCP_TIMEOUT = 3
TCP_WORKERS = 200
TCP_CAP = 7000
XRAY_CAP = 4000
XRAY_WORKERS = 40
RUN_LIMIT = 20 * 60        # seconds from start: no new server test starts after this
EXTRAS_LIMIT = 24 * 60     # seconds from start: no new speed or country test starts after this
SPEED_TOP = 400
GEO_TOP = 400
BEST_COUNT = 50
GAMING_COUNT = 30
STREAMING_COUNT = 40
STREAMING_MAX_MS = 400
STREAMING_RELAX_MS = 1000  # used only when fewer than STREAMING_MIN servers pass the faster bar
STREAMING_MIN = 15
LITE_COUNT = 150
LITE_TYPE_COUNT = 100
LIST_MAX_BYTES = 60 * 1024
LITE_TYPES = ("vless", "vmess", "trojan", "shadowsocks")
STATE_KEEP_DAYS = 14
USER_AGENT = "Mozilla/5.0 (compatible; http-corazon-aggregator)"
COMMON_PORTS = {80, 443, 2052, 2053, 2082, 2083, 2086, 2087, 2095, 2096, 8080, 8443, 8880}
GOOD_NETWORKS = {"ws", "grpc", "h2", "httpupgrade", "xhttp"}
GOOD_SECURITY = {"tls", "reality"}
FILE_TYPES = {"vless": "vless", "vmess": "vmess", "trojan": "trojan", "shadowsocks": "ss"}
# Header lines at the top of every base64 subscription. Clients such as Hiddify and v2rayN read them
# from the decoded body and ignore any other line starting with "#".
PROFILE_HEADERS = [
    "#profile-title: HTTP CORAZON",
    "#profile-update-interval: 3",
    "#support-url: https://github.com/iloverasolalah/http-corazon",
]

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
    return checker.b64decode_loose(text)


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
            host, port = checker.split_hostport(body.rsplit("@", 1)[1])
        else:
            netloc = urllib.parse.urlsplit(link).netloc
            host, port = checker.split_hostport(netloc.rsplit("@", 1)[-1])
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


def priority_tier(port, network, security):
    """1 is tried first: TLS, WebSocket, gRPC or Reality on port 443. 3 is everything else."""
    tls = security in GOOD_SECURITY
    fast = network in GOOD_NETWORKS or security == "reality"
    if port == 443 and tls and fast:
        return 1
    if port == 443 or tls:
        return 2
    return 3


def lite_score(port, network, security, latency_ms):
    """Lower is better: measured latency, plus penalties for uncommon ports and plain transports."""
    score = latency_ms
    if port != 443:
        score += 50 if port in COMMON_PORTS else 150
    if security not in GOOD_SECURITY and network not in GOOD_NETWORKS:
        score += 100
    return score


def encoded_size(raw_bytes):
    """Size of a base64 subscription (with its final newline) for this many raw bytes."""
    return math.ceil(raw_bytes / 3) * 4 + 1


def pick_links(ordered, count, caps=(2,), max_bytes=None):
    """Pick up to count links from (host, link) pairs given in preference order.

    Each pass allows at most `cap` links per host. Passes run in the order of caps, so
    (1, 2) spreads the list over hosts first. Output keeps the input order.
    """
    chosen = set()
    per_host = collections.Counter()
    raw_size = 0
    for cap in caps:
        for index, (host, link) in enumerate(ordered):
            if len(chosen) >= count:
                break
            if index in chosen or per_host[host] >= cap:
                continue
            size = len(link.encode("utf-8")) + 1
            if max_bytes is not None and encoded_size(raw_size + size) > max_bytes:
                continue
            chosen.add(index)
            per_host[host] += 1
            raw_size += size
    return [ordered[index][1] for index in sorted(chosen)]


def as_subscription(lines):
    """Base64 subscription: profile headers first, then one link per line."""
    payload = ("\n".join(PROFILE_HEADERS + list(lines)) + "\n").encode("utf-8")
    return base64.b64encode(payload).decode("ascii") + "\n"


def as_plain(lines):
    return "".join(line + "\n" for line in lines)


def write_file(path, text):
    tmp_path = path + ".tmp"
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(tmp_path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(text)
    os.replace(tmp_path, path)


def load_json(path, default):
    try:
        with open(path, encoding="utf-8") as handle:
            return json.load(handle)
    except (OSError, ValueError):
        return default


def endpoint_key(endpoint):
    return f"{endpoint[0]}:{endpoint[1]}"


def collect_candidates(unique):
    """Return {endpoint: [(tier, link), ...]} with each endpoint's links, best tier first."""
    endpoints = {}
    for link in unique.values():
        endpoint = parse_endpoint(link)
        if endpoint is None:
            continue
        network, security = link_traits(link)
        endpoints.setdefault(endpoint, []).append((priority_tier(endpoint[1], network, security), link))
    for links in endpoints.values():
        links.sort(key=lambda item: item[0])
    return endpoints


def run_tcp_precheck(endpoints, last_tested):
    """Return (sample, {endpoint: latency_ms}) for live servers in a prioritised sample.

    Within each priority tier, servers that were never tested through Xray (or were tested
    long ago) come before the ones tested in the last 14 days, so each run reaches new servers.
    """
    order = list(endpoints)
    random.shuffle(order)
    order.sort(key=lambda endpoint: (
        endpoints[endpoint][0][0],
        endpoint_key(endpoint) in last_tested,
    ))
    sample = order[:TCP_CAP]
    with cf.ThreadPoolExecutor(max_workers=TCP_WORKERS) as pool:
        results = list(pool.map(tcp_latency_ms, sample))
    live = {endpoint: ms for endpoint, ms in zip(sample, results) if ms is not None}
    return sample, live


def build_test_queue(endpoints, live, good_entries, last_tested):
    """Pick the servers to test with Xray, in order. Returns a list of (share-parseable) links."""
    pool = {}
    for entry in good_entries:
        link = entry.get("link", "") if isinstance(entry, dict) else ""
        endpoint = parse_endpoint(link) if link else None
        if endpoint is not None:
            pool.setdefault(endpoint, [])
            pool[endpoint].append((0, link))
    for endpoint in live:
        if endpoint in pool:
            continue
        pool[endpoint] = list(endpoints[endpoint])

    def sort_key(endpoint):
        # Previously good servers first (group 0), then by priority tier, then the least recently tested.
        group = min(tier for tier, _ in pool[endpoint])
        return (group, last_tested.get(endpoint_key(endpoint), 0), random.random())

    queue_links = []
    for endpoint in sorted(pool, key=sort_key):
        if len(queue_links) >= XRAY_CAP:
            break
        for _, link in sorted(pool[endpoint], key=lambda item: item[0]):
            try:
                share = checker.parse_link(link)
            except checker.LinkError:
                continue
            queue_links.append(share)
            break
    return queue_links


def main():
    started = time.monotonic()
    version = checker.xray_version()
    if not version:
        log("Xray-core did not run; existing files left unchanged")
        return 1
    log(f"Xray-core: {version}")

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

    endpoints = collect_candidates(unique)
    good_entries = load_json(GOOD_FILE, [])
    last_tested = load_json(TESTED_FILE, {})
    sample, live = run_tcp_precheck(endpoints, last_tested)
    log(f"unique links: {len(unique)}, servers: {len(endpoints)}, tcp checked: {len(sample)}, tcp live: {len(live)}")

    shares = build_test_queue(endpoints, live, good_entries, last_tested)
    log(f"servers queued for the Xray test: {len(shares)}")
    if not shares:
        log("no servers to test; existing files left unchanged")
        return 1

    results = checker.run_pool(
        shares,
        lambda share, port: checker.check_latency(share, port),
        XRAY_WORKERS,
        started + RUN_LIMIT,
    )
    tested = [(share, result) for share, result in zip(shares, results) if result is not None]
    ok = [(share, result) for share, result in tested if result.get("status") == "ok"]
    log(f"server tests run: {len(tested)}, working through the tunnel: {len(ok)}")
    if not ok:
        log("no server worked; existing files left unchanged")
        return 1

    ok.sort(key=lambda item: (item[1]["latency_ms"], item[0].link))
    extras_items = [(share, index < SPEED_TOP) for index, (share, _) in enumerate(ok[:GEO_TOP])]
    extras = checker.run_pool(
        extras_items,
        lambda item, port: checker.measure_extras(item[0], port, item[1]),
        XRAY_WORKERS,
        started + EXTRAS_LIMIT,
    )
    extras_by_link = {}
    for (share, _), extra in zip(extras_items, extras):
        if extra:
            extras_by_link[share.link] = extra

    verified = []
    for share, result in ok:
        latency = result["latency_ms"]
        extra = extras_by_link.get(share.link, {})
        speed = extra.get("speed_mbps")
        country = extra.get("country")
        remark = checker.display_name(share, latency, speed, country)
        verified.append({
            "share": share,
            "host": share.host.lower(),
            "latency": latency,
            "speed": speed,
            "country": country,
            "remark": remark,
            "out_link": checker.relabel(share.link, remark),
        })
    log(
        f"speed measured: {sum(1 for v in verified if v['speed'] is not None)}, "
        f"country known: {sum(1 for v in verified if v['country'])}"
    )

    def lite_pairs_for(items):
        scored = sorted(
            (
                lite_score(v["share"].port, *link_traits(v["out_link"]), v["latency"]),
                v["host"],
                v["out_link"],
            )
            for v in items
        )
        return [(host, link) for _, host, link in scored]

    by_latency = [(v["host"], v["out_link"]) for v in verified]
    best = pick_links(by_latency, BEST_COUNT, caps=(2,), max_bytes=LIST_MAX_BYTES)
    gaming = pick_links(by_latency, GAMING_COUNT, caps=(1,), max_bytes=LIST_MAX_BYTES)

    # Streaming: servers with a real measured download, fastest first. If fewer than STREAMING_MIN
    # pass the latency bar, the latency bar is relaxed so the list still has enough servers.
    streaming_max_ms = STREAMING_MAX_MS
    streaming_order = sorted(
        (v for v in verified if v["speed"] is not None and v["latency"] <= streaming_max_ms),
        key=lambda v: (-v["speed"], v["latency"]),
    )
    if len(streaming_order) < STREAMING_MIN:
        streaming_max_ms = STREAMING_RELAX_MS
        streaming_order = sorted(
            (v for v in verified if v["speed"] is not None and v["latency"] <= streaming_max_ms),
            key=lambda v: (-v["speed"], v["latency"]),
        )
    streaming_relaxed = streaming_max_ms != STREAMING_MAX_MS
    streaming_by_speed = bool(streaming_order)
    if streaming_by_speed:
        streaming = pick_links(
            [(v["host"], v["out_link"]) for v in streaming_order],
            STREAMING_COUNT,
            caps=(2,),
            max_bytes=LIST_MAX_BYTES,
        )
    else:
        # No speed could be measured: fall back to the lowest-latency servers and say so in updated.txt.
        streaming = pick_links(by_latency, STREAMING_COUNT, caps=(2,), max_bytes=LIST_MAX_BYTES)

    lite_all = pick_links(lite_pairs_for(verified), LITE_COUNT, caps=(1, 2), max_bytes=LIST_MAX_BYTES)
    lite_by_type = {}
    for scheme in LITE_TYPES:
        items = [v for v in verified if v["share"].protocol == scheme]
        lite_by_type[scheme] = pick_links(
            lite_pairs_for(items), LITE_TYPE_COUNT, caps=(1, 2), max_bytes=LIST_MAX_BYTES
        )

    all_links = [v["out_link"] for v in verified]
    write_file(os.path.join(SUB_DIR, "mixed.txt"), as_subscription(all_links))
    write_file(os.path.join(SUB_DIR, "plain.txt"), as_plain(all_links))
    for scheme in LITE_TYPES:
        lines = [v["out_link"] for v in verified if v["share"].protocol == scheme]
        write_file(os.path.join(SUB_DIR, f"{FILE_TYPES[scheme]}.txt"), as_subscription(lines))

    for name, lines in (("best", best), ("gaming", gaming), ("streaming", streaming), ("lite", lite_all)):
        write_file(os.path.join(SUB_DIR, f"{name}.txt"), as_subscription(lines))
        write_file(os.path.join(SUB_DIR, f"{name}-plain.txt"), as_plain(lines))
    for scheme, lines in lite_by_type.items():
        name = f"lite-{FILE_TYPES[scheme]}"
        write_file(os.path.join(SUB_DIR, f"{name}.txt"), as_subscription(lines))
        write_file(os.path.join(SUB_DIR, f"{name}-plain.txt"), as_plain(lines))

    now = datetime.now(timezone.utc)
    meta = {
        "generated_utc": now.strftime("%Y-%m-%d %H:%M UTC"),
        "measured_from": "GitHub Actions runner (United States). Not your own connection.",
        "servers": [
            {
                "name": v["remark"],
                "type": v["share"].label,
                "host": v["host"],
                "port": v["share"].port,
                "latency_ms": v["latency"],
                "speed_mbps": v["speed"],
                "country": v["country"],
                "id": hashlib.sha1(v["share"].link.encode("utf-8")).hexdigest()[:12],
            }
            for v in sorted(verified, key=lambda v: (v["latency"], v["host"]))
        ],
    }
    write_file(os.path.join(SUB_DIR, "meta.json"), json.dumps(meta, ensure_ascii=False, indent=1) + "\n")

    elapsed = round(time.monotonic() - started)
    status = {
        "updated_utc": now.strftime("%Y-%m-%d %H:%M UTC"),
        "sources_listed": len(urls),
        "sources_read": fetched,
        "sources_failed": failed,
        "unique_servers_found": len(endpoints),
        "tcp_checked": len(sample),
        "tcp_live": len(live),
        "xray_tested": len(tested),
        "working_verified": len(verified),
        "xray_version": version,
        "seconds": elapsed,
        "lists": {
            "best": len(best),
            "gaming": len(gaming),
            "streaming": len(streaming),
            "lite": len(lite_all),
            "mixed": len(all_links),
        },
        "streaming_sorted_by_speed": streaming_by_speed,
        "streaming_latency_limit_ms": streaming_max_ms,
        "streaming_latency_relaxed": streaming_relaxed,
        "profile_title": "HTTP CORAZON",
    }
    write_file(os.path.join(SUB_DIR, "status.json"), json.dumps(status, indent=1) + "\n")

    stats = [
        f"Updated: {now.strftime('%Y-%m-%d %H:%M UTC')}",
        f"Sources listed: {len(urls)}",
        f"Sources that could be read: {fetched}",
        f"Sources that failed: {failed}",
        f"Unique servers found: {len(endpoints)}",
        f"Checked by TCP connect: {len(sample)}, live: {len(live)}",
        f"Tested through Xray-core (2 requests each): {len(tested)}",
        f"Working through the tunnel (verified): {len(verified)}",
        f"Speed measured for {sum(1 for v in verified if v['speed'] is not None)} of them",
        f"Exit country known for {sum(1 for v in verified if v['country'])} of them",
        "Files (all contain only verified servers):",
        f"  best.txt (lowest latency): {len(best)} links",
        f"  gaming.txt (lowest latency, one per host): {len(gaming)} links",
        "  streaming.txt (best speed, latency up to " + str(streaming_max_ms) + " ms): "
        + f"{len(streaming)} links"
        + ("" if streaming_by_speed else " (speed not measured this run, sorted by latency)"),
        f"  lite.txt: {len(lite_all)} links",
        "  mixed.txt and plain.txt: all verified links: " + str(len(all_links)),
        "Note: latency and speed are measured from GitHub's US servers, not from your location.",
    ]
    write_file(os.path.join(SUB_DIR, "updated.txt"), "\n".join(stats) + "\n")
    log("\n".join(stats))

    # Save state only after a run that produced results, so a bad run keeps the last good list.
    cutoff = time.time() - STATE_KEEP_DAYS * 86400
    for share, _ in tested:
        last_tested[endpoint_key((share.host.lower(), share.port))] = int(time.time())
    last_tested = {key: stamp for key, stamp in last_tested.items() if stamp >= cutoff}
    write_file(TESTED_FILE, json.dumps(last_tested, separators=(",", ":")) + "\n")
    good = [
        {"link": v["share"].link, "latency_ms": v["latency"], "speed_mbps": v["speed"]}
        for v in verified
    ]
    write_file(GOOD_FILE, json.dumps(good, separators=(",", ":")) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
