#!/usr/bin/env python3
"""Stability history for servers that have passed the Xray test at least once.

Each tracked server gets a key that ignores its remark (protocol, host, port, id or password,
transport and path). For every run that tests it, the result is kept: the latency in ms, or None
when the test failed. The last WINDOW_RUNS results are kept, and the module computes the consecutive
passes, pass rate, latency jitter and hours observed from them.

Servers that passed within POOL_SECONDS are retested in every run, so their history builds quickly.
Entries not tested for KEEP_SECONDS are removed.

Standard library only. Used by aggregate.py.
"""
import hashlib
import json
import statistics

WINDOW_RUNS = 24
KEEP_SECONDS = 3 * 86400
POOL_SECONDS = 24 * 3600
MAX_ENTRIES = 1500
SPEED_MAX_AGE = 24 * 3600
MIN_CONSECUTIVE = 3
MIN_PASS_RATE = 0.8


def server_key(share):
    """Identity of a server: protocol, host, port, id or password, transport and path. The remark is ignored."""
    outbound = share.outbound
    settings = {k: v for k, v in outbound.get("settings", {}).items() if k not in ("address", "port")}
    basis = {
        "p": share.protocol,
        "h": share.host.lower(),
        "o": share.port,
        "s": settings,
        "n": outbound.get("streamSettings", {}),
    }
    text = json.dumps(basis, sort_keys=True, separators=(",", ":"))
    return hashlib.sha1(text.encode("utf-8")).hexdigest()[:20]


def record_run(history, observations, now):
    """Add this run's results. observations: (share, latency_ms or None, speed_mbps or None, country or None).

    A server that has never passed is not tracked. Speed and country are kept from the last run
    that measured them.
    """
    for share, latency, speed, country in observations:
        key = server_key(share)
        entry = history.get(key)
        if entry is None:
            if latency is None:
                continue
            entry = {"link": share.link, "label": share.label, "first": now, "n": 0, "runs": []}
            history[key] = entry
        entry["link"] = share.link
        entry["label"] = share.label
        entry["last"] = now
        entry["n"] = entry.get("n", 0) + 1
        entry["runs"] = (entry.get("runs", []) + [latency])[-WINDOW_RUNS:]
        if latency is not None:
            entry["passed"] = now
        if speed is not None:
            entry["speed"] = speed
            entry["speed_at"] = now
        if country:
            entry["cc"] = country
    return history


def prune(history, now, max_entries=MAX_ENTRIES):
    """Drop entries not tested for KEEP_SECONDS, then keep the most recently tested max_entries."""
    for key in [k for k, e in history.items() if e.get("last", 0) < now - KEEP_SECONDS]:
        del history[key]
    if len(history) > max_entries:
        keep = set(sorted(history, key=lambda k: history[k].get("last", 0), reverse=True)[:max_entries])
        for key in [k for k in history if k not in keep]:
            del history[key]
    return history


def pool_links(history, now):
    """Links of servers that passed within POOL_SECONDS, most recent pass first. These are retested every run."""
    recent = [
        (entry.get("passed", 0), entry["link"])
        for entry in history.values()
        if entry.get("passed", 0) >= now - POOL_SECONDS and entry.get("link")
    ]
    return [link for _, link in sorted(recent, reverse=True)]


def metrics(entry, now):
    """Stability numbers for one tracked server, from its stored window."""
    runs = entry.get("runs", [])
    passes = [r for r in runs if r is not None]
    consecutive = 0
    for result in reversed(runs):
        if result is None:
            break
        consecutive += 1
    rate = len(passes) / len(runs) if runs else 0.0
    jitter = statistics.pstdev(passes) if len(passes) >= 2 else 0.0
    median = statistics.median(passes) if passes else None
    first = entry.get("first", now)
    return {
        "consecutive_passes": consecutive,
        "pass_rate": round(rate, 4),
        "jitter_ms": round(jitter),
        "median_ms": round(median) if median is not None else None,
        "hours_observed": max(0, int((now - first) // 3600)),
        "runs_observed": entry.get("n", len(runs)),
        "window_runs": len(runs),
        "first_seen": first,
        "qualifies": consecutive >= MIN_CONSECUTIVE and rate >= MIN_PASS_RATE,
    }
