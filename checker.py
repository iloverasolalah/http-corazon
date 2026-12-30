#!/usr/bin/env python3
"""Check share links end to end.

Each server is started through Xray-core on a local SOCKS port, and a real URL is
fetched through it. Only servers that answer through the tunnel count as working.

Also builds the Xray client config for each link, the readable name (remark) and the
output link for a verified server.

Standard library only. Needs the Xray binary: set XRAY_BIN (default "xray").
"""
import base64
import concurrent.futures as cf
import ipaddress
import json
import os
import queue
import re
import shutil
import socket
import statistics
import subprocess
import tempfile
import time
import urllib.parse
from dataclasses import dataclass

XRAY_BIN = os.environ.get("XRAY_BIN", "xray")
CHECK_URL = os.environ.get("CHECK_URL", "https://www.gstatic.com/generate_204")
SPEED_URL = os.environ.get("SPEED_URL", "https://speed.cloudflare.com/__down?bytes=1000000")
GEO_URL = os.environ.get("GEO_URL", "https://www.cloudflare.com/cdn-cgi/trace")
BASE_PORT = int(os.environ.get("XRAY_BASE_PORT", "21080"))
REQUEST_TIMEOUT = 6
SPEED_TIMEOUT = 12
START_WAIT = 3
SPEED_MIN_BYTES = 300_000
USER_AGENT = "Mozilla/5.0 (compatible; http-corazon-checker)"
FINGERPRINTS = {"chrome", "firefox", "safari", "ios", "android", "edge", "360", "qq", "random", "randomized"}
NETWORK_ALIASES = {"": "tcp", "raw": "tcp", "none": "tcp", "http": "h2", "splithttp": "xhttp"}
SCHEME_NAMES = {"vless": "VLESS", "vmess": "VMESS", "trojan": "TROJAN", "shadowsocks": "SS"}
# Environment for subprocesses: no proxy variables, so curl uses only its explicit SOCKS address.
CLEAN_ENV = {k: v for k, v in os.environ.items() if "proxy" not in k.lower()}


class LinkError(ValueError):
    """The link is malformed or uses something this checker does not support."""


@dataclass
class Share:
    link: str
    protocol: str      # outbound protocol name for Xray: vless, vmess, trojan, shadowsocks
    host: str
    port: int
    network: str       # tcp, ws, grpc, h2, httpupgrade, xhttp
    security: str      # none, tls, reality
    outbound: dict
    label: str         # readable, e.g. VLESS-WS

    @property
    def endpoint(self):
        return f"{self.host.lower()}:{self.port}"


def b64decode_loose(text):
    cleaned = re.sub(r"\s+", "", text).replace("-", "+").replace("_", "/")
    cleaned += "=" * (-len(cleaned) % 4)
    return base64.b64decode(cleaned).decode("utf-8", errors="ignore")


def split_hostport(hostport):
    hostport = hostport.strip()
    if hostport.startswith("["):
        host, _, port = hostport[1:].partition("]")
        port = port.lstrip(":")
    else:
        host, _, port = hostport.rpartition(":")
    return host, port


def _port(value):
    try:
        port = int(str(value).strip())
    except ValueError as error:
        raise LinkError("bad port") from error
    if not 0 < port < 65536:
        raise LinkError("bad port")
    return port


def _is_ip(text):
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return False


def _stream(network, security, q, host):
    """Return Xray streamSettings for a transport and security, from share-link fields in q."""
    path = q.get("path") or "/"
    host_header = q.get("host") or ""
    stream = {"network": network}
    if network == "tcp":
        pass
    elif network == "ws":
        ws = {"path": path}
        if host_header:
            ws["headers"] = {"Host": host_header}
        stream["wsSettings"] = ws
    elif network == "grpc":
        stream["grpcSettings"] = {
            "serviceName": q.get("serviceName") or "",
            "multiMode": q.get("mode") == "multi",
        }
    elif network == "h2":
        h2 = {"path": path}
        if host_header:
            h2["host"] = [host_header]
        stream["httpSettings"] = h2
    elif network == "httpupgrade":
        upgrade = {"path": path}
        if host_header:
            upgrade["host"] = host_header
        stream["httpupgradeSettings"] = upgrade
    elif network == "xhttp":
        xhttp = {"path": path, "mode": q.get("mode") or "auto"}
        if host_header:
            xhttp["host"] = host_header
        stream["xhttpSettings"] = xhttp
    else:
        raise LinkError("transport not supported")

    if security == "tls":
        tls = {}
        if q.get("sni"):
            tls["serverName"] = q["sni"]
        alpn = [a.strip() for a in (q.get("alpn") or "").split(",") if a.strip()]
        if alpn:
            tls["alpn"] = alpn
        fingerprint = (q.get("fp") or "").lower()
        if fingerprint in FINGERPRINTS:
            tls["fingerprint"] = fingerprint
        # allowInsecure is not accepted by current Xray-core, so links that need it fail the test.
        stream["security"] = "tls"
        stream["tlsSettings"] = tls
    elif security == "reality":
        if not q.get("pbk"):
            raise LinkError("reality without public key")
        fingerprint = (q.get("fp") or "").lower()
        stream["security"] = "reality"
        stream["realitySettings"] = {
            "serverName": q.get("sni") or "",
            "fingerprint": fingerprint if fingerprint in FINGERPRINTS else "chrome",
            "publicKey": q["pbk"],
            "shortId": q.get("sid") or "",
            "spiderX": q.get("spx") or "/",
        }
    elif security == "none":
        stream["security"] = "none"
    else:
        raise LinkError("security not supported")
    return stream


def _label(name, network, security):
    if security == "reality":
        suffix = "REALITY"
    elif network != "tcp":
        suffix = network.upper()
    elif security == "tls":
        suffix = "TLS"
    else:
        suffix = "TCP"
    return f"{name}-{suffix}"


def _make_share(link, protocol, host, port, settings, network, security, q):
    if not host:
        raise LinkError("no host")
    stream = _stream(network, security, q, host)
    outbound = {"tag": "proxy", "protocol": protocol, "settings": settings, "streamSettings": stream}
    return Share(
        link=link,
        protocol=protocol,
        host=host,
        port=port,
        network=network,
        security=security,
        outbound=outbound,
        label=_label(SCHEME_NAMES[protocol], network, security),
    )


def _parse_vmess(link, rest):
    try:
        data = json.loads(b64decode_loose(rest.split("#")[0]))
    except Exception as error:
        raise LinkError("bad vmess body") from error
    host = str(data.get("add", "")).strip()
    port = _port(data.get("port"))
    network = NETWORK_ALIASES.get(str(data.get("net") or "tcp").lower(), str(data.get("net")).lower())
    security = "tls" if str(data.get("tls") or "").lower() == "tls" else "none"
    path = str(data.get("path") or "")
    q = {
        "path": path,
        "host": str(data.get("host") or ""),
        "sni": str(data.get("sni") or ""),
        "alpn": str(data.get("alpn") or ""),
        "fp": str(data.get("fp") or ""),
        "serviceName": path,
    }
    user_id = str(data.get("id", "")).strip()
    if not user_id:
        raise LinkError("no id")
    settings = {"address": host, "port": port, "id": user_id, "security": str(data.get("scy") or "auto")}
    return _make_share(link, "vmess", host, port, settings, network, security, q)


def _parse_ss(link, rest):
    body = rest.split("#")[0]
    body, _, query = body.partition("?")
    if "plugin" in query:
        raise LinkError("plugins not supported")
    if "@" in body:
        userinfo, _, hostport = body.rpartition("@")
        userinfo = urllib.parse.unquote(userinfo)
        if ":" not in userinfo:
            userinfo = b64decode_loose(userinfo)
    else:
        decoded = b64decode_loose(body)
        userinfo, _, hostport = decoded.rpartition("@")
    method, _, password = urllib.parse.unquote(userinfo).partition(":")
    host, port_text = split_hostport(hostport)
    port = _port(port_text)
    if not method or not password:
        raise LinkError("no method or password")
    settings = {"address": host, "port": port, "method": method, "password": password}
    return _make_share(link, "shadowsocks", host, port, settings, "tcp", "none", {})


def _parse_url_style(link, scheme):
    parts = urllib.parse.urlsplit(link)
    userinfo, _, hostport = parts.netloc.rpartition("@")
    host, port_text = split_hostport(hostport)
    port = _port(port_text)
    q = dict(urllib.parse.parse_qsl(parts.query, keep_blank_values=True))
    user = urllib.parse.unquote(userinfo)
    if not user:
        raise LinkError("no user")
    network = NETWORK_ALIASES.get((q.get("type") or "tcp").lower(), (q.get("type") or "").lower())
    if scheme == "vless":
        if (q.get("encryption") or "none").lower() != "none":
            raise LinkError("vless encryption not supported")
        default_security = "none"
        settings = {"address": host, "port": port, "id": user, "encryption": "none"}
        if q.get("flow"):
            settings["flow"] = q["flow"]
        protocol = "vless"
    else:
        # A trojan link without a security field means TLS.
        default_security = "tls"
        settings = {"address": host, "port": port, "password": user}
        protocol = "trojan"
    security = (q.get("security") or default_security).lower()
    fields = {
        "path": q.get("path") or "",
        "host": q.get("host") or "",
        "sni": q.get("sni") or q.get("peer") or "",
        "alpn": q.get("alpn") or "",
        "fp": q.get("fp") or "",
        "pbk": q.get("pbk") or "",
        "sid": q.get("sid") or "",
        "spx": q.get("spx") or "",
        "serviceName": q.get("serviceName") or "",
        "mode": q.get("mode") or "",
        "allowInsecure": q.get("allowInsecure") or q.get("allowinsecure") or "",
    }
    return _make_share(link, protocol, host, port, settings, network, security, fields)


def parse_link(link):
    """Return a Share for a vless, vmess, trojan or ss link. Raise LinkError otherwise."""
    scheme, _, rest = link.partition("://")
    scheme = scheme.lower()
    try:
        if scheme == "vmess":
            return _parse_vmess(link, rest)
        if scheme == "ss":
            return _parse_ss(link, rest)
        if scheme in ("vless", "trojan"):
            return _parse_url_style(link, scheme)
    except LinkError:
        raise
    except Exception as error:
        raise LinkError("unreadable link") from error
    raise LinkError("scheme not supported")


def xray_config(share, port):
    return {
        "log": {"loglevel": "none"},
        "inbounds": [{
            "tag": "in",
            "listen": "127.0.0.1",
            "port": port,
            "protocol": "socks",
            "settings": {"auth": "noauth", "udp": False},
        }],
        "outbounds": [dict(share.outbound), {"tag": "direct", "protocol": "freedom"}],
    }


def xray_version():
    """Return the Xray version line, or None if the binary does not run."""
    try:
        done = subprocess.run([XRAY_BIN, "version"], capture_output=True, text=True, timeout=30, env=CLEAN_ENV)
    except (OSError, subprocess.SubprocessError):
        return None
    if done.returncode != 0 or not done.stdout:
        return None
    return done.stdout.splitlines()[0].strip()


def _start(share, port):
    workdir = tempfile.mkdtemp(prefix="chk-")
    path = os.path.join(workdir, "config.json")
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(xray_config(share, port), handle)
    proc = subprocess.Popen(
        [XRAY_BIN, "run", "-c", path],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        cwd=workdir,
        env=CLEAN_ENV,
    )
    return proc, workdir


def _stop(proc, workdir):
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
    shutil.rmtree(workdir, ignore_errors=True)


def _wait_port(port, proc):
    deadline = time.monotonic() + START_WAIT
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            return False
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                return True
        except OSError:
            time.sleep(0.1)
    return False


def _curl(port, url, timeout, body=False):
    """Fetch url through the local SOCKS port. Return a dict, or None if curl could not run."""
    command = [
        "curl", "-s", "--max-time", str(timeout), "--socks5-hostname", f"127.0.0.1:{port}",
        "-A", USER_AGENT,
    ]
    if body:
        command += [url]
    else:
        command += ["-o", "/dev/null", "-w", "%{http_code} %{time_total} %{speed_download} %{size_download}", url]
    try:
        done = subprocess.run(command, capture_output=True, text=True, timeout=timeout + 10, env=CLEAN_ENV)
    except (OSError, subprocess.SubprocessError):
        return None
    if body:
        return {"text": done.stdout}
    parts = done.stdout.split()
    if len(parts) != 4:
        return None
    try:
        return {"code": int(parts[0]), "time": float(parts[1]), "speed": float(parts[2]), "size": float(parts[3])}
    except ValueError:
        return None


def _session(share, port, action):
    proc, workdir = _start(share, port)
    try:
        if not _wait_port(port, proc):
            return {"status": "config_error"}
        return action(port)
    finally:
        _stop(proc, workdir)


def _probe_latency(port):
    samples = []
    for _ in range(2):
        result = _curl(port, CHECK_URL, REQUEST_TIMEOUT)
        if result is None or result["code"] != 204:
            return {"status": "fail"}
        samples.append(result["time"] * 1000)
    return {"status": "ok", "latency_ms": int(round(statistics.median(samples)))}


def check_latency(share, port):
    """Fetch the check URL twice through the server and return the median latency."""
    try:
        return _session(share, port, _probe_latency)
    except OSError:
        return {"status": "error"}


def _probe_extras(speed, port):
    extras = {"country": None, "speed_mbps": None}
    geo = _curl(port, GEO_URL, REQUEST_TIMEOUT, body=True)
    match = re.search(r"^loc=([A-Z]{2})\s*$", (geo or {}).get("text", ""), re.M)
    if match:
        extras["country"] = match.group(1)
    if speed:
        result = _curl(port, SPEED_URL, SPEED_TIMEOUT)
        if result is not None and result["size"] >= SPEED_MIN_BYTES and result["speed"] > 0:
            extras["speed_mbps"] = round(result["speed"] * 8 / 1_000_000, 1)
    return extras


def measure_extras(share, port, speed):
    """Return {"country": "NL" or None, "speed_mbps": float or None} measured through the server."""
    try:
        return _session(share, port, lambda p: _probe_extras(speed, p))
    except OSError:
        return {"country": None, "speed_mbps": None}


def run_pool(items, function, workers, deadline):
    """Call function(item, port) for each item on a fixed set of local ports.

    Items that would start after the deadline, or that raise, give None.
    Results keep the order of items.
    """
    free_ports = queue.Queue()
    for index in range(workers):
        free_ports.put(BASE_PORT + index)

    def task(item):
        if time.monotonic() > deadline:
            return None
        port = free_ports.get()
        try:
            return function(item, port)
        except Exception:
            return None
        finally:
            free_ports.put(port)

    with cf.ThreadPoolExecutor(max_workers=workers) as pool:
        return list(pool.map(task, items))


def flag_for(country):
    if not country or not re.fullmatch(r"[A-Z]{2}", country):
        return "\U0001F310"
    return "".join(chr(0x1F1E6 + ord(letter) - ord("A")) for letter in country)


def display_name(share, latency_ms, speed_mbps, country):
    """Readable remark, e.g. '🇳🇱 NL | 120ms | 8Mbps | VLESS-WS'."""
    parts = [f"{flag_for(country)} {country or 'Unknown'}", f"{int(latency_ms)}ms"]
    if speed_mbps is not None:
        parts.append(f"{speed_mbps:g}Mbps")
    parts.append(share.label)
    return " | ".join(parts)


def relabel(link, remark):
    """Return the link with its name replaced by remark. vmess keeps its name inside the body."""
    scheme, _, rest = link.partition("://")
    if scheme.lower() == "vmess":
        data = json.loads(b64decode_loose(rest.split("#")[0]))
        data["ps"] = remark
        body = json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        return "vmess://" + base64.b64encode(body).decode("ascii")
    return link.split("#", 1)[0] + "#" + urllib.parse.quote(remark, safe="")
