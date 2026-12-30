# http-corazon

A script that collects free public V2Ray / Xray subscription links, tests each server through
Xray-core with a real request, and publishes only the servers that answered in `sub/`.
It runs every 3 hours on GitHub Actions and commits the updated files back here.

## Subscription links

Paste one of these raw URLs into the Subscriptions section of your app.

Best for everyday use (lowest measured latency, up to 50 servers):

```
https://raw.githubusercontent.com/iloverasolalah/http-corazon/main/sub/best.txt
```

For games (lowest latency, one server per host, up to 30 servers):

```
https://raw.githubusercontent.com/iloverasolalah/http-corazon/main/sub/gaming.txt
```

For video and streaming (best measured speed with acceptable latency, up to 40 servers; the list is shorter when fewer servers pass):

```
https://raw.githubusercontent.com/iloverasolalah/http-corazon/main/sub/streaming.txt
```

If the app says it failed to download a list, try the small file below, which is about 150 servers and under 60 KB:

```
https://raw.githubusercontent.com/iloverasolalah/http-corazon/main/sub/lite.txt
```

Other files in `sub/`:

- `best.txt`, `gaming.txt`, `streaming.txt`, `lite.txt`: base64 subscriptions. Each has a `-plain` copy with one link per line (for example `best-plain.txt`). The decoded body starts with three header lines (`#profile-title: HTTP CORAZON`, `#profile-update-interval: 3`, `#support-url: ...`) that apps such as Hiddify and v2rayN read as the profile name and update interval. The `-plain` copies do not have them.
- `lite-vless.txt`, `lite-vmess.txt`, `lite-trojan.txt`, `lite-ss.txt`: verified servers per protocol, each with a `-plain` copy.
- `mixed.txt` and `plain.txt`: all verified servers, in one base64 subscription and as one link per line.
- `vless.txt`, `vmess.txt`, `trojan.txt`, `ss.txt`: all verified servers per protocol, base64.
- `meta.json`: one entry per verified server with its name, type, host, port, latency in ms, speed in Mbps (when measured), exit country (when known) and a short id.
- `status.json`: counts and the time of the last update.
- `updated.txt`: the same counts in plain text.

Every link in every file passed a test through Xray-core during the last update. A server is
listed only if it answered two requests through its own tunnel.

## Limits you should know about

- Latency and speed are measured from GitHub's servers in the United States, not from your
  location. The number you see in your app's ping test is the one that matters for you. Pick the
  server with the lowest ping in the app, and do not rely only on the number in the name.
- Free servers are unreliable. Some work for a few hours and then stop. Lists change every 3 hours.
- Games are the weakest case. Free servers usually do not support the UDP traffic many games use,
  so the gaming list is the best effort, not a guarantee.
- The operators of free servers can see the traffic that passes through them.
  Do not use them for banking, logins to important accounts, or sending private information.

## How the list is built

- `sources.txt` lists the public subscription URLs the links are collected from.
- `aggregate.py` downloads every source, decodes base64 lists and removes duplicates. A quick
  TCP connect check runs first, with the most promising servers (TLS or WebSocket on port 443) tried first.
- `checker.py` starts each candidate in Xray-core on a local port and fetches
  `https://www.gstatic.com/generate_204` through it twice. The median time is the latency. Servers
  that do not return the expected answer are dropped. The fastest servers also get a speed test
  (about 1 MB) and an exit-country check.
- `state/good.json` keeps the servers that worked last time. They are tested first in the next run.
  `state/tested.json` records when each server was last tested, so the rest of the candidates rotate.
- Each run checks up to 4000 servers through Xray-core with 40 at a time. It stops starting new tests after about 20 minutes and finishes within about 26 minutes, inside the 30-minute workflow limit. Servers that worked last time are always tested first; the others rotate, so the coverage grows from run to run.
- `.github/workflows/update.yml` runs every 3 hours and on manual start. It installs a pinned
  Xray-core release and checks its SHA-256 before use.

If no server passes in a run, the files from the previous run are kept.

## Warning

These are unknown public servers. Their operators can see the traffic that passes through
them. Do not use them for sensitive activity.

## Running it yourself

Install Xray-core, then point the script at it:

```
XRAY_BIN=/path/to/xray python3 aggregate.py
```

This writes the files into `sub/` and updates `state/`. It needs internet access to the sources and to the servers.
