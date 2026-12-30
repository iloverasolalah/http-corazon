# http-corazon

A script that collects free public V2Ray / Xray subscription links, tests each server through
Xray-core with a real request, and publishes only the servers that answered in `sub/`.
It runs every hour on GitHub Actions and commits the updated files back here.

## Subscription links

Paste one of these raw URLs into the Subscriptions section of your app.

Most stable (new): servers that kept working over several checks in a row. The list grows as the
history builds up, so it is short at first:

```
https://raw.githubusercontent.com/iloverasolalah/http-corazon/main/sub/stable.txt
```

For games, stable servers with the lowest latency (up to 15):

```
https://raw.githubusercontent.com/iloverasolalah/http-corazon/main/sub/stable-gaming.txt
```

For video and streaming, stable servers with a measured download speed (up to 15):

```
https://raw.githubusercontent.com/iloverasolalah/http-corazon/main/sub/stable-streaming.txt
```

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

- `stable.txt`, `stable-gaming.txt`, `stable-streaming.txt`: base64 subscriptions, with `-plain` copies. Each remark shows the country, latency in this run, pass rate over the last 24 runs, hours observed and the type, for example `🇩🇪 DE | 120ms | 99% | 12h | VLESS-WS`. The streaming list also shows the measured speed.
- `best.txt`, `gaming.txt`, `streaming.txt`, `lite.txt`: base64 subscriptions. Each has a `-plain` copy with one link per line (for example `best-plain.txt`). The decoded body starts with three header lines (`#profile-title: HTTP CORAZON`, `#profile-update-interval: 3`, `#support-url: ...`) that apps such as Hiddify and v2rayN read as the profile name and update interval. The `-plain` copies do not have them.
- `lite-vless.txt`, `lite-vmess.txt`, `lite-trojan.txt`, `lite-ss.txt`: verified servers per protocol, each with a `-plain` copy.
- `mixed.txt` and `plain.txt`: all verified servers, in one base64 subscription and as one link per line.
- `vless.txt`, `vmess.txt`, `trojan.txt`, `ss.txt`: all verified servers per protocol, base64.
- `meta.json`: one entry per verified server with its name, type, host, port, latency in ms, speed in Mbps (when measured), exit country (when known), a short id and a `stability` block (consecutive passes, pass rate, jitter, hours observed, first seen).
- `status.json`: counts and the time of the last update, including the stable counts.
- `updated.txt`: the same counts in plain text.

Every link in every file passed a test through Xray-core during the last update. A server is
listed only if it answered two requests through its own tunnel.

### What "stable" means

A server is stable when it passed at least 3 checks in a row, and at least 80% of its checks over
the last 24 runs. Servers are ranked by pass rate, then by how much their latency varies (jitter),
then by latency. The stable list has up to 30 links. If fewer than 10 servers qualify, the list is
filled up to 10 with the next best servers by consecutive passes, and `status.json` says so
(`stability.filled_used`).

Servers that passed in the last 24 hours are tested in every run, so their history builds up quickly.
Other servers are tested in rotation. Histories older than 3 days are removed.

## Limits you should know about

- Latency and speed are measured from GitHub's servers in the United States, not from your
  location. The number you see in your app's ping test is the one that matters for you. Pick the
  server with the lowest ping in the app, and do not rely only on the number in the name.
- Free public servers can vanish at any time, even when they passed the last check. Stable does not
  mean guaranteed. Lists change every hour.
- The stable history needs hours to mature. In the first day the stable lists will be short, and
  they grow as servers keep passing checks.
- Free servers often change their IP address. A server that works in one hour may have a new
  address the next, which is why the stable score looks at several checks in a row.
- The app's own ping test is the final judge. If a server fails there, use another one, whatever the list says.
- Free servers are unreliable. Some work for a few hours and then stop.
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
- Each run checks up to 2000 servers through Xray-core with 40 at a time. The servers that passed recently are tested first, and the rest rotate, so the coverage grows from run to run. It stops starting new tests after 20 minutes, well inside the 30-minute workflow limit.
- `stability.py` keeps `state/history.json`: for each server that has passed, its last 24 results
  (latency, or a failed check), its first-seen time and its last measured speed and country.
  Servers not tested for 3 days are removed.
- `.github/workflows/update.yml` runs every hour (at 7 minutes past) and on manual start. Runs never
  overlap: a concurrency group queues them, and the push rebases onto the latest commit first. It
  installs a pinned Xray-core release and checks its SHA-256 before use.

If no server passes in a run, the files from the previous run are kept.

## Tips for the app

- In Hiddify, pick one server from the list instead of the automatic "lowest" option. The automatic option
  can switch servers, and so IP addresses, often. A single server keeps the same IP for longer.
- Use the update-subscription button no more than once an hour. The lists are rebuilt hourly, so
  updating more often does not give you anything new.

## Warning

These are unknown public servers. Their operators can see the traffic that passes through
them. Do not use them for sensitive activity.

## Running it yourself

Install Xray-core, then point the script at it:

```
XRAY_BIN=/path/to/xray python3 aggregate.py
```

This writes the files into `sub/` and updates `state/`. It needs internet access to the sources and to the servers.
