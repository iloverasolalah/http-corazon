# http-corazon

A small script that collects free public V2Ray / Xray / sing-box subscription links,
keeps only the servers that accept a connection, and publishes them in `sub/`.
It runs every 6 hours on GitHub Actions and commits the updated files back here.

## Subscription links

Paste this raw URL into the Subscriptions section of your app:

```
https://raw.githubusercontent.com/iloverasolalah/http-corazon/main/sub/mixed.txt
```

If the app says it failed to download the list, the full file may be too big for it. Try the
small files below first. They hold the fastest live links, about 150 at most and under 60 KB each:

```
https://raw.githubusercontent.com/iloverasolalah/http-corazon/main/sub/lite.txt
https://raw.githubusercontent.com/iloverasolalah/http-corazon/main/sub/lite-vless.txt
https://raw.githubusercontent.com/iloverasolalah/http-corazon/main/sub/lite-vmess.txt
https://raw.githubusercontent.com/iloverasolalah/http-corazon/main/sub/lite-trojan.txt
```

Other files in `sub/`:

- `sub/lite.txt`: about 150 of the fastest live links, mixed protocols, one base64 subscription.
- `sub/lite-vless.txt`, `sub/lite-vmess.txt`, `sub/lite-trojan.txt`: about 100 fastest live links each, one base64 subscription per protocol.
- `sub/lite-plain.txt`, `sub/lite-vless-plain.txt`, `sub/lite-vmess-plain.txt`, `sub/lite-trojan-plain.txt`: the same small lists, unencoded, one link per line.
- `sub/plain.txt`: the live links, one per line, for pasting in bulk.
- `sub/mixed.txt`: all live links in one base64 subscription (the URL above).
- `sub/vless.txt`, `sub/vmess.txt`, `sub/trojan.txt`, `sub/ss.txt`: one base64 subscription per protocol.
- `sub/updated.txt`: the time of the last update and the counts.

## How the list is built

- `sources.txt` lists the public subscription URLs the links are collected from.
- `aggregate.py` (standard library only) downloads every source, decodes base64 lists,
  removes duplicates, and tests up to 3000 servers with a TCP connection (3 second timeout).
- The small `lite` files keep the live links with the lowest connect time first. Links on
  port 443 or other common ports, and TLS, WebSocket or gRPC links, are preferred. No more than
  two links per server host, and each small file stays under 60 KB.
- `.github/workflows/update.yml` runs the script every 6 hours and on manual start.

Liveness is checked only from GitHub's servers. A server that passes may still not work
from your location, and a server that fails may work for you.

## Warning

These are unknown public servers. Their operators can see the traffic that passes through
them. Do not use them for sensitive activity such as banking, logins to important accounts,
or sending private information.

## Running it yourself

```
python3 aggregate.py
```

This writes the files into `sub/`. It needs internet access to the sources and to the servers.
