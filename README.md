# http-corazon

A small script that collects free public V2Ray / Xray / sing-box subscription links,
keeps only the servers that accept a connection, and publishes them in `sub/`.
It runs every 6 hours on GitHub Actions and commits the updated files back here.

## Subscription links

Paste this raw URL into the Subscriptions section of your app:

```
https://raw.githubusercontent.com/iloverasolalah/http-corazon/main/sub/mixed.txt
```

Other files in `sub/`:

- `sub/plain.txt`: the live links, one per line, for pasting in bulk.
- `sub/mixed.txt`: all live links in one base64 subscription (the URL above).
- `sub/vless.txt`, `sub/vmess.txt`, `sub/trojan.txt`, `sub/ss.txt`: one base64 subscription per protocol.
- `sub/updated.txt`: the time of the last update and the counts.

## How the list is built

- `sources.txt` lists the public subscription URLs the links are collected from.
- `aggregate.py` (standard library only) downloads every source, decodes base64 lists,
  removes duplicates, and tests up to 3000 servers with a TCP connection (3 second timeout).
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
