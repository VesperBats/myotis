#!/usr/bin/env python3
"""What the chunks a run read from Swarm would cost over an HTTPS gateway instead.

  gateway.py RUN.jsonl --gateway https://… [--limit 200]

Asks the gateway for the same chunks in the same order (GET /chunks/<address>), over one kept
connection, and counts what crosses the TLS socket's plain side: request and status lines,
headers and bodies. The TLS handshake (some 5 KB) and record framing are not in it. A
measuring aid: no release reads from a gateway (.claude/agent/data-sources.md).
"""
import argparse
import http.client
import json
import time
import urllib.parse

p = argparse.ArgumentParser()
p.add_argument("run")
p.add_argument("--gateway", required=True)
p.add_argument("--limit", type=int, default=200)
a = p.parse_args()

wanted = []
for line in open(a.run):
    if '"e":"chunk"' in line:
        v = json.loads(line)
        if v["bytes"] and v["addr"] not in wanted:
            wanted.append(v["addr"])
url = urllib.parse.urlsplit(a.gateway)
t0 = time.time()
conn = http.client.HTTPSConnection(url.netloc, timeout=30)
conn.connect()
result = {"gateway": a.gateway, "asked": 0, "got": 0, "rx": 0, "tx": 0, "payload": 0,
          "connectMs": int((time.time() - t0) * 1000), "tookMs": [], "status": {}}
for addr in wanted[: a.limit]:
    path = f"{url.path.rstrip('/')}/chunks/{addr}"
    asked = time.time()
    result["asked"] += 1
    try:
        conn.request("GET", path, headers={"User-Agent": "swarm-measure"})
        r = conn.getresponse()
        body = r.read()
    except (OSError, http.client.HTTPException) as e:
        result["status"][type(e).__name__] = result["status"].get(type(e).__name__, 0) + 1
        conn.close()
        continue
    result["status"][str(r.status)] = result["status"].get(str(r.status), 0) + 1
    result["tx"] += len(f"GET {path} HTTP/1.1\r\nHost: {url.netloc}\r\nAccept-Encoding: identity\r\nUser-Agent: swarm-measure\r\n\r\n")
    result["rx"] += len(body) + sum(len(k) + len(v) + 4 for k, v in r.getheaders()) + 19
    if r.status == 200:
        result["got"] += 1
        result["payload"] += len(body)
        result["tookMs"].append(int((time.time() - asked) * 1000))
print(json.dumps(result))
