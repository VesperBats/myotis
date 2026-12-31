#!/usr/bin/env python3
"""Peer churn: is a peer that was there still there later?

  reprobe.py OUTDIR [--rounds 0,900,3600,10800,21600,43200,86400]

Takes every peer the runs in OUTDIR held a TCP connection to (netshim.c's lines) and opens a
TCP connection to each again, at the given seconds from now. Nothing is sent. A peer counts
as there when it accepts, so a full node that would refuse us a session still counts: this
measures nodes that went away or changed address, not nodes that are busy. Each round is one
line per peer in OUTDIR/reprobe.jsonl.
"""
import argparse
import asyncio
import glob
import json
import os
import time


def parsed(line):
    try:
        return json.loads(line)
    except ValueError:
        return None  # cut off: the run still writes, or was killed


def peers(out):
    """address -> (layer, when last connected)."""
    el = set()
    for path in glob.glob(out + "/*.jsonl"):
        if path.endswith((".net.jsonl", "reprobe.jsonl")):
            continue
        with open(path) as f:
            for line in f:
                v = parsed(line)
                if v and v["e"] == "peer" and v["layer"] == "el":
                    el.add(v["addr"])
    seen = {}
    for path in glob.glob(out + "/*.net.jsonl"):
        with open(path) as f:
            for line in f:
                v = parsed(line)
                if not v or v["kind"] != "tcp" or v["inbound"] or not v["up"] or not v["rx"]:
                    continue
                layer = "swarm" if v["owner"] == "swarm" else "el" if v["peer"] in el else "cl"
                last = v["t"] / 1000
                if v["peer"] not in seen or seen[v["peer"]][1] < last:
                    seen[v["peer"]] = (layer, last)
    return seen


async def there(addr, limit):
    host, port = addr.rsplit(":", 1)
    async with limit:
        for _ in range(2):  # one lost SYN is not a peer gone
            try:
                _, w = await asyncio.wait_for(asyncio.open_connection(host.strip("[]"), int(port)), 8)
                w.close()
                return True
            except (OSError, asyncio.TimeoutError):
                pass
        return False


async def main():
    p = argparse.ArgumentParser()
    p.add_argument("out")
    p.add_argument("--rounds", default="0,900,3600,10800,21600,43200,86400")
    a = p.parse_args()
    known = peers(a.out)
    print(len(known), "peers", flush=True)
    start = time.time()
    limit = asyncio.Semaphore(50)
    for at in sorted(int(r) for r in a.rounds.split(",")):
        await asyncio.sleep(max(0, start + at - time.time()))
        now = time.time()
        up = await asyncio.gather(*(there(addr, limit) for addr in known))
        with open(os.path.join(a.out, "reprobe.jsonl"), "a") as f:
            for (addr, (layer, last)), ok in zip(known.items(), up):
                f.write(json.dumps({"round": at, "t": int(now), "addr": addr, "layer": layer,
                                    "sinceSeen": int(now - last), "up": ok}) + "\n")
        print(f"round {at}s: {sum(up)}/{len(up)}", flush=True)


asyncio.run(main())
