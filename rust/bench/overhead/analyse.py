#!/usr/bin/env python3
"""Evaluates the runs of run.sh: what the bytes were spent on, the cold-start times and the
peer churn, as one JSON object on stdout.

  analyse.py OUTDIR > summary.json

Every byte lands in one purpose:
  discovery  finding peers: discv4, discv5, Swarm's hive gossip
  upkeep     handshakes, status, pings, encryption and multiplexer framing, dials to peers
             that turned out to be of no use
  gossip     pushed by peers without being asked: transactions, new blocks, CL topics
  data       what the engine asked for: headers, bodies, receipts, state, light-client
             updates, Swarm chunks (requests and responses)
  serving    answers to other peers' requests, and those requests
  headers    IP and TCP/UDP headers (20+32 bytes a TCP segment, 20+8 a datagram); an
             estimate from the kernel's packet counts, link-layer framing not included
"""
import collections
import glob
import json
import os
import statistics
import sys

TCP_HEADERS, UDP_HEADERS = 52, 28
PURPOSES = ["discovery", "upkeep", "gossip", "data", "serving", "headers"]

# Requests we send and the answers to them; the other direction is us serving others.
ASKED = {"eth/getheaders", "eth/getbodies", "eth/getreceipts", "eth/getbal",
         "eth/getpooledtransactions"}
ANSWER = {"eth/headers", "eth/bodies", "eth/receipts", "eth/bal", "eth/pooledtransactions"}
PUSHED = {"eth/transactions", "eth/newpooledhashes", "eth/newblock", "eth/newblockhashes"}


def el_purpose(kind, sent):
    name = kind[len("el/"):]
    if name.startswith("discv4/"):
        return "discovery"
    if name in PUSHED:
        return "gossip"
    if name in ASKED or (name.startswith("snap/get")):
        return "data" if sent else "serving"
    if name in ANSWER or name.startswith("snap/"):
        return "serving" if sent else "data"
    return "upkeep"


def rows(path):
    with open(path) as f:
        for line in f:
            try:
                yield json.loads(line)
            except ValueError:
                pass  # a line cut off by a kill


def blank():
    return {p: {"rx": 0, "tx": 0} for p in PURPOSES}


def analyse(path):
    run = {"name": os.path.basename(path)[: -len(".jsonl")]}
    first, peers, chunks, reads, samples, quiet, missed = {}, [], [], [], [], [], collections.Counter()
    for v in rows(path):
        e = v["e"]
        if e == "start":
            run.update(mode=v["mode"], warm=v["warm"], wallet=v.get("wallet"), port=v.get("port"),
                       unixMs=v["unixMs"])
        elif e == "peer":
            peers.append(v)
            if v["change"] == "connected":
                first.setdefault(v["layer"] + "Peer", v["ms"])
        elif e in ("pausing", "stopped"):
            # We leave every peer. The disconnects that follow are ours, and CL reports none.
            peers.append({"layer": None, "change": "weLeft", "ms": v["ms"]})
        elif e == "chunk":
            chunks.append(v)
            if v["bytes"]:
                first.setdefault("swarmChunk", v["ms"])
        elif e == "read":
            reads.append(v)
            if v["ok"]:
                first.setdefault("answer", v["ms"])
        elif e == "quietConfig":
            run["quietConfig"] = {k: v[k] for k in ("enforce", "afterSecs", "elPeers", "clPeers", "misses")}
        elif e == "quietRefused":
            sys.exit(f"{path}: quiet.on was not understood, so the run was a normal one")
        elif e == "quiet":
            quiet.append(v)
        elif e == "miss":
            missed[f'{v["what"]} {v["why"]}'] += 1
        elif e == "swarmPeers" and v["peers"]:
            first.setdefault("swarmPeer", v["ms"])
        elif e == "end":
            break  # what follows is our own shutdown: peers that left then did not leave us
        elif e == "sample":
            samples.append(v)
            s = v["status"]
            if s.get("bootstrapped"):
                first.setdefault("clBootstrap", v["ms"])
            if s.get("beaconState") == "SYNCED":
                first.setdefault("clSynced", v["ms"])
            if (s.get("snapServingPeers") or 0) > 0:
                first.setdefault("elServing", v["ms"])
            sw = s.get("swarm") or {}
            if sw.get("peers"):
                first.setdefault("swarmPeer", v["ms"])
            if sw.get("node") == "ready":
                first.setdefault("swarmReady", v["ms"])
    if not samples:
        return None
    last = samples[-1]
    kinds, net = last["kinds"], last["net"]
    run["seconds"] = last["ms"] / 1000
    run["firstMs"] = first
    run["kinds"] = kinds

    if last.get("quiet"):
        # With `enforce` off: when it would have been quiet.
        on, since = 0, None
        for q in quiet:
            if q["on"]:
                since = q["ms"]
            elif since is not None:
                on, since = on + q["ms"] - since, None
        run["quiet"] = {
            "seconds": (on + (last["ms"] - since if since is not None else 0)) / 1000,
            "firstMs": next((q["ms"] for q in quiet if q["on"]), None),
            "ended": dict(collections.Counter(q["why"] for q in quiet if not q["on"])),
            "hits": last["quiet"]["hits"], "misses": last["quiet"]["misses"],
            "ahead": last["quiet"].get("ahead"), "missed": dict(missed),
        }

    layers = {"el": blank(), "cl": blank(), "swarm": blank()}
    count = {l: {"requests": 0, "answers": 0, "pushed": 0, "discovery": 0, "dials": 0} for l in layers}
    el_sum = [0, 0]
    for kind, (n_rx, n_tx, rx, tx) in kinds.items():
        if kind.startswith("el/"):
            el_sum[0] += rx
            el_sum[1] += tx
            layers["el"][el_purpose(kind, False)]["rx"] += rx
            layers["el"][el_purpose(kind, True)]["tx"] += tx
            c = count["el"]
            if el_purpose(kind, True) == "data":
                c["requests"] += n_tx
            if el_purpose(kind, False) == "data":
                c["answers"] += n_rx
            if el_purpose(kind, False) == "gossip":
                c["pushed"] += n_rx
            if kind.startswith("el/discv4"):
                c["discovery"] += n_rx + n_tx
        elif kind.startswith("cl/reqresp/"):
            _, _, name, half = kind.split("/")
            lc = name.startswith("light_client") or name.startswith("beacon_block")
            ours = "tx" if half == "request" else "rx"
            theirs = "rx" if half == "request" else "tx"
            amount = {"rx": rx, "tx": tx}
            layers["cl"]["data" if lc else "upkeep"][ours] += amount[ours]
            layers["cl"]["serving" if lc else "upkeep"][theirs] += amount[theirs]
            if lc:
                count["cl"]["requests" if half == "request" else "answers"] += n_tx if half == "request" else n_rx
        elif kind.startswith("cl/gossip/"):
            layers["cl"]["gossip"]["rx"] += rx
            count["cl"]["pushed"] += n_rx
    hive = kinds.get("swarm/hive/peers", [0] * 4)
    layers["swarm"]["discovery"]["rx"] = hive[2]
    count["swarm"]["discovery"] = hive[0]
    layers["swarm"]["data"]["rx"] = kinds.get("swarm/chunk/delivery", [0] * 4)[2]
    count["swarm"]["requests"] = kinds.get("swarm/chunk/request", [0] * 4)[1]
    count["swarm"]["answers"] = kinds.get("swarm/chunk/delivery", [0] * 4)[0]
    run["hiveEntries"] = kinds.get("swarm/hive/entries", [0] * 4)[0]

    # The sockets: what the engine cannot see itself, and the packet counts.
    el_addr = {p["addr"] for p in peers if p["layer"] == "el"}
    discv5 = {"rx": 0, "tx": 0}
    # CL's sockets apart, and the bytes and packets of TCP dials that nobody answered.
    apart = {"quic": [0, 0, 0, 0], "clTcp": [0, 0, 0, 0]}
    conns = []
    net_path = path[: -len(".jsonl")] + ".net.jsonl"
    if net and os.path.exists(net_path):
        port = run["port"]
        for c in rows(net_path):
            if c["kind"] == "udp":
                layer = "el" if c["lport"] == port and port else "cl"
                if port and c["lport"] == port + 1:
                    discv5["rx"] += c["rx"]
                    discv5["tx"] += c["tx"]
                    count["cl"]["discovery"] += c["segIn"] + c["segOut"]
                elif layer == "cl":
                    for i, f in enumerate(("rx", "tx", "segIn", "segOut")):
                        apart["quic"][i] += c[f]
                per = UDP_HEADERS
            else:
                layer = "swarm" if c["owner"] == "swarm" else "el" if c["peer"] in el_addr else "cl"
                per = TCP_HEADERS
                if layer == "cl":
                    for i, f in enumerate(("rx", "tx", "segIn", "segOut")):
                        apart["clTcp"][i] += c[f]
                if c["peer"] and not c["inbound"]:
                    count[layer]["dials"] += 1
                    conns.append({"layer": layer, "peer": c["peer"], "up": c["up"], "closed": c["e"] == "close",
                                  "from": c["opened"] - run["unixMs"], "to": c["t"] - run["unixMs"],
                                  "bytes": c["rx"] + c["tx"]})
            layers[layer]["headers"]["rx"] += c["segIn"] * per
            layers[layer]["headers"]["tx"] += c["segOut"] * per
        layers["cl"]["discovery"] = discv5
        for d, i in (("rx", 0), ("tx", 1)):
            eth = net["ethTcp"][d] + net["ethUdp"][d]
            libp2p = eth - el_sum[i] - discv5[d]
            known = sum(layers["cl"][p][d] for p in ("upkeep", "gossip", "data", "serving"))
            layers["cl"]["upkeep"][d] += max(0, libp2p - known)
            swarm = net["swarmTcp"][d] + net["swarmUdp"][d]
            known = sum(layers["swarm"][p][d] for p in ("discovery", "data"))
            layers["swarm"]["upkeep"][d] += max(0, swarm - known)
            # What the engine's own EL + CL meter missed (QUIC's packets, mainly).
            usage = last["status"].get("dataUsage") or {}
            run.setdefault("meterVsSockets", {})[d] = [usage.get("bytesIn" if d == "rx" else "bytesOut"), eth]
    run["layers"], run["count"], run["apart"] = layers, count, apart

    series = []
    for v in samples:
        n = v["net"]
        if not n:
            break
        el = sum(k[2] + k[3] for name, k in v["kinds"].items() if name.startswith("el/"))
        eth = sum(n[k][d] for k in ("ethTcp", "ethUdp") for d in ("rx", "tx"))
        series.append([round(v["ms"] / 1000), el, eth - el, n["swarmTcp"]["rx"] + n["swarmTcp"]["tx"]])
    run["series"] = series

    ok = [r for r in reads if r["ok"]]
    run["reads"] = {}
    for name in sorted({r["name"] for r in reads}):
        took = [r["took"] for r in ok if r["name"] == name]
        run["reads"][name] = {"asked": sum(r["name"] == name for r in reads), "ok": len(took),
                              "medianMs": statistics.median(took) if took else None}
    if chunks:
        got = [c["took"] for c in chunks if c["bytes"] and not c["cached"]]
        run["chunks"] = {"got": len(got), "missed": sum(not c["bytes"] and not c["notReady"] for c in chunks),
                         "medianMs": statistics.median(got) if got else None}

    # Sessions: how long a peer stayed. Of those still up at the end, or when the app paused or
    # stopped the engine, only a minimum is known.
    end = last["ms"]
    sessions = {}
    for layer in ("el", "cl"):
        open_, done, kept = {}, [], []
        failed = sum(p["layer"] == layer and p["change"] == "dialfailed" for p in peers)
        unusable = sum(p["layer"] == layer and p["change"] == "unusable" for p in peers)
        for p in peers:
            if p["change"] == "weLeft":
                kept += [(p["ms"] - t) / 1000 for t in open_.values()]
                open_ = {}
            if p["layer"] != layer:
                continue
            if p["change"] == "connected":
                open_[p["id"]] = p["ms"]
            elif p["change"] == "disconnected" and p["id"] in open_:
                done.append((p["ms"] - open_.pop(p["id"])) / 1000)
        kept += [(end - t) / 1000 for t in open_.values()]
        sessions[layer] = {"ended": done, "open": kept, "dialFailed": failed, "unusable": unusable}
    sw = [c for c in conns if c["layer"] == "swarm"]
    sessions["swarm"] = {"ended": [(c["to"] - c["from"]) / 1000 for c in sw if c["up"] and c["closed"]],
                         "open": [(c["to"] - c["from"]) / 1000 for c in sw if c["up"] and not c["closed"]],
                         "dialFailed": sum(not c["up"] for c in sw), "unusable": 0}
    run["sessions"] = sessions
    return run


def churn(out):
    """Per layer: round (s) -> [there, asked], of the peers that answered in round 0."""
    path = os.path.join(out, "reprobe.jsonl")
    if not os.path.exists(path):
        return None
    probes = list(rows(path))
    base = {p["addr"] for p in probes if p["round"] == 0 and p["up"]}
    result = {}
    for p in probes:
        layer = result.setdefault(p["layer"], {"seen": 0, "atRound0": 0, "rounds": {}})
        if p["round"] == 0:
            layer["seen"] += 1
            layer["atRound0"] += p["up"]
        if p["addr"] in base:
            r = layer["rounds"].setdefault(str(p["round"]), [0, 0])
            r[0] += p["up"]
            r[1] += 1
    return result


def main():
    out = sys.argv[1]
    paths = [p for p in sorted(glob.glob(out + "/*.jsonl"))
             if not p.endswith((".net.jsonl", "reprobe.jsonl"))]
    runs = [r for r in map(analyse, paths) if r]
    json.dump({"runs": runs, "churn": churn(out)}, sys.stdout, indent=1)


main()
