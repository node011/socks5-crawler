#!/usr/bin/env python3
# proxy_scraper.py — scrape free proxy lists, verify each proxy with a TLS-checked
# request, reject MITM / forged-cert / non-proxying entries, and report survivors with
# stability scoring.
#
# Sources:
#     geonode     https://proxylist.geonode.com/api/proxy-list — clean JSON,
#               elite/anonymous/transparent, sorted by responseTime, rich metadata.
#   proxyscrape https://api.proxyscrape.com/v2 — plain ip:port lists (socks5 + http).
#     both         (default) geonode first, then proxyscrape, de-duplicated.
#
# Why verification exists: free "proxy lists" are full of honeypots. A SOCKS5 endpoint
# that terminates TLS and serves a forged certificate (self-signed / expired / bogus
# issuer) is a man-in-the-middle, not a proxy. This script only accepts a proxy when a
# full TLS-verified request to the check URL succeeds end-to-end — a forged cert can
# never pass, because verifying the real api.ipify.org certificate proves the connection
# reached the real origin.
#
# It also transparently works around DNS sinkholing: if the local resolver returns an
# OpenDNS/abuse block page, it re-resolves the API host via 8.8.8.8 / 1.1.1.1 and
# connects with curl --resolve (keeping correct SNI/Host).
#
# Usage:
#    ./proxy_scraper.py                                   # both sources, socks5, 3 rounds
#   ./proxy_scraper.py --source both --protocol all     # everything
#   ./proxy_scraper.py --rounds 1 --limit 60           # fast single pass
#   ./proxy_scraper.py --out working.txt --json        # write file + JSON to stdout
#
# Requires: curl, dig (only for the DNS-bypass fallback). No third-party Python deps.

import argparse
import concurrent.futures
import json
import re
import subprocess
import sys

PROXY_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}:\d{1,5}$")
IP_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
RESOLVERS = ("8.8.8.8", "1.1.1.1")

PS_HOST = "api.proxyscrape.com"
PS_TMPL = ("https://{host}/v2/?request=displayproxies&protocol={proto}"
           "&timeout=10000&country=all&ssl=all&anonymity=all")
GN_HOST = "proxylist.geonode.com"
GN_TMPL = ("https://{host}/api/proxy-list?protocols={proto}&page=1&limit={limit}"
           "&sort_by=responseTime&sort_type=asc")

# (proto, "ip:port") -> {country, isp, anon, responseTime, upTime}
META = {}


def is_ip(s):
    return bool(IP_RE.match(s or ""))


def is_blocked(body):
    low = (body or "").lower()
    return ("opendns" in low) or ("ablock" in low) or ("block.opendns" in low)


def parse_proxies(body):
    seen, out = set(), []
    for line in (body or "").splitlines():
        line = line.strip()
        if PROXY_RE.match(line) and line not in seen:
            seen.add(line)
            out.append(line)
    return out


def run_curl(args, timeout):
    cmd = ["curl", "-sS", "--max-time", str(timeout)] + args
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout + 10)
        return r.stdout, r.stderr
    except subprocess.TimeoutExpired:
        return "", "timeout"
    except Exception as e:   # noqa: BLE001
        return "", str(e)


def resolve_via(host):
    """Resolve host through public resolvers, bypassing a sinkholing local DNS."""
    for res in RESOLVERS:
        try:
            out = subprocess.run(["dig", "+short", host, f"@{res}"],
                                 capture_output=True, text=True, timeout=8).stdout
        except Exception:   # noqa: BLE001
            continue
        for tok in out.split():
            if is_ip(tok):
                return tok
    return None


def _bypass_fetch(host, url, timeout):
    ip = resolve_via(host)
    if not ip:
        return "", "blocked (no resolver answer)"
    body, _ = run_curl(["--resolve", f"{host}:443:{ip}", url], timeout)
    return body, f"bypass:{ip}"


def fetch_proxyscrape(proto, limit, timeout, allow_bypass):
    url = PS_TMPL.format(host=PS_HOST, proto=proto)
    body, _ = run_curl([url], timeout)
    proxies = parse_proxies(body)
    if proxies:
        return proxies[:limit], "direct"
    if not allow_bypass:
        return [], ("blocked" if is_blocked(body) else "empty")
    body2, via = _bypass_fetch(PS_HOST, url, timeout)
    return parse_proxies(body2)[:limit], via


def geonode_extract(body):
    try:
        data = json.loads(body).get("data", [])
    except Exception:   # noqa: BLE001
        return None
    return data if isinstance(data, list) else None


def geonode_build(entries, proto, limit):
    out = []
    for it in entries[:limit]:
        ip = str(it.get("ip", "")).strip()
        port = str(it.get("port", "")).strip()
        p = f"{ip}:{port}"
        if not PROXY_RE.match(p):
            continue
        out.append(p)
        META[(proto, p)] = {
            "country": it.get("country") or "",
            "isp": it.get("isp") or "",
            "anon": it.get("anonymityLevel") or "",
            "responseTime": it.get("responseTime"),
            "upTime": it.get("upTime"),
        }
    return out


def fetch_geonode(proto, limit, timeout, allow_bypass):
    url = GN_TMPL.format(host=GN_HOST, proto=proto, limit=limit)
    body, _ = run_curl([url], timeout)
    entries = geonode_extract(body)
    if entries is not None:
        return geonode_build(entries, proto, limit), "direct"
    if not allow_bypass:
        return [], ("blocked" if is_blocked(body) else "empty")
    body2, via = _bypass_fetch(GN_HOST, url, timeout)
    entries2 = geonode_extract(body2)
    if entries2 is None:
        return [], "blocked"
    return geonode_build(entries2, proto, limit), via


def fetch_source(src, proto, limit, timeout, allow_bypass):
    """Fetch proxy candidates from a single source -> (proxies, via)."""
    if src == "geonode":
        return fetch_geonode(proto, limit, timeout, allow_bypass)
    return fetch_proxyscrape(proto, limit, timeout, allow_bypass)


def collect_candidates(source, protos, limit, timeout, allow_bypass):
    """Fetch from the selected source(s) and build a de-duplicated candidate list.

    source=both pulls geonode then proxyscrape; cross-source duplicates collapse.
    Returns (candidates, notes); candidates is a list of (proto, "ip:port").
    """
    srcs = {"geonode": ["geonode"], "proxyscrape": ["proxyscrape"],
            "both": ["geonode", "proxyscrape"]}[source]
    candidates, notes = [], []
    for proto in protos:
        for src in srcs:
            proxies, via = fetch_source(src, proto, limit, timeout, allow_bypass)
            notes.append(f"{src}/{proto}: {len(proxies)} via {via}")
            for p in proxies[:limit]:
                candidates.append((proto, p))
    seen, uniq = set(), []
    for c in candidates:
        if c not in seen:
            seen.add(c)
            uniq.append(c)
    return uniq, notes


def probe(proxy, proto, check_url, timeout, baseline):
    """One TLS-verified probe. Returns (status, egress, latency, detail)."""
    flag = "--socks5-hostname" if proto == "socks5" else "--proxy"
    try:
        r = subprocess.run(
            ["curl", "-sS", "--max-time", str(timeout), flag, proxy,
             "-w", "\n%{time_total}", check_url],
            capture_output=True, text=True, timeout=timeout + 10)
    except subprocess.TimeoutExpired:
        return ("fail", "", 0.0, "timeout")
    except Exception as e:   # noqa: BLE001
        return ("fail", "", 0.0, str(e)[:80])

    if r.returncode == 0 and r.stdout.strip():
        body, _, t = r.stdout.rpartition("\n")
        egress = body.strip()
        try:
            lat = float(t)
        except ValueError:
            lat = 0.0
        # Only flag "not really proxying" when both sides are IP-echo responses.
        if baseline and is_ip(egress) and is_ip(baseline) and egress == baseline:
            return ("suspect", egress, lat, "returns our own egress (not proxying)")
        return ("ok", egress, lat, "")

    err = (r.stderr or "").strip()
    first = err.splitlines()[0][:90] if err else f"exit {r.returncode}"
    if "certificate" in err.lower():
        return ("mitm", "", 0.0, first)   # forged / unverifiable cert -> reject
    return ("fail", "", 0.0, first)


def _meta_of(key):
    return META.get(key, {})


def main():
    ap = argparse.ArgumentParser(description="Scrape + verify free proxies (MITM-safe).")
    ap.add_argument("--source", choices=["geonode", "proxyscrape", "both"],
                    default="both")
    ap.add_argument("--protocol", choices=["socks5", "http", "all"], default="socks5")
    ap.add_argument("--limit", type=int, default=150, help="max candidates per source/proto")
    ap.add_argument("--workers", type=int, default=12)
    ap.add_argument("--timeout", type=int, default=12, help="per-request seconds")
    ap.add_argument("--rounds", type=int, default=3, help="stability probes per survivor")
    ap.add_argument("--check-url", default="https://api.ipify.org")
    ap.add_argument("--out", help="write surviving proxies here (TAB-separated)")
    ap.add_argument("--json", action="store_true", help="emit JSON to stdout")
    ap.add_argument("--no-bypass", action="store_true", help="disable DNS-bypass fallback")
    args = ap.parse_args()

    protos = ["socks5", "http"] if args.protocol == "all" else [args.protocol]

    # Direct egress baseline (for the "not really proxying" check).
    baseline_body, _ = run_curl([args.check_url], args.timeout)
    baseline = baseline_body.strip()
    if not is_ip(baseline):
        baseline = ""

    # 1. Fetch from the selected source(s); build a de-duplicated candidate list.
    candidates, notes = collect_candidates(
        args.source, protos, args.limit, 30, not args.no_bypass)

    if not candidates:
        print("No candidates fetched. " + "; ".join(notes), file=sys.stderr)
        sys.exit(2)

    # 2. Pass 1 — test everything once.
    state = {}   # (proto,proxy) -> dict(status, egress, lat, detail, passes, rounds)
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as ex:
        futs = {ex.submit(probe, p, proto, args.check_url, args.timeout, baseline):
                (proto, p) for proto, p in candidates}
        for fut in concurrent.futures.as_completed(futs):
            key = futs[fut]
            status, egress, lat, detail = fut.result()
            state[key] = {"status": status, "egress": egress, "lat": lat,
                          "detail": detail, "passes": 1 if status == "ok" else 0,
                          "rounds": 1}

    working = [k for k, v in state.items() if v["status"] == "ok"]

    # 3. Stability rounds — re-probe survivors up to --rounds total.
    for rnd in range(2, max(2, args.rounds + 1)):
        if not working:
            break
        with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as ex:
            futs = {ex.submit(probe, p, proto, args.check_url, args.timeout, baseline):
                    (proto, p) for proto, p in working}
            for fut in concurrent.futures.as_completed(futs):
                key = futs[fut]
                status, egress, lat, detail = fut.result()
                state[key]["rounds"] = rnd
                if status == "ok":
                    state[key]["passes"] += 1
                    state[key]["egress"], state[key]["lat"] = egress, lat
                else:
                    state[key]["status"] = status
                    state[key]["detail"] = detail

    total_rounds = max(1, args.rounds)
    bad = {k for k, v in state.items() if v["status"] in ("mitm", "suspect")}
    stable = [k for k in working if k not in bad and state[k]["passes"] >= total_rounds]
    flaky = [k for k in working if k not in bad and 0 < state[k]["passes"] < total_rounds]
    mitm = sorted(k for k, v in state.items() if v["status"] == "mitm")
    suspect = sorted(k for k, v in state.items() if v["status"] == "suspect")

    def sort_key(k):
        return (0 if k in stable else 1, state[k]["lat"])
    stable.sort(key=sort_key)
    flaky.sort(key=sort_key)

    # 4. Output.
    def row(k):
        v = state[k]
        m = _meta_of(k)
        return {"proto": k[0], "proxy": k[1], "country": m.get("country", ""),
                "isp": m.get("isp", ""), "anon": m.get("anon", ""),
                "egress": v["egress"], "latency": round(v["lat"], 2),
                "passes": f'{v["passes"]}/{v["rounds"]}',
                "src_responseTime": m.get("responseTime"), "src_upTime": m.get("upTime")}

    if args.json:
        payload = {"fetched": notes, "baseline_egress": baseline or None,
                   "tested": len(state),
                   "stable": [row(k) for k in stable],
                   "flaky": [row(k) for k in flaky],
                   "mitm_rejected": len(mitm), "suspect": len(suspect)}
        print(json.dumps(payload, indent=2))
    else:
        print("; ".join(notes))
        print(f"baseline egress: {baseline or 'unavailable'}   tested: {len(state)}")
        hdr = f'{"proto":6} {"proxy":24} {"cc":3} {"egress":16} {"lat":7} pass'
        print(f"\n=== STABLE ({len(stable)}) — passed all {total_rounds} round(s), TLS verified ===")
        print(hdr)
        for k in stable:
            v, m = state[k], _meta_of(k)
            print(f'{k[0]:6} {k[1]:24} {(m.get("country") or "-"):3} '
                  f'{v["egress"]:16} {v["lat"]:6.1f}s {v["passes"]}/{v["rounds"]}')
        if flaky:
            print(f"\n=== FLAKY ({len(flaky)}) — passed some rounds ===")
            print(hdr)
            for k in flaky:
                v, m = state[k], _meta_of(k)
                print(f'{k[0]:6} {k[1]:24} {(m.get("country") or "-"):3} '
                      f'{v["egress"]:16} {v["lat"]:6.1f}s {v["passes"]}/{v["rounds"]}')
        if mitm:
            print(f"\n=== MITM / forged-cert rejects ({len(mitm)}) — DO NOT USE ===")
            for k in mitm[:10]:
                print(f'{k[0]:6} {k[1]:24} {state[k]["detail"]}')
        if suspect:
            print(f"\n=== SUSPECT / not-proxying ({len(suspect)}) ===")
            for k in suspect[:10]:
                print(f'{k[0]:6} {k[1]:24} {state[k]["detail"]}')

    if args.out:
        with open(args.out, "w") as f:
            for k in stable + flaky:
                r = row(k)
                f.write(f'{r["proto"]}\t{r["proxy"]}\t{r["country"]}\t{r["egress"]}\t'
                        f'{r["latency"]}\t{r["passes"]}\n')
        print(f"\nwrote {len(stable) + len(flaky)} survivors to {args.out}")


if __name__ == "__main__":
    main()