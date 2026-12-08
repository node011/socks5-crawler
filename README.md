# socks5-crawler

Scrapes free proxy lists, verifies every candidate with a TLS-validated request, and reports only the survivors that genuinely proxy. MITM / forged-cert honeypots and non-proxying endpoints are rejected. Multi-round stability scoring separates consistently-working proxies from flaky ones.

Sources: **GeoNode** (`proxylist.geonode.com`, clean JSON with country/isp/upTime metadata) and **proxyscrape** (`api.proxyscrape.com/v2`, plain ip:port lists).

## How it works

1. **Fetch** candidates from the selected source(s), de-duplicated across sources.
2. **Verify** each proxy with a full certificate-validation HTTPS request to the check URL (default `https://api.ipify.org`):
   - Forged / self-signed / unverifiable certificates (MITM honeypots) are **rejected**.
   - Endpoints that return your own egress IP (not really proxying) are flagged **suspect**.
3. **Stability**: survivors are probed `--rounds` times. `stable` = passed all rounds, `flaky` = passed some.
4. **DNS bypass**: if a source API is DNS-sinkholed (OpenDNS block page), the script re-resolves it via `8.8.8.8` / `1.1.1.1` and connects with `curl --resolve` (SNI/Host preserved). Disable with `--no-bypass`.

Verifying the real `api.ipify.org` certificate is what proves the connection reaches the true origin: a forged cert fails validation and is dropped.

## Requirements

- Python 3 (standard library only, no pip installs)
- `curl`
- `dig` (only for the DNS-bypass fallback)

## Usage

```
./proxy_scraper.py [options]
```

| Flag | Default | Description |
|------|---------|-------------|
| `--source` | `both` | `geonode`, `proxyscrape`, or `both` |
| `--protocol` | `socks5` | `socks5`, `http`, or `all` |
| `--limit` | `150` | max candidates per source/proto |
| `--workers` | `12` | concurrent probes |
| `--timeout` | `12` | per-request seconds |
| `--rounds` | `3` | stability probes per survivor |
| `--check-url` | `https://api.ipify.org` | URL read to detect the egress IP |
| `--out FILE` | - | write survivors (TAB-separated) to FILE |
| `--json` | off | emit JSON to stdout instead of the table |
| `--no-bypass` | off | disable the DNS-bypass fallback |

## Examples

Scrape both sources for SOCKS5 and print the table:

```
./proxy_scraper.py --protocol socks5
```

GeoNode only, 400 candidates, 2 stability rounds, save survivors:

```
./proxy_scraper.py --source geonode --protocol socks5 \
    --limit 400 --workers 24 --rounds 2 --timeout 14 \
    --out socks5.txt
```

JSON output (pipe into `jq`):

```
./proxy_scraper.py --source geonode --protocol socks5 --limit 100 --rounds 3 --json
```

HTTP proxies instead of SOCKS5:

```
./proxy_scraper.py --protocol http --limit 200
```

Both protocols in one run:

```
./proxy_scraper.py --protocol all --limit 200
```

## Output

The table has four sections: **STABLE**, **FLAKY**, **MITM / forged-cert rejects**, and **SUSPECT / not-proxying**.

`--out` writes survivors TAB-separated, six columns:

```
proto   proxy   country   egress   latency   passes
```

`passes` is `passed/rounds` (e.g. `2/2`). Extract a paste-ready stable host:port list:

```
# set r to the number of rounds you ran with
awk -F'\t' -v r=2 '$6==r"/"r {print $2}' socks5.txt
```

## Notes

- Free proxy lists churn fast. Re-run before a long session if the pool goes stale.
- Only TLS-verified connections are accepted, so a survivor genuinely reaches the origin.
- GeoNode entries keep `country` / `isp` / `upTime` metadata, preserved in the JSON output.
