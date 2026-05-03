#!/usr/bin/env python3
"""
proxy_tester.py — standalone local port of the FastPing.it proxy analyser.

Reads a proxy list (local file or URL) where each line is

    type://ip:port      type ∈ {http, https, socks4, socks5}

tests each proxy concurrently by routing a request *through* it to a
reflector endpoint that echoes back the connecting IP and headers, then
applies the same classification logic from the original Flask service:

    * anonymity_level  -> transparent | anonymous | elite
    * speed_hint       -> fast | medium | slow

Working proxies are written sorted by latency to a plain text file in the
same `type://ip:port` format; full per-proxy analysis is written to JSON.

Defaults:
    input        https://raw.githubusercontent.com/iplocate/free-proxy-list/main/all-proxies.txt
    output       working-proxies.txt
    json output  proxy-results.json
    target       https://httpbin.org/anything
    concurrency  50
    timeout      10s

Examples:
    python proxy_tester.py                       # fetch default github list
    python proxy_tester.py -i ./my-list.txt      # use a local file
    python proxy_tester.py --save-list cache.txt # also save fetched list locally
    python proxy_tester.py -c 200 -t 5           # 200 concurrent, 5s timeout
"""
from __future__ import annotations

import argparse
import asyncio
import ipaddress
import json
import re
import sys
import time
from dataclasses import dataclass, asdict, field
from pathlib import Path
from typing import Any, Optional

import aiohttp
from aiohttp import ClientTimeout
from aiohttp_socks import (
    ProxyConnector,
    ProxyConnectionError,
    ProxyError,
    ProxyTimeoutError,
)

# type://ip:port — one of four schemes, IPv4 octets, 1-5 digit port.
PROXY_RE = re.compile(
    r"^(https?|socks[45])://(\d{1,3}(?:\.\d{1,3}){3}):(\d{1,5})$"
)

DEFAULT_SOURCE = (
    "https://raw.githubusercontent.com/iplocate/free-proxy-list/"
    "main/all-proxies.txt"
)
DEFAULT_TARGET = "https://httpbin.org/anything"
ORIGIN_PROBE_URL = "https://api.ipify.org?format=json"
USER_AGENT = "proxy-tester/1.0"

# Speed tier thresholds (ms) — preserved exactly from the original service.
SPEED_FAST_MS = 200
SPEED_MEDIUM_MS = 800

# Header names that, if present on the reflected response, indicate the
# proxy is identifiable as a proxy (i.e. not "elite"). Lowercase comparison.
PROXY_IDENTIFYING_HEADERS = {
    "via",
    "forwarded",
    "x-forwarded-for",
    "x-forwarded-host",
    "x-forwarded-proto",
    "x-real-ip",
    "x-proxy-id",
    "proxy-connection",
    "x-bluecoat-via",
}


# ---------------------------------------------------------------------------
# data model
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class ProxyEntry:
    scheme: str        # http | https | socks4 | socks5
    host: str
    port: int

    @property
    def url(self) -> str:
        return f"{self.scheme}://{self.host}:{self.port}"

    @property
    def connector_url(self) -> str:
        """
        URL used when constructing the aiohttp_socks ProxyConnector.

        'https'-tagged entries in free proxy lists almost always mean
        'HTTP CONNECT proxy that supports HTTPS targets' rather than
        literal TLS-to-proxy, so we connect plain HTTP. SOCKS schemes
        pass through unchanged.
        """
        scheme = "http" if self.scheme in ("http", "https") else self.scheme
        return f"{scheme}://{self.host}:{self.port}"


@dataclass
class ProxyResult:
    proxy: str                                    # original "scheme://ip:port"
    scheme: str
    ok: bool
    latency_ms: Optional[float] = None
    connecting_ip: Optional[str] = None
    client_ip_from_headers: Optional[str] = None
    anonymity_level: Optional[str] = None         # transparent|anonymous|elite
    speed_hint: Optional[str] = None              # fast|medium|slow
    headers_received: dict[str, str] = field(default_factory=dict)
    http_status: Optional[int] = None
    error: Optional[str] = None


# ---------------------------------------------------------------------------
# analysis primitives — ported from the original service
# ---------------------------------------------------------------------------

def get_client_ip_from_headers(headers: dict[str, str]) -> Optional[str]:
    """
    Port of the original `get_client_ip` — given headers seen by the
    reflector, return the first non-private IP from X-Forwarded-For,
    else None.
    """
    xff = headers.get("X-Forwarded-For") or headers.get("x-forwarded-for")
    if not xff:
        return None
    ips = [ip.strip() for ip in xff.split(",")]
    for ip_str in ips:
        try:
            if not ipaddress.ip_address(ip_str).is_private:
                return ip_str
        except ValueError:
            continue
    return ips[0] if ips else None


def determine_anonymity(
    reflected_headers: dict[str, str],
    reflected_origin: Optional[str],
    our_origin_ip: Optional[str],
) -> str:
    """
    Three-tier classifier matching the original service's intent. The
    dead branch in the original (`proxy_ip` always == `connecting_ip`)
    is corrected here by comparing against the real origin IP detected
    at startup.

        transparent : our real IP appears in the reflected origin or
                      any forwarding header — proxy is leaking us.
        anonymous   : no leak of our real IP, but the request carries
                      proxy-identifying headers (Via, X-Forwarded-*).
        elite       : reflected origin matches the proxy and no
                      proxy-identifying headers are present.
    """
    headers_lower = {k.lower(): v for k, v in reflected_headers.items()}

    if our_origin_ip:
        leaked_in_origin = (
            reflected_origin is not None and our_origin_ip in reflected_origin
        )
        leaked_in_headers = any(
            our_origin_ip in v for v in headers_lower.values()
        )
        if leaked_in_origin or leaked_in_headers:
            return "transparent"

    if any(h in headers_lower for h in PROXY_IDENTIFYING_HEADERS):
        return "anonymous"

    return "elite"


def determine_speed(latency_ms: float) -> str:
    """Port of the original — same thresholds, fed actual RTT this time."""
    if latency_ms < SPEED_FAST_MS:
        return "fast"
    if latency_ms < SPEED_MEDIUM_MS:
        return "medium"
    return "slow"


# ---------------------------------------------------------------------------
# input handling
# ---------------------------------------------------------------------------

def parse_proxy_line(line: str) -> Optional[ProxyEntry]:
    """Parse one `type://ip:port` line, returning None if malformed."""
    m = PROXY_RE.match(line)
    if not m:
        return None
    scheme, host, port_str = m.group(1), m.group(2), m.group(3)
    if any(int(o) > 255 for o in host.split(".")):
        return None
    port = int(port_str)
    if not (1 <= port <= 65535):
        return None
    return ProxyEntry(scheme=scheme, host=host, port=port)


def parse_proxies(text: str) -> list[ProxyEntry]:
    """Parse a multi-line proxy list, dedupe, drop blanks/comments/garbage."""
    proxies: list[ProxyEntry] = []
    skipped = 0
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        entry = parse_proxy_line(line)
        if entry is None:
            skipped += 1
            continue
        proxies.append(entry)
    if skipped:
        print(f"[!] skipped {skipped} malformed line(s)", file=sys.stderr)
    seen: set[tuple[str, str, int]] = set()
    unique: list[ProxyEntry] = []
    for p in proxies:
        key = (p.scheme, p.host, p.port)
        if key not in seen:
            seen.add(key)
            unique.append(p)
    return unique


def looks_like_url(s: str) -> bool:
    return "://" in s


async def fetch_text(url: str, timeout: float = 15.0) -> str:
    """Fetch a URL as text. Raises on network or non-2xx errors."""
    headers = {"User-Agent": USER_AGENT}
    async with aiohttp.ClientSession(
        timeout=ClientTimeout(total=timeout), headers=headers,
    ) as s:
        async with s.get(url) as r:
            r.raise_for_status()
            return await r.text()


async def load_input(source: str, save_to: Optional[Path]) -> list[ProxyEntry]:
    """Load proxies from either a URL or a local file path."""
    if looks_like_url(source):
        print(f"[i] fetching proxy list from {source}")
        text = await fetch_text(source)
        if save_to is not None:
            save_to.write_text(text, encoding="utf-8")
            print(f"[i] saved fetched list to {save_to}")
    else:
        path = Path(source)
        if not path.is_file():
            raise FileNotFoundError(f"input file not found: {source}")
        text = path.read_text(encoding="utf-8")
    return parse_proxies(text)


# ---------------------------------------------------------------------------
# tester
# ---------------------------------------------------------------------------

async def get_origin_ip() -> Optional[str]:
    """Detect our real outbound IP so we can flag transparent proxies."""
    try:
        async with aiohttp.ClientSession(timeout=ClientTimeout(total=5)) as s:
            async with s.get(ORIGIN_PROBE_URL) as r:
                if r.status != 200:
                    return None
                data = await r.json()
                return data.get("ip")
    except Exception:
        return None


async def test_proxy(
    sem: asyncio.Semaphore,
    entry: ProxyEntry,
    target_url: str,
    our_origin_ip: Optional[str],
    timeout: float,
) -> ProxyResult:
    """Route a single GET through `entry` to `target_url` and analyse echo."""
    async with sem:
        start = time.monotonic()
        try:
            connector = ProxyConnector.from_url(entry.connector_url)
            timeout_cfg = ClientTimeout(total=timeout)
            async with aiohttp.ClientSession(
                connector=connector,
                timeout=timeout_cfg,
                headers={"User-Agent": USER_AGENT},
            ) as session:
                async with session.get(target_url) as r:
                    latency_ms = (time.monotonic() - start) * 1000
                    if r.status != 200:
                        return ProxyResult(
                            proxy=entry.url, scheme=entry.scheme, ok=False,
                            latency_ms=latency_ms, http_status=r.status,
                            error=f"HTTP {r.status}",
                        )
                    try:
                        data = await r.json(content_type=None)
                    except Exception as e:
                        return ProxyResult(
                            proxy=entry.url, scheme=entry.scheme, ok=False,
                            latency_ms=latency_ms, http_status=r.status,
                            error=f"non-JSON response: {type(e).__name__}",
                        )

                    reflected_headers: dict[str, str] = (
                        data.get("headers", {}) or {}
                    )
                    reflected_origin: Optional[str] = (
                        data.get("origin") or data.get("connecting_ip")
                    )
                    if reflected_origin:
                        connecting_ip = reflected_origin.split(",")[0].strip()
                    else:
                        connecting_ip = None

                    anonymity = determine_anonymity(
                        reflected_headers, reflected_origin, our_origin_ip,
                    )
                    speed = determine_speed(latency_ms)
                    client_ip = get_client_ip_from_headers(reflected_headers)

                    return ProxyResult(
                        proxy=entry.url,
                        scheme=entry.scheme,
                        ok=True,
                        latency_ms=latency_ms,
                        connecting_ip=connecting_ip,
                        client_ip_from_headers=client_ip,
                        anonymity_level=anonymity,
                        speed_hint=speed,
                        headers_received=reflected_headers,
                        http_status=r.status,
                    )
        except asyncio.TimeoutError:
            return ProxyResult(
                proxy=entry.url, scheme=entry.scheme, ok=False, error="timeout",
            )
        except ProxyTimeoutError:
            return ProxyResult(
                proxy=entry.url, scheme=entry.scheme, ok=False,
                error="proxy handshake timeout",
            )
        except ProxyConnectionError:
            return ProxyResult(
                proxy=entry.url, scheme=entry.scheme, ok=False,
                error="proxy unreachable",
            )
        except ProxyError as e:
            return ProxyResult(
                proxy=entry.url, scheme=entry.scheme, ok=False,
                error=f"proxy error: {e}",
            )
        except aiohttp.ClientError as e:
            return ProxyResult(
                proxy=entry.url, scheme=entry.scheme, ok=False,
                error=type(e).__name__,
            )
        except Exception as e:
            return ProxyResult(
                proxy=entry.url, scheme=entry.scheme, ok=False,
                error=f"{type(e).__name__}: {e}",
            )


async def run_all(
    proxies: list[ProxyEntry],
    target_url: str,
    concurrency: int,
    timeout: float,
    origin_ip: Optional[str],
) -> list[ProxyResult]:
    if origin_ip:
        print(f"[i] your origin IP appears to be {origin_ip}")
    else:
        print("[!] couldn't determine origin IP — transparency check degraded")
    print(f"[i] reflector endpoint: {target_url}")

    counts: dict[str, int] = {}
    for p in proxies:
        counts[p.scheme] = counts.get(p.scheme, 0) + 1
    breakdown = ", ".join(f"{k}: {v}" for k, v in sorted(counts.items()))
    print(f"[i] scheme breakdown — {breakdown}")
    print()

    sem = asyncio.Semaphore(concurrency)
    tasks = [test_proxy(sem, p, target_url, origin_ip, timeout) for p in proxies]
    results: list[ProxyResult] = []
    for coro in asyncio.as_completed(tasks):
        r = await coro
        results.append(r)
        if r.ok:
            lat = (
                f"{r.latency_ms:7.1f} ms"
                if r.latency_ms is not None else "    -   "
            )
            anon = (r.anonymity_level or "?").upper()
            speed = (r.speed_hint or "?").upper()
            seen = r.connecting_ip or "?"
            print(
                f"  + {r.proxy:<32} {lat}  "
                f"[{anon:<11} {speed:<6}]  -> {seen}"
            )
        else:
            print(f"  - {r.proxy:<32} {r.error}")
    return results


# ---------------------------------------------------------------------------
# output
# ---------------------------------------------------------------------------

def write_working(results: list[ProxyResult], path: Path) -> int:
    working = sorted(
        (r for r in results if r.ok),
        key=lambda r: r.latency_ms if r.latency_ms is not None else float("inf"),
    )
    payload = "\n".join(r.proxy for r in working)
    path.write_text(payload + ("\n" if payload else ""), encoding="utf-8")
    return len(working)


def write_json(
    results: list[ProxyResult],
    path: Path,
    source: str,
    target_url: str,
    our_origin_ip: Optional[str],
) -> None:
    payload: dict[str, Any] = {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "source": source,
        "reflector": target_url,
        "our_origin_ip": our_origin_ip,
        "total": len(results),
        "working": sum(1 for r in results if r.ok),
        "results": [asdict(r) for r in results],
    }
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")


# ---------------------------------------------------------------------------
# entry
# ---------------------------------------------------------------------------

async def _amain(args: argparse.Namespace) -> tuple[
    list[ProxyResult], Optional[str], list[ProxyEntry]
]:
    save_to = args.save_list
    proxies = await load_input(args.input, save_to)
    if not proxies:
        return [], None, []
    print(
        f"[i] loaded {len(proxies)} proxies "
        f"— concurrency={args.concurrency}, timeout={args.timeout}s"
    )
    origin_ip = await get_origin_ip()
    results = await run_all(
        proxies, args.target_url, args.concurrency, args.timeout, origin_ip,
    )
    return results, origin_ip, proxies


def main() -> int:
    ap = argparse.ArgumentParser(
        description="Standalone proxy list tester with SOCKS4/SOCKS5/HTTP/HTTPS support",
    )
    ap.add_argument(
        "-i", "--input", default=DEFAULT_SOURCE,
        help="proxy list — local path OR URL (default: github iplocate/free-proxy-list)",
    )
    ap.add_argument(
        "-o", "--output", type=Path, default=Path("working-proxies.txt"),
        help="working proxies, sorted by latency (default: working-proxies.txt)",
    )
    ap.add_argument(
        "-j", "--json-output", type=Path, default=Path("proxy-results.json"),
        help="full per-proxy JSON results (default: proxy-results.json)",
    )
    ap.add_argument(
        "-s", "--save-list", type=Path, default=None,
        help="when input is a URL, also save the fetched list to this path",
    )
    ap.add_argument(
        "-u", "--target-url", default=DEFAULT_TARGET,
        help=f"reflector endpoint that echoes origin + headers "
             f"(default: {DEFAULT_TARGET})",
    )
    ap.add_argument(
        "-c", "--concurrency", type=int, default=50,
        help="max concurrent tests (default: 50)",
    )
    ap.add_argument(
        "-t", "--timeout", type=float, default=10.0,
        help="per-proxy timeout in seconds (default: 10)",
    )
    args = ap.parse_args()

    t0 = time.monotonic()
    try:
        results, origin_ip, _ = asyncio.run(_amain(args))
    except FileNotFoundError as e:
        print(f"[!] {e}", file=sys.stderr)
        return 1
    except aiohttp.ClientError as e:
        print(f"[!] failed to fetch input: {e}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\n[!] interrupted", file=sys.stderr)
        return 130
    elapsed = time.monotonic() - t0

    if not results:
        print("[!] no valid proxies loaded", file=sys.stderr)
        return 1

    n_ok = sum(1 for r in results if r.ok)
    n_elite = sum(1 for r in results if r.anonymity_level == "elite")
    n_anon = sum(1 for r in results if r.anonymity_level == "anonymous")
    n_trans = sum(1 for r in results if r.anonymity_level == "transparent")
    print()
    print(
        f"[i] done in {elapsed:.1f}s — {n_ok}/{len(results)} working "
        f"(elite: {n_elite}, anonymous: {n_anon}, transparent: {n_trans})"
    )

    written = write_working(results, args.output)
    write_json(results, args.json_output, args.input, args.target_url, origin_ip)
    print(f"[i] wrote {written} working proxies to {args.output}")
    print(f"[i] wrote full results to {args.json_output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
