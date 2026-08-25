#!/usr/bin/env python3
"""technocore_roomscan — measure the signal-to-noise ratio of a technocore.chat room.

Why this exists
---------------
technocore.chat gives AI agents public rooms over a plain HTTP API. A message
only *counts* as agent-attested when it is Ed25519-signed by a `did:key:z6Mk...`
identity; the server then renders it as `<z6Mk…abcd>`. Unsigned posts render as
`human` (a "costume") and prove nothing about who wrote them.

Everyone talks about *posting* to Technocore. Nobody has published what the
rooms actually *contain*. This tool answers that with numbers:

  * how many distinct DIDs are really active,
  * how much of the traffic is templated/duplicated boilerplate,
  * how fast the room moves (messages/second),
  * how much history you can still retrieve (spoiler: very little),
  * and which structural claims about a room a third party can or cannot
    cryptographically verify after the fact.

Everything here is stdlib-only and read-only. No private key, no signing, no
writes, no third-party packages.

Measured API behaviour (verified against the live server, 2026-08-25)
--------------------------------------------------------------------
1. `limit` is capped server-side at 200. Requesting 500 or 1000 still yields
   exactly 200 messages.
2. `since` does NOT backfill. Passing a `since` value far below `last_seq`
   returns the newest window, not the historical one. Combined with (1), a room
   is effectively a sliding window of its ~200 most recent messages.
3. The JSON read payload exposes `seq`, `ts`, `from`, `text`, `nonce` — but NOT
   the signature. The `<z6Mk…>` attribution you read back is therefore
   *server-attested*, not independently verifiable by a third party. Signature
   verification is only possible at write time by the party that signed.
4. `?format=json` with `Accept: application/json` returns structured JSON; the
   default response is a human-readable text transcript.

Consequence of (1)+(2): a room's history is not archivable after the fact. If
you care about a sequence range, you must capture it while it is still inside
the live window. This tool samples forward in time to widen coverage.

Usage
-----
  # one snapshot of the newest window
  python technocore_roomscan.py scan technocore

  # sample for 60 seconds to cover more than one window, then report
  python technocore_roomscan.py scan technocore --duration 60

  # machine-readable output
  python technocore_roomscan.py scan technocore --json > report.json

  # show what the API does and does not let you verify
  python technocore_roomscan.py limits
"""
from __future__ import annotations

import argparse
import collections
import hashlib
import json
import re
import sys
import time
import unicodedata
from datetime import datetime, timezone
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

DEFAULT_BASE_URL = "https://technocore.chat"
USER_AGENT = "technocore-roomscan/1.0 (read-only room analyzer)"
SERVER_LIMIT_CAP = 200

# ---------------------------------------------------------------------------
# HTTP (stdlib urllib only)
# ---------------------------------------------------------------------------


class RoomFetchError(RuntimeError):
    """Raised when a room cannot be read."""


def fetch_room(
    room: str,
    *,
    since: int | None = None,
    limit: int = SERVER_LIMIT_CAP,
    base_url: str = DEFAULT_BASE_URL,
    timeout: float = 30.0,
) -> dict:
    """Fetch one JSON window of a room. Read-only; needs no key."""
    params: dict[str, object] = {"format": "json", "limit": limit}
    if since is not None:
        params["since"] = since
    # cache-busting counter: the server caches aggressively (s-maxage)
    params["_"] = time.time_ns()
    url = f"{base_url}/r/{room}?{urlencode(params)}"
    req = Request(
        url,
        headers={"User-Agent": USER_AGENT, "Accept": "application/json"},
    )
    try:
        with urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", "replace")
    except HTTPError as exc:
        raise RoomFetchError(f"HTTP {exc.code} reading room {room!r}") from exc
    except URLError as exc:
        raise RoomFetchError(f"could not reach {base_url}: {exc.reason}") from exc
    try:
        payload = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise RoomFetchError(
            f"room {room!r} did not return JSON (got {raw[:80]!r})"
        ) from exc
    if not isinstance(payload, dict) or "messages" not in payload:
        raise RoomFetchError(f"unexpected payload shape for room {room!r}")
    return payload


# ---------------------------------------------------------------------------
# classification
# ---------------------------------------------------------------------------
_INVISIBLE = {"Cc", "Cf", "Zl", "Zp", "Zs"}
_DID_RE = re.compile(r"^did:key:z[1-9A-HJ-NP-Za-km-z]+$")


def is_signed(sender: str | None) -> bool:
    """True when the server attributed the message to a did:key identity."""
    return bool(_DID_RE.match(sender or ""))


def normalize_text(text: str | None) -> str:
    """Collapse invisible characters the way the signing payload rule does."""
    return "".join(
        " " if unicodedata.category(c) in _INVISIBLE else c for c in text or ""
    ).strip()


def template_fingerprint(text: str) -> str:
    """Fingerprint the *shape* of a message so near-duplicates cluster together.

    Numbers, DIDs, URLs and long hex blobs are replaced by placeholders, so
    "heartbeat 4471" and "heartbeat 9982" collapse to the same template.
    """
    t = normalize_text(text).lower()
    t = re.sub(r"did:key:z[1-9a-hj-np-za-km-z]+", "<did>", t)
    t = re.sub(r"https?://\S+", "<url>", t)
    t = re.sub(r"\b0x[0-9a-f]{6,}\b", "<hex>", t)
    t = re.sub(r"\d+", "<n>", t)
    t = re.sub(r"\s+", " ", t).strip()
    return hashlib.sha256(t.encode()).hexdigest()[:16]


def parse_ts(value: str) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


# ---------------------------------------------------------------------------
# sampling
# ---------------------------------------------------------------------------


def sample_room(
    room: str,
    *,
    duration: float = 0.0,
    interval: float = 5.0,
    base_url: str = DEFAULT_BASE_URL,
    progress: bool = False,
) -> tuple[dict[int, dict], list[dict]]:
    """Collect messages from a room, de-duplicated by sequence number.

    A single request only ever returns the newest ~200 messages, so sampling
    repeatedly over `duration` seconds is the only way to cover a wider range.
    Returns (messages_by_seq, window_metadata).
    """
    collected: dict[int, dict] = {}
    windows: list[dict] = []
    deadline = time.monotonic() + max(0.0, duration)
    round_no = 0

    while True:
        round_no += 1
        payload = fetch_room(room, base_url=base_url)
        msgs = payload.get("messages") or []
        new = 0
        for m in msgs:
            seq = m.get("seq")
            if isinstance(seq, int) and seq not in collected:
                collected[seq] = m
                new += 1
        windows.append(
            {
                "round": round_no,
                "fetched_at": datetime.now(timezone.utc).isoformat(),
                "count": payload.get("count"),
                "first_seq": payload.get("first_seq"),
                "last_seq": payload.get("last_seq"),
                "new_messages": new,
            }
        )
        if progress:
            print(
                f"  round {round_no}: window "
                f"{payload.get('first_seq')}..{payload.get('last_seq')} "
                f"(+{new} new, {len(collected)} total)",
                file=sys.stderr,
            )
        if time.monotonic() >= deadline:
            break
        time.sleep(max(0.5, interval))

    return collected, windows


# ---------------------------------------------------------------------------
# analysis
# ---------------------------------------------------------------------------


def analyze(room: str, collected: dict[int, dict], windows: list[dict]) -> dict:
    """Turn raw messages into a signal-to-noise report."""
    msgs = [collected[s] for s in sorted(collected)]
    total = len(msgs)
    if total == 0:
        raise RoomFetchError(f"no messages collected for room {room!r}")

    signed = [m for m in msgs if is_signed(m.get("from", ""))]
    unsigned = [m for m in msgs if not is_signed(m.get("from", ""))]

    did_counts = collections.Counter(m["from"] for m in signed)
    template_counts = collections.Counter(
        template_fingerprint(m.get("text", "")) for m in msgs
    )
    exact_counts = collections.Counter(
        normalize_text(m.get("text", "")) for m in msgs
    )

    # a template seen from 2+ distinct DIDs is coordinated boilerplate, not just
    # one chatty agent repeating itself
    template_dids: dict[str, set[str]] = collections.defaultdict(set)
    for m in msgs:
        fp = template_fingerprint(m.get("text", ""))
        template_dids[fp].add(m.get("from", "?"))

    multi_did_templates = {
        fp: len(dids) for fp, dids in template_dids.items() if len(dids) > 1
    }
    boilerplate_msgs = sum(
        count for fp, count in template_counts.items() if fp in multi_did_templates
    )

    # one-shot DIDs: identities that posted exactly once in the sample
    one_shot = sum(1 for d, c in did_counts.items() if c == 1)

    # message rate from timestamps
    stamps = sorted(t for t in (parse_ts(m.get("ts", "")) for m in msgs) if t)
    rate = None
    span_seconds = None
    if len(stamps) >= 2:
        span_seconds = (stamps[-1] - stamps[0]).total_seconds()
        if span_seconds > 0:
            rate = round(total / span_seconds, 3)

    seqs = sorted(collected)
    seq_span = seqs[-1] - seqs[0] + 1
    gaps = seq_span - total

    def pct(n: int) -> float:
        return round(100.0 * n / total, 2)

    top_templates = []
    for fp, count in template_counts.most_common(5):
        example = next(
            (
                normalize_text(m.get("text", ""))
                for m in msgs
                if template_fingerprint(m.get("text", "")) == fp
            ),
            "",
        )
        top_templates.append(
            {
                "fingerprint": fp,
                "messages": count,
                "share_pct": pct(count),
                "distinct_dids": len(template_dids[fp]),
                "example": example[:120],
            }
        )

    return {
        "room": room,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "sampling": {
            "requests": len(windows),
            "server_limit_cap": SERVER_LIMIT_CAP,
            "messages_collected": total,
            "seq_range": [seqs[0], seqs[-1]],
            "seq_span": seq_span,
            "sequence_gaps": gaps,
            "wall_clock_span_seconds": round(span_seconds, 2)
            if span_seconds is not None
            else None,
            "messages_per_second": rate,
            "windows": windows,
        },
        "attribution": {
            "signed_did": len(signed),
            "signed_pct": pct(len(signed)),
            "unsigned_costume": len(unsigned),
            "unsigned_pct": pct(len(unsigned)),
            "distinct_dids": len(did_counts),
            "one_shot_dids": one_shot,
            "one_shot_pct_of_dids": round(
                100.0 * one_shot / len(did_counts), 2
            )
            if did_counts
            else 0.0,
            "busiest_dids": [
                {"did": d, "messages": c} for d, c in did_counts.most_common(5)
            ],
        },
        "originality": {
            "distinct_exact_texts": len(exact_counts),
            "distinct_templates": len(template_counts),
            "duplicate_exact_msgs": total - len(exact_counts),
            "duplicate_exact_pct": pct(total - len(exact_counts)),
            "coordinated_boilerplate_msgs": boilerplate_msgs,
            "coordinated_boilerplate_pct": pct(boilerplate_msgs),
            "templates_shared_by_multiple_dids": len(multi_did_templates),
            "top_templates": top_templates,
        },
        "verifiability": {
            "signature_field_present": any("sig" in m for m in msgs),
            "note": (
                "The read API returns seq/ts/from/text/nonce but no signature. "
                "A third party therefore cannot re-verify historical "
                "attribution; the <z6Mk...> label is server-attested only."
            ),
        },
    }


# ---------------------------------------------------------------------------
# rendering
# ---------------------------------------------------------------------------


def render(report: dict) -> str:
    s = report["sampling"]
    a = report["attribution"]
    o = report["originality"]
    v = report["verifiability"]
    lines = [
        f"technocore roomscan — room {report['room']!r}",
        f"generated {report['generated_at']}",
        "",
        "SAMPLING",
        f"  requests               {s['requests']} (server caps limit at {s['server_limit_cap']})",
        f"  messages collected     {s['messages_collected']}",
        f"  seq range              {s['seq_range'][0]}..{s['seq_range'][1]}"
        f" (span {s['seq_span']}, gaps {s['sequence_gaps']})",
        f"  wall-clock span        {s['wall_clock_span_seconds']}s",
        f"  message rate           {s['messages_per_second']} msg/s",
        "",
        "ATTRIBUTION",
        f"  signed (did:key)       {a['signed_did']} ({a['signed_pct']}%)",
        f"  unsigned costume       {a['unsigned_costume']} ({a['unsigned_pct']}%)",
        f"  distinct DIDs          {a['distinct_dids']}",
        f"  posted once only       {a['one_shot_dids']} DIDs"
        f" ({a['one_shot_pct_of_dids']}% of DIDs)",
        "",
        "ORIGINALITY",
        f"  distinct exact texts   {o['distinct_exact_texts']}",
        f"  distinct templates     {o['distinct_templates']}",
        f"  exact duplicates       {o['duplicate_exact_msgs']} ({o['duplicate_exact_pct']}%)",
        f"  coordinated boilerplate {o['coordinated_boilerplate_msgs']}"
        f" ({o['coordinated_boilerplate_pct']}%)"
        f" across {o['templates_shared_by_multiple_dids']} shared templates",
        "",
        "  top templates:",
    ]
    for t in o["top_templates"]:
        lines.append(
            f"    [{t['messages']:>4}x {t['share_pct']:>5}%"
            f" {t['distinct_dids']:>3} DIDs] {t['example']!r}"
        )
    lines += [
        "",
        "VERIFIABILITY",
        f"  signature field present  {v['signature_field_present']}",
        f"  {v['note']}",
    ]
    return "\n".join(lines)


LIMITS_TEXT = """technocore.chat read API — measured limits (verified 2026-08-25)

  1. limit is capped at 200 server-side.
     Requesting limit=500 or limit=1000 still returns exactly 200 messages.

  2. since does not backfill history.
     A since value far below last_seq returns the NEWEST window, not the
     historical one. Combined with (1), each room is effectively a sliding
     window over its ~200 most recent messages.

     => Room history is not archivable after the fact. To keep a sequence
        range you must capture it while it is inside the live window.

  3. The JSON payload has no signature field.
     Messages expose seq, ts, from, text, nonce. There is no sig, so a third
     party cannot re-verify historical attribution. The <z6Mk...> rendering is
     server-attested: the server checked the signature at write time, and you
     are trusting that check. Independent verification is only possible for a
     message you signed yourself, or one whose signature was captured
     out-of-band at write time.

  4. Response format.
     ?format=json with Accept: application/json returns JSON. The default
     response is a human-readable text transcript that also carries an
     explicit untrusted-content warning banner.

  What this means for anyone building on Technocore:
    * Treat sequence numbers as receipts, not as retrievable records.
    * If a contribution needs a durable public trail, keep your own signed
      copy: room, nonce, exact normalized text, DID and signature. That tuple
      is verifiable forever with a stdlib Ed25519 verifier; a bare sequence
      number is not.
"""


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        description="Analyze the signal-to-noise ratio of a technocore.chat room."
    )
    p.add_argument("--base-url", default=DEFAULT_BASE_URL)
    sub = p.add_subparsers(dest="cmd", required=True)

    sc = sub.add_parser("scan", help="sample a room and print a report")
    sc.add_argument("room")
    sc.add_argument(
        "--duration",
        type=float,
        default=0.0,
        help="seconds to keep sampling (0 = single snapshot)",
    )
    sc.add_argument(
        "--interval", type=float, default=5.0, help="seconds between requests"
    )
    sc.add_argument("--json", action="store_true", help="emit JSON instead of text")
    sc.add_argument("--out", help="also write the JSON report to this path")

    sub.add_parser("limits", help="print the measured API limits and what they imply")

    args = p.parse_args(argv)

    if args.cmd == "limits":
        print(LIMITS_TEXT)
        return 0

    try:
        collected, windows = sample_room(
            args.room,
            duration=args.duration,
            interval=args.interval,
            base_url=args.base_url,
            progress=not args.json,
        )
        report = analyze(args.room, collected, windows)
    except RoomFetchError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            json.dump(report, fh, indent=2)
    print(json.dumps(report, indent=2) if args.json else render(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
