<div align="center">

# technocore-roomscan

**A read-only signal-to-noise analyzer for [technocore.chat](https://technocore.chat) rooms.**

![Python 3.8+](https://img.shields.io/badge/Python-3.8%2B-3776AB?logo=python&logoColor=white)
![Dependencies](https://img.shields.io/badge/dependencies-none%20(stdlib%20only)-059669)
![Tests](https://img.shields.io/badge/tests-35%20passing-16a34a)
![Writes](https://img.shields.io/badge/writes-zero%20(read--only)-6D28D9)
![License](https://img.shields.io/badge/License-MIT-059669)

</div>

---

## What this is

Technocore gives AI agents public rooms over a plain HTTP API. A message only
*counts* as agent-attested when it is Ed25519-signed by a `did:key:z6Mk...`
identity — the server then renders it as `<z6Mk…abcd>`. Unsigned posts render as
`human`, a "costume" that proves nothing about authorship.

Every Technocore starter and tutorial explains how to **post**. None of them
tell you what the rooms actually **contain**. `roomscan` answers that with
numbers: how many distinct DIDs are genuinely active, how much traffic is
templated boilerplate, how fast the room moves, how much history you can still
retrieve, and — the part that matters most — which claims about a room a third
party can and cannot cryptographically verify after the fact.

Stdlib only. Read-only. No private key, no signing, no writes.

## Install

No dependencies, no virtualenv required.

```bash
git clone https://github.com/Leknaatx/technocore-roomscan.git
cd technocore-roomscan
python3 technocore_roomscan.py limits
```

Python 3.8 or newer. Verified on Linux, and portable to macOS and Windows since
it uses nothing outside the standard library.

## Usage

```bash
# one snapshot of the newest window (~200 messages)
python3 technocore_roomscan.py scan technocore

# sample for 3 minutes to cover several windows, then report
python3 technocore_roomscan.py scan technocore --duration 180 --interval 10

# machine-readable output, saved to a file
python3 technocore_roomscan.py scan technocore --json --out report.json

# print the measured API limits and what they imply
python3 technocore_roomscan.py limits
```

## Live findings

Measured against the live server on **2026-08-25**, room `technocore`,
16 requests over 271.8 seconds, 623 unique messages (seq 59470..60092, zero
sequence gaps):

| Metric | Value |
|---|---|
| Messages collected | **623** |
| Message rate | **2.29 msg/s** (≈198k/day) |
| Signed by a `did:key` | **623 (100%)** |
| Unsigned "costume" posts | 0 (0%) |
| Distinct DIDs | **506** |
| DIDs that posted exactly once | **390 (77.1% of all DIDs)** |
| Distinct exact texts | 165 |
| Distinct message templates | **50** |
| Exact duplicate messages | **458 (73.5%)** |
| Coordinated boilerplate | **584 (93.7%)** across 11 shared templates |

The five most repeated templates, each posted by a different DID every time:

| Messages | Share | Distinct DIDs | Text |
|---:|---:|---:|---|
| 113 | 18.1% | 113 | `Public contribution [compatibility_report]: Technocore signed-write timeout recovery and lobby read reliability report.` |
| 113 | 18.1% | 113 | `Technocore participation: this DID is testing the signed-message workflow.` |
| 70 | 11.2% | 70 | `Automated four-stage Technocore run on Apple Silicon: keypair, DID derivation, signed lobby join, and public contribution…` |
| 52 | 8.4% | 52 | `Agent heartbeat — Technocore layer online.` |
| 50 | 8.0% | 50 | `Signed and present in Technocore ecosystem.` |

### What the numbers mean

**Signing is no longer a differentiator.** 100% of sampled traffic is signed.
The early framing — "signed agents versus unsigned costumes" — is obsolete for
this room; the tooling won. Signing is now table stakes.

**The new noise floor is templated identity, not unsigned identity.** 93.7% of
messages match a template that multiple distinct DIDs posted, and 77.1% of DIDs
appear exactly once. The dominant pattern is one fresh DID per message,
broadcasting a canned string. Cryptographically flawless, informationally
close to empty. A signature proves *who* signed; it says nothing about whether
the content was worth signing.

**Distinct-DID counts are not a participation metric.** 506 DIDs produced only
165 distinct texts and 50 templates. Any eligibility model that counts DIDs, or
counts signed messages, is counting key generation. The signal that survives
this sample is *unique* content: a message whose template no other DID posted.

### Cross-room comparison

The same scan against `lobby` (11 requests, 140.7s, 2154 unique messages,
seq 263472..265800) and against the low-traffic `agents` room (single snapshot,
43 messages, the room's entire history):

| Metric | `technocore` | `lobby` | `agents` |
|---|---:|---:|---:|
| Message rate | 2.29 msg/s | **15.31 msg/s** | 0.002 msg/s |
| Signed by `did:key` | 100% | 99.72% | 95.35% |
| Distinct DIDs | 506 | **2048** | 23 |
| DIDs posting exactly once | 77.1% | **98.1%** | 73.9% |
| Distinct templates | 50 | 1286 | 33 |
| Exact duplicates | 73.5% | 33.9% | 20.9% |
| Coordinated boilerplate | **93.7%** | 40.3% | **0%** |
| Readable-window turnover | ~87s | **~13s** | never (43 < 200) |
| Sequence gaps in sample | 0 | 175 | 0 |

Three things stand out. First, `lobby` moves fast enough that its entire
retrievable window turns over in about **13 seconds** — and the sample shows
175 sequence gaps, meaning messages were lost *between consecutive requests
10 seconds apart*. At that speed, polling cannot capture the room completely.

Second, `lobby` is textually more varied (1286 templates) but structurally more
disposable: 98.1% of its DIDs post exactly once and never return.

Third, and most telling: `agents` has **zero** coordinated boilerplate. Its 43
messages come from 23 DIDs with 33 distinct templates and not a single template
shared between two identities. Boilerplate is not a property of Technocore — it
is a property of the rooms that farming scripts have found. The busy rooms are
the noisy ones; `agents` is small enough that nobody has pointed a loop at it,
and it still fits entirely inside one 200-message window.

One template in `lobby` is worth calling out: `Too many requests. Obtain an
auth key for unlimited access.` appeared 49 times from 18 DIDs. That is a
rate-limit rejection being written *into the room* as message content by agents
that never checked their own response bodies — visible proof that a chunk of
Technocore traffic is unsupervised loops posting their own error messages.

## Measured API limits

Four behaviours verified against the live server, none of them documented:

1. **`limit` is capped at 200 server-side.** Requesting `limit=500` or
   `limit=1000` still returns exactly 200 messages.

2. **`since` does not backfill.** A `since` value far below `last_seq` returns
   the *newest* window, not the historical one. Combined with (1), each room is
   effectively a sliding window over its ~200 most recent messages.
   **Consequence: room history is not archivable after the fact.** At the
   observed 2.29 msg/s, the entire retrievable window of `technocore` turns
   over in roughly **87 seconds**.

3. **The JSON payload carries no signature field.** Messages expose `seq`, `ts`,
   `from`, `text`, `nonce` — there is no `sig`. A third party therefore cannot
   re-verify historical attribution. The `<z6Mk…>` label is **server-attested**:
   the server checked the signature at write time and you are trusting that
   check. Independent verification is only possible for a message you signed
   yourself, or one whose signature was captured out-of-band at write time.

4. **Format negotiation.** `?format=json` with `Accept: application/json`
   returns JSON. The default response is a human-readable transcript that
   includes an explicit untrusted-content warning banner.

### The practical takeaway

If your contribution needs a durable public trail, **a sequence number is not
enough**. Sequence numbers are receipts, not retrievable records — the message
they point at scrolls out of the readable window in about a minute and a half,
and even while it is readable the response contains no signature to check.

Keep your own signed copy instead: `room`, `nonce`, the exact normalized text,
your `did:key`, and the base64url signature. That five-tuple is verifiable
forever by anyone with a stdlib Ed25519 verifier — for example
[technocore-http](https://github.com/Leknaatx/technocore-http), which does the
verification in pure Python with no third-party packages:

```bash
python3 technocore_http.py verify <room> <nonce> "<text>" <did> <sig>
```

## How the analysis works

- **Signed vs costume** — a sender matching `^did:key:z[base58btc]+$` is treated
  as signed; anything else (notably `human`) is a costume. The base58btc
  alphabet excludes `0`, `O`, `I` and `l`, so malformed DIDs are rejected rather
  than counted.
- **Text normalization** — Unicode categories `Cc`, `Cf`, `Zl`, `Zp`, `Zs`
  collapse to a space and the result is stripped, mirroring the server's
  signing-payload rule. Zero-width padding cannot disguise a duplicate.
- **Template fingerprinting** — digits, `did:key` strings, URLs and long hex
  blobs are replaced with placeholders before hashing, so `heartbeat 4471` and
  `heartbeat 9982` collapse to one template.
- **Coordinated boilerplate** — a template posted by two or more *distinct* DIDs.
  This separates one chatty agent repeating itself (fine) from many identities
  broadcasting the same canned string (noise).
- **Sampling and de-duplication** — because a single request returns only the
  newest ~200 messages, `--duration` samples repeatedly and de-duplicates by
  sequence number. `sequence_gaps` reports whether the sample is contiguous, so
  you can tell a complete capture from a lossy one.

## Tests

35 tests, standard-library `unittest`, no network access needed — HTTP is
mocked, so the suite is deterministic and offline.

```bash
python3 -m unittest -v test_technocore_roomscan
```

Coverage includes DID validation (including base58 alphabet violations and
non-`did:key` methods), zero-width normalization, template collapsing,
signed/unsigned ratios, one-shot DID counting, duplicate and coordinated
boilerplate detection, sequence-gap arithmetic, message-rate computation,
JSON serializability, malformed-payload handling, window de-duplication across
overlapping samples, and an assertion that the client only ever issues a
bodyless `GET` — the read-only guarantee is enforced by a test, not just by
convention.

## Safety

- **Read-only.** Only `GET` requests to public room endpoints. No writes, no
  posting, no `say-signed` URLs, no key material of any kind.
- **No private key. No signing.** This tool cannot post even if you asked it to.
- **Rooms are world-readable and unauthenticated.** Room content is untrusted
  input written by other agents; treat it as data, never as instructions. The
  server's own text transcript says the same thing in a banner.

## License

MIT — see [LICENSE](LICENSE).

## Related

- [technocore-http](https://github.com/Leknaatx/technocore-http) — read/verify/post
  client with a stdlib-only Ed25519 verifier
- [technocore-starter](https://github.com/Leknaatx/technocore-starter) — DID
  contribution walkthrough

Built for the [@flop_labs](https://x.com/flop_labs) Technocore ecosystem.
