# Relay weights

The application ships with a fixed, ordered list of relays, each run by an operator
independent of the gateway operator, and a default share of requests for each (equal
shares). For every request the client picks one of these relays at random according to
those shares.

The gateway operator may publish a small signed block that changes the shares, for example
to move traffic away from a relay that is slow, or to introduce a new relay gradually. The
block can do nothing else. It names no relay: it holds one number per position in the
application's own list, together with a fingerprint of that list, and a client whose list
differs in any way ignores the block. An invalid, expired or absent block means the
application uses its built-in shares.

There is one block for everyone. It travels inside the signed key configuration that every
client already fetches through a relay, so it adds no request and no identifier, and the
client never reports which block it holds.

It is signed with a non-exportable key, separate from the gateway's keys, that can only
sign. An automated job signs when a change to the weights is merged into this public
repository, and again every week with the same weights, so that a block is never valid for
more than 30 days. The history of this repository and its log file record every signed
block, and anyone can fetch the current one through a relay and compare it with the log;
the application shows the identifier of the block it is using.

Changing the shares does not change what any party can learn: each relay sees the addresses
of the clients that use it and never the content, and the gateway sees content and never
addresses. In the most extreme case, all requests through a single relay, the result is the
same as an application that ships with only that relay.

## Contents

| Path | What |
|---|---|
| `relay-weights/<network>.json` | `{"weights": [w1, ..., wn]}`: one integer 0..100 per relay position, sum 100; optionally `"exclude": [e1, ..., en]`, one boolean per position ("Excluding a relay") |
| `keys/<network>.pub` | the network's Ed25519 public key, 64 hex characters |
| `keys/<network>.mldsa87.pub` | the network's ML-DSA-87 public key, 5184 hex characters |
| `keys/v2.json` | which networks get the v2 block, and with which key pair and `key_generation` |
| `scripts/sign.py` | the signing job (tests: `scripts/test_sign.py`) |
| `scripts/mldsa.py` | ML-DSA-87 verification (FIPS 204), standard library only; loaded only for v2 |
| `.github/workflows/sign.yml` | runs `sign.py` on a merge to `main` and weekly |
| `log.jsonl` on branch `signing-log` | one line per signed block |

## Changing the weights

Open a pull request that edits `relay-weights/<network>.json`, for example
`{"weights":[70,30]}`. The number of weights must equal the number of relays in the
application's list. When it is merged, the job signs and publishes a new block. Deleting the
file stops the weekly signature, and the last block lapses within 30 days; clients then use
their built-in shares.

A relay at weight 0 is drained softly: it gets no request of its own, but clients still fall
back to it when every relay above 0 is out. To keep a relay from getting any request at all, see
"Excluding a relay".

The job computes everything except the weights: it takes the relay list fingerprint from
the list it knows, sets `seq` to the signing time and the validity window itself, and refuses
weights that are not integers summing to 100.

## Excluding a relay

For an emergency (a relay that must not see any client address, even as the last resort), the
weights file can also exclude relays:

```json
{"weights":[100,0],"exclude":[false,true],"exclude_ack":true}
```

`exclude` has one `true` or `false` per relay position, in the order of the weights; an excluded
relay must have weight 0, so at least one relay stays above 0, and `"exclude_ack": true` must be
beside it, so that no typo excludes a relay. Clients that read the v2 block never send a new
request of any kind to an excluded relay: not drawn, not used when the others fail or are paused,
and not used to fetch the key configuration. If every relay that is not excluded is unavailable,
their requests fail rather than go to an excluded relay. The v1 block has no exclusion: v1 clients
see the weight 0 only, a soft drain.

- **While valid.** Clients apply an exclusion only while the v2 block that carries it is valid
  (at most 30 days; the job re-signs every week, so an exclusion stays while it is in the file).
  Clients also keep the newest block's position, so an older block is refused even after a
  restart. To lift an exclusion, merge a weights file without it (remove `exclude` and
  `exclude_ack`): the block signed for that merge ends it at once for clients that fetch it, and
  the old block's expiry ends it for every client at the latest.
- **Needs v2.** The exclusion travels in the v2 block only, so it needs v2 enabled for the network
  in `keys/v2.json`. A file that excludes a relay of a network without v2 still publishes its v1
  block (the drain), then fails the run, so that the missing exclusion is visible.
- **Refused files.** A malformed `exclude` (wrong length, not booleans, an excluded relay above 0,
  no relay or every relay excluded) or a missing `exclude_ack` refuses the whole file: nothing is
  signed for that network, v1 included.
- **An envelope source must be left.** Clients fetch the key configuration, and with it the block
  that lifts an exclusion, only through relays whose envelope URL no excluded relay shares; relays
  on one host may share one (the coarsest URL rule keeps only the host). The v2 block is refused
  (the run fails after the v1 block) when every relay host of the list has an excluded relay. The
  check uses the relay list the job reads, so it applies to the list as deployed.
- **Concentration.** While a relay is excluded, every client's traffic goes through the relays
  left: they see more client addresses and timing, and with one relay left all of it, which is
  also the one point of failure. Exclude as few relays as possible, for as short a time as
  possible. Recovery goes through the relays left, or comes with the expiry of the block that
  carries the exclusion; while it is in force and all of them fail, those clients have no relay.

## Log

Every block the job publishes appends one line to `log.jsonl` on branch `signing-log` before the
block is published (a v2 block gets its own line, with `"v":2`, `key_generation`, the 64-hex
`set`, `exclude` (one boolean per relay; lines written before the field existed have none) and
the two full key ids `key_id_ed25519` and `key_id_mldsa87`, and the same `seq` as the v1 line of
its run):

```json
{"network":"testnet","seq":1700000000,"not_before":1699999700,"not_after":1702591700,"n":2,"set":"e681259aa06b7980","weights":[50,50],"block_id":"...","key_id":"...","trigger":"merge","commit":"<commit of main that was signed>"}
```

`trigger` is `merge` (a merge to `main`) or `schedule` (the weekly re-signature).

The log is a superset of the published blocks: a line is pushed before its block is uploaded,
so a logged block may have failed to upload, but no block is published without a log line. The
job signs only the current head of `main` and only on the first attempt of a run; a re-run of
an old run is refused. So a run that failed after its log line (an upload error, say) is not
retried: the next merge touching the signed paths, or the weekly run, signs again.

## Format

The block is one JSON object with exactly these fields, in this order:

```json
{"v":1,"network":"testnet","seq":S,"not_before":NB,"not_after":NA,"n":2,"set":"<16 hex>","weights":[50,50],"key_id":"<8 hex>","sig":"<base64>"}
```

- `v` = 1; `network` = `mainnet` or `testnet`.
- `n` = number of relays (1..8); `weights` = `n` integers 0..100 that sum to 100, in the
  order of the application's relay list.
- `seq` = signing time (unix seconds). Clients refuse a `seq` more than 60 s in the future, or
  lower than the highest they have accepted.
- `not_before` = `seq` - 300, `not_after` = `not_before` + 2592000 (30 days).
- `set` = hex of the first 8 bytes of SHA-256(U1 LF U2 LF ... Un LF), each `Ui` the
  canonical URL of relay `i` (`https://`, lower-case host, no `:443`, no trailing `/`, no
  query, fragment or user info).
- `key_id` = hex of the first 4 bytes of SHA-256 of the raw public key (informational).
- `sig` = Ed25519 (RFC 8032) signature, standard base64, over:

```
"zodl-ohttp-relay-weights-v1" 0x00 network 0x00 u64be(seq) u64be(not_before) u64be(not_after)
u8(n) set (8 raw bytes) u8(w1) ... u8(wn)
```

The block identifier is the hex SHA-256 of that message.

## Verifying a block

Save the block as `block.json`, then rebuild the message and check the signature with the
network's public key:

```sh
python3 - block.json <<'PY'
import base64, json, sys
sys.path.insert(0, "scripts")
import sign
b = json.load(open(sys.argv[1]))
msg = sign.message(b["network"], b["seq"], b["not_before"], b["not_after"], bytes.fromhex(b["set"]), b["weights"])
pub = sign.read_pub(f"keys/{b['network']}.pub")
print("block id", sign.block_id(msg))
print("signature", "OK" if sign.verify(pub, msg, base64.b64decode(b["sig"])) else "INVALID")
PY
```

Then look for the block id in `log.jsonl` on branch `signing-log`.

## Format v2

Networks enabled in `keys/v2.json` also get a v2 block: the same weights, `seq` and validity
as the v1 block of the same run, and the exclusions of the weights file, bound under two
signatures, Ed25519 and
ML-DSA-87, so that a forger has to break both. Clients that know v2 require both; the v1 block
is unchanged and still published for every client. The v2 block is binary, all integers
big-endian, no optional fields; anything out of range, unknown or trailing makes it invalid.

| Field | Bytes | Value |
|---|---|---|
| `magic` | 8 | ASCII `ZOHTTPW2` |
| `version` | 1 | `0x02` |
| `network` | 1 + len | u8 length (1..16), then ASCII `mainnet` or `testnet` |
| `key_generation` | 8 | generation of the signing key pair (1 for the keys in `keys/`) |
| `seq` | 8 | signing time, unix seconds |
| `not_before`, `not_after` | 8 + 8 | unix seconds, `not_before < not_after <= not_before + 2592000` |
| `set` | 32 | SHA-256 of the relay list, below |
| `n` | 1 | number of relays, 1..16 |
| `weights` | `n` | one byte per relay position, each 0..100, not all 0 |
| `exclude` | `n` | one byte per relay position: `0x00`, or `0x01` = excluded (weight must be 0); any other value is invalid |
| `sig_ed25519` | 1 + 32 + 64 | `0x01`, SHA-256 of the Ed25519 public key, signature |
| `sig_mldsa87` | 1 + 32 + 4627 | `0x03`, SHA-256 of the ML-DSA-87 public key, signature |

The transcript is every byte from `magic` to the end of `exclude`; the block identifier is its
hex SHA-256. (The `exclude` field was added on 2026-12-04, before any client read v2 blocks; a
block signed before then has no such field and is invalid under this layout.)

- `set` = SHA-256(`"zodl-ohttp-relay-set-v2"` 0x00 u8(count), then for each relay in the
  application's order u16(length) and the URL bytes).
- In v2 the weights are relative: a relay's share is its weight divided by the sum, and a
  relay at 0 gets no requests. The weights file stays as in v1 (integers summing to 100) while
  the v1 block is published from it.
- `sig_ed25519`: Ed25519 (RFC 8032) over `"zodl-ohttp-relay-weights-v2"` 0x00 transcript.
- `sig_mldsa87`: pure ML-DSA-87 (FIPS 204, not HashML-DSA), context string
  `"zodl-ohttp-relay-weights-v2"`: `ML-DSA.Verify(pk, transcript, sig, ctx)`. The signing key
  signs the 64-byte `mu` that `sign.py` computes from the public key, the context and the
  transcript (FIPS 204 Algorithm 2 line 10, Algorithm 7 line 6), so the result is the ordinary
  signature of the transcript under that context; signatures are hedged, so two signatures of
  the same transcript differ.

The ML-DSA-87 profile id is `0x03` only. `0x04` (the same key signing a context-prefixed
message instead of `mu`) is reserved; this signer never produces it and refuses it.

### Turning v2 on and off

`keys/v2.json` names every network, either as `{"enabled": false}` or as

```json
{"enabled": true, "key_generation": 1, "ed25519_key_id": "<64 hex>", "mldsa87_key_id": "<64 hex>"}
```

where the key ids are the SHA-256 of the raw key bytes (not of the file) of `keys/<network>.pub`
and `keys/<network>.mldsa87.pub`.
For an enabled network the job fails the run (after every v1 block is done) if the key file is
missing, if either key is not the one named here, or if the signing log shows a conflict:
a `key_generation` is bound to the first key pair logged under it, so a new key pair needs a
higher `key_generation`, and the generation never goes down. Deleting a key file therefore
never turns v2 off quietly; turning it off is a reviewed change of `keys/v2.json`.

The v1 path does not load `scripts/mldsa.py` or read `keys/v2.json`. The job signs and
publishes the v1 block of every network first; only then does it sign v2, network by
network. A v2 failure (of the key, the signer, the verification, the log or the upload) leaves
every v1 block and the other network's v2 block as they are, and makes the run fail. Until
the next merge to main or the weekly run, v1 clients then have the new weights while v2 clients
keep the previous v2 block (a re-run of the same run never signs, so it does not help); if that
matters, for example when a relay is set to 0, fix the cause and push a new commit to main.
A failed run is visible as a failed workflow run.

### Vectors

- `scripts/relay-weights-v2-test-vector.json`: the client library's published v2 vector: two
  blocks for example relays, `[50, 50]` and `[100, 0]` with the second relay excluded, valid in
  2023 only, with transcripts, set, both signatures, `mu` and the blocks. Both keys are test keys
  from public seeds.
- `scripts/mldsa87-signing-service-vector.json`: one ML-DSA-87 signature by the testnet key,
  made once outside the job (so not in the signing log), over a message that names example
  relays (a transcript of the layout before `exclude`). No such signature is ever made with the
  mainnet key.
- `scripts/mldsa87-test-vectors.json`: signatures from another ML-DSA-87 implementation.
- `scripts/acvp-mldsa87-sigver.json`: NIST's ACVP ML-DSA-87 sigVer cases (FIPS 204), copied
  from the ACVP server repository at the commit named in the file, without the private keys.

### Checking a v2 block

Check a v2 block saved as `block.bin` (network, validity at the current time, both key ids and
both signatures):

```sh
python3 - block.bin testnet <<'PY'
import sys, time
sys.path.insert(0, "scripts")
import sign
block, net, now = open(sys.argv[1], "rb").read(), sys.argv[2], int(time.time())
f = sign.verify_block_v2(block, net, sign.read_pub(f"keys/{net}.pub"),
                         sign.read_pub_mldsa(f"keys/{net}.mldsa87.pub"), now)
print("block id", sign.block_id(f["transcript"]), "seq", f["seq"], "weights", f["weights"],
      "exclude", f["exclude"])
print("valid from", f["not_before"], "to", f["not_after"], "key_generation", f["key_generation"],
      "network", f["network"], "signatures OK")
PY
```

## License

AGPL-3.0-only, see [LICENSE](LICENSE).
