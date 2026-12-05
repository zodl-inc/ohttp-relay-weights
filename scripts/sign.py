#!/usr/bin/env python3
"""Sign the relay weights block of each network (see README.md, "Format").

Run by .github/workflows/sign.yml on a push to main and on a weekly schedule. For each
network with a file relay-weights/<network>.json and a public key keys/<network>.pub:

  1. validate the weights,
  2. read the relay list (outside this repository) and compute n and set,
  3. choose seq and the validity window,
  4. sign the message with the network's sign-only key and verify the signature locally
     against keys/<network>.pub,
  5. append one line to log.jsonl on branch signing-log and push it,
  6. only then publish the block.

Then, once the v1 block of every network is done, each network that keys/v2.json enables gets
the v2 block (README.md, "Format v2"): the same weights, seq and validity, and the exclusions
of the weights file (README.md, "Excluding a relay"), in a binary transcript, signed twice, with the Ed25519 key and with the network's ML-DSA-87 key; both
signatures and the assembled block are verified locally, logged, and only then published. The
v1 path never loads or depends on anything of v2 (scripts/mldsa.py is imported only in the v2
phase): a v2 failure of one network affects neither the v1 blocks nor the v2 block of the
other network, and makes the run exit non-zero after all other work is done.

Standard library only (ML-DSA-87 verification: scripts/mldsa.py), plus the aws CLI, git and
openssl. Nothing about the
deployment (key, role, storage, relay list) is printed: command output is captured, and
values that must exist in memory are masked in the Actions log.
"""

import base64
import binascii
import hashlib
import importlib.util
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import urllib.parse
import urllib.request


def _load_sibling(name):
    """Import scripts/<name>.py by path: the job runs with python3 -I, which keeps the script's
    directory (and the working directory) off sys.path."""
    spec = importlib.util.spec_from_file_location(
        name, os.path.join(os.path.dirname(os.path.abspath(__file__)), f"{name}.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


_mldsa = None


def mldsa():
    """scripts/mldsa.py, loaded on first use: only the v2 phase needs it, so a missing or broken
    file can fail v2 but never the v1 blocks."""
    global _mldsa
    if _mldsa is None:
        _mldsa = _load_sibling("mldsa")
    return _mldsa


DOMAIN = b"zodl-ohttp-relay-weights-v1"
NETWORKS = ("mainnet", "testnet")
MAX_RELAYS = 8
VALIDITY = 2592000  # 30 days
BACKDATE = 300
# Ed25519 SubjectPublicKeyInfo (RFC 8410) up to the 32-byte key.
SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")
TRIGGERS = {"push": "merge", "schedule": "schedule"}
LOG_BRANCH = "signing-log"
LOG_FILE = "log.jsonl"

# v2 block (README.md, "Format v2").
DOMAIN_V2 = b"zodl-ohttp-relay-weights-v2"
RELAY_SET_V2 = b"zodl-ohttp-relay-set-v2"
MAGIC_V2 = b"ZOHTTPW2"
MAX_RELAYS_V2 = 16
# Which networks sign v2, and with which key pair and key generation (README.md, "Format v2").
V2_CONFIG = os.path.join("keys", "v2.json")
ALG_ED25519 = 0x01
# Pure ML-DSA-87 (FIPS 204), hedged, context DOMAIN_V2: the signer is given mu (FIPS 204
# Algorithm 2 line 10), so the signature verifies with ML-DSA.Verify(pk, transcript, sig,
# DOMAIN_V2). This is the only profile this signer produces or accepts; 0x04 (the same key
# over a context-prefixed message, without mu) is reserved and refused here.
ALG_MLDSA87 = 0x03
MLDSA87_PUBLIC_KEY_BYTES = 2592
MLDSA87_SIGNATURE_BYTES = 4627
U64_MAX = (1 << 64) - 1
# The exclude byte of an excluded relay (0x00: not excluded); any other value is refused.
EXCLUDED = 0x01
# Clock skew allowed when a v2 block's validity window is checked.
V2_SKEW = 300


class Refused(Exception):
    """A check failed: nothing is signed or published for this run."""


# A DNS host name: at most 253 characters of labels of 1 to 63 letters, digits and '-', not
# starting or ending with '-'. The last label must not read as a number to the URL standard
# (all digits, or 0x and hex digits), so that no IPv4 literal or numeric alias passes: relay
# lists name DNS hosts only.
LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
HOST = re.compile(rf"(?=.{{1,253}}\Z)(?:{LABEL}\.)*(?!(?:[0-9]+|0x[0-9a-f]*)\Z){LABEL}")
CLOCK_SKEW = 60


def _no_duplicates(pairs):
    keys = [k for k, _ in pairs]
    if len(keys) != len(set(keys)):
        raise Refused("duplicate JSON key")
    return dict(pairs)


def loads_strict(text, what):
    """json.loads that refuses duplicate keys and maps every parse error to Refused."""
    try:
        return json.loads(text, object_pairs_hook=_no_duplicates)
    except Refused:
        raise Refused(f"{what} has a duplicate JSON key") from None
    except (ValueError, TypeError, RecursionError):
        raise Refused(f"{what} is not valid JSON") from None


# ---------------------------------------------------------------- pure functions (tested)

def validate_weights(doc):
    """doc = parsed relay-weights/<network>.json. Returns the list of weights. The optional
    "exclude" list is checked by validate_exclude."""
    if not isinstance(doc, dict) or set(doc) not in ({"weights"}, {"weights", "exclude"},
                                                     {"weights", "exclude", "exclude_ack"}):
        raise Refused('the weights file must be exactly {"weights": [...]}, or that with "exclude" '
                      'and "exclude_ack": true')
    w = doc["weights"]
    if not isinstance(w, list) or not 1 <= len(w) <= MAX_RELAYS:
        raise Refused(f"weights must be a list of 1..{MAX_RELAYS} integers")
    for x in w:
        if isinstance(x, bool) or not isinstance(x, int) or not 0 <= x <= 100:
            raise Refused("each weight must be an integer 0..100")
    if sum(w) != 100:
        raise Refused("weights must sum to exactly 100")
    return w


def validate_exclude(doc, weights):
    """The "exclude" list of a weights file (README.md, "Excluding a relay"): one boolean per
    relay position, true = excluded, every excluded relay at weight 0 (so never all of them),
    and "exclude_ack": true beside it, so that no typo excludes a relay. Absent = none
    excluded. Returns the list of booleans."""
    if "exclude" not in doc:
        return [False] * len(weights)
    if doc.get("exclude_ack") is not True:
        raise Refused('an exclusion needs "exclude_ack": true in the weights file')
    e = doc["exclude"]
    if not isinstance(e, list) or len(e) != len(weights):
        raise Refused("exclude must be a list of one boolean per weight")
    for x in e:
        if not isinstance(x, bool):
            raise Refused("each exclude entry must be true or false")
    for excluded, w in zip(e, weights):
        if excluded and w != 0:
            raise Refused("an excluded relay must have weight 0")
    if not any(e):
        raise Refused('"exclude" excludes no relay: remove it and "exclude_ack"')
    if all(e):
        raise Refused("every relay excluded")
    return list(e)


def canonical_dns_url(url):
    """The simple canonical form check for DNS hosts: lower-case scheme and host, no
    default port, no query/fragment/userinfo, one trailing slash removed."""
    if not isinstance(url, str) or not url or any(c.isspace() for c in url) or not url.isascii():
        raise Refused("relay list entry is not a URL")
    if "\\" in url or "//" in url[len("https://"):] or not url.isprintable():
        raise Refused("relay list entry has a backslash, an empty segment or a control character")
    try:
        p = urllib.parse.urlsplit(url)
        port = p.port
    except ValueError:
        raise Refused("relay list entry has an invalid port or host") from None
    # An empty port (`host:`) or port 0 is refused by clients.
    if p.netloc.endswith(":") or port == 0:
        raise Refused("relay list entry has an invalid port or host")
    if p.scheme.lower() != "https":
        raise Refused("relay list entry is not https")
    if p.query or p.fragment or "?" in url or "#" in url or "@" in p.netloc:
        raise Refused("relay list entry has a query, fragment or userinfo")
    host = (p.hostname or "").lower()
    if not HOST.fullmatch(host):
        raise Refused("relay list entry has no DNS host")
    netloc = host if port in (None, 443) else f"{host}:{port}"
    path = p.path
    segs = path.split("/")
    if "." in segs or ".." in segs:
        raise Refused("relay list entry has dot segments")
    if re.search(r"%(?![0-9A-F]{2})", path):
        raise Refused("relay list entry has non-normalized percent-encoding")
    if re.search(r"%(2f|5c)", path, re.IGNORECASE):
        raise Refused("relay list entry has an encoded '/' or '\\'")
    # An escaped unreserved character is decoded by clients (`%7E` is `~`): not canonical.
    for m in re.finditer(r"%([0-9A-F]{2})", path):
        c = chr(int(m.group(1), 16))
        if c.isascii() and (c.isalnum() or c in "-._~"):
            raise Refused("relay list entry has an escaped unreserved character")
    if path.endswith("/"):
        path = path[:-1]
    return f"https://{netloc}{path}"


def check_relays(doc):
    """doc = parsed relay list {"relays": [url, ...]}. Returns the list, all canonical."""
    if not isinstance(doc, dict) or not isinstance(doc.get("relays"), list):
        raise Refused("relay list has the wrong shape")
    relays = doc["relays"]
    if not 1 <= len(relays) <= MAX_RELAYS:
        raise Refused(f"relay list must have 1..{MAX_RELAYS} entries")
    for u in relays:
        if canonical_dns_url(u) != u:
            raise Refused("relay list entry is not in canonical form")
    if len(set(relays)) != len(relays):
        raise Refused("relay list has a duplicate entry")
    return relays


def relay_set(relays):
    """set = first 8 bytes of SHA-256 over each canonical URL followed by LF."""
    return hashlib.sha256(b"".join(u.encode("ascii") + b"\n" for u in relays)).digest()[:8]


def key_id(raw_pub):
    return hashlib.sha256(raw_pub).digest()[:4].hex()


def message(network, seq, not_before, not_after, set_bytes, weights):
    if network not in NETWORKS:
        raise Refused("unknown network")
    if len(set_bytes) != 8 or not 1 <= len(weights) <= MAX_RELAYS:
        raise Refused("bad set or weights")
    return (DOMAIN + b"\x00" + network.encode("ascii") + b"\x00"
            + seq.to_bytes(8, "big") + not_before.to_bytes(8, "big") + not_after.to_bytes(8, "big")
            + bytes([len(weights)]) + set_bytes + bytes(weights))


def block_id(msg):
    return hashlib.sha256(msg).hexdigest()


def block_json(network, seq, not_before, not_after, set_bytes, weights, kid, sig):
    block = {
        "v": 1, "network": network, "seq": seq, "not_before": not_before, "not_after": not_after,
        "n": len(weights), "set": set_bytes.hex(), "weights": list(weights), "key_id": kid,
        "sig": base64.b64encode(sig).decode("ascii"),
    }
    return json.dumps(block, separators=(",", ":"))


def validity(seq):
    not_before = seq - BACKDATE
    return not_before, not_before + VALIDITY


def read_pub(path):
    with open(path, encoding="ascii") as f:
        text = f.read().strip()
    if not re.fullmatch(r"[0-9a-f]{64}", text):
        raise Refused(f"{path} must hold 64 lower-case hex characters")
    return bytes.fromhex(text)


# ---------------------------------------------------------------- v2 block (tested)

def read_pub_mldsa(path):
    n = 2 * MLDSA87_PUBLIC_KEY_BYTES
    with open(path, encoding="ascii") as f:
        text = f.read().strip()
    if not re.fullmatch(rf"[0-9a-f]{{{n}}}", text):
        raise Refused(f"{path} must hold {n} lower-case hex characters")
    return bytes.fromhex(text)


def relay_set_v2(relays):
    """SHA-256 of "zodl-ohttp-relay-set-v2" 0x00 u8(count), then u16be(length) URL per relay."""
    if not 1 <= len(relays) <= MAX_RELAYS_V2:
        raise Refused("bad relay count")
    data = RELAY_SET_V2 + b"\x00" + bytes([len(relays)])
    for u in relays:
        # The bytes exactly as given (no normalisation): the signer and every client hash the
        # same list.
        try:
            b = u.encode("ascii")
        except (AttributeError, UnicodeEncodeError):
            raise Refused("relay URL is not an ASCII string") from None
        if not 1 <= len(b) <= 0xFFFF:
            raise Refused("bad relay URL length")
        data += len(b).to_bytes(2, "big") + b
    return hashlib.sha256(data).digest()


def _u64(x):
    if isinstance(x, bool) or not isinstance(x, int) or not 0 <= x <= U64_MAX:
        raise Refused("integer out of range")
    return x.to_bytes(8, "big")


def transcript_v2(network, key_generation, seq, not_before, not_after, set_bytes, weights, exclude):
    """The signed bytes of a v2 block: magic through exclude."""
    if network not in NETWORKS:
        raise Refused("unknown network")
    if len(set_bytes) != 32:
        raise Refused("bad set")
    if not isinstance(weights, list) or not 1 <= len(weights) <= MAX_RELAYS_V2:
        raise Refused(f"weights must be a list of 1..{MAX_RELAYS_V2} integers")
    for x in weights:
        if isinstance(x, bool) or not isinstance(x, int) or not 0 <= x <= 100:
            raise Refused("each weight must be an integer 0..100")
    if sum(weights) == 0:
        raise Refused("the weights must not all be 0")
    if not isinstance(exclude, list) or len(exclude) != len(weights):
        raise Refused("exclude must be a list of one boolean per weight")
    for x, w in zip(exclude, weights):
        if not isinstance(x, bool):
            raise Refused("each exclude entry must be true or false")
        if x and w != 0:
            raise Refused("an excluded relay must have weight 0")
    head = _u64(key_generation) + _u64(seq) + _u64(not_before) + _u64(not_after)
    if not not_before < not_after <= not_before + VALIDITY:
        raise Refused("bad validity window")
    net = network.encode("ascii")
    return (MAGIC_V2 + b"\x02" + bytes([len(net)]) + net + head + set_bytes
            + bytes([len(weights)]) + bytes(weights) + bytes(EXCLUDED if x else 0 for x in exclude))


def check_envelope_source_left(relays, exclude):
    """Refuse exclusions that would leave clients no envelope source (README.md, "Excluding a
    relay"): a client fetches the envelope, and so the next block, only through relays whose
    envelope URL no excluded relay shares. Under the coarsest URL rule clients use, the envelope
    URL is the relay's origin (scheme, host and port), so relays of one origin share it. Refused
    when every origin of the list has an excluded relay: no source would be left for the block
    that lifts the exclusion. Finer rules (the path kept) only leave more sources."""
    if len(exclude) != len(relays):
        raise Refused("exclude must be a list of one boolean per relay")
    origins = {}
    for url, excluded in zip(relays, exclude):
        origin = urllib.parse.urlsplit(url).netloc
        origins[origin] = origins.get(origin, False) or excluded
    if all(origins.values()):
        raise Refused("the exclusion leaves no relay with an envelope URL of its own "
                      "(every relay host has an excluded relay)")


def ed25519_message_v2(transcript):
    return DOMAIN_V2 + b"\x00" + transcript


def key_id_v2(raw_pub):
    return hashlib.sha256(raw_pub).digest()


def block_v2(transcript, ed_pub, ed_sig, ml_pub, ml_sig):
    if len(ed_sig) != 64 or len(ml_sig) != MLDSA87_SIGNATURE_BYTES:
        raise Refused("bad signature length")
    return (transcript + bytes([ALG_ED25519]) + key_id_v2(ed_pub) + ed_sig
            + bytes([ALG_MLDSA87]) + key_id_v2(ml_pub) + ml_sig)


def parse_block_v2(block):
    """Split a v2 block into its fields; Refused on any format error (trailing bytes too)."""
    def take(n):
        nonlocal pos
        if pos + n > len(block):
            raise Refused("v2 block is truncated")
        out = block[pos:pos + n]
        pos += n
        return out

    pos = 0
    if take(8) != MAGIC_V2 or take(1) != b"\x02":
        raise Refused("not a v2 block")
    net_len = take(1)[0]
    if not 1 <= net_len <= 16:
        raise Refused("bad network length")
    network = take(net_len).decode("ascii", "replace")
    key_generation, seq, not_before, not_after = (int.from_bytes(take(8), "big") for _ in range(4))
    set_bytes = take(32)
    n = take(1)[0]
    weights = list(take(n))
    marks = take(n)
    if any(m not in (0, EXCLUDED) for m in marks):
        raise Refused("v2 block has an unknown exclude value")
    exclude = [m == EXCLUDED for m in marks]
    transcript = block[:pos]
    # Re-encode: every range rule of transcript_v2 applies, and the bytes must round-trip.
    if transcript_v2(network, key_generation, seq, not_before, not_after, set_bytes, weights,
                     exclude) != transcript:
        raise Refused("v2 transcript does not round-trip")
    if take(1)[0] != ALG_ED25519:
        raise Refused("unknown first signature algorithm")
    ed_kid, ed_sig = take(32), take(64)
    if take(1)[0] != ALG_MLDSA87:
        raise Refused("unknown second signature algorithm")
    ml_kid, ml_sig = take(32), take(MLDSA87_SIGNATURE_BYTES)
    if pos != len(block):
        raise Refused("v2 block has trailing bytes")
    return {
        "network": network, "key_generation": key_generation, "seq": seq, "not_before": not_before,
        "not_after": not_after, "set": set_bytes, "weights": weights, "exclude": exclude,
        "transcript": transcript,
        "ed25519_key_id": ed_kid, "ed25519_sig": ed_sig, "mldsa87_key_id": ml_kid, "mldsa87_sig": ml_sig,
    }


def verify_block_v2(block, network, ed_pub, ml_pub, now):
    """Parse a v2 block and check the network, the validity window at `now` (unix seconds, with
    V2_SKEW of clock skew), both key ids and both signatures; returns the fields."""
    f = parse_block_v2(block)
    if f["network"] != network:
        raise Refused("v2 block is for another network")
    if not f["not_before"] - V2_SKEW <= now <= f["not_after"] + V2_SKEW:
        raise Refused("v2 block is outside its validity window")
    if f["ed25519_key_id"] != key_id_v2(ed_pub) or f["mldsa87_key_id"] != key_id_v2(ml_pub):
        raise Refused("v2 block names another key")
    if not verify(ed_pub, ed25519_message_v2(f["transcript"]), f["ed25519_sig"]):
        raise Refused("v2 Ed25519 signature does not verify")
    if not mldsa().verify(ml_pub, f["transcript"], f["mldsa87_sig"], DOMAIN_V2):
        raise Refused("v2 ML-DSA-87 signature does not verify")
    return f


def _hex32(x):
    return isinstance(x, str) and re.fullmatch(r"[0-9a-f]{64}", x) is not None


def load_v2_doc(path):
    """keys/v2.json as a whole: a JSON object naming exactly the known networks. The entries
    are checked one by one by parse_v2_entry."""
    if not os.path.exists(path):
        raise Refused(f"{V2_CONFIG} is missing")
    with open(path, encoding="utf-8") as f:
        doc = loads_strict(f.read(), V2_CONFIG)
    if not isinstance(doc, dict) or set(doc) != set(NETWORKS):
        raise Refused(f"{V2_CONFIG} must name exactly the networks {', '.join(NETWORKS)}")
    return doc


def parse_v2_entry(network, c):
    """One network's entry: {"enabled": false} (exactly that) or {"enabled": true,
    "key_generation": g, "ed25519_key_id": hex, "mldsa87_key_id": hex}, the key ids being the
    SHA-256 of the raw bytes of keys/<network>.pub and keys/<network>.mldsa87.pub. Returns None
    (v2 off) or (generation, ed25519 key id, ML-DSA-87 key id) as raw bytes."""
    if isinstance(c, dict) and set(c) == {"enabled"} and c["enabled"] is False:
        return None
    if (not isinstance(c, dict) or set(c) != {"enabled", "key_generation", "ed25519_key_id", "mldsa87_key_id"}
            or c["enabled"] is not True):
        raise Refused(f"{V2_CONFIG}: {network} must be {{\"enabled\": false}} or a full key entry")
    g = c["key_generation"]
    if isinstance(g, bool) or not isinstance(g, int) or not 1 <= g <= U64_MAX:
        raise Refused(f"{V2_CONFIG}: {network} key_generation must be an integer from 1")
    if not _hex32(c["ed25519_key_id"]) or not _hex32(c["mldsa87_key_id"]):
        raise Refused(f"{V2_CONFIG}: {network} key ids must be 64 lower-case hex characters")
    return (g, bytes.fromhex(c["ed25519_key_id"]), bytes.fromhex(c["mldsa87_key_id"]))


def load_v2_config(path):
    """The whole file, every entry checked: network -> parse_v2_entry result."""
    doc = load_v2_doc(path)
    return {network: parse_v2_entry(network, doc[network]) for network in NETWORKS}


def read_log(log_path):
    """The log lines as (line number, entry). Every line needs a network and an integer seq;
    v1 lines carry no "v", v2 lines carry "v": 2 (their own fields are checked by
    check_v2_log, in the v2 phase only). Anything else stops signing: repair the log first."""
    entries = []
    if not os.path.exists(log_path):
        return entries
    with open(log_path, encoding="utf-8") as f:
        for i, line in enumerate(f, 1):
            line = line.strip()
            if not line:
                continue
            entry = loads_strict(line, f"log line {i}")
            if not isinstance(entry, dict) or not isinstance(entry.get("network"), str):
                raise Refused(f"log line {i} is malformed")
            seq = entry.get("seq")
            if isinstance(seq, bool) or not isinstance(seq, int) or seq < 0:
                raise Refused(f"log line {i} has no integer seq")
            if "v" in entry and (isinstance(entry["v"], bool) or entry["v"] != 2):
                raise Refused(f"log line {i} has an unknown version")
            entries.append((i, entry))
    return entries


def last_seq(log_path, network, now, version=None):
    """Highest logged seq of the network, over the v1 and v2 lines (version None; a v2 block
    reuses the seq of the v1 block of its run, so it never raises the v1 sequence), or over
    one version only. A malformed line, or a seq more than 60 s ahead of now, stops signing."""
    best = 0
    for i, entry in read_log(log_path):
        if entry["network"] != network:
            continue
        if version is not None and entry.get("v", 1) != version:
            continue
        if entry["seq"] > now + CLOCK_SKEW:
            raise Refused(f"log line {i} has a seq in the future")
        best = max(best, entry["seq"])
    return best


def check_v2_log(log_path, network, generation, ed_kid, ml_kid):
    """The logged v2 lines of the network against the key pair about to sign: a generation is
    bound to the first key pair logged under it, a key pair to its generation, and the
    generation never goes back. So replacing a key requires raising key_generation."""
    for i, entry in read_log(log_path):
        if entry["network"] != network or entry.get("v") != 2:
            continue
        g = entry.get("key_generation")
        ids = (entry.get("key_id_ed25519"), entry.get("key_id_mldsa87"))
        if isinstance(g, bool) or not isinstance(g, int) or g < 1 or not all(_hex32(x) for x in ids):
            raise Refused(f"log line {i} is a malformed v2 line")
        same_keys = ids == (ed_kid.hex(), ml_kid.hex())
        if g > generation:
            raise Refused(f"key_generation {generation} is below the logged {g}")
        if g == generation and not same_keys:
            raise Refused(f"another key pair was logged under key_generation {g}: raise key_generation")
        if g < generation and (ids[0] == ed_kid.hex() and ids[1] == ml_kid.hex()):
            raise Refused(f"this key pair was logged under key_generation {g}")


def check_head(commit, run_attempt, remote_head):
    """Sign only the current head of main, and only on a run's first attempt: a re-run of an
    old run would otherwise re-publish old weights with a fresh seq."""
    if run_attempt != "1":
        raise Refused("not the first attempt of this run (re-runs never sign)")
    if commit != remote_head:
        raise Refused("this run's commit is not the current head of main")


def verify(raw_pub, msg, sig):
    """Ed25519 verification with openssl. Returns True only for a valid signature."""
    if len(raw_pub) != 32 or len(sig) != 64:
        return False
    pem = ("-----BEGIN PUBLIC KEY-----\n" + base64.b64encode(SPKI_PREFIX + raw_pub).decode()
           + "\n-----END PUBLIC KEY-----\n")
    with tempfile.TemporaryDirectory() as d:
        paths = {}
        for name, data in (("pub.pem", pem.encode()), ("msg", msg), ("sig", sig)):
            paths[name] = os.path.join(d, name)
            with open(paths[name], "wb") as f:
                f.write(data)
        r = subprocess.run(["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", paths["pub.pem"],
                            "-rawin", "-in", paths["msg"], "-sigfile", paths["sig"]],
                           capture_output=True)
        return r.returncode == 0


# ---------------------------------------------------------------- side effects (workflow)

def mask(value):
    if value:
        print(f"::add-mask::{value}", flush=True)


def run(step, args, env=None, stdin=None):
    """Run a command with all output captured; on failure print only the step name."""
    r = subprocess.run(args, capture_output=True, env=env, input=stdin)
    if r.returncode != 0:
        raise Refused(f"{step} failed (exit {r.returncode})")
    return r.stdout


def require_env(*names):
    values = {}
    for n in names:
        v = os.environ.get(n, "")
        if not v:
            raise Refused(f"missing setting {n}")
        values[n] = v
    return values


class Cloud:
    """Short-lived credentials from the workflow's OIDC token, never printed."""

    def __init__(self, network):
        prefix = network.upper()
        cfg = require_env("AWS_REGION", "CONFIG_BUCKET", f"{prefix}_ROLE_ARN",
                          f"{prefix}_KMS_KEY_ID", f"{prefix}_RELAYS_SECRET")
        for v in cfg.values():
            mask(v)
        self.region = cfg["AWS_REGION"]
        self.bucket = cfg["CONFIG_BUCKET"]
        self.key = cfg[f"{prefix}_KMS_KEY_ID"]
        self.relays_secret = cfg[f"{prefix}_RELAYS_SECRET"]
        # Needed only by networks that sign the v2 block (sign_mldsa87 refuses without it).
        self.key_mldsa87 = os.environ.get(f"{prefix}_KMS_KEY_ID_MLDSA87", "")
        mask(self.key_mldsa87)
        role = cfg[f"{prefix}_ROLE_ARN"]
        parts = role.split(":")
        if len(parts) > 4:
            mask(parts[4])  # account id
        token = self._oidc_token()
        mask(token)
        env = self._base_env()
        with tempfile.NamedTemporaryFile("w", delete=False) as f:
            f.write(token)
            token_file = f.name
        try:
            out = run("assume role", ["aws", "sts", "assume-role-with-web-identity",
                                      "--role-arn", role, "--role-session-name", f"sign-{network}",
                                      "--web-identity-token", f"file://{token_file}",
                                      "--duration-seconds", "900", "--output", "json"], env=env)
        finally:
            os.unlink(token_file)
        creds = json.loads(out)["Credentials"]
        for k in ("AccessKeyId", "SecretAccessKey", "SessionToken"):
            mask(creds[k])
        env.update(AWS_ACCESS_KEY_ID=creds["AccessKeyId"], AWS_SECRET_ACCESS_KEY=creds["SecretAccessKey"],
                   AWS_SESSION_TOKEN=creds["SessionToken"])
        self.env = env

    def _base_env(self):
        env = {k: v for k, v in os.environ.items()
               if not k.startswith("AWS_") and not k.startswith("ACTIONS_ID_TOKEN")}
        env.update(AWS_REGION=self.region, AWS_DEFAULT_REGION=self.region, AWS_PAGER="",
                   AWS_EC2_METADATA_DISABLED="true")
        return env

    @staticmethod
    def _oidc_token():
        url = os.environ.get("ACTIONS_ID_TOKEN_REQUEST_URL", "")
        bearer = os.environ.get("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "")
        if not url or not bearer:
            raise Refused("no OIDC token available (id-token permission missing)")
        sep = "&" if "?" in url else "?"
        req = urllib.request.Request(url + sep + "audience=sts.amazonaws.com",
                                     headers={"Authorization": f"Bearer {bearer}"})
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                return json.load(r)["value"]
        except Exception:
            raise Refused("OIDC token request failed") from None

    def relays(self):
        out = run("read relay list", ["aws", "secretsmanager", "get-secret-value", "--secret-id",
                                      self.relays_secret, "--query", "SecretString", "--output", "text"],
                  env=self.env)
        try:
            text = out.decode("ascii")
        except UnicodeDecodeError:
            raise Refused("relay list is not ASCII") from None
        relays = check_relays(loads_strict(text, "relay list"))
        # Only validated single-line values reach the mask command.
        for u in relays:
            mask(u)
        return relays

    def sign(self, msg):
        with tempfile.NamedTemporaryFile("wb", delete=False) as f:
            f.write(msg)
            path = f.name
        try:
            out = run("sign", ["aws", "kms", "sign", "--key-id", self.key, "--message", f"fileb://{path}",
                               "--message-type", "RAW", "--signing-algorithm", "ED25519_SHA_512",
                               "--query", "Signature", "--output", "text"], env=self.env)
        finally:
            os.unlink(path)
        try:
            return base64.b64decode(out.strip(), validate=True)
        except (binascii.Error, ValueError):
            raise Refused("signature is not base64") from None

    def sign_mldsa87(self, mu):
        """Pure ML-DSA-87 signature from the externally computed mu (64 bytes)."""
        if not self.key_mldsa87:
            raise Refused("missing setting for the ML-DSA-87 key")
        if len(mu) != 64:
            raise Refused("mu must be 64 bytes")
        with tempfile.NamedTemporaryFile("wb", delete=False) as f:
            f.write(mu)
            path = f.name
        try:
            out = run("sign ML-DSA-87", ["aws", "kms", "sign", "--key-id", self.key_mldsa87,
                                         "--message", f"fileb://{path}", "--message-type", "EXTERNAL_MU",
                                         "--signing-algorithm", "ML_DSA_SHAKE_256",
                                         "--query", "Signature", "--output", "text"], env=self.env)
        finally:
            os.unlink(path)
        try:
            return base64.b64decode(out.strip(), validate=True)
        except (binascii.Error, ValueError):
            raise Refused("signature is not base64") from None

    def publish(self, network, body, trigger, bid, seq):
        self._put("publish", f"{network}/relay-weights.json", body.encode("ascii"), "application/json",
                  trigger, bid, seq)

    def publish_v2(self, network, block, trigger, bid, seq):
        self._put("publish v2", f"{network}/relay-weights-v2.bin", block, "application/octet-stream",
                  trigger, bid, seq)

    def _put(self, step, key, data, content_type, trigger, bid, seq):
        with tempfile.NamedTemporaryFile("wb", delete=False) as f:
            f.write(data)
            path = f.name
        try:
            run(step, ["aws", "s3api", "put-object", "--bucket", self.bucket,
                            "--key", key, "--body", path,
                            "--content-type", content_type,
                            "--metadata", f"trigger={trigger},block-id={bid},seq={seq}"], env=self.env)
        finally:
            os.unlink(path)


def git(*args):
    step = "git " + next(a for a in args if not a.startswith("-") and "=" not in a and "/" not in a)
    return run(step, ["git", *args])


def open_log(repo_root):
    """Check out branch signing-log into a worktree; returns its path."""
    path = os.path.join(tempfile.mkdtemp(), "log")
    git("-C", repo_root, "fetch", "--quiet", "--no-tags", "--depth=50", "origin",
        f"+refs/heads/{LOG_BRANCH}:refs/remotes/origin/{LOG_BRANCH}")
    git("-C", repo_root, "worktree", "add", "--quiet", "-B", LOG_BRANCH, path, f"origin/{LOG_BRANCH}")
    return path


def append_log(log_dir, entry):
    with open(os.path.join(log_dir, LOG_FILE), "a", encoding="utf-8") as f:
        f.write(json.dumps(entry, separators=(",", ":")) + "\n")
    who = ["-c", "user.name=github-actions[bot]",
           "-c", "user.email=41898282+github-actions[bot]@users.noreply.github.com"]
    git(*who, "-C", log_dir, "add", LOG_FILE)
    version = " v2" if entry.get("v") == 2 else ""
    git(*who, "-C", log_dir, "commit", "--quiet", "-m",
        f"{entry['network']}{version} seq {entry['seq']} block {entry['block_id']} ({entry['trigger']})")
    git("-C", log_dir, "push", "--quiet", "origin", f"HEAD:refs/heads/{LOG_BRANCH}")


def sign_network(network, repo_root, trigger, commit, state, cloud_factory):
    """The v1 block of one network. Returns what the v2 phase needs, or None if the network
    is skipped (no weights file or no key)."""
    weights_path = os.path.join(repo_root, "relay-weights", f"{network}.json")
    pub_path = os.path.join(repo_root, "keys", f"{network}.pub")
    if not os.path.exists(weights_path):
        return None
    with open(weights_path, encoding="utf-8") as f:
        doc = loads_strict(f.read(), "weights file")
    weights = validate_weights(doc)
    exclude = validate_exclude(doc, weights)
    if not os.path.exists(pub_path):
        print(f"{network}: no public key (keys/{network}.pub), skipped")
        return None
    raw_pub = read_pub(pub_path)
    kid = key_id(raw_pub)
    if "head_checked" not in state:
        out = run("git ls-remote", ["git", "-C", repo_root, "ls-remote", "origin", "refs/heads/main"])
        remote_head = out.decode("ascii", "replace").split("\t", 1)[0].strip()
        check_head(commit, os.environ.get("GITHUB_RUN_ATTEMPT", ""), remote_head)
        state["head_checked"] = True

    cloud = cloud_factory(network)
    relays = cloud.relays()
    if len(relays) != len(weights):
        raise Refused(f"{len(weights)} weights for {len(relays)} relays")
    set_bytes = relay_set(relays)

    if "log_dir" not in state:
        state["log_dir"] = open_log(repo_root)
    log_dir = state["log_dir"]
    seq = int(time.time())
    if seq <= last_seq(os.path.join(log_dir, LOG_FILE), network, seq):
        raise Refused(f"seq {seq} is not above the last logged seq")
    not_before, not_after = validity(seq)
    msg = message(network, seq, not_before, not_after, set_bytes, weights)
    sig = cloud.sign(msg)
    if not verify(raw_pub, msg, sig):
        raise Refused(f"signature does not verify against keys/{network}.pub")
    bid = block_id(msg)
    body = block_json(network, seq, not_before, not_after, set_bytes, weights, kid, sig)

    append_log(log_dir, {
        "network": network, "seq": seq, "not_before": not_before, "not_after": not_after,
        "n": len(weights), "set": set_bytes.hex(), "weights": weights, "block_id": bid,
        "key_id": kid, "trigger": trigger, "commit": commit,
    })
    cloud.publish(network, body, trigger, bid, seq)
    print(f"{network}: signed seq={seq} weights={weights} block_id={bid} trigger={trigger}")
    return {"cloud": cloud, "ed_pub": raw_pub, "log_dir": log_dir, "relays": relays, "weights": weights,
            "exclude": exclude, "seq": seq, "not_before": not_before, "not_after": not_after}


def sign_network_v2_from_config(network, repo_root, conf, v1, trigger, commit):
    """Checks for the v2 block of an enabled network, then sign_network_v2. `conf` is the
    network's entry of keys/v2.json, `v1` what sign_network returned for it."""
    generation, ed_kid, ml_kid = conf
    if v1 is None:
        raise Refused("v2 is enabled but the network signed no v1 block")
    ml_path = os.path.join(repo_root, "keys", f"{network}.mldsa87.pub")
    if not os.path.exists(ml_path):
        raise Refused(f"v2 is enabled but keys/{network}.mldsa87.pub is missing")
    ml_pub = read_pub_mldsa(ml_path)
    if key_id_v2(v1["ed_pub"]) != ed_kid:
        raise Refused(f"keys/{network}.pub is not the Ed25519 key named in {V2_CONFIG}")
    if key_id_v2(ml_pub) != ml_kid:
        raise Refused(f"keys/{network}.mldsa87.pub is not the ML-DSA-87 key named in {V2_CONFIG}")
    log_path = os.path.join(v1["log_dir"], LOG_FILE)
    check_v2_log(log_path, network, generation, ed_kid, ml_kid)
    if v1["seq"] <= last_seq(log_path, network, v1["seq"], version=2):
        raise Refused(f"v2 seq {v1['seq']} is not above the last logged v2 seq")
    sign_network_v2(network, v1["cloud"], v1["ed_pub"], ml_pub, v1["log_dir"], trigger, commit, v1["relays"],
                    v1["weights"], v1["seq"], v1["not_before"], v1["not_after"], generation, v1["exclude"])


def sign_network_v2(network, cloud, ed_pub, ml_pub, log_dir, trigger, commit, relays, weights, seq,
                    not_before, not_after, generation, exclude=None):
    """The v2 block: same weights, seq and validity as the v1 block just published, and the
    exclusions of the weights file (none if not given)."""
    if exclude is None:
        exclude = [False] * len(weights)
    ml = mldsa()
    if len(weights) != len(relays):
        raise Refused(f"{len(weights)} weights for {len(relays)} relays")
    check_envelope_source_left(relays, exclude)
    set_bytes = relay_set_v2(relays)
    t = transcript_v2(network, generation, seq, not_before, not_after, set_bytes, weights, exclude)
    ed_sig = cloud.sign(ed25519_message_v2(t))
    if not verify(ed_pub, ed25519_message_v2(t), ed_sig):
        raise Refused(f"v2 Ed25519 signature does not verify against keys/{network}.pub")
    ml_sig = cloud.sign_mldsa87(ml.external_mu(ml_pub, t, DOMAIN_V2))
    if not ml.verify(ml_pub, t, ml_sig, DOMAIN_V2):
        raise Refused(f"v2 ML-DSA-87 signature does not verify against keys/{network}.mldsa87.pub")
    block = block_v2(t, ed_pub, ed_sig, ml_pub, ml_sig)
    verify_block_v2(block, network, ed_pub, ml_pub, seq)
    bid = block_id(t)
    append_log(log_dir, {
        "v": 2, "network": network, "seq": seq, "not_before": not_before, "not_after": not_after,
        "key_generation": generation, "n": len(weights), "set": set_bytes.hex(), "weights": weights,
        "exclude": exclude, "block_id": bid, "key_id_ed25519": key_id_v2(ed_pub).hex(), "key_id_mldsa87": key_id_v2(ml_pub).hex(),
        "trigger": trigger, "commit": commit,
    })
    cloud.publish_v2(network, block, trigger, bid, seq)
    print(f"{network}: signed v2 seq={seq} weights={weights} exclude={exclude} block_id={bid} trigger={trigger}")


def _report(label, e):
    if isinstance(e, Refused):
        print(f"{label}: refused: {e}")
    else:  # never print details (they may name resources)
        print(f"{label}: failed ({type(e).__name__})")


def sign_all(repo_root, trigger, commit, cloud_factory=None):
    """v1 for every network first, then v2 for every enabled network, each failure isolated
    to its network and version. Returns True if everything that should be signed was."""
    cloud_factory = cloud_factory or Cloud
    state, done, failed = {}, {}, False
    for network in NETWORKS:
        try:
            done[network] = sign_network(network, repo_root, trigger, commit, state, cloud_factory)
        except Exception as e:  # noqa: BLE001
            _report(network, e)
            failed = True
    config_path = os.path.join(repo_root, V2_CONFIG)
    if not os.path.exists(config_path) and not any(done.values()):
        return not failed  # nothing was signed and v2 was never configured
    # v2 phase: nothing below can change a v1 block, which are all published by now.
    try:
        doc = load_v2_doc(config_path)
    except Exception as e:  # noqa: BLE001
        _report("v2", e)
        return False
    for network in NETWORKS:
        try:
            conf = parse_v2_entry(network, doc[network])
            if conf is None:
                if os.path.exists(os.path.join(repo_root, "keys", f"{network}.mldsa87.pub")):
                    print(f"{network}: v2 off in {V2_CONFIG} (key file present, not used)")
                # Only v2 clients honour an exclusion; v1 clients get the weight 0 alone. A file
                # that excludes a relay of a network without v2 fails the run (after its v1
                # block), so that the missing exclusion is visible.
                if any((done.get(network) or {}).get("exclude", [])):
                    raise Refused("exclude is set but v2 is off for this network: v1 clients only drain")
                continue
            if network not in done:
                print(f"{network}: v2 not signed (the v1 block failed)")
                continue
            sign_network_v2_from_config(network, repo_root, conf, done[network], trigger, commit)
        except Exception as e:  # noqa: BLE001
            _report(f"{network} v2", e)
            failed = True
    return not failed


def main():
    event = os.environ.get("GITHUB_EVENT_NAME", "")
    trigger = TRIGGERS.get(event)
    if trigger is None:
        print(f"refusing to sign on event {event!r}")
        return 1
    commit = os.environ.get("GITHUB_SHA", "")
    if not re.fullmatch(r"[0-9a-f]{40}", commit):
        print("no commit id")
        return 1
    repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    return 0 if sign_all(repo_root, trigger, commit) else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as e:  # noqa: BLE001 - never print details
        print(f"failed ({type(e).__name__})")
        sys.exit(1)
