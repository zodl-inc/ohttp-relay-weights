#!/usr/bin/env python3
"""Unit tests for sign.py: no network, no cloud credentials.

    python3 -m unittest discover -s scripts -p 'test_*.py'
"""

import base64
import contextlib
import io
import hashlib
import json
import re
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import sign  # noqa: E402

RELAYS = ["https://relay-a.example/relay", "https://relay-b.example/gateway"]
# Independently checked: printf 'https://relay-a.example/relay\nhttps://relay-b.example/gateway\n' | sha256sum
SET_HEX = "e681259aa06b7980"
MSG_HEX = (
    "7a6f646c2d6f687474702d72656c61792d776569676874732d7631"  # zodl-ohttp-relay-weights-v1
    "00" "746573746e6574" "00"                                  # 0x00 testnet 0x00
    "000000006553f100"                                          # seq 1700000000
    "000000006553efd4"                                          # not_before 1699999700
    "00000000657b7cd4"                                          # not_after 1702591700
    "02" "e681259aa06b7980" "461e"                              # n, set, weights 70 30
)
BLOCK_ID = "3bdfd5f1eb8e5ec9e2388b7b598845671ac8b37901bb62f2726aeeb78354b41d"

# Independently checked: printf 'zodl-ohttp-relay-set-v2\x00\x02\x00\x1dhttps://relay-a.example/relay\x00\x1fhttps://relay-b.example/gateway' | sha256sum
SET_V2_HEX = "c5bbc8fffc604cf9be0854b3f2feedd2e2d446bb556a39950b25bb50511b17da"
TRANSCRIPT_V2_HEX = (
    "5a4f48545450573202"                                        # ZOHTTPW2, version 2
    "07" "746573746e6574"                                       # network testnet
    "0000000000000001"                                          # key_generation 1
    "000000006553f100"                                          # seq 1700000000
    "000000006553efd4"                                          # not_before 1699999700
    "00000000657b7cd4"                                          # not_after 1702591700
    + SET_V2_HEX +                                              # set
    "02" "3232"                                                 # n, weights 50 50
    "0000"                                                      # exclude: none
)
HERE = os.path.dirname(os.path.abspath(__file__))


def load_json(name):
    with open(os.path.join(HERE, name)) as f:
        return json.load(f)


def v2_vector(index=0):
    """relay-weights-v2-test-vector.json (the client library's published copy) with the fields
    of one of its blocks (0: [50, 50], nothing excluded; 1: [100, 0], the second relay
    excluded) at the top level, and that block's signatures under "ed25519" and "mldsa87"."""
    v = load_json("relay-weights-v2-test-vector.json")
    b = v["blocks"][index]
    flat = dict(v)
    flat.update(b)
    flat["ed25519"] = dict(v["ed25519"], signed_message_hex=b["ed25519_signed_message_hex"],
                           signature_hex=b["ed25519_signature_hex"])
    flat["mldsa87"] = dict(v["mldsa87"], mu_hex=b["mu_hex"], signature_hex=b["mldsa87_signature_hex"])
    return flat


def v2_signatures():
    """mu (hex) -> ML-DSA-87 signature of every block of the v2 vector: the stand-in for the
    signing service, which signs only the mu it was given."""
    return {b["mu_hex"]: bytes.fromhex(b["mldsa87_signature_hex"])
            for b in load_json("relay-weights-v2-test-vector.json")["blocks"]}


class Weights(unittest.TestCase):
    def test_valid(self):
        self.assertEqual(sign.validate_weights({"weights": [100, 0], "exclude": [False, True], "exclude_ack": True}),
                         [100, 0])
        self.assertEqual(sign.validate_weights({"weights": [50, 50]}), [50, 50])
        self.assertEqual(sign.validate_weights({"weights": [100]}), [100])
        self.assertEqual(sign.validate_weights({"weights": [100, 0, 0]}), [100, 0, 0])
        self.assertEqual(sign.validate_weights({"weights": [12] * 7 + [16]}), [12] * 7 + [16])

    def test_invalid(self):
        for doc in [
            {"weights": [50, 49]}, {"weights": [50, 51]}, {"weights": [True, 99]},
            {"weights": [50.0, 50]}, {"weights": ["50", 50]}, {"weights": [101, -1]},
            {"weights": []}, {"weights": [10] * 9 + [10]}, {"weights": [50, 50], "n": 2},
            {"w": [100]}, [50, 50], {"weights": 100}, {"weights": [None, 100]},
            {"exclude": [False]}, {"weights": [100], "exclude": [False], "x": 1},
            {"weights": [100, 0], "exclude_ack": True},
        ]:
            with self.subTest(doc=doc), self.assertRaises(sign.Refused):
                sign.validate_weights(doc)

    def test_exclude(self):
        ok = sign.validate_exclude
        ack = {"exclude_ack": True}
        self.assertEqual(ok({"weights": [50, 50]}, [50, 50]), [False, False])
        self.assertEqual(ok({"weights": [100, 0], "exclude": [False, True], **ack}, [100, 0]), [False, True])
        self.assertEqual(ok({"weights": [100, 0, 0], "exclude": [False, False, True], **ack}, [100, 0, 0]),
                         [False, False, True])
        for exclude in ([False], [False, True, False], [0, 1], [None, False], ["true", False], True, None,
                        [False, 1]):
            with self.subTest(exclude=exclude), self.assertRaises(sign.Refused):
                ok({"weights": [100, 0], "exclude": exclude, **ack}, [100, 0])
        # An excluded relay must be at weight 0 (so at least one relay stays above 0).
        with self.assertRaisesRegex(sign.Refused, "weight 0"):
            ok({"weights": [50, 50], "exclude": [False, True], **ack}, [50, 50])
        # Without the acknowledgement, or with an acknowledgement that is not exactly true:
        # refused, so that a typo never excludes a relay.
        for doc in ({"weights": [100, 0], "exclude": [False, True]},
                    {"weights": [100, 0], "exclude": [False, True], "exclude_ack": 1},
                    {"weights": [100, 0], "exclude": [False, True], "exclude_ack": "true"},
                    {"weights": [100, 0], "exclude": [False, True], "exclude_ack": False}):
            with self.subTest(doc=doc), self.assertRaisesRegex(sign.Refused, "exclude_ack"):
                ok(doc, [100, 0])
        # An exclude list that excludes nothing is refused (remove it), and so is every relay.
        with self.assertRaisesRegex(sign.Refused, "excludes no relay"):
            ok({"weights": [100, 0], "exclude": [False, False], **ack}, [100, 0])

    def test_repository_files(self):
        for net in sign.NETWORKS:
            path = os.path.join(HERE, "..", "relay-weights", f"{net}.json")
            if not os.path.exists(path):
                continue
            with open(path, encoding="utf-8") as f:
                doc = sign.loads_strict(f.read(), "weights file")
            with self.subTest(net=net):
                sign.validate_exclude(doc, sign.validate_weights(doc))


class Relays(unittest.TestCase):
    def test_canonical_accepted(self):
        self.assertEqual(sign.check_relays({"relays": RELAYS}), RELAYS)
        self.assertEqual(sign.check_relays({"relays": ["https://r.example:8443/x"]}), ["https://r.example:8443/x"])
        self.assertEqual(sign.check_relays({"relays": ["https://r.example"]}), ["https://r.example"])

    def test_not_canonical_refused(self):
        for u in [
            "https://Relay.example/relay", "HTTPS://relay.example/relay", "https://relay.example:443/relay",
            "https://relay.example/relay/", "https://relay.example/relay?x=1", "https://relay.example/relay#f",
            "https://user@relay.example/relay", "http://relay.example/relay", "https://relay.example/a/../b",
            "https://relay.example/./b", " https://relay.example/relay", "https://relay.example/re lay",
            "https://relay.example/%zz", "https://[::1]/relay", "https://192.0.2.1:99999/x", "", 7,
            "https://relay.example:abc/x", "https://relay.example\\@evil.example/x", "https://relay.example//x",
            "https://relay.example/a//b", "https://relay.example/x\n", "https://relay.example/x\x7f",
            "https://relay_a.example/x", "https://relay.example./x", "https://.relay.example/x",
            "https://relay..example/x", "https://rel%61y.example/x",
        ]:
            with self.subTest(u=u), self.assertRaises(sign.Refused):
                sign.check_relays({"relays": [u]})

    def test_shape(self):
        for doc in [{"relays": []}, {"relays": RELAYS * 5}, {"relays": [RELAYS[0], RELAYS[0]]}, {}, [], {"relays": "x"}]:
            with self.subTest(doc=doc), self.assertRaises(sign.Refused):
                sign.check_relays(doc)

    def test_set(self):
        self.assertEqual(sign.relay_set(RELAYS).hex(), SET_HEX)
        self.assertNotEqual(sign.relay_set(list(reversed(RELAYS))).hex(), SET_HEX)


class Message(unittest.TestCase):
    def test_bytes_and_block_id(self):
        nb, na = sign.validity(1700000000)
        self.assertEqual((nb, na), (1699999700, 1702591700))
        msg = sign.message("testnet", 1700000000, nb, na, bytes.fromhex(SET_HEX), [70, 30])
        self.assertEqual(msg.hex(), MSG_HEX)
        self.assertEqual(sign.block_id(msg), BLOCK_ID)

    def test_network(self):
        with self.assertRaises(sign.Refused):
            sign.message("regtest", 1, 0, 2, bytes(8), [100])
        m = sign.message("mainnet", 1, 0, 2, bytes(8), [100])
        self.assertTrue(m.startswith(b"zodl-ohttp-relay-weights-v1\x00mainnet\x00"))

    def test_key_id(self):
        # SHA-256 of bytes 0x00..0x1f
        self.assertEqual(sign.key_id(bytes(range(32))), "630dcd29")

    def test_block_json(self):
        sig = bytes(range(64))
        body = sign.block_json("testnet", 1700000000, 1699999700, 1702591700, bytes.fromhex(SET_HEX), [70, 30],
                               "630dcd29", sig)
        self.assertEqual(body, '{"v":1,"network":"testnet","seq":1700000000,"not_before":1699999700,'
                               '"not_after":1702591700,"n":2,"set":"e681259aa06b7980","weights":[70,30],'
                               '"key_id":"630dcd29","sig":"' + base64.b64encode(sig).decode() + '"}')
        self.assertEqual(list(json.loads(body)), ["v", "network", "seq", "not_before", "not_after", "n", "set",
                                                   "weights", "key_id", "sig"])
        self.assertFalse(body.endswith("\n"))


class Log(unittest.TestCase):
    def write(self, d, text):
        p = os.path.join(d, "log.jsonl")
        with open(p, "w") as f:
            f.write(text)
        return p

    def test_last_seq(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "log.jsonl")
            self.assertEqual(sign.last_seq(p, "testnet", 100), 0)
            self.write(d, '{"network":"testnet","seq":5}\n{"network":"mainnet","seq":9}\n\n{"network":"testnet","seq":7}\n')
            self.assertEqual(sign.last_seq(p, "testnet", 100), 7)
            self.assertEqual(sign.last_seq(p, "mainnet", 100), 9)

    def test_malformed_refused(self):
        for text in ['{"network":"testnet","seq":5\n', '[1]\n', '{"network":"testnet"}\n',
                     '{"network":"testnet","seq":"5"}\n', '{"network":"testnet","seq":true}\n',
                     '{"network":"testnet","seq":5,"seq":6}\n', '{"seq":5}\n']:
            with self.subTest(text=text), tempfile.TemporaryDirectory() as d:
                p = self.write(d, text)
                with self.assertRaises(sign.Refused):
                    sign.last_seq(p, "testnet", 100)

    def test_future_seq_refused(self):
        with tempfile.TemporaryDirectory() as d:
            p = self.write(d, '{"network":"testnet","seq":161}\n')
            with self.assertRaises(sign.Refused):
                sign.last_seq(p, "testnet", 100)
            self.assertEqual(sign.last_seq(p, "mainnet", 100), 0)
            p = self.write(d, '{"network":"testnet","seq":160}\n')
            self.assertEqual(sign.last_seq(p, "testnet", 100), 160)


class Head(unittest.TestCase):
    def test_check_head(self):
        sha = "a" * 40
        sign.check_head(sha, "1", sha)
        for attempt, head in [("2", sha), ("", sha), ("1", "b" * 40), ("1", "")]:
            with self.subTest(attempt=attempt, head=head), self.assertRaises(sign.Refused):
                sign.check_head(sha, attempt, head)


class StrictJson(unittest.TestCase):
    def test_duplicate_keys(self):
        with self.assertRaises(sign.Refused):
            sign.loads_strict('{"weights":[100],"weights":[50,50]}', "weights file")
        with self.assertRaises(sign.Refused):
            sign.loads_strict('{"relays":["https://a.example"],"relays":[]}', "relay list")

    def test_not_json(self):
        for text in ["", "{", "[1,]", "NaN-", "\ud800"]:
            with self.subTest(text=text), self.assertRaises(sign.Refused):
                sign.loads_strict(text, "x")

    def test_ok(self):
        self.assertEqual(sign.loads_strict('{"weights":[50,50]}', "x"), {"weights": [50, 50]})


@unittest.skipUnless(shutil.which("openssl"), "openssl not installed")
class Verify(unittest.TestCase):
    """Sign with a throwaway openssl key, then check sign.verify against its raw public key."""

    def test_verify(self):
        with tempfile.TemporaryDirectory() as d:
            key = os.path.join(d, "k.pem")
            msgf = os.path.join(d, "m")
            sigf = os.path.join(d, "s")
            subprocess.run(["openssl", "genpkey", "-algorithm", "ed25519", "-out", key], check=True, capture_output=True)
            der = subprocess.run(["openssl", "pkey", "-in", key, "-pubout", "-outform", "DER"],
                                 check=True, capture_output=True).stdout
            self.assertEqual(der[:12], sign.SPKI_PREFIX)
            raw = der[12:]
            msg = bytes.fromhex(MSG_HEX)
            open(msgf, "wb").write(msg)
            subprocess.run(["openssl", "pkeyutl", "-sign", "-inkey", key, "-rawin", "-in", msgf, "-out", sigf],
                           check=True, capture_output=True)
            sig = open(sigf, "rb").read()
            self.assertTrue(sign.verify(raw, msg, sig))
            self.assertFalse(sign.verify(raw, msg + b"\x00", sig))
            self.assertFalse(sign.verify(raw, msg, bytes([sig[0] ^ 1]) + sig[1:]))
            self.assertFalse(sign.verify(bytes(32), msg, sig))
            self.assertFalse(sign.verify(raw, msg, sig[:63]))


class CrossPlatformVector(unittest.TestCase):
    """The client library's published vector (relay-weights-test-vector.json, copied as is):
    set, message, block JSON and block id must match byte for byte."""

    @classmethod
    def setUpClass(cls):
        with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "relay-weights-test-vector.json")) as f:
            cls.v = json.load(f)

    def test_canonical(self):
        v = self.v
        self.assertEqual(sign.check_relays({"relays": v["relay_urls_canonical"]}), v["relay_urls_canonical"])
        self.assertEqual([sign.canonical_dns_url(u) for u in v["relay_urls_as_written"]], v["relay_urls_canonical"])
        with self.assertRaises(sign.Refused):
            sign.check_relays({"relays": [v["relay_urls_as_written"][0]]})

    def test_set_message_block(self):
        v = self.v
        set_bytes = sign.relay_set(v["relay_urls_canonical"])
        self.assertEqual(set_bytes.hex(), v["set"])
        self.assertEqual(sign.validity(v["seq"]), (v["not_before"], v["not_after"]))
        msg = sign.message(v["network"], v["seq"], v["not_before"], v["not_after"], set_bytes, v["weights"])
        self.assertEqual(msg.hex(), v["signed_message_hex"])
        self.assertEqual(sign.block_id(msg), v["block_id"])
        pub = bytes.fromhex(v["public_key_hex"])
        self.assertEqual(sign.key_id(pub), v["key_id"])
        sig = base64.b64decode(v["signature_base64"])
        body = sign.block_json(v["network"], v["seq"], v["not_before"], v["not_after"], set_bytes, v["weights"],
                               sign.key_id(pub), sig)
        self.assertEqual(body, v["block_json"])

    @unittest.skipUnless(shutil.which("openssl"), "openssl not installed")
    def test_signature(self):
        v = self.v
        msg = bytes.fromhex(v["signed_message_hex"])
        pub = bytes.fromhex(v["public_key_hex"])
        sig = base64.b64decode(v["signature_base64"])
        self.assertTrue(sign.verify(pub, msg, sig))
        self.assertFalse(sign.verify(pub, msg[:-1] + b"\x1f", sig))


class Main(unittest.TestCase):
    def test_refuses_other_events(self):
        env = dict(os.environ, GITHUB_EVENT_NAME="pull_request", GITHUB_SHA="0" * 40)
        r = subprocess.run([sys.executable, "-I", os.path.join(os.path.dirname(__file__), "sign.py")],
                           env=env, capture_output=True, text=True)
        self.assertEqual(r.returncode, 1)
        self.assertIn("refusing", r.stdout)

    def run_in_tree(self, weights_text, with_key, attempt="1"):
        root = tempfile.mkdtemp()
        try:
            os.makedirs(os.path.join(root, "scripts"))
            os.makedirs(os.path.join(root, "relay-weights"))
            shutil.copy(sign.__file__, os.path.join(root, "scripts", "sign.py"))
            shutil.copy(sign.mldsa().__file__, os.path.join(root, "scripts", "mldsa.py"))
            with open(os.path.join(root, "relay-weights", "testnet.json"), "w") as f:
                f.write(weights_text)
            if with_key:
                os.makedirs(os.path.join(root, "keys"))
                with open(os.path.join(root, "keys", "testnet.pub"), "w") as f:
                    f.write("ab" * 32 + "\n")
            env = {k: v for k, v in os.environ.items() if not k.startswith(("AWS_", "ACTIONS_", "GIT_"))}
            env.update(GITHUB_EVENT_NAME="push", GITHUB_SHA="a" * 40, GITHUB_RUN_ATTEMPT=attempt)
            return subprocess.run([sys.executable, "-I", os.path.join(root, "scripts", "sign.py")],
                                  env=env, capture_output=True, text=True, cwd=root)
        finally:
            shutil.rmtree(root)

    def test_duplicate_weights_key_refused(self):
        r = self.run_in_tree('{"weights":[100],"weights":[50,50]}', with_key=False)
        self.assertEqual(r.returncode, 1)
        self.assertIn("duplicate JSON key", r.stdout)

    def test_not_head_of_main_refused(self):
        # No git repository with an origin here: ls-remote fails, nothing is signed.
        r = self.run_in_tree('{"weights":[50,50]}', with_key=True)
        self.assertEqual(r.returncode, 1)
        self.assertIn("testnet: refused: git ls-remote failed", r.stdout)
        self.assertEqual(r.stderr, "")
        self.assertNotIn("v2", r.stdout)

    def test_skips_without_key(self):
        root = tempfile.mkdtemp()
        try:
            os.makedirs(os.path.join(root, "scripts"))
            os.makedirs(os.path.join(root, "relay-weights"))
            # No scripts/mldsa.py: the v1 path must not need it.
            shutil.copy(sign.__file__, os.path.join(root, "scripts", "sign.py"))
            with open(os.path.join(root, "relay-weights", "testnet.json"), "w") as f:
                f.write('{"weights":[50,50]}\n')
            env = {k: v for k, v in os.environ.items() if not k.startswith(("AWS_", "ACTIONS_"))}
            env.update(GITHUB_EVENT_NAME="push", GITHUB_SHA="a" * 40)
            r = subprocess.run([sys.executable, "-I", os.path.join(root, "scripts", "sign.py")],
                               env=env, capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertIn("testnet: no public key", r.stdout)
        finally:
            shutil.rmtree(root)


M = None  # scripts/mldsa.py, set in setUpModule


def setUpModule():
    global M
    M = sign.mldsa()


def hint_bytes(per_poly, padding=b""):
    """HintBitPack layout: the indices of each polynomial, zero padding to omega, then the
    running count after each of the k polynomials. `padding` overrides the padding bytes."""
    idx = [i for p in per_poly for i in p]
    counts, total = [], 0
    for p in per_poly:
        total += len(p)
        counts.append(total)
    pad = padding or bytes(M.OMEGA - len(idx))
    return bytes(idx) + pad + bytes(counts)


class MlDsa87(unittest.TestCase):
    """scripts/mldsa.py against signatures made by other implementations, NIST's ACVP cases
    and malformed encodings: every malformed input must fail closed."""

    def vector(self):
        v = load_json("mldsa87-signing-service-vector.json")
        return (bytes.fromhex(v["public_key_hex"]), bytes.fromhex(v["message_hex"]),
                bytes.fromhex(v["signature_hex"]), b"zodl-ohttp-relay-weights-v2")

    def test_independent_vectors(self):
        for v in load_json("mldsa87-test-vectors.json")["vectors"]:
            pk, msg = bytes.fromhex(v["public_key_hex"]), bytes.fromhex(v["message_hex"])
            ctx, sig = bytes.fromhex(v["context_hex"]), bytes.fromhex(v["signature_hex"])
            with self.subTest(deterministic=v["deterministic"]):
                self.assertTrue(M.verify(pk, msg, sig, ctx))
                self.assertFalse(M.verify(pk, msg + b"\x00", sig, ctx))
                self.assertFalse(M.verify(pk, msg, sig, ctx + b"\x00"))
                self.assertFalse(M.verify(pk, msg, sig[:-1] + bytes([sig[-1] ^ 1]), ctx))
                self.assertFalse(M.verify(pk[:-1] + bytes([pk[-1] ^ 1]), msg, sig, ctx))

    def test_acvp_sigver(self):
        """NIST ACVP ML-DSA-87 sigVer cases: valid signatures, and modified messages,
        commitments, z and hints."""
        doc = load_json("acvp-mldsa87-sigver.json")
        seen = {True: 0, False: 0}
        for g in doc["groups"]:
            self.assertEqual(g["parameterSet"], "ML-DSA-87")
            for t in g["tests"]:
                pk, sig = bytes.fromhex(t["pk"]), bytes.fromhex(t["signature"])
                if g["externalMu"]:
                    got = M.verify_mu(pk, bytes.fromhex(t["mu"]), sig)
                else:
                    self.assertEqual((g["signatureInterface"], g["preHash"]), ("external", "pure"))
                    got = M.verify(pk, bytes.fromhex(t["message"]), sig, bytes.fromhex(t["context"]))
                with self.subTest(tcId=t["tcId"], reason=t["reason"]):
                    self.assertIs(got, t["testPassed"])
                seen[t["testPassed"]] += 1
        self.assertEqual(seen, {True: 6, False: 24})

    def test_signing_service_vector(self):
        ml = load_json("mldsa87-signing-service-vector.json")
        pk = bytes.fromhex(ml["public_key_hex"])
        t, sig = bytes.fromhex(ml["message_hex"]), bytes.fromhex(ml["signature_hex"])
        ctx = ml["context"].encode()
        self.assertEqual(M.external_mu(pk, t, ctx).hex(), ml["mu_hex"])
        self.assertTrue(M.verify(pk, t, sig, ctx))
        self.assertTrue(M.verify_mu(pk, bytes.fromhex(ml["mu_hex"]), sig))
        # Signed with the context, so it is no signature of the transcript without it, nor of
        # the transcript with the context string as a message prefix.
        self.assertFalse(M.verify(pk, t, sig, b""))
        self.assertFalse(M.verify(pk, ctx + b"\x00" + t, sig, b""))

    def test_block_vector_signatures(self):
        """The client library's v2 vector: its deterministic signatures (another implementation)
        verify here, with the context only, and mu is the representative of each."""
        v = load_json("relay-weights-v2-test-vector.json")
        pk, ctx = bytes.fromhex(v["mldsa87"]["public_key_hex"]), v["mldsa87"]["context"].encode()
        for b in v["blocks"]:
            t, sig = bytes.fromhex(b["transcript_hex"]), bytes.fromhex(b["mldsa87_signature_hex"])
            with self.subTest(weights=b["weights"]):
                self.assertTrue(M.verify(pk, t, sig, ctx))
                self.assertFalse(M.verify(pk, t, sig, b""))
                self.assertEqual(M.external_mu(pk, t, ctx).hex(), b["mu_hex"])

    def test_context_required_and_exact(self):
        pk, t, sig, ctx = self.vector()
        with self.assertRaises(TypeError):
            M.verify(pk, t, sig)  # pylint: disable=no-value-for-parameter
        for bad in (b"", b"zodl-ohttp-relay-weights-v1", ctx[:-1], ctx + b"\x00", ctx.upper(), b"\x00" + ctx,
                    b"x" * 255, b"x" * 256):
            with self.subTest(ctx=bad[:40]):
                self.assertFalse(M.verify(pk, t, sig, bad))

    def test_bit_flips(self):
        pk, t, sig, ctx = self.vector()
        # Every 331st bit of the signature, the first 64 bits of c_tilde, every 7th bit of the
        # hint section, and bits of the public key and of the message.
        for bit in sorted(set(range(0, 8 * len(sig), 331)) | set(range(0, 64)) |
                          set(range(8 * (len(sig) - 83), 8 * len(sig), 7))):
            bad = bytearray(sig)
            bad[bit // 8] ^= 1 << (bit % 8)
            with self.subTest(sig_bit=bit):
                self.assertFalse(M.verify(pk, t, bytes(bad), ctx))
        for bit in (0, 7, 255, 256, 8 * 32, 8 * 1000 + 3, 8 * len(pk) - 1):
            bad = bytearray(pk)
            bad[bit // 8] ^= 1 << (bit % 8)
            with self.subTest(pk_bit=bit):
                self.assertFalse(M.verify(bytes(bad), t, sig, ctx))
        for bit in range(0, 8 * len(t), 13):
            bad = bytearray(t)
            bad[bit // 8] ^= 1 << (bit % 8)
            with self.subTest(msg_bit=bit):
                self.assertFalse(M.verify(pk, bytes(bad), sig, ctx))

    def test_lengths(self):
        pk, t, sig, ctx = self.vector()
        for n in (0, 1, 32, len(pk) - 1, len(pk) + 1, 1312, 1952):
            with self.subTest(pk_len=n):
                self.assertFalse(M.verify((pk * 2)[:n], t, sig, ctx))
        for n in (0, 1, 64, len(sig) - 1, len(sig) + 1, 2420, 3309):
            with self.subTest(sig_len=n):
                self.assertFalse(M.verify(pk, t, (sig * 2)[:n], ctx))
                self.assertIsNone(M.decode_signature((sig * 2)[:n]))
        for n in (0, 63, 65):
            with self.subTest(mu_len=n):
                self.assertFalse(M.verify_mu(pk, bytes(n), sig))
        self.assertEqual((M.PUBLIC_KEY_BYTES, M.SIGNATURE_BYTES), (2592, 4627))
        self.assertEqual((M.PUBLIC_KEY_BYTES, M.SIGNATURE_BYTES),
                         (sign.MLDSA87_PUBLIC_KEY_BYTES, sign.MLDSA87_SIGNATURE_BYTES))

    def test_hint_decoding(self):
        k, omega = M.K, M.OMEGA
        empty = [[] for _ in range(k)]
        self.assertEqual(M._hints(hint_bytes(empty)), [[0] * M.N for _ in range(k)])
        ok = [[1, 5, 200]] + [[]] * (k - 2) + [[0, 255]]
        h = M._hints(hint_bytes(ok))
        self.assertEqual([[i for i, x in enumerate(p) if x] for p in h], ok)
        # Indices may restart in the next polynomial, and omega hints in total are allowed.
        self.assertIsNotNone(M._hints(hint_bytes([[3, 4], [3, 4]] + [[]] * (k - 2))))
        full = [list(range(omega - 10))] + [list(range(10))] + [[]] * (k - 2)
        self.assertIsNotNone(M._hints(hint_bytes(full)))
        cases = {
            "decreasing indices": hint_bytes([[5, 1]] + [[]] * (k - 1)),
            "duplicate index": hint_bytes([[7, 7]] + [[]] * (k - 1)),
            "decreasing in a later polynomial": hint_bytes([[1], [9, 8]] + [[]] * (k - 2)),
            "nonzero padding": hint_bytes([[1]] + [[]] * (k - 1), padding=bytes(omega - 2) + b"\x01"),
            "nonzero padding, first byte": hint_bytes(empty, padding=b"\x01" + bytes(omega - 1)),
        }
        y = bytearray(hint_bytes([[1, 2], [3]] + [[]] * (k - 2)))
        y[omega + 1] = 1  # running count goes down (2, then 1): a truncated count
        cases["decreasing running count"] = bytes(y)
        y = bytearray(hint_bytes(empty))
        y[omega + k - 1] = omega + 1  # count above omega
        cases["count above omega"] = bytes(y)
        y = bytearray(hint_bytes(empty))
        y[omega] = 255
        cases["first count 255"] = bytes(y)
        y = bytearray(hint_bytes([[1, 2, 3]] + [[]] * (k - 1)))
        y[omega], y[omega + 1:omega + k] = 2, bytes([2] * (k - 1))  # a hint index left in the padding
        cases["index beyond the count"] = bytes(y)
        for name, y in cases.items():
            with self.subTest(name):
                self.assertEqual(len(y), omega + k)
                self.assertIsNone(M._hints(y))
                # And inside a real signature: refused before any arithmetic.
                pk, t, sig, ctx = self.vector()
                bad = sig[:len(sig) - omega - k] + y
                self.assertIsNone(M.decode_signature(bad))
                self.assertFalse(M.verify(pk, t, bad, ctx))

    def test_z_bound(self):
        """||z||inf must be below gamma1 - beta: exactly at the bound is refused, one below is
        decoded. z is stored as gamma1 - z in 20 bits per coefficient."""
        pk, t, sig, ctx = self.vector()
        bound = M.GAMMA1 - M.BETA

        def with_z(index, value):
            raw = bytearray(sig)
            off = M.CTILDE_BYTES + 640 * (index // M.N)
            coeffs = M._unpack(raw[off:off + 640], 20)
            coeffs[index % M.N] = M.GAMMA1 - value
            raw[off:off + 640] = M._pack(coeffs, 20)
            return bytes(raw)

        self.assertIsNotNone(M.decode_signature(sig))
        for index in (0, 255, 256, M.L * M.N - 1):
            for value in (bound, -bound, bound + 1, -(bound + 1), M.GAMMA1, -(M.GAMMA1 - 1)):
                with self.subTest(index=index, z=value):
                    self.assertIsNone(M.decode_signature(with_z(index, value)))
                    self.assertFalse(M.verify(pk, t, with_z(index, value), ctx))
            for value in (bound - 1, -(bound - 1), 0):
                with self.subTest(index=index, z=value):
                    decoded = M.decode_signature(with_z(index, value))
                    self.assertIsNotNone(decoded)
                    self.assertEqual(decoded[1][index // M.N][index % M.N], value)


class V2(unittest.TestCase):
    def transcript(self, weights=(50, 50), network="testnet", generation=1, seq=1700000000, window=None,
                   set_bytes=None, exclude=None):
        nb, na = window or sign.validity(seq)
        if exclude is None:
            exclude = [False] * len(weights) if isinstance(weights, (list, tuple)) else []
        return sign.transcript_v2(network, generation, seq, nb, na,
                                  set_bytes if set_bytes is not None else bytes.fromhex(SET_V2_HEX), list(weights),
                                  exclude)

    def test_set(self):
        self.assertEqual(sign.relay_set_v2(RELAYS).hex(), SET_V2_HEX)
        self.assertNotEqual(sign.relay_set_v2(list(reversed(RELAYS))).hex(), SET_V2_HEX)
        for bad in ([], ["https://r.example"] * 17, ["https://r\u00e9.example"], [b"https://r.example"], [""]):
            with self.subTest(bad=bad[:1]), self.assertRaises(sign.Refused):
                sign.relay_set_v2(bad)
        self.assertEqual(len(sign.relay_set_v2(["https://r.example"] * 16)), 32)

    def test_set_hashes_the_bytes_as_written(self):
        # No normalisation in v2: a port, upper case or a trailing slash change the set, and
        # the set is the SHA-256 of exactly the length-prefixed bytes given.
        for u in ("https://relay-a.example:443/relay", "https://Relay-A.example/relay",
                  "https://relay-a.example/relay/"):
            with self.subTest(u=u):
                data = b"zodl-ohttp-relay-set-v2\x00\x01" + len(u).to_bytes(2, "big") + u.encode()
                self.assertEqual(sign.relay_set_v2([u]), hashlib.sha256(data).digest())
                self.assertNotEqual(sign.relay_set_v2([u]), sign.relay_set_v2([RELAYS[0]]))

    def test_transcript_bytes(self):
        t = self.transcript()
        self.assertEqual(t.hex(), TRANSCRIPT_V2_HEX)
        self.assertEqual(len(t), 75 + len("testnet") + 2 * 2)
        self.assertEqual(sign.ed25519_message_v2(t), b"zodl-ohttp-relay-weights-v2\x00" + t)

    def test_weights_are_relative(self):
        # No sum rule and no per-relay bounds; only 0..100 each, 1..16 relays, total above 0.
        for w in ([100, 0], [0, 100], [1, 0], [100] * 16, [3, 7, 9]):
            with self.subTest(w=w):
                self.assertEqual(list(self.transcript(w)[-2 * len(w):-len(w)]), w)
                self.assertEqual(self.transcript(w)[-len(w):], bytes(len(w)))
        for w in ([0, 0], [101, 0], [], [10] * 17, [-1, 50], [True, 1], [50.0, 50], ["50", 50]):
            with self.subTest(w=w), self.assertRaises(sign.Refused):
                self.transcript(w)

    def test_ranges(self):
        nb, na = sign.validity(1700000000)
        for kwargs in (dict(network="regtest"), dict(network="Testnet"), dict(generation=-1),
                       dict(generation=1 << 64), dict(window=(na, nb)), dict(window=(nb, nb)),
                       dict(window=(nb, nb + sign.VALIDITY + 1)), dict(set_bytes=bytes(31)),
                       dict(set_bytes=bytes.fromhex(SET_V2_HEX)[:8])):
            with self.subTest(kwargs=kwargs), self.assertRaises(sign.Refused):
                self.transcript(**kwargs)
        self.transcript(window=(nb, nb + sign.VALIDITY))

    def test_exclude_bytes(self):
        # One byte per relay after the weights: 0x01 excluded, 0x00 not.
        self.assertEqual(self.transcript([100, 0], exclude=[False, True])[-4:], bytes([100, 0, 0, 1]))
        self.assertEqual(self.transcript([0, 0, 7], exclude=[True, True, False])[-6:], bytes([0, 0, 7, 1, 1, 0]))
        # A soft drain (weight 0, not excluded) and an exclusion differ only in that byte.
        self.assertNotEqual(self.transcript([100, 0], exclude=[False, False]),
                            self.transcript([100, 0], exclude=[False, True]))
        for weights, exclude in (([50, 50], [False, True]), ([0, 0], [True, True]), ([100, 0], [False]),
                                 ([100, 0], [False, True, False]), ([100, 0], [0, 1]), ([100, 0], None),
                                 ([100, 0], [False, "true"])):
            with self.subTest(weights=weights, exclude=exclude), self.assertRaises(sign.Refused):
                nb, na = sign.validity(1700000000)
                sign.transcript_v2("testnet", 1, 1700000000, nb, na, bytes.fromhex(SET_V2_HEX), weights, exclude)

    def test_vector(self):
        for index in (0, 1):
            with self.subTest(block=index):
                self.check_vector(v2_vector(index))

    def check_vector(self, v):
        set_bytes = sign.relay_set_v2(v["relay_urls"])
        self.assertEqual(hashlib.sha256(bytes.fromhex(v["relay_set_input_hex"])).hexdigest(), v["set"])
        self.assertEqual(set_bytes.hex(), v["set"])
        self.assertEqual(sign.validity(v["seq"]), (v["not_before"], v["not_after"]))
        t = sign.transcript_v2(v["network"], v["key_generation"], v["seq"], v["not_before"], v["not_after"],
                               set_bytes, v["weights"], v["exclude"])
        self.assertEqual(t.hex(), v["transcript_hex"])
        if v["exclude"] == [False, False]:
            self.assertEqual(t.hex(), TRANSCRIPT_V2_HEX)
        self.assertEqual(sign.block_id(t), v["block_id"])
        ed, ml = v["ed25519"], v["mldsa87"]
        ed_pub, ml_pub = bytes.fromhex(ed["public_key_hex"]), bytes.fromhex(ml["public_key_hex"])
        self.assertEqual(sign.key_id_v2(ed_pub).hex(), ed["key_id"])
        self.assertEqual(sign.key_id_v2(ml_pub).hex(), ml["key_id"])
        self.assertEqual(sign.ed25519_message_v2(t).hex(), ed["signed_message_hex"])
        block = sign.block_v2(t, ed_pub, bytes.fromhex(ed["signature_hex"]), ml_pub, bytes.fromhex(ml["signature_hex"]))
        self.assertEqual(block.hex(), v["block_hex"])
        self.assertEqual(len(block), len(t) + 97 + 33 + 4627)
        f = sign.parse_block_v2(block)
        self.assertEqual((f["network"], f["key_generation"], f["seq"], f["weights"], f["exclude"], f["transcript"]),
                         (v["network"], 1, v["seq"], v["weights"], v["exclude"], t))

    def test_testnet_key_file(self):
        v = load_json("mldsa87-signing-service-vector.json")
        pub = sign.read_pub_mldsa(os.path.join(HERE, "..", "keys", "testnet.mldsa87.pub"))
        self.assertEqual(pub.hex(), v["public_key_hex"])

    def test_read_pub_mldsa(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "k")
            for text in ["ab" * 2592 + "\n", "AB" * 2592, "ab" * 2591, "ab" * 2593, "ab" * 32]:
                with open(p, "w") as f:
                    f.write(text)
                with self.subTest(n=len(text)):
                    if text.strip() == "ab" * 2592:
                        self.assertEqual(sign.read_pub_mldsa(p), bytes([0xab]) * 2592)
                    else:
                        with self.assertRaises(sign.Refused):
                            sign.read_pub_mldsa(p)

    def test_parse_refuses(self):
        v = v2_vector()
        block = bytes.fromhex(v["block_hex"])
        t_len = len(bytes.fromhex(v["transcript_hex"]))
        cases = {
            "trailing byte": block + b"\x00",
            "truncated": block[:-1],
            "transcript only": block[:t_len],
            "empty": b"",
            "magic": b"ZOHTTPW1" + block[8:],
            "version": block[:8] + b"\x03" + block[9:],
            "network length 0": block[:9] + b"\x00" + block[10:],
            "first alg": block[:t_len] + b"\x02" + block[t_len + 1:],
            "second alg 0x04 (reserved, refused)": block[:t_len + 97] + b"\x04" + block[t_len + 98:],
            "second alg 0x02": block[:t_len + 97] + b"\x02" + block[t_len + 98:],
            "weight 101": block[:t_len - 3] + b"\x65" + block[t_len - 2:],
            "zero total": block[:t_len - 4] + b"\x00\x00" + block[t_len - 2:],
            "n above the weights": block[:t_len - 5] + b"\x03" + block[t_len - 4:],
            "exclude value 2": block[:t_len - 1] + b"\x02" + block[t_len:],
            "exclude value 0xff": block[:t_len - 2] + b"\xff" + block[t_len - 1:],
            "excluded with weight 50": block[:t_len - 2] + b"\x01" + block[t_len - 1:],
            "exclude bytes missing": block[:t_len - 2] + block[t_len:],
        }
        for name, b in cases.items():
            with self.subTest(name), self.assertRaises(sign.Refused):
                sign.parse_block_v2(b)

    @unittest.skipUnless(shutil.which("openssl"), "openssl not installed")
    def test_verify_block(self):
        v = v2_vector()
        block = bytes.fromhex(v["block_hex"])
        ed_pub = bytes.fromhex(v["ed25519"]["public_key_hex"])
        ml_pub = bytes.fromhex(v["mldsa87"]["public_key_hex"])
        t_len = len(bytes.fromhex(v["transcript_hex"]))
        now = v["seq"]
        self.assertEqual(sign.verify_block_v2(block, "testnet", ed_pub, ml_pub, now)["seq"], v["seq"])
        # Every single-byte change of the transcript, and of each key id and signature, is refused.
        positions = list(range(t_len)) + [t_len + 1, t_len + 40, t_len + 96, t_len + 98, t_len + 200,
                                          len(block) - 1]
        for i in positions:
            bad = bytearray(block)
            bad[i] ^= 0x01
            with self.subTest(i=i), self.assertRaises(sign.Refused):
                sign.verify_block_v2(bytes(bad), "testnet", ed_pub, ml_pub, now)
        # Another network's keys, and keys swapped, are refused.
        with self.assertRaises(sign.Refused):
            sign.verify_block_v2(block, "testnet", bytes(32), ml_pub, now)
        with self.assertRaises(sign.Refused):
            sign.verify_block_v2(block, "testnet", ed_pub, bytes(2592), now)
        # The expected network, and the validity window with 300 s of skew.
        with self.assertRaisesRegex(sign.Refused, "another network"):
            sign.verify_block_v2(block, "mainnet", ed_pub, ml_pub, now)
        for t in (v["not_before"] - 300, v["not_after"] + 300):
            self.assertEqual(sign.verify_block_v2(block, "testnet", ed_pub, ml_pub, t)["seq"], v["seq"])
        for t in (v["not_before"] - 301, v["not_after"] + 301, 0):
            with self.subTest(now=t), self.assertRaisesRegex(sign.Refused, "validity window"):
                sign.verify_block_v2(block, "testnet", ed_pub, ml_pub, t)

    @unittest.skipUnless(shutil.which("openssl"), "openssl not installed")
    def test_ed25519_vector(self):
        ed = v2_vector()["ed25519"]
        pub, msg, sig = (bytes.fromhex(ed[k]) for k in ("public_key_hex", "signed_message_hex", "signature_hex"))
        self.assertTrue(sign.verify(pub, msg, sig))
        # The v1 domain string never verifies a v2 signature.
        v1 = msg.replace(b"zodl-ohttp-relay-weights-v2", b"zodl-ohttp-relay-weights-v1", 1)
        self.assertFalse(sign.verify(pub, v1, sig))


@unittest.skipUnless(shutil.which("openssl"), "openssl not installed")
class SignNetworkV2(unittest.TestCase):
    """sign_network_v2 end to end with a stand-in for the signing service: the Ed25519 test
    seed of the vector, and the vector's ML-DSA-87 signatures for the mu of its blocks."""

    class FakeCloud:
        def __init__(self, v, keydir):
            self.v, self.keydir, self.published = v, keydir, []

        def sign(self, msg):
            m, k = os.path.join(self.keydir, "m"), os.path.join(self.keydir, "k.pem")
            with open(m, "wb") as f:
                f.write(msg)
            return subprocess.run(["openssl", "pkeyutl", "-sign", "-inkey", k, "-rawin", "-in", m],
                                  check=True, capture_output=True).stdout

        def sign_mldsa87(self, mu):
            return v2_signatures().get(mu.hex(), bytes(4627))

        def publish_v2(self, network, block, trigger, bid, seq):
            self.published.append((network, block, trigger, bid, seq))

    def setUp(self):
        self.v = v2_vector()
        self.dir = tempfile.mkdtemp()
        der = os.path.join(self.dir, "k.der")
        with open(der, "wb") as f:
            f.write(bytes.fromhex("302e020100300506032b657004220420" + self.v["ed25519"]["seed_hex"]))
        subprocess.run(["openssl", "pkey", "-inform", "DER", "-in", der, "-out", os.path.join(self.dir, "k.pem")],
                       check=True, capture_output=True)
        self.logged = []
        self.orig_append = sign.append_log
        sign.append_log = lambda log_dir, entry: self.logged.append(entry)

    def tearDown(self):
        sign.append_log = self.orig_append
        shutil.rmtree(self.dir)

    def run_v2(self, ml_pub=None, weights=None, relays=None, cloud=None, exclude=None):
        v = self.v
        cloud = cloud or self.FakeCloud(v, self.dir)
        sign.sign_network_v2(v["network"], cloud, bytes.fromhex(v["ed25519"]["public_key_hex"]),
                             ml_pub or bytes.fromhex(v["mldsa87"]["public_key_hex"]), "unused", "merge", "c" * 40,
                             relays or v["relay_urls"], weights or v["weights"], v["seq"], v["not_before"],
                             v["not_after"], v["key_generation"], exclude)
        return cloud

    def test_block_logged_then_published(self):
        cloud = self.run_v2()
        self.assertEqual(len(cloud.published), 1)
        network, block, trigger, bid, seq = cloud.published[0]
        self.assertEqual(block.hex(), self.v["block_hex"])
        self.assertEqual((network, trigger, bid, seq), ("testnet", "merge", self.v["block_id"], self.v["seq"]))
        self.assertEqual(len(self.logged), 1)
        entry = self.logged[0]
        self.assertEqual(entry["v"], 2)
        self.assertEqual((entry["block_id"], entry["set"], entry["key_generation"], entry["weights"],
                          entry["exclude"]), (self.v["block_id"], self.v["set"], 1, [50, 50], [False, False]))
        self.assertEqual(entry["key_id_mldsa87"], self.v["mldsa87"]["key_id"])

    def test_an_exclusion_is_signed_and_logged(self):
        excluded = v2_vector(1)
        cloud = self.run_v2(weights=[100, 0], exclude=[False, True])
        self.assertEqual(len(cloud.published), 1)
        network, block, trigger, bid, seq = cloud.published[0]
        self.assertEqual(block.hex(), excluded["block_hex"])
        self.assertEqual(bid, excluded["block_id"])
        self.assertEqual(sign.parse_block_v2(block)["exclude"], [False, True])
        self.assertEqual((self.logged[0]["weights"], self.logged[0]["exclude"]), ([100, 0], [False, True]))
        # The same weights without the exclusion (a soft drain) are another transcript, so the
        # stand-in has no signature for them: refused, nothing published.
        cloud = self.FakeCloud(self.v, self.dir)
        with self.assertRaises(sign.Refused):
            self.run_v2(cloud=cloud, weights=[100, 0], exclude=[False, False])
        self.assertEqual(cloud.published, [])
        # An excluded relay with a weight is refused before anything is signed.
        cloud = self.FakeCloud(self.v, self.dir)
        cloud.sign = lambda msg: self.fail("signed")
        with self.assertRaisesRegex(sign.Refused, "weight 0"):
            self.run_v2(cloud=cloud, weights=[50, 50], exclude=[True, False])

    def test_an_exclusion_must_leave_an_envelope_source(self):
        ok = sign.check_envelope_source_left
        a1, a2 = "https://relay-a.example/one", "https://relay-a.example/two"
        b, c = "https://relay-b.example/relay", "https://relay-c.example/relay"
        # Distinct hosts: any exclusion of n-1 leaves a source.
        ok([a1, b], [True, False])
        ok([a1, b, c], [True, True, False])
        # Two relays on one host beside another host: excluding one of them leaves the other host.
        ok([a1, a2, b], [True, False, False])
        # Every host with an excluded relay: refused (no source for the block that lifts it).
        for relays, exclude in (([a1, a2], [True, False]), ([a1, a2, b], [True, False, True]),
                                ([a1, a2, b, c], [False, True, True, True])):
            with self.subTest(relays=relays, exclude=exclude), \
                    self.assertRaisesRegex(sign.Refused, "envelope URL of its own"):
                ok(relays, exclude)
        # The same host on another port is another origin.
        ok(["https://relay-a.example/relay", "https://relay-a.example:8443/relay"], [True, False])
        # Nothing excluded: always fine.
        ok([a1, a2], [False, False])

    def test_no_source_left_signs_nothing(self):
        cloud = self.FakeCloud(self.v, self.dir)
        cloud.sign = lambda msg: self.fail("signed")
        with self.assertRaisesRegex(sign.Refused, "envelope URL of its own"):
            self.run_v2(cloud=cloud, relays=["https://relay-a.example/one", "https://relay-a.example/two"],
                        weights=[100, 0], exclude=[False, True])
        self.assertEqual((self.logged, cloud.published), ([], []))

    def test_bad_signature_publishes_nothing(self):
        for kwargs in (dict(weights=[70, 30]), dict(ml_pub=bytes(2592)), dict(weights=[100]),
                       dict(relays=self.v["relay_urls"] + ["https://relay-c.example/x"])):
            with self.subTest(kwargs=list(kwargs)):
                cloud = self.FakeCloud(self.v, self.dir)
                with self.assertRaises(sign.Refused):
                    self.run_v2(cloud=cloud, **kwargs)
                self.assertEqual(self.logged, [])
                self.assertEqual(cloud.published, [])

    def test_wrong_ed25519_signature_publishes_nothing(self):
        cloud = self.FakeCloud(self.v, self.dir)
        cloud.sign = lambda msg: bytes(64)
        with self.assertRaisesRegex(sign.Refused, "Ed25519"):
            self.run_v2(cloud=cloud)
        self.assertEqual((self.logged, cloud.published), ([], []))

    def test_log_failure_publishes_nothing(self):
        def fail(log_dir, entry):
            raise sign.Refused("git push failed (exit 1)")
        sign.append_log = fail
        cloud = self.FakeCloud(self.v, self.dir)
        with self.assertRaisesRegex(sign.Refused, "git push"):
            self.run_v2(cloud=cloud)
        self.assertEqual(cloud.published, [])


V1_LINE = '{"network":"testnet","seq":%d,"block_id":"x","key_id":"630dcd29"}\n'
V2_LINE = ('{"v":2,"network":"testnet","seq":%d,"key_generation":%d,"key_id_ed25519":"%s",'
           '"key_id_mldsa87":"%s","block_id":"y"}\n')
KA, KB = "a" * 64, "b" * 64


class MixedLog(unittest.TestCase):
    def write(self, d, text):
        p = os.path.join(d, "log.jsonl")
        with open(p, "w") as f:
            f.write(text)
        return p

    def test_interleaved_v1_and_v2(self):
        with tempfile.TemporaryDirectory() as d:
            p = self.write(d, V1_LINE % 5 + V2_LINE % (5, 1, KA, KB) + '{"network":"mainnet","seq":6}\n'
                           + V1_LINE % 7 + V2_LINE % (7, 1, KA, KB) + V1_LINE % 9)
            self.assertEqual(sign.last_seq(p, "testnet", 100), 9)
            self.assertEqual(sign.last_seq(p, "testnet", 100, version=1), 9)
            self.assertEqual(sign.last_seq(p, "testnet", 100, version=2), 7)
            self.assertEqual(sign.last_seq(p, "mainnet", 100), 6)
            self.assertEqual(sign.last_seq(p, "mainnet", 100, version=2), 0)

    def test_v2_fields_never_block_v1(self):
        # A v2 line whose own fields are broken stops v2 only; seq and network stay required.
        with tempfile.TemporaryDirectory() as d:
            p = self.write(d, V1_LINE % 5 + '{"v":2,"network":"testnet","seq":5,"key_generation":"x"}\n')
            self.assertEqual(sign.last_seq(p, "testnet", 100), 5)
            with self.assertRaisesRegex(sign.Refused, "malformed v2 line"):
                sign.check_v2_log(p, "testnet", 1, bytes.fromhex(KA), bytes.fromhex(KB))

    def test_unknown_version_or_bad_seq_refused(self):
        for text in ['{"v":3,"network":"testnet","seq":5}\n', '{"v":1,"network":"testnet","seq":5}\n',
                     '{"v":true,"network":"testnet","seq":5}\n', '{"v":"2","network":"testnet","seq":5}\n',
                     '{"v":2,"network":"testnet"}\n', '{"v":2,"network":"testnet","seq":-1}\n']:
            with self.subTest(text=text), tempfile.TemporaryDirectory() as d:
                with self.assertRaises(sign.Refused):
                    sign.last_seq(self.write(d, V1_LINE % 1 + text), "testnet", 100)

    def test_future_v2_seq_refused(self):
        with tempfile.TemporaryDirectory() as d:
            p = self.write(d, V2_LINE % (161, 1, KA, KB))
            with self.assertRaises(sign.Refused):
                sign.last_seq(p, "testnet", 100, version=2)

    def test_key_generation_binding(self):
        a, b = bytes.fromhex(KA), bytes.fromhex(KB)
        with tempfile.TemporaryDirectory() as d:
            p = self.write(d, V1_LINE % 5 + V2_LINE % (5, 1, KA, KB) + '{"v":2,"network":"mainnet","seq":5,'
                           '"key_generation":9,"key_id_ed25519":"' + KB + '","key_id_mldsa87":"' + KB + '"}\n')
            sign.check_v2_log(p, "testnet", 1, a, b)        # same pair, same generation
            sign.check_v2_log(p, "testnet", 2, a, a)        # a successor pair with a new generation
            for gen, ed, ml, why in ((1, a, a, "raise key_generation"), (1, b, b, "raise key_generation"),
                                     (2, a, b, "logged under key_generation 1")):
                with self.subTest(gen=gen, why=why), self.assertRaisesRegex(sign.Refused, why):
                    sign.check_v2_log(p, "testnet", gen, ed, ml)
            with self.assertRaisesRegex(sign.Refused, "below the logged 9"):
                sign.check_v2_log(p, "mainnet", 8, a, a)
            sign.check_v2_log(os.path.join(d, "none.jsonl"), "testnet", 1, a, b)


class V2Config(unittest.TestCase):
    def load(self, doc):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "v2.json")
            with open(p, "w") as f:
                f.write(doc if isinstance(doc, str) else json.dumps(doc))
            return sign.load_v2_config(p)

    def entry(self, **kw):
        e = {"enabled": True, "key_generation": 1, "ed25519_key_id": KA, "mldsa87_key_id": KB}
        e.update(kw)
        return e

    def test_repository_file(self):
        keys = os.path.join(HERE, "..", "keys")
        conf = sign.load_v2_config(os.path.join(keys, "v2.json"))
        for network in ("mainnet", "testnet"):
            gen, ed, ml = conf[network]
            self.assertEqual(gen, 1)
            self.assertEqual(ed, sign.key_id_v2(sign.read_pub(os.path.join(keys, f"{network}.pub"))))
            self.assertEqual(ml, sign.key_id_v2(sign.read_pub_mldsa(os.path.join(keys, f"{network}.mldsa87.pub"))))
        self.assertEqual(conf["testnet"][2].hex(), load_json("mldsa87-signing-service-vector.json")["key_id"])
        self.assertNotEqual(conf["mainnet"][2], conf["testnet"][2])

    def test_valid(self):
        conf = self.load({"mainnet": {"enabled": False}, "testnet": self.entry(key_generation=3)})
        self.assertEqual(conf, {"mainnet": None, "testnet": (3, bytes.fromhex(KA), bytes.fromhex(KB))})

    def test_invalid(self):
        off = {"enabled": False}
        for doc in [
            {"testnet": off}, {"mainnet": off, "testnet": off, "regtest": off}, [],
            {"mainnet": off, "testnet": {"enabled": True}}, {"mainnet": off, "testnet": {"enabled": "false"}},
            {"mainnet": off, "testnet": {}}, {"mainnet": off, "testnet": {"enabled": False, "key_generation": 1}},
            {"mainnet": off, "testnet": self.entry(enabled=1)}, {"mainnet": off, "testnet": self.entry(enabled=1.0)},
            {"mainnet": off, "testnet": self.entry(enabled="true")}, {"mainnet": off, "testnet": self.entry(enabled=None)},
            {"mainnet": {"enabled": 0}, "testnet": off}, {"mainnet": {"enabled": 0.0}, "testnet": off},
            {"mainnet": {"enabled": "false"}, "testnet": off}, {"mainnet": {"enabled": None}, "testnet": off},
            {"mainnet": {"enabled": []}, "testnet": off}, {"mainnet": {"enabled": True}, "testnet": off}, {"mainnet": off, "testnet": self.entry(key_generation=0)},
            {"mainnet": off, "testnet": self.entry(key_generation=True)},
            {"mainnet": off, "testnet": self.entry(key_generation=1.0)},
            {"mainnet": off, "testnet": self.entry(ed25519_key_id="A" * 64)},
            {"mainnet": off, "testnet": self.entry(mldsa87_key_id="b" * 8)},
            {"mainnet": off, "testnet": dict(self.entry(), extra=1)},
            '{"mainnet":{"enabled":false},"mainnet":{"enabled":false},"testnet":{"enabled":false}}', "{",
        ]:
            with self.subTest(doc=doc), self.assertRaises(sign.Refused):
                self.load(doc)
        with self.assertRaisesRegex(sign.Refused, "missing"):
            sign.load_v2_config(os.path.join(tempfile.gettempdir(), "no-such-dir", "v2.json"))


def _git(*args, cwd=None):
    return subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True).stdout.decode().strip()


@unittest.skipUnless(shutil.which("openssl") and shutil.which("git"), "openssl or git not installed")
class EndToEnd(unittest.TestCase):
    """sign_all on a real git tree with a local origin (main and signing-log), the real
    append_log, and a stand-in for the signing service: the Ed25519 test seed of the v2 vector
    for both networks, and the vector's ML-DSA-87 signatures for the mu of its blocks. The clock
    is the vector's seq, so the testnet v2 block is the vector's block."""

    def setUp(self):
        self.v = v2_vector()
        self.tmp = tempfile.mkdtemp()
        der = os.path.join(self.tmp, "k.der")
        with open(der, "wb") as f:
            f.write(bytes.fromhex("302e020100300506032b657004220420" + self.v["ed25519"]["seed_hex"]))
        self.key = os.path.join(self.tmp, "k.pem")
        subprocess.run(["openssl", "pkey", "-inform", "DER", "-in", der, "-out", self.key],
                       check=True, capture_output=True)
        self.ed_pub = bytes.fromhex(self.v["ed25519"]["public_key_hex"])
        self.ml_pub = bytes.fromhex(self.v["mldsa87"]["public_key_hex"])
        env = {k: v for k, v in os.environ.items() if not k.startswith(("GIT_", "AWS_", "ACTIONS_"))}
        env.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1", GITHUB_RUN_ATTEMPT="1",
                   GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.invalid", GIT_COMMITTER_NAME="t",
                   GIT_COMMITTER_EMAIL="t@example.invalid")
        self.env = mock.patch.dict(os.environ, env, clear=True)
        self.env.start()
        self.events = []
        real_append = sign.append_log

        def append(log_dir, entry):
            self.events.append(("log", entry["network"], entry.get("v", 1)))
            real_append(log_dir, entry)
        self.patches = [self.env, mock.patch.object(sign, "append_log", append),
                        mock.patch.object(sign.time, "time", return_value=float(self.v["seq"]))]
        for p in self.patches[1:]:
            p.start()
        self.ml_mode = "ok"

    def tearDown(self):
        for p in reversed(self.patches):
            p.stop()
        shutil.rmtree(self.tmp)

    def tree(self, v2=None, ml_keys=("testnet",), files=None):
        """A checkout of main with both networks at [50, 50] (or the weights files `files`, by
        network), pushed to a fresh origin."""
        n = len(os.listdir(self.tmp))
        origin, root = os.path.join(self.tmp, f"origin{n}.git"), os.path.join(self.tmp, f"root{n}")
        _git("init", "-q", "--bare", "-b", "main", origin)
        _git("init", "-q", "-b", "main", root)
        for d in ("relay-weights", "keys"):
            os.makedirs(os.path.join(root, d))
        for net in sign.NETWORKS:
            with open(os.path.join(root, "relay-weights", f"{net}.json"), "w") as f:
                f.write((files or {}).get(net, '{"weights":[50,50]}') + "\n")
            with open(os.path.join(root, "keys", f"{net}.pub"), "w") as f:
                f.write(self.ed_pub.hex() + "\n")
        for net in ml_keys:
            with open(os.path.join(root, "keys", f"{net}.mldsa87.pub"), "w") as f:
                f.write(self.ml_pub.hex() + "\n")
        if v2 is not None:
            with open(os.path.join(root, "keys", "v2.json"), "w") as f:
                json.dump(v2, f)
        _git("-C", root, "add", "-A")
        _git("-C", root, "commit", "-q", "-m", "tree")
        _git("-C", root, "remote", "add", "origin", origin)
        _git("-C", root, "push", "-q", "origin", "main")
        empty = _git("-C", root, "hash-object", "-t", "tree", os.devnull)
        start = _git("-C", root, "commit-tree", empty, "-m", "log")
        _git("-C", root, "push", "-q", "origin", f"{start}:refs/heads/signing-log")
        return root, origin, _git("-C", root, "rev-parse", "HEAD")

    def checkout(self, origin):
        """A fresh checkout of main, as each workflow run has."""
        root = os.path.join(self.tmp, f"clone{len(os.listdir(self.tmp))}")
        _git("clone", "-q", "-b", "main", origin, root)
        return root

    def enabled(self, gen=1, ml_pub=None):
        return {"enabled": True, "key_generation": gen, "ed25519_key_id": sign.key_id_v2(self.ed_pub).hex(),
                "mldsa87_key_id": sign.key_id_v2(ml_pub or self.ml_pub).hex()}

    def cloud_factory(self, network):
        test = self

        class FakeCloud:
            def relays(self):
                return list(test.v["relay_urls"])

            def sign(self, msg):
                m = os.path.join(test.tmp, "m")
                with open(m, "wb") as f:
                    f.write(msg)
                return subprocess.run(["openssl", "pkeyutl", "-sign", "-inkey", test.key, "-rawin", "-in", m],
                                      check=True, capture_output=True).stdout

            def sign_mldsa87(self, mu):
                if test.ml_mode == "raise":
                    raise sign.Refused("sign ML-DSA-87 failed (exit 255)")
                return v2_signatures().get(mu.hex(), bytes(4627))

            def publish(self, net, body, trigger, bid, seq):
                test.events.append(("publish", net, body))

            def publish_v2(self, net, block, trigger, bid, seq):
                test.events.append(("publish_v2", net, block))
        return FakeCloud()

    def run_all(self, root, commit):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            ok = sign.sign_all(root, "merge", commit, self.cloud_factory)
        return ok, out.getvalue()

    def expected_v1(self, network, commit):
        """The v1 block and log line of a network, rebuilt here from the format alone."""
        v = self.v
        set_bytes = sign.relay_set(v["relay_urls"])
        msg = sign.message(network, v["seq"], v["not_before"], v["not_after"], set_bytes, [50, 50])
        sig = self.cloud_factory(network).sign(msg)
        body = sign.block_json(network, v["seq"], v["not_before"], v["not_after"], set_bytes, [50, 50],
                               sign.key_id(self.ed_pub), sig)
        line = {"network": network, "seq": v["seq"], "not_before": v["not_before"], "not_after": v["not_after"],
                "n": 2, "set": set_bytes.hex(), "weights": [50, 50], "block_id": sign.block_id(msg),
                "key_id": sign.key_id(self.ed_pub), "trigger": "merge", "commit": commit}
        return body, line

    def log_lines(self, origin):
        text = _git("--git-dir", origin, "show", "signing-log:log.jsonl")
        return [json.loads(x) for x in text.splitlines()]

    def assert_v1_intact(self, origin, commit):
        published = {e[1]: e[2] for e in self.events if e[0] == "publish"}
        lines = [x for x in self.log_lines(origin) if "v" not in x]
        for net in sign.NETWORKS:
            body, line = self.expected_v1(net, commit)
            self.assertEqual(published[net], body)
            self.assertIn(line, lines)
        self.assertEqual(len(lines), 2)
        # v1 of both networks is logged and published before any v2 work.
        self.assertEqual(self.events[:4], [("log", "mainnet", 1), ("publish", "mainnet", published["mainnet"]),
                                           ("log", "testnet", 1), ("publish", "testnet", published["testnet"])])

    def test_v1_then_v2(self):
        root, origin, commit = self.tree({"mainnet": {"enabled": False}, "testnet": self.enabled()},
                                         ml_keys=("mainnet", "testnet"))
        ok, out = self.run_all(root, commit)
        self.assertTrue(ok, out)
        self.assert_v1_intact(origin, commit)
        self.assertEqual(self.events[4:], [("log", "testnet", 2),
                                           ("publish_v2", "testnet", bytes.fromhex(self.v["block_hex"]))])
        self.assertIn("mainnet: v2 off in keys/v2.json (key file present, not used)", out)
        # The real mixed log: v2 lines do not move the v1 sequence and are read back.
        lines = self.log_lines(origin)
        self.assertEqual([x.get("v", 1) for x in lines], [1, 1, 2])
        self.assertEqual(lines[2]["block_id"], self.v["block_id"])
        log = os.path.join(self.tmp, "log.jsonl")
        with open(log, "w") as f:
            f.write(_git("--git-dir", origin, "show", "signing-log:log.jsonl") + "\n")
        seq = self.v["seq"]
        for net, version, want in (("testnet", None, seq), ("testnet", 1, seq), ("testnet", 2, seq),
                                   ("mainnet", None, seq), ("mainnet", 2, 0)):
            self.assertEqual(sign.last_seq(log, net, seq, version), want)
        sign.check_v2_log(log, "testnet", 1, sign.key_id_v2(self.ed_pub), sign.key_id_v2(self.ml_pub))
        # Same second again: refused for every network, nothing more published.
        self.events.clear()
        ok, out = self.run_all(self.checkout(origin), commit)
        self.assertFalse(ok)
        self.assertEqual(self.events, [])
        self.assertIn("testnet: refused: seq 1700000000 is not above the last logged seq", out)
        # One second later on the mixed log: v1 signs for both networks again; the stand-in
        # has no ML-DSA signature for the new transcript, so v2 fails, after v1.
        self.events.clear()
        sign.time.time.return_value = float(seq + 1)
        ok, out = self.run_all(self.checkout(origin), commit)
        self.assertFalse(ok)
        self.assertEqual([e[:2] for e in self.events if e[0] == "publish"], [("publish", "mainnet"),
                                                                            ("publish", "testnet")])
        self.assertNotIn("publish_v2", [e[0] for e in self.events])
        self.assertIn("testnet v2: refused: v2 ML-DSA-87 signature does not verify", out)
        self.assertEqual([x.get("v", 1) for x in self.log_lines(origin)], [1, 1, 2, 1, 1])

    def test_an_exclusion_reaches_v2_and_v1_drains(self):
        files = {"testnet": '{"weights":[100,0],"exclude":[false,true],"exclude_ack":true}'}
        root, origin, commit = self.tree({"mainnet": {"enabled": False}, "testnet": self.enabled()}, files=files)
        ok, out = self.run_all(root, commit)
        self.assertTrue(ok, out)
        excluded = v2_vector(1)
        self.assertEqual(self.events[-1], ("publish_v2", "testnet", bytes.fromhex(excluded["block_hex"])))
        # The v1 block carries the weight 0 (a drain); v1 has no exclusion.
        v1 = {e[1]: json.loads(e[2]) for e in self.events if e[0] == "publish"}
        self.assertEqual((v1["testnet"]["weights"], v1["mainnet"]["weights"]), ([100, 0], [50, 50]))
        self.assertNotIn("exclude", v1["testnet"])
        lines = self.log_lines(origin)
        self.assertEqual([x.get("exclude") for x in lines], [None, None, [False, True]])

    def test_an_exclusion_without_v2_fails_the_run_after_v1(self):
        files = {"mainnet": '{"weights":[100,0],"exclude":[false,true],"exclude_ack":true}'}
        root, origin, commit = self.tree({"mainnet": {"enabled": False}, "testnet": self.enabled()}, files=files)
        ok, out = self.run_all(root, commit)
        self.assertFalse(ok)
        self.assertIn("mainnet v2: refused: exclude is set but v2 is off for this network", out)
        v1 = {e[1]: json.loads(e[2]) for e in self.events if e[0] == "publish"}
        self.assertEqual(v1["mainnet"]["weights"], [100, 0])
        self.assertEqual(self.events[-1], ("publish_v2", "testnet", bytes.fromhex(self.v["block_hex"])))

    def test_an_exclusion_without_the_acknowledgement_signs_nothing_for_its_network(self):
        files = {"testnet": '{"weights":[100,0],"exclude":[false,true]}'}
        root, origin, commit = self.tree({"mainnet": {"enabled": False}, "testnet": self.enabled()}, files=files)
        ok, out = self.run_all(root, commit)
        self.assertFalse(ok)
        self.assertIn('testnet: refused: an exclusion needs "exclude_ack": true', out)
        self.assertEqual([e[1] for e in self.events if e[0] == "publish"], ["mainnet"])
        self.assertNotIn("publish_v2", [e[0] for e in self.events])

    def test_a_malformed_exclusion_signs_nothing_for_its_network(self):
        files = {"testnet": '{"weights":[50,50],"exclude":[false,true],"exclude_ack":true}'}
        root, origin, commit = self.tree({"mainnet": {"enabled": False}, "testnet": self.enabled()}, files=files)
        ok, out = self.run_all(root, commit)
        self.assertFalse(ok)
        self.assertIn("testnet: refused: an excluded relay must have weight 0", out)
        self.assertEqual([e[1] for e in self.events if e[0] == "publish"], ["mainnet"])
        self.assertNotIn("publish_v2", [e[0] for e in self.events])

    def test_mldsa_signing_failure_keeps_v1(self):
        root, origin, commit = self.tree({"mainnet": self.enabled(), "testnet": self.enabled()},
                                         ml_keys=("mainnet", "testnet"))
        self.ml_mode = "raise"
        ok, out = self.run_all(root, commit)
        self.assertFalse(ok)
        self.assert_v1_intact(origin, commit)
        self.assertEqual(len(self.events), 4)
        self.assertIn("mainnet v2: refused: sign ML-DSA-87 failed (exit 255)", out)
        self.assertIn("testnet v2: refused: sign ML-DSA-87 failed (exit 255)", out)

    def test_mldsa_import_failure_keeps_v1(self):
        root, origin, commit = self.tree({"mainnet": {"enabled": False}, "testnet": self.enabled()})

        def broken(name):
            raise ImportError(name)
        with mock.patch.object(sign, "_mldsa", None), mock.patch.object(sign, "_load_sibling", broken):
            ok, out = self.run_all(root, commit)
        self.assertFalse(ok)
        self.assert_v1_intact(origin, commit)
        self.assertEqual(len(self.events), 4)
        self.assertIn("testnet v2: failed (ImportError)", out)

    def test_one_network_v2_failure_is_isolated(self):
        # mainnet's v2 cannot be signed (the stand-in has no signature for its mu); testnet's
        # v2 is still signed and published, and the run fails.
        root, origin, commit = self.tree({"mainnet": self.enabled(), "testnet": self.enabled()},
                                         ml_keys=("mainnet", "testnet"))
        ok, out = self.run_all(root, commit)
        self.assertFalse(ok)
        self.assert_v1_intact(origin, commit)
        self.assertEqual(self.events[4:], [("log", "testnet", 2),
                                           ("publish_v2", "testnet", bytes.fromhex(self.v["block_hex"]))])
        self.assertIn("mainnet v2: refused: v2 ML-DSA-87 signature does not verify", out)

    def test_enabled_without_key_file_fails(self):
        root, origin, commit = self.tree({"mainnet": {"enabled": False}, "testnet": self.enabled()}, ml_keys=())
        ok, out = self.run_all(root, commit)
        self.assertFalse(ok)
        self.assert_v1_intact(origin, commit)
        self.assertIn("testnet v2: refused: v2 is enabled but keys/testnet.mldsa87.pub is missing", out)

    def test_key_file_not_the_pinned_key_fails(self):
        other = bytes.fromhex(load_json("mldsa87-test-vectors.json")["vectors"][0]["public_key_hex"])
        root, origin, commit = self.tree({"mainnet": {"enabled": False}, "testnet": self.enabled(ml_pub=other)})
        ok, out = self.run_all(root, commit)
        self.assertFalse(ok)
        self.assert_v1_intact(origin, commit)
        self.assertIn("testnet v2: refused: keys/testnet.mldsa87.pub is not the ML-DSA-87 key named in", out)

    def test_missing_config_fails_after_v1(self):
        root, origin, commit = self.tree(None)
        ok, out = self.run_all(root, commit)
        self.assertFalse(ok)
        self.assert_v1_intact(origin, commit)
        self.assertIn("v2: refused: keys/v2.json is missing", out)

    def test_one_malformed_entry_fails_only_its_network(self):
        for bad in ({"enabled": 0}, {"enabled": True}, {"enabled": False, "key_generation": 1}, "x", None):
            with self.subTest(bad=bad):
                self.events.clear()
                root, origin, commit = self.tree({"mainnet": bad, "testnet": self.enabled()},
                                                 ml_keys=("mainnet", "testnet"))
                ok, out = self.run_all(root, commit)
                self.assertFalse(ok)
                self.assertIn("mainnet v2: refused", out)
                self.assert_v1_intact(origin, commit)
                self.assertEqual(self.events[4:], [("log", "testnet", 2),
                                                   ("publish_v2", "testnet", bytes.fromhex(self.v["block_hex"]))])

    def test_nothing_signed(self):
        def bare(v2):
            root, origin, commit = self.tree(v2)
            for net in sign.NETWORKS:
                os.remove(os.path.join(root, "relay-weights", f"{net}.json"))
            return root, commit
        off = {"mainnet": {"enabled": False}, "testnet": {"enabled": False}}
        ok, out = self.run_all(*bare(off))
        self.assertTrue(ok, out)
        ok, out = self.run_all(*bare(None))
        self.assertTrue(ok, out)
        ok, out = self.run_all(*bare({"mainnet": {"enabled": False}, "testnet": self.enabled()}))
        self.assertFalse(ok)
        self.assertIn("testnet v2: refused: v2 is enabled but the network signed no v1 block", out)
        ok, out = self.run_all(*bare({"testnet": {"enabled": False}}))
        self.assertFalse(ok)
        self.assertEqual(self.events, [])

    def test_v2_off_everywhere(self):
        root, origin, commit = self.tree({"mainnet": {"enabled": False}, "testnet": {"enabled": False}})
        ok, out = self.run_all(root, commit)
        self.assertTrue(ok, out)
        self.assert_v1_intact(origin, commit)
        self.assertEqual(len(self.events), 4)
        self.assertIn("testnet: v2 off in keys/v2.json (key file present, not used)", out)


class HostRuleTest(unittest.TestCase):
    def test_only_dns_hosts(self):
        for good in ["relay.example", "a-b.example", "x1.example", "relay"]:
            self.assertTrue(sign.HOST.fullmatch(good), good)
        for bad in ["192.0.2.1", "-relay.example", "relay-.example", "relay..example", "a" * 64 + ".example",
                    "relay.123", "0xc0000201", "1.0x2", "192.0.2.0x1", "0x", ("a" * 63 + ".") * 4 + "com"]:
            self.assertFalse(sign.HOST.fullmatch(bad), bad)


class UrlVectorTest(unittest.TestCase):
    """The DNS-host cases of the client library's published URL vectors: what sign.py accepts
    as canonical must be what clients compute."""

    def test_dns_cases_agree_with_the_client(self):
        path = os.path.join(os.path.dirname(__file__), "relay-url-vectors.json")
        with open(path) as f:
            v = json.load(f)
        for case in v["canonical"]:
            host = case["canonical"].split("/")[2].split(":")[0]
            if host.startswith("[") or re.fullmatch(r"[0-9.]+", host):
                continue
            self.assertEqual(sign.canonical_dns_url(case["canonical"]), case["canonical"], case["note"])
            if case["input"] != case["canonical"]:
                try:
                    out = sign.canonical_dns_url(case["input"])
                except sign.Refused:
                    continue
                self.assertEqual(out, case["canonical"], case["note"])
        for case in v["refused"]:
            with self.assertRaises(sign.Refused, msg=case["note"]):
                sign.canonical_dns_url(case["input"])
        for lst in v["lists"]:
            if all(not re.search(r"//(\[|[0-9.]+[/:])", u) for u in lst["canonical"]):
                self.assertEqual(sign.relay_set(lst["canonical"]).hex(), lst["set"], lst["note"])


if __name__ == "__main__":
    unittest.main()
