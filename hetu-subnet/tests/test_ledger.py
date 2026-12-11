#!/usr/bin/env python3
"""Tests for the settlement layer: Merkle tree, heads, chain, anchor, page.

The reference Merkle root used below is written independently of
``ledger.merkle``: it recurses over index ranges and derives the split with
``int.bit_length`` instead of slicing lists, and a second iterative
binary-counter fold is checked against it, so a shared implementation bug
would have to survive two differently shaped derivations.
"""

from __future__ import annotations

import copy
import hashlib
import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402

from verifier.verify_witness import canonicalise  # noqa: E402

from ledger import anchor as anchor_mod  # noqa: E402
from ledger.head import (  # noqa: E402
    ChainError,
    HeadError,
    chain_heads,
    head_digest,
    sign_head,
    verdicts_digest,
    verify_head,
)
from ledger.merkle import (  # noqa: E402
    MerkleIndexError,
    MerkleTree,
    ProofError,
    verify_consistency,
    verify_inclusion,
)
from ledger.transparency import (  # noqa: E402
    TransparencyError,
    build_report,
    render_html,
    validate_report,
    write_transparency,
)

KEY = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
KEY_OTHER = "4c0883a69102937d6231471b5dbb672475a02f4a1b1ad9c9b0b8e8f5a6b3c4d1"
DECISIONS = ("ALLOW", "REFUSE", "SLASH")


def _leaf(data: bytes) -> bytes:
    return hashlib.sha256(b"\x00" + data).digest()


def _node(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


def _reference_root(leaves: list[bytes], lo: int = 0, hi: int | None = None) -> bytes:
    """Independent recursive reference over index ranges (no list slicing)."""
    if hi is None:
        hi = len(leaves)
    size = hi - lo
    if size == 0:
        return hashlib.sha256(b"").digest()
    if size == 1:
        return _leaf(leaves[lo])
    split = 1 << ((size - 1).bit_length() - 1)
    return _node(_reference_root(leaves, lo, lo + split), _reference_root(leaves, lo + split, hi))


def _fold_root(leaves: list[bytes]) -> bytes:
    """Second derivation: iterative binary-counter fold of complete subtrees."""
    stack: list[tuple[int, bytes]] = []
    for data in leaves:
        node, size = _leaf(data), 1
        while stack and stack[-1][0] == size:
            _, left = stack.pop()
            node, size = _node(left, node), size * 2
        stack.append((size, node))
    result = None
    for _, node in reversed(stack):
        result = node if result is None else _node(node, result)
    return result if result is not None else hashlib.sha256(b"").digest()


def _leaves(count: int, salt: str = "leaf") -> list[bytes]:
    return [("%s-%02d" % (salt, index)).encode() for index in range(count)]


def _pubkey(private_hex: str = KEY) -> str:
    private = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(private_hex))
    return private.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    ).hex()


def _verdicts(count: int, hostile: bool = False) -> list[dict]:
    entries = []
    for index in range(count):
        entries.append(
            {
                "hotkey": '<script>alert("x")</script>' if hostile and index == 0 else "5Hotkey%03d" % index,
                "decision": DECISIONS[index % len(DECISIONS)],
                "score_ppm": [0, 120_000, 250_001, 640_000, 1_000_000][index % 5],
                "reason": "rule %d" % index,
                "checks": [{"name": "signature", "passed": True, "detail": ""}],
            }
        )
    return entries


def _head(
    epoch: int,
    verdicts: list[dict],
    prev: str | None,
    *,
    netuid: int = 12,
    private_hex: str = KEY,
) -> dict:
    tree = MerkleTree.from_leaves([canonicalise(entry) for entry in verdicts])
    body = {
        "netuid": netuid,
        "epoch": epoch,
        "tree_size": tree.tree_size,
        "root_hex": tree.root_hex(),
        "prev_head_digest": prev,
        "verdicts_digest": verdicts_digest(verdicts),
        "issued_at": 1_700_000_000 + epoch,
        "signer": _pubkey(private_hex),
    }
    return sign_head(body, private_hex)


def _chain(count: int, start: int = 7) -> list[dict]:
    heads: list[dict] = []
    prev = None
    for index in range(count):
        head = _head(start + index, _verdicts(3 + index), prev)
        heads.append(head)
        prev = head_digest(head)
    return heads


def _write_fixture(directory: Path) -> list[tuple[dict, list[dict]]]:
    written: list[tuple[dict, list[dict]]] = []
    heads_dir = directory / "heads"
    heads_dir.mkdir()
    prev = None
    for offset, count in enumerate((4, 5, 6)):
        epoch = 7 + offset
        verdicts = _verdicts(count, hostile=(offset == 1))
        head = _head(epoch, verdicts, prev)
        (directory / ("%d.head.json" % epoch)).write_text(json.dumps(head), encoding="utf-8")
        (directory / ("%d.verdicts.json" % epoch)).write_text(json.dumps(verdicts), encoding="utf-8")
        (heads_dir / ("%d.head.json" % epoch)).write_text(json.dumps(head), encoding="utf-8")
        written.append((head, verdicts))
        prev = head_digest(head)
    return written


class TestMerkleReference(unittest.TestCase):
    def test_reference_root_for_three_leaves(self):
        leaves = _leaves(3)
        self.assertEqual(MerkleTree.from_leaves(leaves).root_hex(), _reference_root(leaves).hex())

    def test_roots_match_reference_for_sizes_zero_to_seventeen(self):
        for size in range(0, 18):
            with self.subTest(size=size):
                leaves = _leaves(size)
                tree = MerkleTree.from_leaves(leaves)
                self.assertEqual(tree.root_hex(), _reference_root(leaves).hex())
                self.assertEqual(tree.root_hex(), _fold_root(leaves).hex())

    def test_empty_tree_root_and_size(self):
        tree = MerkleTree.from_leaves([])
        self.assertEqual(tree.root_hex(), hashlib.sha256(b"").hexdigest())
        self.assertEqual(tree.tree_size, 0)
        with self.assertRaises(MerkleIndexError):
            tree.inclusion_proof(0)
        with self.assertRaises(MerkleIndexError):
            tree.consistency_proof(0)

    def test_root_changes_when_any_leaf_changes(self):
        leaves = _leaves(8)
        baseline = MerkleTree.from_leaves(leaves).root_hex()
        for index in range(len(leaves)):
            with self.subTest(index=index):
                changed = list(leaves)
                changed[index] = changed[index] + b"!"
                self.assertNotEqual(MerkleTree.from_leaves(changed).root_hex(), baseline)

    def test_leaf_order_changes_the_root(self):
        leaves = _leaves(5)
        reordered = list(reversed(leaves))
        self.assertNotEqual(
            MerkleTree.from_leaves(leaves).root_hex(),
            MerkleTree.from_leaves(reordered).root_hex(),
        )


class TestInclusionProofs(unittest.TestCase):
    def test_inclusion_verifies_for_every_index_sizes_one_to_eight(self):
        for size in range(1, 9):
            leaves = _leaves(size, salt="inc")
            tree = MerkleTree.from_leaves(leaves)
            root = tree.root_hex()
            for index in range(size):
                with self.subTest(size=size, index=index):
                    proof = tree.inclusion_proof(index)
                    self.assertTrue(verify_inclusion(leaves[index], index, size, proof, root))
                    self.assertFalse(verify_inclusion(leaves[index] + b"!", index, size, proof, root))
                    if index + 1 < size:
                        self.assertFalse(verify_inclusion(leaves[index + 1], index, size, proof, root))

    def test_inclusion_rejects_tampered_proof_element(self):
        leaves = _leaves(7, salt="tamper")
        tree = MerkleTree.from_leaves(leaves)
        proof = tree.inclusion_proof(5)
        self.assertTrue(verify_inclusion(leaves[5], 5, 7, proof, tree.root_hex()))
        for position in range(len(proof)):
            with self.subTest(position=position):
                broken = list(proof)
                broken[position] = bytes([broken[position][0] ^ 0xFF]) + broken[position][1:]
                self.assertFalse(verify_inclusion(leaves[5], 5, 7, broken, tree.root_hex()))

    def test_inclusion_rejects_tampered_root(self):
        leaves = _leaves(6, salt="root")
        tree = MerkleTree.from_leaves(leaves)
        proof = tree.inclusion_proof(2)
        other_root = MerkleTree.from_leaves(_leaves(6, salt="other")).root_hex()
        self.assertFalse(verify_inclusion(leaves[2], 2, 6, proof, other_root))

    def test_inclusion_rejects_bad_arguments(self):
        leaves = _leaves(4, salt="args")
        tree = MerkleTree.from_leaves(leaves)
        proof = tree.inclusion_proof(1)
        with self.assertRaises(MerkleIndexError):
            verify_inclusion(leaves[1], 4, 4, proof, tree.root_hex())
        with self.assertRaises(MerkleIndexError):
            verify_inclusion(leaves[1], -1, 4, proof, tree.root_hex())
        with self.assertRaises(ProofError):
            verify_inclusion(leaves[1], 1, 4, proof[:-1], tree.root_hex())
        with self.assertRaises(ProofError):
            verify_inclusion(leaves[1], 1, 4, proof + [proof[0]], tree.root_hex())
        with self.assertRaises(ProofError):
            verify_inclusion(leaves[1], 1, 4, [b"\x00" * 31], tree.root_hex())
        with self.assertRaises(ProofError):
            verify_inclusion(leaves[1], 1, 4, ["not-bytes"], tree.root_hex())

    def test_single_leaf_proof_is_empty(self):
        tree = MerkleTree.from_leaves([b"only"])
        self.assertEqual(tree.inclusion_proof(0), [])
        self.assertTrue(verify_inclusion(b"only", 0, 1, [], tree.root_hex()))
        with self.assertRaises(ProofError):
            verify_inclusion(b"only", 0, 1, [b"\x00" * 32], tree.root_hex())


class TestConsistencyProofs(unittest.TestCase):
    def test_consistency_three_to_eight_verifies(self):
        leaves = _leaves(8, salt="cons")
        tree = MerkleTree.from_leaves(leaves)
        first_root = MerkleTree.from_leaves(leaves[:3]).root_hex()
        proof = tree.consistency_proof(3)
        self.assertTrue(verify_consistency(3, 8, proof, first_root, tree.root_hex()))

    def test_consistency_every_m_against_eight(self):
        leaves = _leaves(8, salt="every")
        tree = MerkleTree.from_leaves(leaves)
        for m in range(1, 9):
            with self.subTest(m=m):
                proof = tree.consistency_proof(m)
                first_root = MerkleTree.from_leaves(leaves[:m]).root_hex()
                self.assertTrue(verify_consistency(m, 8, proof, first_root, tree.root_hex()))

    def test_consistency_rejects_wrong_roots(self):
        leaves = _leaves(8, salt="wrong")
        tree = MerkleTree.from_leaves(leaves)
        proof = tree.consistency_proof(3)
        first_root = MerkleTree.from_leaves(leaves[:3]).root_hex()
        bogus = MerkleTree.from_leaves(_leaves(3, salt="bogus")).root_hex()
        self.assertFalse(verify_consistency(3, 8, proof, bogus, tree.root_hex()))
        self.assertFalse(verify_consistency(3, 8, proof, first_root, bogus))
        self.assertFalse(verify_consistency(5, 8, proof, first_root, tree.root_hex()))

    def test_consistency_rejects_tampered_and_malformed_proofs(self):
        leaves = _leaves(8, salt="cons-tamper")
        tree = MerkleTree.from_leaves(leaves)
        proof = tree.consistency_proof(3)
        first_root = MerkleTree.from_leaves(leaves[:3]).root_hex()
        second_root = tree.root_hex()
        broken = list(proof)
        broken[0] = bytes([broken[0][0] ^ 0x01]) + broken[0][1:]
        self.assertFalse(verify_consistency(3, 8, broken, first_root, second_root))
        with self.assertRaises(ProofError):
            verify_consistency(3, 8, proof[:-1], first_root, second_root)
        with self.assertRaises(ProofError):
            verify_consistency(3, 8, proof + [proof[0]], first_root, second_root)
        with self.assertRaises(MerkleIndexError):
            verify_consistency(9, 8, proof, first_root, second_root)

    def test_consistency_equal_sizes_needs_an_empty_proof(self):
        root = MerkleTree.from_leaves(_leaves(4, salt="eq")).root_hex()
        self.assertTrue(verify_consistency(4, 4, [], root, root))
        self.assertFalse(verify_consistency(4, 4, [], root, "00" * 32))
        with self.assertRaises(ProofError):
            verify_consistency(4, 4, [b"\x00" * 32], root, root)


class TestHeads(unittest.TestCase):
    def test_sign_and_verify_head(self):
        head = _head(7, _verdicts(4), None)
        self.assertTrue(verify_head(head))
        self.assertTrue(verify_head(head, _pubkey()))
        self.assertEqual(head["signature"]["head_digest"], head_digest(head))

    def test_verify_head_rejects_tampered_fields(self):
        head = _head(7, _verdicts(4), None)
        for field, value in (
            ("root_hex", "11" * 32),
            ("epoch", 8),
            ("tree_size", 3),
            ("prev_head_digest", "22" * 32),
            ("verdicts_digest", "33" * 32),
            ("issued_at", 1_700_000_123),
        ):
            with self.subTest(field=field):
                tampered = copy.deepcopy(head)
                tampered[field] = value
                self.assertFalse(verify_head(tampered))
        tampered_sig = copy.deepcopy(head)
        tampered_sig["signature"]["sig"] = ("0" if head["signature"]["sig"][0] != "0" else "1") + head["signature"]["sig"][1:]
        self.assertFalse(verify_head(tampered_sig))
        tampered_digest = copy.deepcopy(head)
        tampered_digest["signature"]["head_digest"] = "44" * 32
        self.assertFalse(verify_head(tampered_digest))

    def test_verify_head_pins_the_public_key(self):
        head = _head(7, _verdicts(4), None)
        with self.assertRaises(HeadError):
            verify_head(head, _pubkey(KEY_OTHER))
        tampered = copy.deepcopy(head)
        tampered["signer"] = _pubkey(KEY_OTHER)
        with self.assertRaises(HeadError):
            verify_head(tampered)

    def test_verdicts_digest_binds_order_and_values(self):
        entries = _verdicts(3)
        self.assertEqual(verdicts_digest(entries), verdicts_digest(copy.deepcopy(entries)))
        changed = copy.deepcopy(entries)
        changed[1]["decision"] = "ALLOW"
        self.assertNotEqual(verdicts_digest(entries), verdicts_digest(changed))
        self.assertNotEqual(verdicts_digest(entries), verdicts_digest(list(reversed(entries))))


class TestChain(unittest.TestCase):
    def test_chain_accepts_zero_to_three_heads(self):
        self.assertEqual(chain_heads([]), [])
        heads = _chain(3)
        for count in (1, 2, 3):
            with self.subTest(count=count):
                digests = chain_heads(heads[:count])
                self.assertEqual(digests, [head_digest(head) for head in heads[:count]])

    def test_chain_rejects_epoch_gap(self):
        heads = _chain(3)
        gapped = [heads[0], heads[2]]
        gapped[1] = copy.deepcopy(gapped[1])
        gapped[1]["prev_head_digest"] = head_digest(heads[0])
        gapped[1] = sign_head(gapped[1], KEY)
        with self.assertRaises(ChainError) as caught:
            chain_heads(gapped)
        self.assertIn("epoch 9", str(caught.exception))

    def test_chain_rejects_prev_digest_mismatch(self):
        heads = _chain(2)
        broken = copy.deepcopy(heads[1])
        broken["prev_head_digest"] = "00" * 32
        broken = sign_head(broken, KEY)
        with self.assertRaises(ChainError) as caught:
            chain_heads([heads[0], broken])
        self.assertIn("prev_head_digest", str(caught.exception))
        self.assertIn("epoch 8", str(caught.exception))

    def test_chain_rejects_shrinking_tree_size(self):
        first = _head(7, _verdicts(5), None)
        second = _head(8, _verdicts(2), head_digest(first))
        with self.assertRaises(ChainError) as caught:
            chain_heads([first, second])
        self.assertIn("tree_size shrank", str(caught.exception))
        self.assertIn("epoch 8", str(caught.exception))

    def test_chain_rejects_bad_signature(self):
        heads = _chain(2)
        broken = copy.deepcopy(heads[1])
        signature = broken["signature"]["sig"]
        broken["signature"]["sig"] = ("0" if signature[0] != "0" else "1") + signature[1:]
        with self.assertRaises(ChainError) as caught:
            chain_heads([heads[0], broken])
        self.assertIn("signature does not verify", str(caught.exception))
        self.assertIn("epoch 8", str(caught.exception))

    def test_chain_rejects_reordered_heads(self):
        heads = _chain(3)
        with self.assertRaises(ChainError):
            chain_heads([heads[0], heads[2], heads[1]])


class TestAnchor(unittest.TestCase):
    def test_anchor_round_trip(self):
        head = _head(7, _verdicts(4), None)
        anchor = anchor_mod.build_anchor(head)
        self.assertEqual(anchor["v"], 1)
        self.assertEqual(anchor["head_digest"], head_digest(head))
        payload = anchor_mod.anchor_payload_bytes(anchor)
        self.assertEqual(len(payload), anchor_mod.ANCHOR_PAYLOAD_BYTES)
        self.assertEqual(payload[:2], b"H1")
        self.assertEqual(int.from_bytes(payload[2:4], "big"), head["netuid"])
        self.assertEqual(int.from_bytes(payload[4:12], "big"), head["epoch"])
        self.assertEqual(payload[12:44].hex(), head["root_hex"])
        self.assertEqual(anchor_mod.parse_anchor(payload), anchor)
        self.assertEqual(bytes.fromhex(anchor_mod.anchor_payload_hex(anchor)), payload)
        anchor_mod.verify_anchor(anchor, head)

    def test_anchor_rejects_a_different_head(self):
        head = _head(7, _verdicts(4), None)
        other = _head(7, _verdicts(5), None)
        anchor = anchor_mod.build_anchor(head)
        with self.assertRaises(anchor_mod.AnchorError):
            anchor_mod.verify_anchor(anchor, other)
        forged = dict(anchor)
        forged["head_digest"] = head_digest(other)
        with self.assertRaises(anchor_mod.AnchorError):
            anchor_mod.verify_anchor(forged, head)

    def test_anchor_length_limit_and_encodable_ranges(self):
        head = _head(7, _verdicts(4), None)
        anchor = anchor_mod.build_anchor(head)
        payload = anchor_mod.anchor_payload_bytes(anchor)
        self.assertLessEqual(len(payload), anchor_mod.ANCHOR_MAX_BYTES)
        self.assertLessEqual(anchor_mod.ANCHOR_PAYLOAD_BYTES, anchor_mod.ANCHOR_MAX_BYTES)
        with self.assertRaises(anchor_mod.AnchorError):
            anchor_mod.parse_anchor(b"\x00" * (anchor_mod.ANCHOR_MAX_BYTES + 1))
        with self.assertRaises(anchor_mod.AnchorError):
            anchor_mod.parse_anchor(b"X1" + payload[2:])
        with self.assertRaises(anchor_mod.AnchorError):
            anchor_mod.anchor_payload_bytes({**anchor, "netuid": anchor_mod.NETUID_MAX + 1})
        with self.assertRaises(anchor_mod.AnchorError):
            anchor_mod.anchor_payload_bytes({**anchor, "epoch": anchor_mod.EPOCH_MAX + 1})
        with self.assertRaises(anchor_mod.AnchorError):
            anchor_mod.anchor_payload_bytes({**anchor, "root_hex": "ab"})

    def test_anchor_cli_dry_run_prints_the_bytes(self):
        head = _head(7, _verdicts(4), None)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "7.head.json"
            path.write_text(json.dumps(head), encoding="utf-8")
            buffer = io.StringIO()
            with redirect_stdout(buffer):
                code = anchor_mod.main(["--head", str(path), "--dry-run"])
        self.assertEqual(code, 0)
        lines = dict(line.split(": ", 1) for line in buffer.getvalue().strip().splitlines())
        payload = bytes.fromhex(lines["hex"])
        self.assertEqual(lines["length"], str(len(payload)))
        self.assertEqual(len(payload), anchor_mod.ANCHOR_PAYLOAD_BYTES)
        self.assertEqual(anchor_mod.parse_anchor(payload)["epoch"], 7)


class TestHeadSignerPinning(unittest.TestCase):
    """TR-6: epoch-head signature must verify under the pinned head key.

    Mirrors the TR-5 miner-pinning discipline (test_mint.py): the trust
    file's optional ``head_key`` pins the validator epoch-head signer and
    embedded ``signer``/``signature.pubkey`` are hints only when a pin is
    configured. Pre-TR-6, ``verify_anchor`` never looked at a signature
    at all (structural ``validate_head`` + binding only), so a forged
    head over valid epoch data anchored cleanly.
    """

    def _trust(self, head_key: str) -> dict:
        # root_key only needs to be valid hex64 for the trust-file loader;
        # the anchor path reads just the optional head_key pin from it.
        return {"root_key": _pubkey(KEY), "min_rotation": 0, "head_key": head_key}

    def test_forged_head_refused_under_pinned_head_key_TR6(self):
        forged = _head(7, _verdicts(4), None, private_hex=KEY_OTHER)
        # Self-consistent: valid signature under its OWN embedded key.
        self.assertTrue(verify_head(forged))
        anchor = anchor_mod.build_anchor(forged)
        for pin_kwargs in (
            {"trust": self._trust(_pubkey(KEY))},
            {"head_key": _pubkey(KEY)},
        ):
            with self.subTest(pin=pin_kwargs):
                with self.assertRaises(anchor_mod.AnchorError) as caught:
                    anchor_mod.verify_anchor(anchor, forged, **pin_kwargs)
                self.assertIn("pinned head key", str(caught.exception))
        # Signer field claims the honest pin, signature made by wrong key.
        claiming = _head(7, _verdicts(4), None)
        attacker = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(KEY_OTHER))
        claiming["signature"] = dict(
            claiming["signature"],
            pubkey=_pubkey(KEY_OTHER),
            sig=attacker.sign(bytes.fromhex(head_digest(claiming))).hex(),
        )
        claiming_anchor = anchor_mod.build_anchor(claiming)
        with self.assertRaises(anchor_mod.AnchorError) as caught:
            anchor_mod.verify_anchor(claiming_anchor, claiming, head_key=_pubkey(KEY))
        self.assertIn("pinned head key", str(caught.exception))
        # No signature at all under a pin also refuses (never degrades).
        unsigned = copy.deepcopy(_head(7, _verdicts(4), None))
        del unsigned["signature"]
        unsigned_anchor = anchor_mod.build_anchor(unsigned)
        with self.assertRaises(anchor_mod.AnchorError) as caught:
            anchor_mod.verify_anchor(unsigned_anchor, unsigned, head_key=_pubkey(KEY))
        self.assertIn("pinned head key", str(caught.exception))

    def test_honest_head_accepted_under_pinned_head_key_TR6(self):
        head = _head(7, _verdicts(4), None)
        anchor = anchor_mod.build_anchor(head)
        anchor_mod.verify_anchor(anchor, head, trust=self._trust(_pubkey(KEY)))
        anchor_mod.verify_anchor(anchor, head, head_key=_pubkey(KEY))

    def test_forged_head_accepted_without_head_pin_TR6_legacy(self):
        # CHARACTERIZATION -- legacy path, not a security claim: with no
        # head_key configured anywhere, verify_anchor keeps its exact
        # pre-TR-6 behaviour (structural binding only, no signature
        # check), so the same forged-but-self-consistent head anchors.
        # Operators who need TR-6 must configure head_key; see leg (a).
        forged = _head(7, _verdicts(4), None, private_hex=KEY_OTHER)
        anchor = anchor_mod.build_anchor(forged)
        anchor_mod.verify_anchor(anchor, forged)
        anchor_mod.verify_anchor(
            anchor, forged, trust={"root_key": _pubkey(KEY), "min_rotation": 0}
        )

    def test_malformed_head_key_refused_TR6(self):
        # Fail-closed: present-but-malformed head_key must not degrade to
        # the legacy structural-only path, via trust file or direct pin.
        head = _head(7, _verdicts(4), None)
        anchor = anchor_mod.build_anchor(head)
        with self.assertRaises(anchor_mod.AnchorError) as caught:
            anchor_mod.verify_anchor(anchor, head, trust=self._trust("not-a-pubkey"))
        self.assertIn("head_key", str(caught.exception))
        with self.assertRaises(anchor_mod.AnchorError) as caught:
            anchor_mod.verify_anchor(anchor, head, head_key="not-a-pubkey")
        self.assertIn("head key", str(caught.exception))

    def test_anchor_cli_refuses_forged_head_under_trust_TR6(self):
        forged = _head(7, _verdicts(4), None, private_hex=KEY_OTHER)
        with tempfile.TemporaryDirectory() as tmp:
            head_path = Path(tmp) / "7.head.json"
            head_path.write_text(json.dumps(forged), encoding="utf-8")
            trust_path = Path(tmp) / "trust.json"
            trust_path.write_text(json.dumps(self._trust(_pubkey(KEY))), encoding="utf-8")
            err = io.StringIO()
            with redirect_stderr(err):
                code = anchor_mod.main(
                    ["--head", str(head_path), "--trust", str(trust_path)]
                )
        self.assertEqual(code, 3)
        self.assertIn("anchor refused", err.getvalue())
        self.assertIn("pinned head key", err.getvalue())


class TestTransparency(unittest.TestCase):
    def _report(self, directory: Path) -> dict:
        return build_report(directory, generated_at=1_700_000_000)

    def test_page_over_three_epochs(self):
        with tempfile.TemporaryDirectory() as tmp:
            written = _write_fixture(Path(tmp))
            report = self._report(Path(tmp))
        self.assertEqual([epoch["epoch"] for epoch in report["epochs"]], [7, 8, 9])
        self.assertTrue(report["chain"]["ok"])
        self.assertEqual(report["chain"]["heads"], 3)
        for (head, verdicts), epoch in zip(written, report["epochs"]):
            self.assertEqual(epoch["tree_size"], len(verdicts))
            self.assertEqual(epoch["root_hex"], head["root_hex"])
            for name in DECISIONS:
                self.assertEqual(epoch["counts"][name], sum(1 for v in verdicts if v["decision"] == name))
            self.assertEqual(sum(bucket["count"] for bucket in epoch["score_buckets"]), len(verdicts))
            self.assertTrue(epoch["inclusion_checks"])
            self.assertTrue(all(check["ok"] for check in epoch["inclusion_checks"]))
        self.assertEqual(report["totals"]["verdicts"], 15)
        html = render_html(report)
        self.assertIn("chain verified", html)
        totals_section = html.split("All-epoch totals", 1)[1].split("</table>", 1)[0]
        self.assertIn(str(report["totals"]["ALLOW"]), totals_section)
        self.assertIn(str(report["totals"]["REFUSE"]), totals_section)
        self.assertIn(str(report["totals"]["SLASH"]), totals_section)

    def test_page_escapes_a_hostile_hotkey(self):
        with tempfile.TemporaryDirectory() as tmp:
            _write_fixture(Path(tmp))
            report = self._report(Path(tmp))
        html = render_html(report)
        self.assertNotIn("<script>", html)
        self.assertNotIn('<script>alert("x")</script>', html)
        self.assertIn("&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;", html)

    def test_report_json_round_trips_and_validates(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            _write_fixture(directory)
            report = write_transparency(
                directory, directory / "transparency.html", directory / "transparency.json",
                generated_at=1_700_000_000,
            )
            on_disk = json.loads((directory / "transparency.json").read_text(encoding="utf-8"))
            self.assertTrue((directory / "transparency.html").is_file())
        self.assertEqual(on_disk, report)
        self.assertEqual(json.loads(json.dumps(report)), report)
        validate_report(report)

    def test_validate_report_detects_tampering(self):
        with tempfile.TemporaryDirectory() as tmp:
            _write_fixture(Path(tmp))
            report = self._report(Path(tmp))
        tampered = copy.deepcopy(report)
        tampered["epochs"][0]["root_hex"] = "77" * 32
        with self.assertRaises(TransparencyError):
            validate_report(tampered)
        tampered = copy.deepcopy(report)
        tampered["epochs"][1]["verdicts"][0]["decision"] = "SLASH"
        with self.assertRaises(TransparencyError):
            validate_report(tampered)

    def test_tampered_verdict_file_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            _write_fixture(directory)
            path = directory / "8.verdicts.json"
            verdicts = json.loads(path.read_text(encoding="utf-8"))
            verdicts[2]["reason"] = "edited after the fact"
            path.write_text(json.dumps(verdicts), encoding="utf-8")
            with self.assertRaises(TransparencyError):
                build_report(directory)

    def test_cli_writes_both_artefacts(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            _write_fixture(directory)
            html_path = directory / "out" / "index.html"
            json_path = directory / "out" / "transparency.json"
            html_path.parent.mkdir()
            from ledger import transparency as transparency_mod

            buffer = io.StringIO()
            with redirect_stdout(buffer):
                code = transparency_mod.main(
                    [
                        "--dir", str(directory),
                        "--out", str(html_path),
                        "--json", str(json_path),
                        "--issued-at", "1700000000",
                    ]
                )
            self.assertEqual(code, 0)
            self.assertTrue(html_path.is_file())
            validate_report(json.loads(json_path.read_text(encoding="utf-8")))


if __name__ == "__main__":
    unittest.main()
