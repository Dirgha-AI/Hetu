"""in-toto v1.0 layouts: metadata, artifact rules and offline verification.

Implements the layout layer of the in-toto specification v1.0
(``in-toto/docs`` ``in-toto-spec.md`` §4.3–4.5 and §5.2) with the rule
semantics of the reference implementation (``in_toto.rulelib`` /
``in_toto.verifylib``):

* signed layout metadata (``{"signatures": [...], "signed": {...}}``) with
  Ed25519 signatures over the OLPC canonical JSON of ``signed``;
* steps with ``threshold``, ``pubkeys``, ``expected_materials``,
  ``expected_products`` and ``expected_command``;
* inspections with ``run``, ``expected_materials`` and ``expected_products``;
* artifact rules ``CREATE``, ``DELETE``, ``MODIFY``, ``ALLOW``, ``DISALLOW``,
  ``REQUIRE`` and ``MATCH ... [IN src] WITH (MATERIALS|PRODUCTS) [IN dst] FROM step``;
* link metadata (legacy ``_type: "link"``) and Link v0.3 attestations
  (``https://in-toto.io/attestation/link/v0.3``) in DSSE envelopes;
* sublayouts (a step functionary supplies a signed layout instead of a link);
* threshold equality (all links for a step must report identical materials and
  products).

Inspections execute a command, so they are opt-in: ``run_inspections=True``
with an ``artifact_dir`` holding the final artifacts. Without it a layout that
declares inspections fails closed.
"""

from __future__ import annotations

import copy
import fnmatch
import hashlib
import json
import os
import shutil
import subprocess
import tempfile
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from verifier.verify_witness import _crypto, _is_hex64, blake3_hex, canonicalise

from .canonical import canonical_json_olpc
from .dsse import Envelope, parse_envelope, verify_envelope
from .errors import AttestationError
from .predicates import validate_link
from .statement import PREDICATE_LINK_V03, validate_statement, validate_timestamp, timestamp_to_unix
from .x509 import (
    CertConstraints,
    TrustBundle,
    X509Signer,
    certificate_matches_constraints,
    validate_cert_constraints,
    validate_trust_bundles,
    verify_metadata_signatures_x509,
)

LAYOUT_TYPE = "layout"
LINK_TYPE = "link"
GENERIC_RULES = ("create", "delete", "modify", "allow", "disallow", "require")
ALL_RULES = GENERIC_RULES + ("match",)
_DEFAULT_INSPECTION_TIMEOUT = 60


# --------------------------------------------------------------------------- #
# OLPC canonical JSON and in-toto key ids
# --------------------------------------------------------------------------- #


def in_toto_keyid(pubkey_hex: str) -> str:
    """in-toto keyid: sha256 of the OLPC canonical key object (without keyid)."""
    if not _is_hex64(pubkey_hex):
        raise AttestationError("invalid_key", "pubkey", "must be 64 lowercase hex characters")
    key_meta = {"keytype": "ed25519", "scheme": "ed25519", "keyval": {"public": pubkey_hex}}
    return hashlib.sha256(canonical_json_olpc(key_meta)).hexdigest()


def in_toto_key_object(pubkey_hex: str) -> dict[str, Any]:
    """Key object as in-toto 3.x layouts carry it (keyid included for interop)."""
    keyid = in_toto_keyid(pubkey_hex)
    return {"keyid": keyid, "keytype": "ed25519", "scheme": "ed25519", "keyval": {"public": pubkey_hex}}


def _pubkey_from_key_object(keyid: str, key: Any, path: str) -> str:
    if not isinstance(key, Mapping):
        raise AttestationError("invalid_layout", path, "must be a key object")
    keytype = key.get("keytype")
    scheme = key.get("scheme")
    if keytype != "ed25519" or scheme != "ed25519":
        raise AttestationError(
            "invalid_layout", path, "only ed25519 keys are supported (got %r/%r)" % (keytype, scheme)
        )
    keyval = key.get("keyval")
    if not isinstance(keyval, Mapping) or not _is_hex64(keyval.get("public")):
        raise AttestationError("invalid_layout", path + ".keyval.public", "must be 64 lowercase hex characters")
    pubkey = keyval["public"]
    expected = in_toto_keyid(pubkey)
    if keyid != expected:
        raise AttestationError("invalid_layout", path, "keyid does not equal sha256(canonical key) (%s)" % expected)
    declared = key.get("keyid")
    if declared is not None and declared != expected:
        raise AttestationError("invalid_layout", path + ".keyid", "keyid field does not equal sha256(canonical key)")
    return pubkey


def sign_metadata(signed: Mapping[str, Any], private_key_hex: str) -> dict[str, Any]:
    """Sign a layout or link ``signed`` body; return ``{"signatures", "signed"}``."""
    if not isinstance(signed, Mapping):
        raise AttestationError("invalid_layout", "signed", "must be a JSON object")
    crypto = _crypto()
    try:
        private = crypto["Ed25519PrivateKey"].from_private_bytes(bytes.fromhex(private_key_hex.strip()))
    except (ValueError, TypeError) as exc:
        raise AttestationError("invalid_key", "key", "signing key is not 32-byte hex: %s" % exc) from None
    pubkey = (
        private.public_key()
        .public_bytes(crypto["serialization"].Encoding.Raw, crypto["serialization"].PublicFormat.Raw)
        .hex()
    )
    signature = private.sign(canonical_json_olpc(signed))
    return {
        "signatures": [{"keyid": in_toto_keyid(pubkey), "sig": signature.hex()}],
        "signed": copy.deepcopy(dict(signed)),
    }


def verify_metadata_signatures(
    metadata: Mapping[str, Any],
    keys: Mapping[str, str] | Sequence[str],
) -> tuple[str, ...]:
    """Return the keyids whose Ed25519 signature over ``signed`` verifies."""
    if not isinstance(metadata, Mapping) or not isinstance(metadata.get("signed"), Mapping):
        raise AttestationError("invalid_layout", "$", "metadata must carry a signed object")
    signatures = metadata.get("signatures")
    if not isinstance(signatures, list) or not signatures:
        raise AttestationError("bad_signature", "signatures", "metadata carries no signatures")
    if isinstance(keys, Mapping):
        table = dict(keys)
    else:
        table = {in_toto_keyid(pubkey): pubkey for pubkey in keys}
    message = canonical_json_olpc(metadata["signed"])
    crypto = _crypto()
    valid: list[str] = []
    for signature in signatures:
        if not isinstance(signature, Mapping):
            continue
        keyid = signature.get("keyid")
        sig_hex = signature.get("sig")
        if not isinstance(keyid, str) or keyid not in table:
            continue
        if not isinstance(sig_hex, str) or len(sig_hex) != 128:
            continue
        try:
            sig = bytes.fromhex(sig_hex)
            public = crypto["Ed25519PublicKey"].from_public_bytes(bytes.fromhex(table[keyid]))
            public.verify(sig, message)
        except Exception:
            continue
        if keyid not in valid:
            valid.append(keyid)
    return tuple(valid)


# --------------------------------------------------------------------------- #
# Artifact rules
# --------------------------------------------------------------------------- #


def unpack_rule(rule: Any) -> dict[str, Any]:
    """Parse one artifact rule list; mirror ``in_toto.rulelib.unpack_rule``."""
    if not isinstance(rule, list) or not all(isinstance(item, str) for item in rule):
        raise AttestationError("invalid_layout", "rules", "each rule must be a list of strings")
    lower = [item.lower() for item in rule]
    if len(lower) < 2 or lower[0] not in ALL_RULES:
        raise AttestationError(
            "invalid_layout", "rules", "rule must start with one of %s and a pattern" % ", ".join(ALL_RULES)
        )
    rule_type = lower[0]
    pattern = rule[1]
    if rule_type in GENERIC_RULES:
        if len(rule) != 2:
            raise AttestationError("invalid_layout", "rules", "%s takes exactly one pattern" % rule_type.upper())
        return {"rule_type": rule_type, "pattern": pattern}
    source_prefix = ""
    dest_prefix = ""
    dest_type = ""
    dest_name = ""
    if len(rule) == 10 and lower[2] == "in" and lower[4] == "with" and lower[6] == "in" and lower[8] == "from":
        source_prefix, dest_type, dest_prefix, dest_name = rule[3], lower[5], rule[7], rule[9]
    elif len(rule) == 8 and lower[2] == "in" and lower[4] == "with" and lower[6] == "from":
        source_prefix, dest_type, dest_name = rule[3], lower[5], rule[7]
    elif len(rule) == 8 and lower[2] == "with" and lower[4] == "in" and lower[6] == "from":
        dest_type, dest_prefix, dest_name = lower[3], rule[5], rule[7]
    elif len(rule) == 6 and lower[2] == "with" and lower[4] == "from":
        dest_type, dest_name = lower[3], rule[5]
    else:
        raise AttestationError(
            "invalid_layout",
            "rules",
            "MATCH must be: MATCH <pattern> [IN <src>] WITH (MATERIALS|PRODUCTS) [IN <dst>] FROM <step>",
        )
    if dest_type not in ("materials", "products"):
        raise AttestationError("invalid_layout", "rules", "MATCH destination must be MATERIALS or PRODUCTS")
    if not dest_name:
        raise AttestationError("invalid_layout", "rules", "MATCH requires a source step name")
    return {
        "rule_type": "match",
        "pattern": pattern,
        "source_prefix": source_prefix,
        "dest_prefix": dest_prefix,
        "dest_type": dest_type,
        "dest_name": dest_name,
    }


def _normalise_prefix(prefix: str) -> str:
    if not prefix:
        return ""
    return os.path.join(prefix, "").replace("\\", "/")


def _verify_match_rule(
    rule: Mapping[str, Any],
    queue: set[str],
    source_artifacts: Mapping[str, Mapping[str, str]],
    links: Mapping[str, "Link"],
) -> set[str]:
    consumed: set[str] = set()
    dest_link = links.get(rule["dest_name"])
    if dest_link is None:
        return consumed
    dest_artifacts = dest_link.materials if rule["dest_type"] == "materials" else dest_link.products
    source_prefix = _normalise_prefix(rule["source_prefix"])
    if source_prefix:
        filtered = [path[len(source_prefix) :] for path in queue if path.startswith(source_prefix)]
    else:
        filtered = list(queue)
    filtered = fnmatch.filter(filtered, rule["pattern"])
    for path in filtered:
        full_source = os.path.join(rule["source_prefix"], path).replace("\\", "/") if rule["source_prefix"] else path
        full_dest = os.path.join(rule["dest_prefix"], path).replace("\\", "/") if rule["dest_prefix"] else path
        if full_source not in source_artifacts:
            continue
        dest_artifact = dest_artifacts.get(full_dest)
        if dest_artifact is None:
            continue
        if dict(source_artifacts[full_source]) != dict(dest_artifact):
            continue
        consumed.add(full_source)
    return consumed


def apply_artifact_rules(
    item_name: str,
    source_type: str,
    rules: Sequence[Sequence[str]],
    links: Mapping[str, "Link"],
) -> None:
    """Apply material or product rules to one item's artifacts (firewall model)."""
    if source_type not in ("materials", "products"):
        raise AttestationError("invalid_layout", "source_type", "must be materials or products")
    link = links[item_name]
    materials = link.materials
    products = link.products
    material_paths = set(materials)
    product_paths = set(products)
    artifacts = materials if source_type == "materials" else products
    queue = set(artifacts)
    for raw_rule in rules:
        rule = unpack_rule(list(raw_rule))
        rule_type = rule["rule_type"]
        pattern = rule["pattern"]
        consumed: set[str] = set()
        if rule_type == "match":
            consumed = _verify_match_rule(rule, queue, artifacts, links)
        elif rule_type == "create":
            consumed = set(fnmatch.filter(queue, pattern)) & (product_paths - material_paths)
        elif rule_type == "delete":
            consumed = set(fnmatch.filter(queue, pattern)) & (material_paths - product_paths)
        elif rule_type == "modify":
            filtered = set(fnmatch.filter(queue, pattern)) & material_paths & product_paths
            consumed = {path for path in filtered if dict(materials[path]) != dict(products[path])}
        elif rule_type == "allow":
            consumed = set(fnmatch.filter(queue, pattern))
        elif rule_type == "disallow":
            matched = sorted(fnmatch.filter(queue, pattern))
            if matched:
                raise AttestationError(
                    "rule_failed",
                    "%s.%s" % (item_name, source_type),
                    "DISALLOW %s matched: %s" % (pattern, ", ".join(matched)),
                )
        elif rule_type == "require":
            if pattern not in queue:
                raise AttestationError(
                    "rule_failed",
                    "%s.%s" % (item_name, source_type),
                    "REQUIRE %s did not find the artifact in the queue" % pattern,
                )
        queue -= consumed


# --------------------------------------------------------------------------- #
# Layout and link models
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class Step:
    name: str
    threshold: int
    pubkeys: tuple[str, ...]
    expected_materials: tuple[tuple[str, ...], ...]
    expected_products: tuple[tuple[str, ...], ...]
    expected_command: tuple[str, ...]
    cert_constraints: tuple[CertConstraints, ...] = ()

    def as_dict(self) -> dict[str, Any]:
        payload = {
            "name": self.name,
            "threshold": self.threshold,
            "pubkeys": list(self.pubkeys),
            "expected_materials": [list(rule) for rule in self.expected_materials],
            "expected_products": [list(rule) for rule in self.expected_products],
            "expected_command": list(self.expected_command),
        }
        if self.cert_constraints:
            payload["cert_constraints"] = [item.as_dict() for item in self.cert_constraints]
        return payload


@dataclass(frozen=True)
class Inspection:
    name: str
    run: tuple[str, ...]
    expected_materials: tuple[tuple[str, ...], ...]
    expected_products: tuple[tuple[str, ...], ...]

    def as_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "run": list(self.run),
            "expected_materials": [list(rule) for rule in self.expected_materials],
            "expected_products": [list(rule) for rule in self.expected_products],
        }


@dataclass(frozen=True)
class Layout:
    expires: str
    readme: str
    keys: Mapping[str, str]
    steps: tuple[Step, ...]
    inspections: tuple[Inspection, ...]
    raw: Mapping[str, Any]
    trust_bundles: Mapping[str, TrustBundle] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        payload = {
            "expires": self.expires,
            "readme": self.readme,
            "keys": dict(self.keys),
            "steps": [step.as_dict() for step in self.steps],
            "inspections": [item.as_dict() for item in self.inspections],
        }
        if self.trust_bundles:
            payload["trustBundles"] = {
                bundle_id: {
                    "bundleid": bundle.bundle_id,
                    "roots": list(bundle.roots),
                    "intermediates": list(bundle.intermediates),
                }
                for bundle_id, bundle in self.trust_bundles.items()
            }
        return payload


@dataclass(frozen=True)
class Link:
    name: str
    materials: Mapping[str, Mapping[str, str]]
    products: Mapping[str, Mapping[str, str]]
    command: tuple[str, ...]
    byproducts: Mapping[str, Any]
    environment: Mapping[str, Any]

    def as_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "materials": {key: dict(value) for key, value in self.materials.items()},
            "products": {key: dict(value) for key, value in self.products.items()},
            "command": list(self.command),
        }


def _rules_list(value: Any, path: str) -> tuple[tuple[str, ...], ...]:
    if value is None:
        return ()
    if not isinstance(value, list):
        raise AttestationError("invalid_layout", path, "must be an array of rules")
    rules: list[tuple[str, ...]] = []
    for index, rule in enumerate(value):
        unpack_rule(rule)
        rules.append(tuple(rule))
    return tuple(rules)


def validate_layout(document: Any) -> Layout:
    """Validate an in-toto v1.0 layout body (the ``signed`` object)."""
    if not isinstance(document, Mapping):
        raise AttestationError("invalid_layout", "$", "layout must be a JSON object")
    if document.get("_type") != LAYOUT_TYPE:
        raise AttestationError("invalid_layout", "_type", "must be %r" % LAYOUT_TYPE)
    expires = validate_timestamp(document.get("expires"), "expires")
    readme = document.get("readme", "")
    if readme is None:
        readme = ""
    if not isinstance(readme, str):
        raise AttestationError("invalid_layout", "readme", "must be a string")
    keys_raw = document.get("keys")
    if not isinstance(keys_raw, Mapping):
        raise AttestationError("invalid_layout", "keys", "must be an object of keyid -> key")
    keys = {
        keyid: _pubkey_from_key_object(keyid, value, "keys.%s" % keyid)
        for keyid, value in keys_raw.items()
    }
    trust_bundles = validate_trust_bundles(document.get("trustBundles", document.get("trust_bundles")))
    steps_raw = document.get("steps")
    if not isinstance(steps_raw, list):
        raise AttestationError("invalid_layout", "steps", "must be an array")
    steps: list[Step] = []
    seen: set[str] = set()
    for index, item in enumerate(steps_raw):
        path = "steps[%d]" % index
        if not isinstance(item, Mapping):
            raise AttestationError("invalid_layout", path, "must be an object")
        if item.get("_type") != "step":
            raise AttestationError("invalid_layout", path + "._type", "must be 'step'")
        name = item.get("name")
        if not isinstance(name, str) or not name:
            raise AttestationError("invalid_layout", path + ".name", "must be a non-empty string")
        if name in seen:
            raise AttestationError("invalid_layout", path + ".name", "duplicate step name %r" % name)
        seen.add(name)
        threshold = item.get("threshold")
        if not isinstance(threshold, int) or isinstance(threshold, bool) or threshold < 1:
            raise AttestationError("invalid_layout", path + ".threshold", "must be an integer >= 1")
        cert_constraints = validate_cert_constraints(item.get("cert_constraints", item.get("certConstraints")))
        for constraint_index, constraint in enumerate(cert_constraints):
            if constraint.trust_bundle_ids is None or "*" in constraint.trust_bundle_ids:
                continue
            for bundle_id in constraint.trust_bundle_ids:
                if bundle_id not in trust_bundles:
                    raise AttestationError(
                        "invalid_layout",
                        "%s.cert_constraints[%d].trustBundleIds" % (path, constraint_index),
                        "bundle %r is not declared in trustBundles" % bundle_id,
                    )
        pubkeys = item.get("pubkeys", [])
        if not isinstance(pubkeys, list):
            raise AttestationError("invalid_layout", path + ".pubkeys", "must be an array of keyids")
        if not pubkeys and not cert_constraints:
            raise AttestationError("invalid_layout", path + ".pubkeys", "must be a non-empty array of keyids")
        for keyid in pubkeys:
            if not isinstance(keyid, str) or keyid not in keys:
                raise AttestationError("invalid_layout", path + ".pubkeys", "keyid %r is not declared in keys" % (keyid,))
        if not cert_constraints and threshold > len(set(pubkeys)):
            raise AttestationError("invalid_layout", path + ".threshold", "exceeds the declared functionaries")
        expected_command = item.get("expected_command", [])
        if expected_command is None:
            expected_command = []
        if not isinstance(expected_command, list) or not all(isinstance(part, str) for part in expected_command):
            raise AttestationError("invalid_layout", path + ".expected_command", "must be an array of strings")
        steps.append(
            Step(
                name=name,
                threshold=threshold,
                pubkeys=tuple(pubkeys),
                expected_materials=_rules_list(item.get("expected_materials"), path + ".expected_materials"),
                expected_products=_rules_list(item.get("expected_products"), path + ".expected_products"),
                expected_command=tuple(expected_command),
                cert_constraints=cert_constraints,
            )
        )
    inspections_raw = document.get("inspect", [])
    if inspections_raw is None:
        inspections_raw = []
    if not isinstance(inspections_raw, list):
        raise AttestationError("invalid_layout", "inspect", "must be an array")
    inspections: list[Inspection] = []
    for index, item in enumerate(inspections_raw):
        path = "inspect[%d]" % index
        if not isinstance(item, Mapping):
            raise AttestationError("invalid_layout", path, "must be an object")
        if item.get("_type") != "inspection":
            raise AttestationError("invalid_layout", path + "._type", "must be 'inspection'")
        name = item.get("name")
        if not isinstance(name, str) or not name:
            raise AttestationError("invalid_layout", path + ".name", "must be a non-empty string")
        if name in seen:
            raise AttestationError("invalid_layout", path + ".name", "duplicate item name %r" % name)
        seen.add(name)
        run = item.get("run")
        if not isinstance(run, list) or not run or not all(isinstance(part, str) and part for part in run):
            raise AttestationError("invalid_layout", path + ".run", "must be a non-empty array of strings")
        inspections.append(
            Inspection(
                name=name,
                run=tuple(run),
                expected_materials=_rules_list(item.get("expected_materials"), path + ".expected_materials"),
                expected_products=_rules_list(item.get("expected_products"), path + ".expected_products"),
            )
        )
    return Layout(
        expires=expires,
        readme=readme,
        keys=keys,
        steps=tuple(steps),
        inspections=tuple(inspections),
        raw=copy.deepcopy(dict(document)),
        trust_bundles=trust_bundles,
    )


def _artifact_map(value: Any, path: str) -> dict[str, dict[str, str]]:
    if value is None:
        return {}
    if not isinstance(value, Mapping):
        raise AttestationError("invalid_layout", path, "must be an object of path -> digest set")
    result: dict[str, dict[str, str]] = {}
    for name, digest in value.items():
        if not isinstance(name, str) or not name:
            raise AttestationError("invalid_layout", path, "artifact paths must be non-empty strings")
        if not isinstance(digest, Mapping) or not digest:
            raise AttestationError("invalid_layout", "%s.%s" % (path, name), "digest set must be a non-empty object")
        clean: dict[str, str] = {}
        for algorithm, hex_value in digest.items():
            if not isinstance(algorithm, str) or not isinstance(hex_value, str) or not hex_value:
                raise AttestationError("invalid_layout", "%s.%s" % (path, name), "digest entries must be strings")
            clean[algorithm] = hex_value
        result[name] = clean
    return result


def validate_link_metadata(document: Any) -> Link:
    """Validate legacy in-toto link metadata (the ``signed`` object)."""
    if not isinstance(document, Mapping):
        raise AttestationError("invalid_layout", "$", "link must be a JSON object")
    if document.get("_type") != LINK_TYPE:
        raise AttestationError("invalid_layout", "_type", "must be %r" % LINK_TYPE)
    name = document.get("name")
    if not isinstance(name, str) or not name:
        raise AttestationError("invalid_layout", "name", "must be a non-empty string")
    command = document.get("command", [])
    if command is None:
        command = []
    if not isinstance(command, list) or not all(isinstance(part, str) for part in command):
        raise AttestationError("invalid_layout", "command", "must be an array of strings")
    byproducts = document.get("byproducts", {})
    if byproducts is None:
        byproducts = {}
    if not isinstance(byproducts, Mapping):
        raise AttestationError("invalid_layout", "byproducts", "must be an object")
    environment = document.get("environment", {})
    if environment is None:
        environment = {}
    if not isinstance(environment, Mapping):
        raise AttestationError("invalid_layout", "environment", "must be an object")
    return Link(
        name=name,
        materials=_artifact_map(document.get("materials"), "materials"),
        products=_artifact_map(document.get("products"), "products"),
        command=tuple(command),
        byproducts=copy.deepcopy(dict(byproducts)),
        environment=copy.deepcopy(dict(environment)),
    )


def link_from_statement(statement: Any) -> Link:
    """Convert a validated Link v0.3 Statement into a :class:`Link`."""
    from .statement import validate_statement

    stmt = statement if hasattr(statement, "predicate_type") else validate_statement(statement)
    if stmt.predicate_type != PREDICATE_LINK_V03:
        raise AttestationError(
            "invalid_layout", "predicateType", "expected %s, got %s" % (PREDICATE_LINK_V03, stmt.predicate_type)
        )
    subjects = [item.to_json() for item in stmt.subject]
    summary = validate_link(stmt.predicate, subjects=subjects)
    materials: dict[str, dict[str, str]] = {}
    for item in summary.materials:
        materials[item["name"]] = dict(item["digest"])
    products: dict[str, dict[str, str]] = {}
    for item in stmt.subject:
        if not item.name or not item.digest:
            raise AttestationError("invalid_layout", "subject", "link subjects MUST set name and digest")
        products[item.name] = dict(item.digest)
    return Link(
        name=summary.name,
        materials=materials,
        products=products,
        command=summary.command,
        byproducts=summary.byproducts,
        environment=summary.environment,
    )


# --------------------------------------------------------------------------- #
# Verification
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class ItemResult:
    name: str
    ok: bool
    signers: tuple[str, ...]
    threshold: int
    detail: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "ok": self.ok,
            "signers": list(self.signers),
            "threshold": self.threshold,
            "detail": self.detail,
        }


@dataclass(frozen=True)
class LayoutVerification:
    ok: bool
    steps: tuple[ItemResult, ...]
    inspections: tuple[ItemResult, ...]
    errors: tuple[str, ...]
    layout_digest: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "steps": [item.as_dict() for item in self.steps],
            "inspections": [item.as_dict() for item in self.inspections],
            "errors": list(self.errors),
            "layout_digest": self.layout_digest,
        }


def _hash_file(path: Path) -> dict[str, str]:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return {"sha256": digest.hexdigest()}


def _hash_tree(root: Path, paths: Sequence[str]) -> dict[str, dict[str, str]]:
    result: dict[str, dict[str, str]] = {}
    for relative in sorted(paths):
        candidate = (root / relative).resolve()
        if root.resolve() not in candidate.parents and candidate != root.resolve():
            raise AttestationError("inspection_failed", relative, "artifact path escapes the artifact directory")
        if candidate.is_file():
            result[relative] = _hash_file(candidate)
    return result


def _load_links(
    links: Sequence[Mapping[str, Any]],
    layout: Layout,
    now: int,
) -> tuple[dict[str, list[tuple[tuple[str, ...], tuple[X509Signer, ...], Link]]], list[str]]:
    """Verify link signatures against the layout keys; group by step name."""
    grouped: dict[str, list[tuple[tuple[str, ...], tuple[X509Signer, ...], Link]]] = {}
    errors: list[str] = []
    for index, item in enumerate(links):
        if not isinstance(item, Mapping):
            errors.append("link[%d]: must be an object" % index)
            continue
        if {"payloadType", "payload", "signatures"} <= set(item):
            try:
                envelope = parse_envelope(item)
                verification = verify_envelope(envelope, layout.keys)
                if not verification.ok:
                    errors.append("link[%d]: no signature verified against a layout key" % index)
                    continue
                statement = validate_statement(envelope.payload_json())
                link = link_from_statement(statement)
            except AttestationError as exc:
                errors.append("link[%d]: %s" % (index, exc))
                continue
            grouped.setdefault(link.name, []).append((verification.valid_signers, (), link))
            continue
        try:
            signers = verify_metadata_signatures(item, layout.keys)
            x509_signers: tuple[X509Signer, ...] = ()
            raw_signatures = item.get("signatures")
            if layout.trust_bundles and isinstance(raw_signatures, list) and any(
                isinstance(signature, Mapping) and isinstance(signature.get("certificate"), str)
                for signature in raw_signatures
            ):
                x509_result = verify_metadata_signatures_x509(item, layout.trust_bundles, None, now=now)
                x509_signers = x509_result.signers
            if not signers and not x509_signers:
                errors.append("link[%d]: no signature verified against a layout key or trust bundle" % index)
                continue
            link = validate_link_metadata(item.get("signed"))
        except AttestationError as exc:
            errors.append("link[%d]: %s" % (index, exc))
            continue
        grouped.setdefault(link.name, []).append((signers, x509_signers, link))
    return grouped, errors


def _summary_link(name: str, layout: Layout, reduced: Mapping[str, Link]) -> Link:
    if not layout.steps:
        raise AttestationError("invalid_layout", "steps", "a sublayout must declare at least one step")
    first = reduced[layout.steps[0].name]
    last = reduced[layout.steps[-1].name]
    return Link(
        name=name,
        materials=copy.deepcopy(dict(first.materials)),
        products=copy.deepcopy(dict(last.products)),
        command=(),
        byproducts={},
        environment={},
    )


def _verify_layout_full(
    layout_metadata: Mapping[str, Any],
    links: Sequence[Mapping[str, Any]],
    *,
    owner_keys: Sequence[str] | Mapping[str, str],
    now: int,
    run_inspections: bool,
    artifact_dir: Path | None,
    inspection_timeout: int,
    sublayouts: Mapping[str, Sequence[Mapping[str, Any]]] | None,
    depth: int,
) -> tuple[LayoutVerification, dict[str, Link]]:
    if depth > 4:
        raise AttestationError("invalid_layout", "sublayout", "sublayout nesting exceeds depth 4")
    if not isinstance(layout_metadata, Mapping) or not isinstance(layout_metadata.get("signed"), Mapping):
        raise AttestationError("invalid_layout", "$", "layout must be signed metadata with a signed object")
    valid_owners = verify_metadata_signatures(layout_metadata, owner_keys)
    if not valid_owners:
        raise AttestationError("bad_signature", "layout", "layout signature did not verify against an owner key")
    layout = validate_layout(layout_metadata["signed"])
    layout_digest = blake3_hex(canonicalise(layout.raw))
    errors: list[str] = []
    if now > timestamp_to_unix(layout.expires, "expires"):
        return (
            LayoutVerification(
                ok=False,
                steps=(),
                inspections=(),
                errors=("layout_expired: expires %s is before now %d" % (layout.expires, now),),
                layout_digest=layout_digest,
            ),
            {},
        )

    grouped, link_errors = _load_links(links, layout, now)
    errors.extend(link_errors)
    step_results: list[ItemResult] = []
    reduced: dict[str, Link] = {}
    for step in layout.steps:
        authorized = []
        for keyids, x509s, link in grouped.get(step.name, []):
            matched_keyids = [keyid for keyid in keyids if keyid in step.pubkeys]
            matched_x509 = [
                signer
                for signer in x509s
                if any(
                    certificate_matches_constraints(signer.certificate, constraint, signer.bundle_id)
                    for constraint in step.cert_constraints
                )
            ]
            if matched_keyids or matched_x509:
                authorized.append((matched_keyids, matched_x509, link))
        signer_ids: list[str] = []
        for matched_keyids, matched_x509, _link in authorized:
            for keyid in matched_keyids:
                if keyid not in signer_ids:
                    signer_ids.append(keyid)
            for signer in matched_x509:
                identity = "x509:" + signer.certificate_sha256
                if identity not in signer_ids:
                    signer_ids.append(identity)
        links_for_step = [link for _keyids, _x509s, link in authorized]
        sub_errors: list[str] = []
        for item in (sublayouts or {}).get(step.name, ()):
            try:
                sub_result, sub_reduced = _verify_layout_full(
                    item,
                    links,
                    owner_keys=[layout.keys[keyid] for keyid in step.pubkeys],
                    now=now,
                    run_inspections=run_inspections,
                    artifact_dir=artifact_dir,
                    inspection_timeout=inspection_timeout,
                    sublayouts=None,
                    depth=depth + 1,
                )
            except AttestationError as exc:
                sub_errors.append("sublayout %s: %s" % (step.name, exc))
                continue
            if not sub_result.ok:
                sub_errors.extend("sublayout %s: %s" % (step.name, detail) for detail in sub_result.errors)
                continue
            sub_layout = validate_layout(item["signed"])
            try:
                summary = _summary_link(step.name, sub_layout, sub_reduced)
            except KeyError as exc:
                sub_errors.append("sublayout %s: missing reduced link for step %s" % (step.name, exc))
                continue
            links_for_step.append(summary)
            for signer in verify_metadata_signatures(item, [layout.keys[keyid] for keyid in step.pubkeys]):
                if signer in step.pubkeys and signer not in signer_ids:
                    signer_ids.append(signer)
        if sub_errors:
            detail = "; ".join(sub_errors)
            step_results.append(ItemResult(step.name, False, tuple(signer_ids), step.threshold, detail))
            errors.append(detail)
            continue
        if len(signer_ids) < step.threshold:
            detail = "step %r has %d authorized signer(s), threshold is %d" % (
                step.name,
                len(signer_ids),
                step.threshold,
            )
            step_results.append(ItemResult(step.name, False, tuple(signer_ids), step.threshold, detail))
            errors.append(detail)
            continue
        if step.threshold > 1:
            reference = links_for_step[0]
            mismatch = any(
                dict(link.materials) != dict(reference.materials) or dict(link.products) != dict(reference.products)
                for link in links_for_step[1:]
            )
            if mismatch:
                detail = "step %r links disagree on materials or products" % step.name
                step_results.append(ItemResult(step.name, False, tuple(signer_ids), step.threshold, detail))
                errors.append(detail)
                continue
        reduced[step.name] = links_for_step[0]
        step_results.append(ItemResult(step.name, True, tuple(signer_ids), step.threshold))

    inspection_results: list[ItemResult] = []
    if layout.inspections:
        if not run_inspections or artifact_dir is None:
            detail = "layout declares %d inspection(s); pass run_inspections=True and artifact_dir" % len(
                layout.inspections
            )
            errors.append(detail)
            for inspection in layout.inspections:
                inspection_results.append(ItemResult(inspection.name, False, (), 0, detail))
        else:
            for inspection in layout.inspections:
                try:
                    link = _run_inspection(inspection, reduced, artifact_dir, inspection_timeout)
                    reduced[inspection.name] = link
                    inspection_results.append(ItemResult(inspection.name, True, (), 0))
                except AttestationError as exc:
                    inspection_results.append(ItemResult(inspection.name, False, (), 0, str(exc)))
                    errors.append(str(exc))

    for step in layout.steps:
        link = reduced.get(step.name)
        if link is None:
            continue
        try:
            apply_artifact_rules(step.name, "materials", step.expected_materials, reduced)
            apply_artifact_rules(step.name, "products", step.expected_products, reduced)
        except AttestationError as exc:
            errors.append(str(exc))
            for index, result in enumerate(step_results):
                if result.name == step.name:
                    step_results[index] = ItemResult(step.name, False, result.signers, result.threshold, str(exc))
    for inspection in layout.inspections:
        link = reduced.get(inspection.name)
        if link is None:
            continue
        try:
            apply_artifact_rules(inspection.name, "materials", inspection.expected_materials, reduced)
            apply_artifact_rules(inspection.name, "products", inspection.expected_products, reduced)
        except AttestationError as exc:
            errors.append(str(exc))
            for index, result in enumerate(inspection_results):
                if result.name == inspection.name:
                    inspection_results[index] = ItemResult(inspection.name, False, (), 0, str(exc))

    ok = not errors and all(item.ok for item in step_results) and all(item.ok for item in inspection_results)
    return (
        LayoutVerification(
            ok=ok,
            steps=tuple(step_results),
            inspections=tuple(inspection_results),
            errors=tuple(errors),
            layout_digest=layout_digest,
        ),
        reduced,
    )


def _verify_layout_inner(
    layout_metadata: Mapping[str, Any],
    links: Sequence[Mapping[str, Any]],
    *,
    owner_keys: Sequence[str] | Mapping[str, str],
    now: int,
    run_inspections: bool,
    artifact_dir: Path | None,
    inspection_timeout: int,
    sublayouts: Mapping[str, Sequence[Mapping[str, Any]]] | None,
    depth: int,
) -> LayoutVerification:
    return _verify_layout_full(
        layout_metadata,
        links,
        owner_keys=owner_keys,
        now=now,
        run_inspections=run_inspections,
        artifact_dir=artifact_dir,
        inspection_timeout=inspection_timeout,
        sublayouts=sublayouts,
        depth=depth,
    )[0]


def _run_inspection(
    inspection: Inspection,
    reduced: Mapping[str, Link],
    artifact_dir: Path,
    timeout: int,
) -> Link:
    product_paths: set[str] = set()
    for link in reduced.values():
        product_paths.update(link.products)
    with tempfile.TemporaryDirectory(prefix="dirgha-witness-inspection-") as tmp:
        workdir = Path(tmp)
        for relative in sorted(product_paths):
            source = (artifact_dir / relative).resolve()
            if artifact_dir.resolve() not in source.parents and source != artifact_dir.resolve():
                raise AttestationError("inspection_failed", inspection.name, "artifact path escapes artifact_dir")
            if not source.is_file():
                continue
            target = workdir / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source, target)
        before = _hash_tree(workdir, [str(path.relative_to(workdir)) for path in workdir.rglob("*") if path.is_file()])
        try:
            completed = subprocess.run(
                list(inspection.run),
                cwd=str(workdir),
                capture_output=True,
                timeout=timeout,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise AttestationError("inspection_failed", inspection.name, "inspection command failed: %s" % exc) from None
        if completed.returncode != 0:
            raise AttestationError(
                "inspection_failed",
                inspection.name,
                "inspection command exited %d" % completed.returncode,
            )
        after = _hash_tree(workdir, [str(path.relative_to(workdir)) for path in workdir.rglob("*") if path.is_file()])
    return Link(
        name=inspection.name,
        materials=before,
        products=after,
        command=inspection.run,
        byproducts={},
        environment={},
    )


def verify_layout(
    layout_metadata: Mapping[str, Any],
    links: Sequence[Mapping[str, Any]],
    *,
    owner_keys: Sequence[str] | Mapping[str, str],
    now: int,
    run_inspections: bool = False,
    artifact_dir: str | Path | None = None,
    inspection_timeout: int = _DEFAULT_INSPECTION_TIMEOUT,
    sublayouts: Mapping[str, Sequence[Mapping[str, Any]]] | None = None,
) -> LayoutVerification:
    """Verify a signed in-toto v1.0 layout against link metadata and attestations."""
    if not isinstance(now, int) or isinstance(now, bool) or now < 0:
        raise AttestationError("invalid_layout", "now", "must be a non-negative integer Unix timestamp")
    return _verify_layout_inner(
        layout_metadata,
        links,
        owner_keys=owner_keys,
        now=now,
        run_inspections=run_inspections,
        artifact_dir=Path(artifact_dir) if artifact_dir is not None else None,
        inspection_timeout=inspection_timeout,
        sublayouts=sublayouts,
        depth=0,
    )
