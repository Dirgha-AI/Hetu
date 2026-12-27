"""TUF v1.0 metadata verification (offline).

Verifies root, targets, snapshot and timestamp metadata as distributed by a
TUF repository (for example Sigstore root-signing), including root rotation
(old and new root role thresholds) and the timestamp -> snapshot -> targets
consistency chain. No network access: callers supply the metadata documents.

Supported key types: ``ed25519`` (scheme ``ed25519``), ``ecdsa`` (schemes
``ecdsa-sha2-nistp256``, ``ecdsa-sha2-nistp384``, ``ecdsa-sha2-nistp521``) and
``rsa`` (schemes ``rsassa-pss-sha256``, ``rsassa-pss-sha384``,
``rsassa-pss-sha512``, ``rsa-pkcs1v15-sha256``, ``rsa-pkcs1v15-sha384``,
``rsa-pkcs1v15-sha512``). Signatures are over the OLPC canonical JSON of
``signed``.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from .canonical import canonical_json_olpc
from .crypto import crypto
from .errors import AttestationError

TUF_SPEC_MAJOR = "1"
_RFC3339_RE = re.compile(r"^\d{4}-\d{2}-\d{2}[Tt]\d{2}:\d{2}:\d{2}(\.\d+)?([Zz]|[+-]\d{2}:\d{2})$")
ROLE_NAMES = ("root", "targets", "snapshot", "timestamp")
_ECDSA_HASHES = {
    "ecdsa-sha2-nistp256": "SHA256",
    "ecdsa-sha2-nistp384": "SHA384",
    "ecdsa-sha2-nistp521": "SHA512",
}
_RSA_SCHEMES = {
    "rsassa-pss-sha256": ("pss", "SHA256"),
    "rsassa-pss-sha384": ("pss", "SHA384"),
    "rsassa-pss-sha512": ("pss", "SHA512"),
    "rsa-pkcs1v15-sha256": ("pkcs1v15", "SHA256"),
    "rsa-pkcs1v15-sha384": ("pkcs1v15", "SHA384"),
    "rsa-pkcs1v15-sha512": ("pkcs1v15", "SHA512"),
}


def _require_mapping(value: Any, path: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise AttestationError("invalid_tuf", path, "must be a JSON object")
    return value


def _require_string(value: Any, path: str) -> str:
    if not isinstance(value, str) or not value:
        raise AttestationError("invalid_tuf", path, "must be a non-empty string")
    return value


def _require_int(value: Any, path: str, minimum: int = 0) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value < minimum:
        raise AttestationError("invalid_tuf", path, "must be an integer >= %d" % minimum)
    return value


def _parse_tuf_timestamp(value: Any, path: str) -> tuple[str, int]:
    """Validate an RFC 3339 timestamp (offsets and fractional seconds allowed)."""
    if not isinstance(value, str) or not _RFC3339_RE.fullmatch(value):
        raise AttestationError("invalid_tuf", path, "must be an RFC 3339 timestamp")
    normalized = value.replace("Z", "+00:00").replace("z", "+00:00")
    try:
        parsed = datetime.fromisoformat(normalized)
    except ValueError as exc:
        raise AttestationError("invalid_tuf", path, "is not a valid date-time: %s" % exc) from None
    if parsed.tzinfo is None:
        raise AttestationError("invalid_tuf", path, "must carry a UTC offset or Z")
    return value, int(parsed.timestamp())


@dataclass(frozen=True)
class TufKey:
    keyid: str
    keytype: str
    scheme: str
    keyval: Mapping[str, Any]


@dataclass(frozen=True)
class TufRole:
    name: str
    keyids: tuple[str, ...]
    threshold: int


@dataclass(frozen=True)
class TufRoot:
    version: int
    expires: str
    expires_unix: int
    consistent_snapshot: bool
    keys: Mapping[str, TufKey]
    roles: Mapping[str, TufRole]
    raw: Mapping[str, Any]


@dataclass(frozen=True)
class TufMetaFile:
    version: int
    length: int | None
    hashes: Mapping[str, str]


@dataclass(frozen=True)
class TufTarget:
    name: str
    length: int | None
    hashes: Mapping[str, str]
    custom: Mapping[str, Any]


@dataclass(frozen=True)
class TufTargets:
    version: int
    expires: str
    expires_unix: int
    targets: Mapping[str, TufTarget]
    raw: Mapping[str, Any]


@dataclass(frozen=True)
class TufSnapshot:
    version: int
    expires: str
    expires_unix: int
    meta: Mapping[str, TufMetaFile]
    raw: Mapping[str, Any]


@dataclass(frozen=True)
class TufTimestamp:
    version: int
    expires: str
    expires_unix: int
    meta: Mapping[str, TufMetaFile]
    raw: Mapping[str, Any]


@dataclass(frozen=True)
class TufVerification:
    ok: bool
    root_version: int
    targets_version: int | None
    snapshot_version: int | None
    timestamp_version: int | None
    targets: Mapping[str, TufTarget]
    errors: tuple[str, ...]

    def as_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "root_version": self.root_version,
            "targets_version": self.targets_version,
            "snapshot_version": self.snapshot_version,
            "timestamp_version": self.timestamp_version,
            "targets": {
                name: {
                    "length": target.length,
                    "hashes": dict(target.hashes),
                    "custom": dict(target.custom),
                }
                for name, target in sorted(self.targets.items())
            },
            "errors": list(self.errors),
        }


# --------------------------------------------------------------------------- #
# Parsing
# --------------------------------------------------------------------------- #


def _parse_key(keyid: str, value: Any) -> TufKey:
    path = "keys.%s" % keyid
    key = _require_mapping(value, path)
    keytype = _require_string(key.get("keytype"), path + ".keytype")
    scheme = _require_string(key.get("scheme"), path + ".scheme")
    keyval = _require_mapping(key.get("keyval"), path + ".keyval")
    return TufKey(keyid=keyid, keytype=keytype, scheme=scheme, keyval=keyval)


def parse_root(document: Any) -> TufRoot:
    """Validate a TUF root body (the ``signed`` object)."""
    body = _require_mapping(document, "$")
    if body.get("_type") != "root":
        raise AttestationError("invalid_tuf", "_type", "must be 'root'")
    spec = _require_string(body.get("spec_version"), "spec_version")
    if not spec.startswith(TUF_SPEC_MAJOR + "."):
        raise AttestationError("invalid_tuf", "spec_version", "unsupported TUF spec_version %r" % spec)
    version = _require_int(body.get("version"), "version", 1)
    expires, expires_unix = _parse_tuf_timestamp(body.get("expires"), "expires")
    consistent = body.get("consistent_snapshot", False)
    if not isinstance(consistent, bool):
        raise AttestationError("invalid_tuf", "consistent_snapshot", "must be a boolean")
    keys_raw = _require_mapping(body.get("keys"), "keys")
    keys = {keyid: _parse_key(keyid, value) for keyid, value in keys_raw.items()}
    roles_raw = _require_mapping(body.get("roles"), "roles")
    roles: dict[str, TufRole] = {}
    for name in ROLE_NAMES:
        role_raw = _require_mapping(roles_raw.get(name), "roles.%s" % name)
        keyids = role_raw.get("keyids")
        if not isinstance(keyids, list) or not keyids or not all(isinstance(item, str) for item in keyids):
            raise AttestationError("invalid_tuf", "roles.%s.keyids" % name, "must be a non-empty array of keyids")
        for keyid in keyids:
            if keyid not in keys:
                raise AttestationError("invalid_tuf", "roles.%s.keyids" % name, "keyid %r is not in keys" % keyid)
        threshold = _require_int(role_raw.get("threshold"), "roles.%s.threshold" % name, 1)
        if threshold > len(set(keyids)):
            raise AttestationError("invalid_tuf", "roles.%s.threshold" % name, "exceeds the role's keyids")
        roles[name] = TufRole(name=name, keyids=tuple(keyids), threshold=threshold)
    return TufRoot(
        version=version,
        expires=expires,
        expires_unix=expires_unix,
        consistent_snapshot=consistent,
        keys=keys,
        roles=roles,
        raw=dict(body),
    )


def _parse_hashes(value: Any, path: str) -> dict[str, str]:
    if value is None:
        return {}
    hashes = _require_mapping(value, path)
    result: dict[str, str] = {}
    for algorithm, digest in hashes.items():
        if not isinstance(algorithm, str) or not isinstance(digest, str) or not digest:
            raise AttestationError("invalid_tuf", path, "hashes must map algorithm to hex digest")
        try:
            bytes.fromhex(digest)
        except ValueError:
            raise AttestationError("invalid_tuf", "%s.%s" % (path, algorithm), "digest must be hex") from None
        result[algorithm] = digest.lower()
    return result


def _parse_meta_files(value: Any, path: str) -> dict[str, TufMetaFile]:
    meta_raw = _require_mapping(value, path)
    result: dict[str, TufMetaFile] = {}
    for name, item in meta_raw.items():
        entry = _require_mapping(item, "%s.%s" % (path, name))
        version = _require_int(entry.get("version"), "%s.%s.version" % (path, name), 1)
        length = entry.get("length")
        if length is not None:
            length = _require_int(length, "%s.%s.length" % (path, name), 0)
        hashes = _parse_hashes(entry.get("hashes"), "%s.%s.hashes" % (path, name))
        result[name] = TufMetaFile(version=version, length=length, hashes=hashes)
    return result


def parse_targets(document: Any) -> TufTargets:
    """Validate a TUF targets body (the ``signed`` object)."""
    body = _require_mapping(document, "$")
    if body.get("_type") != "targets":
        raise AttestationError("invalid_tuf", "_type", "must be 'targets'")
    spec = _require_string(body.get("spec_version"), "spec_version")
    if not spec.startswith(TUF_SPEC_MAJOR + "."):
        raise AttestationError("invalid_tuf", "spec_version", "unsupported TUF spec_version %r" % spec)
    version = _require_int(body.get("version"), "version", 1)
    expires, expires_unix = _parse_tuf_timestamp(body.get("expires"), "expires")
    targets_raw = _require_mapping(body.get("targets"), "targets")
    targets: dict[str, TufTarget] = {}
    for name, item in targets_raw.items():
        path = "targets.%s" % name
        entry = _require_mapping(item, path)
        length = entry.get("length")
        if length is not None:
            length = _require_int(length, path + ".length", 0)
        hashes = _parse_hashes(entry.get("hashes"), path + ".hashes")
        custom = entry.get("custom", {})
        if custom is None:
            custom = {}
        custom = _require_mapping(custom, path + ".custom")
        targets[name] = TufTarget(name=name, length=length, hashes=hashes, custom=dict(custom))
    return TufTargets(version=version, expires=expires, expires_unix=expires_unix, targets=targets, raw=dict(body))


def parse_snapshot(document: Any) -> TufSnapshot:
    body = _require_mapping(document, "$")
    if body.get("_type") != "snapshot":
        raise AttestationError("invalid_tuf", "_type", "must be 'snapshot'")
    spec = _require_string(body.get("spec_version"), "spec_version")
    if not spec.startswith(TUF_SPEC_MAJOR + "."):
        raise AttestationError("invalid_tuf", "spec_version", "unsupported TUF spec_version %r" % spec)
    version = _require_int(body.get("version"), "version", 1)
    expires, expires_unix = _parse_tuf_timestamp(body.get("expires"), "expires")
    meta = _parse_meta_files(body.get("meta"), "meta")
    return TufSnapshot(version=version, expires=expires, expires_unix=expires_unix, meta=meta, raw=dict(body))


def parse_timestamp(document: Any) -> TufTimestamp:
    body = _require_mapping(document, "$")
    if body.get("_type") != "timestamp":
        raise AttestationError("invalid_tuf", "_type", "must be 'timestamp'")
    spec = _require_string(body.get("spec_version"), "spec_version")
    if not spec.startswith(TUF_SPEC_MAJOR + "."):
        raise AttestationError("invalid_tuf", "spec_version", "unsupported TUF spec_version %r" % spec)
    version = _require_int(body.get("version"), "version", 1)
    expires, expires_unix = _parse_tuf_timestamp(body.get("expires"), "expires")
    meta = _parse_meta_files(body.get("meta"), "meta")
    return TufTimestamp(version=version, expires=expires, expires_unix=expires_unix, meta=meta, raw=dict(body))


# --------------------------------------------------------------------------- #
# Signatures
# --------------------------------------------------------------------------- #


def _verify_key_signature(key: TufKey, signature: bytes, message: bytes) -> bool:
    lib = crypto()
    public = key.keyval.get("public")
    if not isinstance(public, str) or not public:
        return False
    try:
        if key.keytype == "ed25519" and key.scheme == "ed25519":
            pub = lib["ed25519"].Ed25519PublicKey.from_public_bytes(bytes.fromhex(public))
            pub.verify(signature, message)
            return True
        if key.keytype in ("ecdsa", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521") and key.scheme in _ECDSA_HASHES:
            if public.startswith("-----BEGIN"):
                pub = lib["serialization"].load_pem_public_key(public.encode("utf-8"))
            else:
                curve = {
                    "ecdsa-sha2-nistp256": lib["ec"].SECP256R1(),
                    "ecdsa-sha2-nistp384": lib["ec"].SECP384R1(),
                    "ecdsa-sha2-nistp521": lib["ec"].SECP521R1(),
                }[key.scheme]
                pub = lib["ec"].EllipticCurvePublicKey.from_encoded_point(curve, bytes.fromhex(public))
            hash_algorithm = getattr(lib["hashes"], _ECDSA_HASHES[key.scheme])()
            pub.verify(signature, message, lib["ec"].ECDSA(hash_algorithm))
            return True
        if key.keytype == "rsa" and key.scheme in _RSA_SCHEMES:
            pub = lib["serialization"].load_pem_public_key(public.encode("utf-8"))
            mode, hash_name = _RSA_SCHEMES[key.scheme]
            hash_algorithm = getattr(lib["hashes"], hash_name)()
            if mode == "pss":
                pad = lib["padding"].PSS(
                    mgf=lib["padding"].MGF1(hash_algorithm),
                    salt_length=lib["padding"].PSS.DIGEST_LENGTH,
                )
            else:
                pad = lib["padding"].PKCS1v15()
            pub.verify(signature, message, pad, hash_algorithm)
            return True
    except Exception:
        return False
    return False


def verify_role_signatures(
    metadata: Mapping[str, Any],
    keys: Mapping[str, TufKey],
    role: TufRole,
) -> tuple[str, ...]:
    """Return the role keyids with a valid signature over ``signed``."""
    if not isinstance(metadata, Mapping) or not isinstance(metadata.get("signed"), Mapping):
        raise AttestationError("invalid_tuf", "$", "metadata must carry a signed object")
    signatures = metadata.get("signatures")
    if not isinstance(signatures, list) or not signatures:
        raise AttestationError("tuf_signature", role.name, "metadata carries no signatures")
    message = canonical_json_olpc(metadata["signed"])
    valid: list[str] = []
    for signature in signatures:
        if not isinstance(signature, Mapping):
            continue
        keyid = signature.get("keyid")
        sig_hex = signature.get("sig")
        if not isinstance(keyid, str) or keyid not in role.keyids or keyid not in keys:
            continue
        if not isinstance(sig_hex, str):
            continue
        try:
            sig = bytes.fromhex(sig_hex)
        except ValueError:
            continue
        if _verify_key_signature(keys[keyid], sig, message) and keyid not in valid:
            valid.append(keyid)
    return tuple(valid)


def _check_threshold(valid: Sequence[str], role: TufRole, what: str) -> None:
    if len(valid) < role.threshold:
        raise AttestationError(
            "tuf_threshold",
            what,
            "%s: %s role has %d valid signature(s), threshold is %d" % (what, role.name, len(valid), role.threshold),
        )


def _check_expiry(expires: str, expires_unix: int, now: int | None, what: str) -> None:
    if now is not None and now > expires_unix:
        raise AttestationError("tuf_expired", what, "%s expired at %s (now %d)" % (what, expires, now))


def _check_meta_bytes(meta: TufMetaFile, raw: bytes | None, what: str) -> None:
    if raw is None:
        return
    if meta.length is not None and len(raw) != meta.length:
        raise AttestationError(
            "tuf_consistency", what, "length %d does not match metadata length %d" % (len(raw), meta.length)
        )
    for algorithm, expected in meta.hashes.items():
        try:
            digest = hashlib.new(algorithm, raw).hexdigest()
        except ValueError:
            raise AttestationError("tuf_consistency", what, "unsupported hash algorithm %r" % algorithm) from None
        if digest != expected:
            raise AttestationError("tuf_consistency", what, "%s digest does not match metadata" % algorithm)


# --------------------------------------------------------------------------- #
# Verification
# --------------------------------------------------------------------------- #


def verify_root(
    root_metadata: Mapping[str, Any],
    *,
    trusted_root: Mapping[str, Any] | TufRoot | None = None,
    now: int | None = None,
) -> TufRoot:
    """Verify a root metadata document, optionally against a trusted root."""
    if not isinstance(root_metadata, Mapping) or not isinstance(root_metadata.get("signed"), Mapping):
        raise AttestationError("invalid_tuf", "$", "root metadata must carry a signed object")
    root = parse_root(root_metadata["signed"])
    valid = verify_role_signatures(root_metadata, root.keys, root.roles["root"])
    _check_threshold(valid, root.roles["root"], "root")
    if trusted_root is not None:
        if isinstance(trusted_root, TufRoot):
            trusted = trusted_root
        else:
            if not isinstance(trusted_root, Mapping) or not isinstance(trusted_root.get("signed"), Mapping):
                raise AttestationError("invalid_tuf", "trusted_root", "must be root metadata or a TufRoot")
            trusted = parse_root(trusted_root["signed"])
        if root.version < trusted.version:
            raise AttestationError(
                "tuf_rollback", "root", "root version %d is older than trusted version %d" % (root.version, trusted.version)
            )
        if root.version == trusted.version:
            if canonical_json_olpc(root.raw) != canonical_json_olpc(trusted.raw):
                raise AttestationError(
                    "tuf_rollback", "root", "root version %d differs from the trusted root of the same version" % root.version
                )
        else:
            if root.version != trusted.version + 1:
                raise AttestationError(
                    "tuf_rollback",
                    "root",
                    "root version jumps from %d to %d; rotation must be one version at a time" % (trusted.version, root.version),
                )
            old_valid = verify_role_signatures(root_metadata, trusted.keys, trusted.roles["root"])
            _check_threshold(old_valid, trusted.roles["root"], "root (previous root role)")
    _check_expiry(root.expires, root.expires_unix, now, "root")
    return root


def verify_targets(
    targets_metadata: Mapping[str, Any],
    root: TufRoot,
    *,
    now: int | None = None,
) -> TufTargets:
    if not isinstance(targets_metadata, Mapping) or not isinstance(targets_metadata.get("signed"), Mapping):
        raise AttestationError("invalid_tuf", "$", "targets metadata must carry a signed object")
    targets = parse_targets(targets_metadata["signed"])
    valid = verify_role_signatures(targets_metadata, root.keys, root.roles["targets"])
    _check_threshold(valid, root.roles["targets"], "targets")
    _check_expiry(targets.expires, targets.expires_unix, now, "targets")
    return targets


def verify_snapshot(
    snapshot_metadata: Mapping[str, Any],
    root: TufRoot,
    *,
    now: int | None = None,
    targets_metadata: Mapping[str, Any] | None = None,
    raw_bytes: bytes | None = None,
) -> TufSnapshot:
    if not isinstance(snapshot_metadata, Mapping) or not isinstance(snapshot_metadata.get("signed"), Mapping):
        raise AttestationError("invalid_tuf", "$", "snapshot metadata must carry a signed object")
    snapshot = parse_snapshot(snapshot_metadata["signed"])
    valid = verify_role_signatures(snapshot_metadata, root.keys, root.roles["snapshot"])
    _check_threshold(valid, root.roles["snapshot"], "snapshot")
    _check_expiry(snapshot.expires, snapshot.expires_unix, now, "snapshot")
    meta = snapshot.meta.get("targets.json")
    if meta is None:
        raise AttestationError("tuf_consistency", "snapshot", "snapshot meta does not list targets.json")
    if targets_metadata is not None:
        targets = parse_targets(targets_metadata["signed"])
        if meta.version != targets.version:
            raise AttestationError(
                "tuf_consistency",
                "snapshot",
                "snapshot lists targets version %d but targets is version %d" % (meta.version, targets.version),
            )
        _check_meta_bytes(meta, raw_bytes, "targets.json")
    return snapshot


def verify_timestamp(
    timestamp_metadata: Mapping[str, Any],
    root: TufRoot,
    *,
    now: int | None = None,
    snapshot_metadata: Mapping[str, Any] | None = None,
    raw_bytes: bytes | None = None,
) -> TufTimestamp:
    if not isinstance(timestamp_metadata, Mapping) or not isinstance(timestamp_metadata.get("signed"), Mapping):
        raise AttestationError("invalid_tuf", "$", "timestamp metadata must carry a signed object")
    timestamp = parse_timestamp(timestamp_metadata["signed"])
    valid = verify_role_signatures(timestamp_metadata, root.keys, root.roles["timestamp"])
    _check_threshold(valid, root.roles["timestamp"], "timestamp")
    _check_expiry(timestamp.expires, timestamp.expires_unix, now, "timestamp")
    meta = timestamp.meta.get("snapshot.json")
    if meta is None:
        raise AttestationError("tuf_consistency", "timestamp", "timestamp meta does not list snapshot.json")
    if snapshot_metadata is not None:
        snapshot = parse_snapshot(snapshot_metadata["signed"])
        if meta.version != snapshot.version:
            raise AttestationError(
                "tuf_consistency",
                "timestamp",
                "timestamp lists snapshot version %d but snapshot is version %d" % (meta.version, snapshot.version),
            )
        _check_meta_bytes(meta, raw_bytes, "snapshot.json")
    return timestamp


def verify_target_file(target: TufTarget, data: bytes) -> None:
    """Verify a target file's length and hashes against its targets entry."""
    if target.length is not None and len(data) != target.length:
        raise AttestationError(
            "tuf_target_mismatch", target.name, "length %d does not match target length %d" % (len(data), target.length)
        )
    if not target.hashes:
        raise AttestationError("tuf_target_mismatch", target.name, "target entry carries no hashes")
    for algorithm, expected in target.hashes.items():
        try:
            digest = hashlib.new(algorithm, data).hexdigest()
        except ValueError:
            raise AttestationError("tuf_target_mismatch", target.name, "unsupported hash algorithm %r" % algorithm) from None
        if digest != expected:
            raise AttestationError("tuf_target_mismatch", target.name, "%s digest does not match the target entry" % algorithm)


def verify_tuf_chain(
    root_metadata: Mapping[str, Any],
    *,
    trusted_root: Mapping[str, Any] | TufRoot | None = None,
    targets: Mapping[str, Any] | None = None,
    snapshot: Mapping[str, Any] | None = None,
    timestamp: Mapping[str, Any] | None = None,
    now: int | None = None,
    raw: Mapping[str, bytes] | None = None,
    trusted_versions: Mapping[str, int] | None = None,
) -> TufVerification:
    """Verify a TUF metadata chain offline.

    ``raw`` may carry the exact file bytes for ``targets`` and ``snapshot`` so
    the length and hash entries in their parent metadata are checked.
    ``trusted_versions`` enables rollback protection across runs. On failure
    ``ok`` is false, ``errors`` lists the reasons and ``targets`` is empty.
    """
    raw = raw or {}
    errors: list[str] = []
    root = verify_root(root_metadata, trusted_root=trusted_root, now=now)
    targets_doc: TufTargets | None = None
    snapshot_doc: TufSnapshot | None = None
    timestamp_doc: TufTimestamp | None = None
    if timestamp is not None:
        if snapshot is None:
            raise AttestationError("tuf_consistency", "timestamp", "snapshot metadata is required to verify timestamp")
        timestamp_doc = verify_timestamp(
            timestamp, root, now=now, snapshot_metadata=snapshot, raw_bytes=raw.get("snapshot")
        )
    if snapshot is not None:
        if targets is None:
            raise AttestationError("tuf_consistency", "snapshot", "targets metadata is required to verify snapshot")
        snapshot_doc = verify_snapshot(
            snapshot, root, now=now, targets_metadata=targets, raw_bytes=raw.get("targets")
        )
    if targets is not None:
        targets_doc = verify_targets(targets, root, now=now)
    if trusted_versions:
        for role, document in (("timestamp", timestamp_doc), ("snapshot", snapshot_doc), ("targets", targets_doc)):
            if document is None:
                continue
            floor = trusted_versions.get(role)
            if floor is not None and document.version < floor:
                errors.append(
                    "tuf_rollback: %s version %d is older than trusted version %d" % (role, document.version, floor)
                )
    ok = not errors
    return TufVerification(
        ok=ok,
        root_version=root.version,
        targets_version=targets_doc.version if targets_doc is not None else None,
        snapshot_version=snapshot_doc.version if snapshot_doc is not None else None,
        timestamp_version=timestamp_doc.version if timestamp_doc is not None else None,
        targets=targets_doc.targets if ok and targets_doc is not None else {},
        errors=tuple(errors),
    )
