"""Offline Sigstore bundle verification (Fulcio + Rekor).

Verifies Sigstore bundles and PEP 740 provenance bundles without network
access or a cosign binary:

* the DSSE signature over ``PAE(payloadType, payload)`` with the leaf
  certificate key;
* the Fulcio certificate chain to a certificate authority in the trusted root,
  with validity checked at the Rekor integrated time (or ``now``);
* every Rekor transparency log entry: signed entry timestamp (SET), RFC 6962
  inclusion proof and signed checkpoint, bound to the bundle's payload and
  signature;
* optional identity constraints: SAN email/URI (``identity``) and the Fulcio
  issuer extension (``issuer``).

The trusted root is the ``trusted_root.json`` distributed by Sigstore (or
verified separately through :mod:`attestation.tuf`).
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Any
from urllib.parse import urlparse

from .canonical import canonical_json_olpc
from .crypto import crypto
from .dsse import pae
from .errors import AttestationError
from .predicates import validate_predicate
from .statement import validate_statement

PEP740_PAYLOAD_TYPE = "application/vnd.in-toto+json"
FULCIO_ISSUER_V1_OID = "1.3.6.1.4.1.57264.1.1"
FULCIO_ISSUER_V2_OID = "1.3.6.1.4.1.57264.1.8"
_RFC3339_RE = re.compile(r"^\d{4}-\d{2}-\d{2}[Tt]\d{2}:\d{2}:\d{2}(\.\d+)?([Zz]|[+-]\d{2}:\d{2})$")


@dataclass(frozen=True)
class SigstoreTLog:
    base_url: str
    log_id: str
    log_id_hex: str
    public_key: Any
    hash_algorithm: str
    valid_from: int | None
    valid_until: int | None


@dataclass(frozen=True)
class SigstoreCA:
    certificates: tuple[Any, ...]
    valid_from: int | None
    valid_until: int | None


@dataclass(frozen=True)
class SigstoreTrustedRoot:
    tlogs: Mapping[str, SigstoreTLog]
    cas: tuple[SigstoreCA, ...]
    raw: Mapping[str, Any]


@dataclass(frozen=True)
class RekorEntry:
    log_id: str
    log_index: int
    integrated_time: int
    tree_size: int
    root_hash: str
    checkpoint_origin: str
    set_verified: bool
    inclusion_verified: bool
    checkpoint_verified: bool

    def as_dict(self) -> dict[str, Any]:
        return {
            "log_id": self.log_id,
            "log_index": self.log_index,
            "integrated_time": self.integrated_time,
            "tree_size": self.tree_size,
            "root_hash": self.root_hash,
            "checkpoint_origin": self.checkpoint_origin,
            "set_verified": self.set_verified,
            "inclusion_verified": self.inclusion_verified,
            "checkpoint_verified": self.checkpoint_verified,
        }


@dataclass(frozen=True)
class SigstoreIdentity:
    issuer: str | None
    emails: tuple[str, ...]
    uris: tuple[str, ...]

    def as_dict(self) -> dict[str, Any]:
        return {"issuer": self.issuer, "emails": list(self.emails), "uris": list(self.uris)}


@dataclass(frozen=True)
class SigstoreVerification:
    ok: bool
    certificate_sha256: str | None
    identity: SigstoreIdentity | None
    entries: tuple[RekorEntry, ...]
    statement: Mapping[str, Any] | None
    errors: tuple[str, ...]
    publisher: Mapping[str, Any] | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "certificate_sha256": self.certificate_sha256,
            "identity": self.identity.as_dict() if self.identity is not None else None,
            "entries": [entry.as_dict() for entry in self.entries],
            "statement": self.statement,
            "errors": list(self.errors),
            "publisher": dict(self.publisher) if self.publisher is not None else None,
        }


# --------------------------------------------------------------------------- #
# Trusted root
# --------------------------------------------------------------------------- #


def _b64(value: Any, path: str) -> bytes:
    if not isinstance(value, str) or not value:
        raise AttestationError("invalid_sigstore", path, "must be a non-empty base64 string")
    try:
        return base64.b64decode(value + "=" * (-len(value) % 4), validate=False)
    except Exception as exc:
        raise AttestationError("invalid_sigstore", path, "is not valid base64: %s" % exc) from None


def _parse_time(value: Any, path: str) -> int | None:
    if value is None:
        return None
    if not isinstance(value, str) or not _RFC3339_RE.fullmatch(value):
        raise AttestationError("invalid_sigstore", path, "must be an RFC 3339 timestamp")
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00").replace("z", "+00:00"))
    return int(parsed.timestamp())


def _load_public_key(raw: bytes, path: str):
    lib = crypto()
    try:
        return lib["serialization"].load_der_public_key(raw)
    except Exception as exc:
        raise AttestationError("invalid_sigstore", path, "cannot parse public key: %s" % exc) from None


def _load_certificate_der(raw: bytes, path: str):
    lib = crypto()
    try:
        return lib["x509"].load_der_x509_certificate(raw)
    except Exception as exc:
        raise AttestationError("invalid_sigstore", path, "cannot parse certificate: %s" % exc) from None


def parse_trusted_root(document: Any) -> SigstoreTrustedRoot:
    """Parse a Sigstore ``trusted_root.json`` document."""
    if not isinstance(document, Mapping):
        raise AttestationError("invalid_sigstore", "$", "trusted root must be a JSON object")
    media_type = document.get("mediaType")
    if media_type is not None and not (
        isinstance(media_type, str) and media_type.startswith("application/vnd.dev.sigstore.trustedroot+json")
    ):
        raise AttestationError("invalid_sigstore", "mediaType", "unexpected trusted root mediaType %r" % (media_type,))
    tlogs_raw = document.get("tlogs", [])
    if not isinstance(tlogs_raw, list):
        raise AttestationError("invalid_sigstore", "tlogs", "must be an array")
    tlogs: dict[str, SigstoreTLog] = {}
    for index, item in enumerate(tlogs_raw):
        path = "tlogs[%d]" % index
        if not isinstance(item, Mapping):
            raise AttestationError("invalid_sigstore", path, "must be an object")
        base_url = item.get("baseUrl")
        if not isinstance(base_url, str) or not base_url:
            raise AttestationError("invalid_sigstore", path + ".baseUrl", "must be a non-empty string")
        log_id = item.get("logId", {}).get("keyId") if isinstance(item.get("logId"), Mapping) else None
        if not isinstance(log_id, str) or not log_id:
            raise AttestationError("invalid_sigstore", path + ".logId.keyId", "must be a base64 string")
        public_key_raw = item.get("publicKey", {}).get("rawBytes") if isinstance(item.get("publicKey"), Mapping) else None
        public_key = _load_public_key(_b64(public_key_raw, path + ".publicKey.rawBytes"), path + ".publicKey.rawBytes")
        valid_for = item.get("publicKey", {}).get("validFor", {}) if isinstance(item.get("publicKey"), Mapping) else {}
        if not isinstance(valid_for, Mapping):
            valid_for = {}
        tlogs[log_id] = SigstoreTLog(
            base_url=base_url,
            log_id=log_id,
            log_id_hex=_b64(log_id, path + ".logId.keyId").hex(),
            public_key=public_key,
            hash_algorithm=str(item.get("hashAlgorithm", "SHA2_256")),
            valid_from=_parse_time(valid_for.get("start"), path + ".publicKey.validFor.start"),
            valid_until=_parse_time(valid_for.get("end"), path + ".publicKey.validFor.end"),
        )
    cas_raw = document.get("certificateAuthorities", [])
    if not isinstance(cas_raw, list):
        raise AttestationError("invalid_sigstore", "certificateAuthorities", "must be an array")
    cas: list[SigstoreCA] = []
    for index, item in enumerate(cas_raw):
        path = "certificateAuthorities[%d]" % index
        if not isinstance(item, Mapping):
            raise AttestationError("invalid_sigstore", path, "must be an object")
        chain = item.get("certChain", {}).get("certificates") if isinstance(item.get("certChain"), Mapping) else None
        if not isinstance(chain, list) or not chain:
            raise AttestationError("invalid_sigstore", path + ".certChain.certificates", "must be a non-empty array")
        certificates = []
        for cert_index, entry in enumerate(chain):
            raw = entry.get("rawBytes") if isinstance(entry, Mapping) else None
            certificates.append(
                _load_certificate_der(_b64(raw, "%s.certChain.certificates[%d].rawBytes" % (path, cert_index)), path)
            )
        valid_for = item.get("validFor", {})
        if not isinstance(valid_for, Mapping):
            valid_for = {}
        cas.append(
            SigstoreCA(
                certificates=tuple(certificates),
                valid_from=_parse_time(valid_for.get("start"), path + ".validFor.start"),
                valid_until=_parse_time(valid_for.get("end"), path + ".validFor.end"),
            )
        )
    return SigstoreTrustedRoot(tlogs=tlogs, cas=tuple(cas), raw=dict(document))


# --------------------------------------------------------------------------- #
# Signature and chain helpers
# --------------------------------------------------------------------------- #


def _verify_signature(public_key: Any, signature: bytes, message: bytes) -> bool:
    lib = crypto()
    try:
        if isinstance(public_key, lib["ed25519"].Ed25519PublicKey):
            public_key.verify(signature, message)
            return True
        if isinstance(public_key, lib["ec"].EllipticCurvePublicKey):
            curve = public_key.curve
            if isinstance(curve, lib["ec"].SECP256R1):
                hash_algorithm = lib["hashes"].SHA256()
            elif isinstance(curve, lib["ec"].SECP384R1):
                hash_algorithm = lib["hashes"].SHA384()
            else:
                hash_algorithm = lib["hashes"].SHA512()
            public_key.verify(signature, message, lib["ec"].ECDSA(hash_algorithm))
            return True
        if isinstance(public_key, lib["rsa"].RSAPublicKey):
            public_key.verify(signature, message, lib["padding"].PKCS1v15(), lib["hashes"].SHA256())
            return True
    except Exception:
        return False
    return False


def _check_cert_validity(cert, at_time: int, what: str) -> None:
    not_before = int(cert.not_valid_before_utc.timestamp())
    not_after = int(cert.not_valid_after_utc.timestamp())
    if at_time < not_before or at_time > not_after:
        raise AttestationError(
            "sigstore_certificate",
            what,
            "certificate is not valid at %d (valid %d..%d)" % (at_time, not_before, not_after),
        )


def _verify_fulcio_chain(leaf, trusted_root: SigstoreTrustedRoot, at_time: int) -> SigstoreCA:
    lib = crypto()
    for ca in trusted_root.cas:
        if ca.valid_from is not None and at_time < ca.valid_from:
            continue
        if ca.valid_until is not None and at_time > ca.valid_until:
            continue
        chain = list(ca.certificates)
        root = chain[-1]
        try:
            _check_cert_validity(leaf, at_time, "leaf")
            current = leaf
            remaining = list(chain)
            for _ in range(8):
                issuer = None
                for candidate in remaining:
                    if candidate.subject != current.issuer:
                        continue
                    try:
                        current.verify_directly_issued_by(candidate)
                    except Exception:
                        continue
                    issuer = candidate
                    break
                if issuer is None:
                    break
                _check_cert_validity(issuer, at_time, "issuer")
                remaining.remove(issuer)
                if issuer.subject == issuer.issuer:
                    if issuer.fingerprint(lib["hashes"].SHA256()) == root.fingerprint(lib["hashes"].SHA256()):
                        return ca
                    break
                current = issuer
        except AttestationError:
            continue
    raise AttestationError(
        "sigstore_certificate",
        "certificate",
        "certificate does not chain to a certificate authority in the trusted root",
    )


def _der_utf8(value: bytes) -> str:
    if not value:
        return ""
    if value[0] == 0x0C:
        length = value[1]
        offset = 2
        if length & 0x80:
            count = length & 0x7F
            length = int.from_bytes(value[2 : 2 + count], "big")
            offset = 2 + count
        return value[offset : offset + length].decode("utf-8", errors="replace")
    return value.decode("utf-8", errors="replace")


def certificate_identity(cert) -> SigstoreIdentity:
    """Extract the Fulcio issuer and SAN emails/URIs from a certificate."""
    lib = crypto()
    x509 = lib["x509"]
    emails: list[str] = []
    uris: list[str] = []
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        emails = list(san.get_values_for_type(x509.RFC822Name))
        uris = [str(item) for item in san.get_values_for_type(x509.UniformResourceIdentifier)]
    except x509.ExtensionNotFound:
        pass
    issuer: str | None = None
    for extension in cert.extensions:
        oid = extension.oid.dotted_string
        if oid == FULCIO_ISSUER_V2_OID:
            issuer = _der_utf8(extension.value.value)
            break
        if oid == FULCIO_ISSUER_V1_OID:
            issuer = _der_utf8(extension.value.value)
    return SigstoreIdentity(issuer=issuer, emails=tuple(emails), uris=tuple(uris))


def _identity_matches(identity: SigstoreIdentity, wanted: str | None, issuer: str | None) -> bool:
    if wanted is not None and wanted not in identity.emails and wanted not in identity.uris:
        return False
    if issuer is not None and identity.issuer != issuer:
        return False
    return True


# --------------------------------------------------------------------------- #
# Rekor
# --------------------------------------------------------------------------- #


def _inclusion_root(leaf_hash: bytes, index: int, size: int, proof: Sequence[bytes]) -> bytes | None:
    """RFC 6962 inclusion proof root; None when the proof does not close."""
    if index < 0 or size <= 0 or index >= size:
        return None
    fn = index
    sn = size - 1
    result = leaf_hash
    for sibling in proof:
        if sn == 0:
            return None
        if (fn & 1) or (fn == sn):
            result = hashlib.sha256(b"\x01" + sibling + result).digest()
            while not (fn & 1) and fn != 0:
                fn >>= 1
                sn >>= 1
        else:
            result = hashlib.sha256(b"\x01" + result + sibling).digest()
        fn >>= 1
        sn >>= 1
    if sn != 0:
        return None
    return result


def _verify_checkpoint(envelope: str, tlog: SigstoreTLog, expected_size: int, expected_root: str) -> str:
    lines = envelope.split("\n")
    if len(lines) < 5 or lines[3] != "":
        raise AttestationError("sigstore_checkpoint", "checkpoint", "malformed checkpoint envelope")
    origin, size_text, root_b64 = lines[0], lines[1], lines[2]
    if not size_text.isdigit() or int(size_text) != expected_size:
        raise AttestationError("sigstore_checkpoint", "checkpoint", "checkpoint tree size does not match the proof")
    if root_b64 != expected_root:
        raise AttestationError("sigstore_checkpoint", "checkpoint", "checkpoint root hash does not match the proof")
    host = urlparse(tlog.base_url).hostname or ""
    if origin.split(" ")[0] != host:
        raise AttestationError("sigstore_checkpoint", "checkpoint", "checkpoint origin %r is not %r" % (origin, host))
    signature_line = lines[4]
    parts = signature_line.split(" ")
    if len(parts) != 3 or parts[0] != "\u2014":
        raise AttestationError("sigstore_checkpoint", "checkpoint", "malformed checkpoint signature line")
    blob = _b64(parts[2], "checkpoint.signature")
    if len(blob) < 5:
        raise AttestationError("sigstore_checkpoint", "checkpoint", "checkpoint signature is too short")
    hint = blob[:4]
    if hint != bytes.fromhex(tlog.log_id_hex)[:4]:
        raise AttestationError("sigstore_checkpoint", "checkpoint", "checkpoint key hint does not match the log id")
    message = ("\n".join(lines[:3]) + "\n").encode("utf-8")
    if not _verify_signature(tlog.public_key, blob[4:], message):
        raise AttestationError("sigstore_checkpoint", "checkpoint", "checkpoint signature does not verify")
    return origin


def verify_rekor_entry(
    entry: Mapping[str, Any],
    trusted_root: SigstoreTrustedRoot,
    *,
    payload: bytes | None = None,
    signature: bytes | None = None,
) -> RekorEntry:
    """Verify one Rekor transparency log entry (SET, inclusion proof, checkpoint)."""
    if not isinstance(entry, Mapping):
        raise AttestationError("invalid_sigstore", "tlogEntry", "must be an object")
    log_id = entry.get("logId", {}).get("keyId") if isinstance(entry.get("logId"), Mapping) else None
    if not isinstance(log_id, str) or log_id not in trusted_root.tlogs:
        raise AttestationError("sigstore_tlog", "logId", "log id %r is not in the trusted root" % (log_id,))
    tlog = trusted_root.tlogs[log_id]
    body_b64 = entry.get("canonicalizedBody")
    body = _b64(body_b64, "canonicalizedBody")
    try:
        log_index = int(entry.get("logIndex"))
        integrated_time = int(entry.get("integratedTime"))
    except (TypeError, ValueError):
        raise AttestationError("invalid_sigstore", "logIndex", "logIndex and integratedTime must be integers") from None
    if tlog.valid_from is not None and integrated_time < tlog.valid_from:
        raise AttestationError("sigstore_tlog", "integratedTime", "entry predates the log's validity window")
    if tlog.valid_until is not None and integrated_time > tlog.valid_until:
        raise AttestationError("sigstore_tlog", "integratedTime", "entry postdates the log's validity window")
    if payload is not None or signature is not None:
        try:
            body_doc = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise AttestationError("sigstore_tlog", "canonicalizedBody", "entry body is not JSON: %s" % exc) from None
        spec = body_doc.get("spec", {}) if isinstance(body_doc, Mapping) else {}
        if payload is not None:
            payload_hash = spec.get("payloadHash", {}) if isinstance(spec, Mapping) else {}
            expected = hashlib.sha256(payload).hexdigest()
            if payload_hash.get("value") != expected:
                raise AttestationError("sigstore_tlog", "payloadHash", "entry payload hash does not match the bundle payload")
        if signature is not None:
            signatures = spec.get("signatures", []) if isinstance(spec, Mapping) else []
            encoded = base64.b64encode(signature).decode("ascii")
            if not any(isinstance(item, Mapping) and item.get("signature") == encoded for item in signatures):
                raise AttestationError("sigstore_tlog", "signatures", "entry does not record the bundle signature")

    set_verified = False
    promise = entry.get("inclusionPromise")
    if isinstance(promise, Mapping) and isinstance(promise.get("signedEntryTimestamp"), str):
        set_payload = canonical_json_olpc(
            {
                "body": body_b64,
                "integratedTime": integrated_time,
                "logID": tlog.log_id_hex,
                "logIndex": log_index,
            }
        )
        set_signature = _b64(promise["signedEntryTimestamp"], "inclusionPromise.signedEntryTimestamp")
        if not _verify_signature(tlog.public_key, set_signature, set_payload):
            raise AttestationError("sigstore_set", "inclusionPromise", "signed entry timestamp does not verify")
        set_verified = True

    proof = entry.get("inclusionProof")
    if not isinstance(proof, Mapping):
        raise AttestationError("sigstore_inclusion", "inclusionProof", "entry carries no inclusion proof")
    try:
        proof_index = int(proof.get("logIndex"))
        tree_size = int(proof.get("treeSize"))
    except (TypeError, ValueError):
        raise AttestationError("sigstore_inclusion", "inclusionProof", "logIndex and treeSize must be integers") from None
    root_hash = proof.get("rootHash")
    if not isinstance(root_hash, str) or not root_hash:
        raise AttestationError("sigstore_inclusion", "inclusionProof.rootHash", "must be a base64 string")
    hashes_raw = proof.get("hashes", [])
    if not isinstance(hashes_raw, list):
        raise AttestationError("sigstore_inclusion", "inclusionProof.hashes", "must be an array")
    hashes = [_b64(item, "inclusionProof.hashes[%d]" % index) for index, item in enumerate(hashes_raw)]
    leaf_hash = hashlib.sha256(b"\x00" + body).digest()
    computed = _inclusion_root(leaf_hash, proof_index, tree_size, hashes)
    if computed is None or base64.b64encode(computed).decode("ascii") != root_hash:
        raise AttestationError("sigstore_inclusion", "inclusionProof", "inclusion proof does not match the root hash")
    checkpoint = proof.get("checkpoint")
    envelope = checkpoint.get("envelope") if isinstance(checkpoint, Mapping) else None
    if not isinstance(envelope, str):
        raise AttestationError("sigstore_checkpoint", "checkpoint", "inclusion proof carries no checkpoint")
    origin = _verify_checkpoint(envelope, tlog, tree_size, root_hash)
    return RekorEntry(
        log_id=log_id,
        log_index=log_index,
        integrated_time=integrated_time,
        tree_size=tree_size,
        root_hash=root_hash,
        checkpoint_origin=origin,
        set_verified=set_verified,
        inclusion_verified=True,
        checkpoint_verified=True,
    )


# --------------------------------------------------------------------------- #
# Bundle verification
# --------------------------------------------------------------------------- #


def _verify_bundle_parts(
    *,
    payload_type: str,
    payload: bytes,
    signature: bytes,
    certificate_der: bytes,
    tlog_entries: Sequence[Mapping[str, Any]],
    trusted_root: SigstoreTrustedRoot,
    identity: str | None,
    issuer: str | None,
    now: int | None,
    publisher: Mapping[str, Any] | None = None,
) -> SigstoreVerification:
    lib = crypto()
    errors: list[str] = []
    entries: list[RekorEntry] = []
    statement_doc: Mapping[str, Any] | None = None
    cert = _load_certificate_der(certificate_der, "certificate")
    cert_sha256 = hashlib.sha256(certificate_der).hexdigest()
    cert_identity = certificate_identity(cert)

    message = pae(payload_type, payload)
    if not _verify_signature(cert.public_key(), signature, message):
        errors.append("DSSE signature does not verify with the leaf certificate key")

    if not tlog_entries:
        errors.append("bundle carries no transparency log entries")
    integrated_times: list[int] = []
    for index, entry in enumerate(tlog_entries):
        try:
            verified = verify_rekor_entry(entry, trusted_root, payload=payload, signature=signature)
            entries.append(verified)
            integrated_times.append(verified.integrated_time)
        except AttestationError as exc:
            errors.append("tlogEntries[%d]: %s" % (index, exc))

    at_time = min(integrated_times) if integrated_times else (now if now is not None else int(datetime.now().timestamp()))
    try:
        _verify_fulcio_chain(cert, trusted_root, at_time)
    except AttestationError as exc:
        errors.append(str(exc))

    if not _identity_matches(cert_identity, identity, issuer):
        errors.append(
            "certificate identity (issuer=%r, emails=%r, uris=%r) does not match the required identity"
            % (cert_identity.issuer, list(cert_identity.emails), list(cert_identity.uris))
        )

    try:
        statement = validate_statement(json.loads(payload.decode("utf-8")))
        validate_predicate(
            statement.predicate_type,
            statement.predicate,
            subjects=[item.to_json() for item in statement.subject],
        )
        statement_doc = statement.to_json()
    except (UnicodeDecodeError, json.JSONDecodeError, AttestationError) as exc:
        errors.append("statement: %s" % exc)

    return SigstoreVerification(
        ok=not errors,
        certificate_sha256=cert_sha256,
        identity=cert_identity,
        entries=tuple(entries),
        statement=statement_doc,
        errors=tuple(errors),
        publisher=dict(publisher) if publisher is not None else None,
    )


def verify_sigstore_bundle(
    bundle: Mapping[str, Any],
    trusted_root: SigstoreTrustedRoot | Mapping[str, Any],
    *,
    identity: str | None = None,
    issuer: str | None = None,
    now: int | None = None,
) -> SigstoreVerification:
    """Verify a Sigstore bundle (protobuf JSON) with a DSSE envelope."""
    root = trusted_root if isinstance(trusted_root, SigstoreTrustedRoot) else parse_trusted_root(trusted_root)
    if not isinstance(bundle, Mapping):
        raise AttestationError("invalid_sigstore", "$", "bundle must be a JSON object")
    material = bundle.get("verificationMaterial")
    if not isinstance(material, Mapping):
        raise AttestationError("invalid_sigstore", "verificationMaterial", "must be an object")
    certificate_raw: Any = None
    certificate = material.get("certificate")
    if isinstance(certificate, Mapping):
        certificate_raw = certificate.get("rawBytes")
    if certificate_raw is None:
        chain = material.get("x509CertificateChain")
        if isinstance(chain, Mapping) and isinstance(chain.get("certificates"), list) and chain["certificates"]:
            first = chain["certificates"][0]
            if isinstance(first, Mapping):
                certificate_raw = first.get("rawBytes")
    if certificate_raw is None:
        raise AttestationError("invalid_sigstore", "verificationMaterial", "bundle carries no certificate")
    certificate_der = _b64(certificate_raw, "verificationMaterial.certificate.rawBytes")
    tlog_entries = material.get("tlogEntries", [])
    if not isinstance(tlog_entries, list):
        raise AttestationError("invalid_sigstore", "verificationMaterial.tlogEntries", "must be an array")
    envelope = bundle.get("dsseEnvelope")
    if not isinstance(envelope, Mapping):
        raise AttestationError("invalid_sigstore", "dsseEnvelope", "only DSSE bundles are supported")
    payload_type = envelope.get("payloadType")
    if not isinstance(payload_type, str) or not payload_type:
        raise AttestationError("invalid_sigstore", "dsseEnvelope.payloadType", "must be a non-empty string")
    payload = _b64(envelope.get("payload"), "dsseEnvelope.payload")
    signatures = envelope.get("signatures")
    if not isinstance(signatures, list) or not signatures or not isinstance(signatures[0], Mapping):
        raise AttestationError("invalid_sigstore", "dsseEnvelope.signatures", "must be a non-empty array")
    signature = _b64(signatures[0].get("sig"), "dsseEnvelope.signatures[0].sig")
    return _verify_bundle_parts(
        payload_type=payload_type,
        payload=payload,
        signature=signature,
        certificate_der=certificate_der,
        tlog_entries=tlog_entries,
        trusted_root=root,
        identity=identity,
        issuer=issuer,
        now=now,
    )


def verify_pep740_provenance(
    document: Mapping[str, Any],
    trusted_root: SigstoreTrustedRoot | Mapping[str, Any],
    *,
    identity: str | None = None,
    issuer: str | None = None,
    now: int | None = None,
) -> tuple[SigstoreVerification, ...]:
    """Verify every attestation in a PEP 740 provenance document."""
    root = trusted_root if isinstance(trusted_root, SigstoreTrustedRoot) else parse_trusted_root(trusted_root)
    if not isinstance(document, Mapping):
        raise AttestationError("invalid_sigstore", "$", "provenance document must be a JSON object")
    bundles = document.get("attestation_bundles")
    if not isinstance(bundles, list) or not bundles:
        raise AttestationError("invalid_sigstore", "attestation_bundles", "must be a non-empty array")
    results: list[SigstoreVerification] = []
    for bundle_index, bundle in enumerate(bundles):
        if not isinstance(bundle, Mapping):
            raise AttestationError("invalid_sigstore", "attestation_bundles[%d]" % bundle_index, "must be an object")
        publisher = bundle.get("publisher") if isinstance(bundle.get("publisher"), Mapping) else None
        attestations = bundle.get("attestations")
        if not isinstance(attestations, list) or not attestations:
            raise AttestationError(
                "invalid_sigstore", "attestation_bundles[%d].attestations" % bundle_index, "must be a non-empty array"
            )
        for attestation_index, attestation in enumerate(attestations):
            path = "attestation_bundles[%d].attestations[%d]" % (bundle_index, attestation_index)
            if not isinstance(attestation, Mapping):
                raise AttestationError("invalid_sigstore", path, "must be an object")
            envelope = attestation.get("envelope")
            material = attestation.get("verification_material")
            if not isinstance(envelope, Mapping) or not isinstance(material, Mapping):
                raise AttestationError("invalid_sigstore", path, "must carry envelope and verification_material")
            certificate_der = _b64(material.get("certificate"), path + ".verification_material.certificate")
            tlog_entries = material.get("transparency_entries", [])
            if not isinstance(tlog_entries, list):
                raise AttestationError("invalid_sigstore", path + ".verification_material.transparency_entries", "must be an array")
            payload = _b64(envelope.get("statement"), path + ".envelope.statement")
            signature = _b64(envelope.get("signature"), path + ".envelope.signature")
            results.append(
                _verify_bundle_parts(
                    payload_type=PEP740_PAYLOAD_TYPE,
                    payload=payload,
                    signature=signature,
                    certificate_der=certificate_der,
                    tlog_entries=tlog_entries,
                    trusted_root=root,
                    identity=identity,
                    issuer=issuer,
                    now=now,
                    publisher=publisher,
                )
            )
    return tuple(results)


def verify_sigstore_document(
    document: Mapping[str, Any],
    trusted_root: SigstoreTrustedRoot | Mapping[str, Any],
    *,
    identity: str | None = None,
    issuer: str | None = None,
    now: int | None = None,
) -> tuple[SigstoreVerification, ...]:
    """Verify a Sigstore bundle or a PEP 740 provenance document."""
    if isinstance(document, Mapping) and "attestation_bundles" in document:
        return verify_pep740_provenance(document, trusted_root, identity=identity, issuer=issuer, now=now)
    return (verify_sigstore_bundle(document, trusted_root, identity=identity, issuer=issuer, now=now),)
