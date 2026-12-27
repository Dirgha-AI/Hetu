"""X.509 signing and verification for in-toto metadata (ITE-7).

Implements the draft ITE-7 ("Signing & Verification With X509"):

* ``trustBundles`` on a layout: named bundles of PEM root and intermediate
  certificates;
* ``cert_constraints`` on a step: attribute constraints (common name, DNS
  names, emails, organizations, URIs, trust bundle ids) with ``"*"`` as the
  any-value wildcard and ``[]`` meaning the attribute must be absent;
* a ``certificate`` field on a metadata signature carrying the PEM leaf
  certificate that belongs to the signing key.

Verification builds the chain leaf -> intermediates -> root inside one of the
layout's trust bundles, checks validity windows at ``now``, verifies the
signature over the OLPC canonical JSON of ``signed`` and checks that the
certificate satisfies at least one of the step's constraints.
"""

from __future__ import annotations

import hashlib
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from .canonical import canonical_json_olpc
from .crypto import crypto
from .errors import AttestationError

CONSTRAINT_KEYS = ("common_name", "dns_names", "emails", "organizations", "trustBundleIds", "uris")
_MAX_CHAIN_DEPTH = 8


@dataclass(frozen=True)
class TrustBundle:
    bundle_id: str
    roots: tuple[str, ...]
    intermediates: tuple[str, ...]


@dataclass(frozen=True)
class CertConstraints:
    common_name: str | None = None
    dns_names: tuple[str, ...] | None = None
    emails: tuple[str, ...] | None = None
    organizations: tuple[str, ...] | None = None
    trust_bundle_ids: tuple[str, ...] | None = None
    uris: tuple[str, ...] | None = None

    def as_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {}
        if self.common_name is not None:
            payload["common_name"] = self.common_name
        if self.dns_names is not None:
            payload["dns_names"] = list(self.dns_names)
        if self.emails is not None:
            payload["emails"] = list(self.emails)
        if self.organizations is not None:
            payload["organizations"] = list(self.organizations)
        if self.trust_bundle_ids is not None:
            payload["trustBundleIds"] = list(self.trust_bundle_ids)
        if self.uris is not None:
            payload["uris"] = list(self.uris)
        return payload


@dataclass(frozen=True)
class X509Signer:
    keyid: str
    certificate_sha256: str
    subject: str
    bundle_id: str
    constraint_index: int | None = None
    certificate: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "keyid": self.keyid,
            "certificate_sha256": self.certificate_sha256,
            "subject": self.subject,
            "bundle_id": self.bundle_id,
            "constraint_index": self.constraint_index,
        }


@dataclass(frozen=True)
class X509Verification:
    ok: bool
    signers: tuple[X509Signer, ...]
    errors: tuple[str, ...]

    def as_dict(self) -> dict[str, Any]:
        return {"ok": self.ok, "signers": [item.as_dict() for item in self.signers], "errors": list(self.errors)}


# --------------------------------------------------------------------------- #
# Parsing
# --------------------------------------------------------------------------- #


def _load_certificate(pem: Any, path: str):
    lib = crypto()
    if not isinstance(pem, str) or "BEGIN CERTIFICATE" not in pem:
        raise AttestationError("invalid_x509", path, "must be a PEM encoded certificate")
    try:
        return lib["x509"].load_pem_x509_certificate(pem.encode("utf-8"))
    except Exception as exc:
        raise AttestationError("invalid_x509", path, "cannot parse certificate: %s" % exc) from None


def validate_trust_bundles(value: Any) -> dict[str, TrustBundle]:
    """Validate a layout ``trustBundles`` object."""
    if value is None:
        return {}
    if not isinstance(value, Mapping):
        raise AttestationError("invalid_x509", "trustBundles", "must be an object of bundle id -> bundle")
    bundles: dict[str, TrustBundle] = {}
    for bundle_id, raw in value.items():
        path = "trustBundles.%s" % bundle_id
        if not isinstance(bundle_id, str) or not bundle_id:
            raise AttestationError("invalid_x509", "trustBundles", "bundle ids must be non-empty strings")
        if not isinstance(raw, Mapping):
            raise AttestationError("invalid_x509", path, "must be an object")
        declared = raw.get("bundleid", bundle_id)
        if declared != bundle_id:
            raise AttestationError("invalid_x509", path + ".bundleid", "must equal the bundle id %r" % bundle_id)
        roots = raw.get("roots")
        if not isinstance(roots, list) or not roots:
            raise AttestationError("invalid_x509", path + ".roots", "must be a non-empty array of PEM certificates")
        for index, pem in enumerate(roots):
            _load_certificate(pem, "%s.roots[%d]" % (path, index))
        intermediates = raw.get("intermediates", [])
        if intermediates is None:
            intermediates = []
        if not isinstance(intermediates, list):
            raise AttestationError("invalid_x509", path + ".intermediates", "must be an array of PEM certificates")
        for index, pem in enumerate(intermediates):
            _load_certificate(pem, "%s.intermediates[%d]" % (path, index))
        bundles[bundle_id] = TrustBundle(
            bundle_id=bundle_id,
            roots=tuple(roots),
            intermediates=tuple(intermediates),
        )
    return bundles


def _string_list(value: Any, path: str) -> tuple[str, ...]:
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise AttestationError("invalid_x509", path, "must be an array of strings")
    return tuple(value)


def validate_cert_constraints(value: Any) -> tuple[CertConstraints, ...]:
    """Validate a step ``cert_constraints`` array."""
    if value is None:
        return ()
    if not isinstance(value, list):
        raise AttestationError("invalid_x509", "cert_constraints", "must be an array of constraint objects")
    constraints: list[CertConstraints] = []
    for index, raw in enumerate(value):
        path = "cert_constraints[%d]" % index
        if not isinstance(raw, Mapping):
            raise AttestationError("invalid_x509", path, "must be an object")
        for key in raw:
            if key not in CONSTRAINT_KEYS:
                raise AttestationError("invalid_x509", "%s.%s" % (path, key), "unknown constraint attribute")
        common_name = raw.get("common_name")
        if common_name is not None and not isinstance(common_name, str):
            raise AttestationError("invalid_x509", path + ".common_name", "must be a string")
        constraints.append(
            CertConstraints(
                common_name=common_name,
                dns_names=_string_list(raw["dns_names"], path + ".dns_names") if "dns_names" in raw else None,
                emails=_string_list(raw["emails"], path + ".emails") if "emails" in raw else None,
                organizations=_string_list(raw["organizations"], path + ".organizations") if "organizations" in raw else None,
                trust_bundle_ids=(
                    _string_list(raw["trustBundleIds"], path + ".trustBundleIds") if "trustBundleIds" in raw else None
                ),
                uris=_string_list(raw["uris"], path + ".uris") if "uris" in raw else None,
            )
        )
    return tuple(constraints)


# --------------------------------------------------------------------------- #
# Certificate helpers
# --------------------------------------------------------------------------- #


def certificate_der(certificate_pem: str) -> bytes:
    return _load_certificate(certificate_pem, "certificate").public_bytes(crypto()["serialization"].Encoding.DER)


def certificate_sha256(certificate_pem: str) -> str:
    return hashlib.sha256(certificate_der(certificate_pem)).hexdigest()


def certificate_keyid(certificate_pem: str) -> str:
    """sha256 of the certificate's SubjectPublicKeyInfo DER."""
    cert = _load_certificate(certificate_pem, "certificate")
    spki = cert.public_key().public_bytes(
        crypto()["serialization"].Encoding.DER,
        crypto()["serialization"].PublicFormat.SubjectPublicKeyInfo,
    )
    return hashlib.sha256(spki).hexdigest()


def _certificate_values(cert) -> dict[str, list[str]]:
    lib = crypto()
    x509 = lib["x509"]
    common_name: list[str] = []
    organizations: list[str] = []
    for attribute in cert.subject:
        if attribute.oid == x509.NameOID.COMMON_NAME:
            common_name.append(attribute.value)
        elif attribute.oid == x509.NameOID.ORGANIZATION_NAME:
            organizations.append(attribute.value)
    dns_names: list[str] = []
    emails: list[str] = []
    uris: list[str] = []
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        dns_names = list(san.get_values_for_type(x509.DNSName))
        emails = list(san.get_values_for_type(x509.RFC822Name))
        uris = [str(item) for item in san.get_values_for_type(x509.UniformResourceIdentifier)]
    except x509.ExtensionNotFound:
        pass
    return {
        "common_name": common_name,
        "dns_names": dns_names,
        "emails": emails,
        "organizations": organizations,
        "uris": uris,
    }


def _match_values(cert_values: Sequence[str], rule: Sequence[str] | None) -> bool:
    if rule is None:
        return True
    if "*" in rule:
        return True
    if not rule:
        return len(cert_values) == 0
    if not cert_values:
        return False
    return all(value in rule for value in cert_values)


def _match_common_name(cert_values: Sequence[str], rule: str | None) -> bool:
    if rule is None or rule == "*":
        return True
    if not cert_values:
        return False
    return all(value == rule for value in cert_values)


def certificate_matches_constraints(
    certificate_pem: str,
    constraint: CertConstraints,
    bundle_id: str,
) -> bool:
    """Return True when the certificate satisfies one constraint and bundle."""
    cert = _load_certificate(certificate_pem, "certificate")
    values = _certificate_values(cert)
    if not _match_common_name(values["common_name"], constraint.common_name):
        return False
    if not _match_values(values["dns_names"], constraint.dns_names):
        return False
    if not _match_values(values["emails"], constraint.emails):
        return False
    if not _match_values(values["organizations"], constraint.organizations):
        return False
    if not _match_values(values["uris"], constraint.uris):
        return False
    if constraint.trust_bundle_ids is not None:
        if "*" not in constraint.trust_bundle_ids and bundle_id not in constraint.trust_bundle_ids:
            return False
    return True


def _is_ca(cert) -> bool:
    x509 = crypto()["x509"]
    try:
        constraints = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
    except x509.ExtensionNotFound:
        return False
    return bool(constraints.ca)


def _check_validity(cert, now: int, what: str) -> None:
    not_before = int(cert.not_valid_before_utc.timestamp())
    not_after = int(cert.not_valid_after_utc.timestamp())
    if now < not_before or now > not_after:
        raise AttestationError(
            "x509_expired",
            what,
            "certificate %s is not valid at %d (valid %d..%d)" % (cert.subject.rfc4514_string(), now, not_before, not_after),
        )


def _find_chain(
    leaf,
    bundles: Mapping[str, TrustBundle],
    now: int,
) -> tuple[str, Any] | None:
    """Return (bundle_id, root_cert) when leaf chains to a root in a bundle.

    Each bundle is walked in isolation: only that bundle's roots and
    intermediates may appear in the path, so a chain never crosses bundles.
    """
    lib = crypto()
    leaf_fp = leaf.fingerprint(lib["hashes"].SHA256())
    for bundle in bundles.values():
        roots = [
            _load_certificate(pem, "trustBundles.%s.roots" % bundle.bundle_id) for pem in bundle.roots
        ]
        intermediates = [
            _load_certificate(pem, "trustBundles.%s.intermediates" % bundle.bundle_id)
            for pem in bundle.intermediates
        ]
        root_index = {cert.fingerprint(lib["hashes"].SHA256()): cert for cert in roots}

        def walk(current, depth: int, seen: set[bytes]) -> Any | None:
            fingerprint = current.fingerprint(lib["hashes"].SHA256())
            if fingerprint in root_index and _is_ca(current):
                root = root_index[fingerprint]
                try:
                    current.verify_directly_issued_by(root)
                except Exception:
                    return None
                return root
            if depth >= _MAX_CHAIN_DEPTH:
                return None
            candidates = [item for item in intermediates if item.subject == current.issuer]
            candidates.extend(root for root in roots if root.subject == current.issuer)
            for candidate in candidates:
                candidate_fp = candidate.fingerprint(lib["hashes"].SHA256())
                if candidate_fp in seen or not _is_ca(candidate):
                    continue
                try:
                    current.verify_directly_issued_by(candidate)
                except Exception:
                    continue
                try:
                    _check_validity(candidate, now, "issuer")
                except AttestationError:
                    continue
                if candidate_fp in root_index:
                    return root_index[candidate_fp]
                result = walk(candidate, depth + 1, seen | {candidate_fp})
                if result is not None:
                    return result
            return None

        root = walk(leaf, 0, {leaf_fp})
        if root is not None:
            return bundle.bundle_id, root
    return None


def _verify_with_certificate(cert, signature: bytes, message: bytes) -> bool:
    lib = crypto()
    public = cert.public_key()
    try:
        if isinstance(public, lib["ed25519"].Ed25519PublicKey):
            public.verify(signature, message)
            return True
        if isinstance(public, lib["ec"].EllipticCurvePublicKey):
            curve = public.curve
            if isinstance(curve, lib["ec"].SECP256R1):
                hash_algorithm = lib["hashes"].SHA256()
            elif isinstance(curve, lib["ec"].SECP384R1):
                hash_algorithm = lib["hashes"].SHA384()
            else:
                hash_algorithm = lib["hashes"].SHA512()
            public.verify(signature, message, lib["ec"].ECDSA(hash_algorithm))
            return True
        if isinstance(public, lib["rsa"].RSAPublicKey):
            public.verify(signature, message, lib["padding"].PKCS1v15(), lib["hashes"].SHA256())
            return True
    except Exception:
        return False
    return False


# --------------------------------------------------------------------------- #
# Signing and verification
# --------------------------------------------------------------------------- #


def sign_metadata_with_certificate(
    signed: Mapping[str, Any],
    private_key_pem: str,
    certificate_pem: str,
) -> dict[str, Any]:
    """Sign ``signed`` with a certificate's private key and embed the certificate."""
    lib = crypto()
    if not isinstance(signed, Mapping):
        raise AttestationError("invalid_x509", "signed", "must be a JSON object")
    try:
        private = lib["serialization"].load_pem_private_key(private_key_pem.encode("utf-8"), password=None)
    except Exception as exc:
        raise AttestationError("invalid_key", "key", "cannot parse private key: %s" % exc) from None
    cert = _load_certificate(certificate_pem, "certificate")
    message = canonical_json_olpc(signed)
    try:
        if isinstance(private, lib["ed25519"].Ed25519PrivateKey):
            signature = private.sign(message)
        elif isinstance(private, lib["ec"].EllipticCurvePrivateKey):
            curve = private.curve
            if isinstance(curve, lib["ec"].SECP256R1):
                hash_algorithm = lib["hashes"].SHA256()
            elif isinstance(curve, lib["ec"].SECP384R1):
                hash_algorithm = lib["hashes"].SHA384()
            else:
                hash_algorithm = lib["hashes"].SHA512()
            signature = private.sign(message, lib["ec"].ECDSA(hash_algorithm))
        elif isinstance(private, lib["rsa"].RSAPrivateKey):
            signature = private.sign(message, lib["padding"].PKCS1v15(), lib["hashes"].SHA256())
        else:
            raise AttestationError("invalid_key", "key", "unsupported private key type")
    except AttestationError:
        raise
    except Exception as exc:
        raise AttestationError("invalid_key", "key", "signing failed: %s" % exc) from None
    return {
        "signatures": [
            {
                "keyid": certificate_keyid(certificate_pem),
                "sig": signature.hex(),
                "certificate": certificate_pem,
            }
        ],
        "signed": dict(signed),
    }


def verify_metadata_signatures_x509(
    metadata: Mapping[str, Any],
    trust_bundles: Mapping[str, TrustBundle],
    cert_constraints: Sequence[CertConstraints] | None = None,
    *,
    now: int,
) -> X509Verification:
    """Verify the X.509 signatures of a metadata document against trust bundles."""
    if not isinstance(metadata, Mapping) or not isinstance(metadata.get("signed"), Mapping):
        raise AttestationError("invalid_x509", "$", "metadata must carry a signed object")
    signatures = metadata.get("signatures")
    if not isinstance(signatures, list):
        raise AttestationError("invalid_x509", "signatures", "must be an array")
    message = canonical_json_olpc(metadata["signed"])
    signers: list[X509Signer] = []
    errors: list[str] = []
    for index, signature in enumerate(signatures):
        if not isinstance(signature, Mapping) or not isinstance(signature.get("certificate"), str):
            continue
        certificate_pem = signature["certificate"]
        sig_hex = signature.get("sig")
        if not isinstance(sig_hex, str):
            errors.append("signature[%d]: missing sig" % index)
            continue
        try:
            sig = bytes.fromhex(sig_hex)
            cert = _load_certificate(certificate_pem, "signatures[%d].certificate" % index)
            _check_validity(cert, now, "signatures[%d]" % index)
        except (ValueError, AttestationError) as exc:
            errors.append("signature[%d]: %s" % (index, exc))
            continue
        if _is_ca(cert):
            errors.append("signature[%d]: leaf certificate must not be a CA" % index)
            continue
        chain = _find_chain(cert, trust_bundles, now)
        if chain is None:
            errors.append("signature[%d]: certificate does not chain to a root in trustBundles" % index)
            continue
        bundle_id, _root = chain
        if not _verify_with_certificate(cert, sig, message):
            errors.append("signature[%d]: signature does not verify with the certificate key" % index)
            continue
        if cert_constraints is not None:
            matched_index: int | None = None
            for constraint_index, constraint in enumerate(cert_constraints):
                if certificate_matches_constraints(certificate_pem, constraint, bundle_id):
                    matched_index = constraint_index
                    break
            if matched_index is None:
                errors.append("signature[%d]: certificate does not satisfy any cert constraint" % index)
                continue
        else:
            matched_index = None
        signers.append(
            X509Signer(
                keyid=certificate_keyid(certificate_pem),
                certificate_sha256=certificate_sha256(certificate_pem),
                subject=cert.subject.rfc4514_string(),
                bundle_id=bundle_id,
                constraint_index=matched_index,
                certificate=certificate_pem,
            )
        )
    return X509Verification(ok=bool(signers) and not errors, signers=tuple(signers), errors=tuple(errors))
