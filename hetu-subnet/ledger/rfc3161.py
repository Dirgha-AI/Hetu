#!/usr/bin/env python3
"""RFC 3161 timestamp client: build the query, POST it, verify the token.

The client speaks the wire format directly (``application/timestamp-query``
in, ``application/timestamp-reply`` out) and verifies the reply with the
standard library only: a strict DER reader, a CMS ``SignedData`` walk, RSA
PKCS#1 v1.5 signature verification, and the TSTInfo binding checks.  It does
not shell out to ``openssl`` and it does not trust the reply because it
parsed.

What "verified" means here:

* the response status is ``granted`` (or ``grantedWithMods``);
* the TSTInfo ``messageImprint`` hashes the exact digest that was submitted;
* the response nonce echoes the request nonce (replay protection);
* the TSTInfo is inside a CMS ``SignedData`` whose signer certificate is
  embedded, currently valid at ``genTime`` and carries the required
  ``id-kp-timeStamping`` extended key usage;
* the signature over the signed attributes verifies under that certificate,
  and the ``messageDigest`` attribute covers the TSTInfo bytes.

What it deliberately does NOT do without an operator pin: prove *who* the
signer is.  Pass ``trusted_cert_sha256`` (one or more SHA-256 fingerprints of
the TSA certificate) to make the proof identity-bound; without a pin the
proof is internally consistent but reports ``signer_trusted: false``.

Only RSA signatures are accepted.  An ECDSA or RSA-PSS token raises
:class:`UnsupportedAlgorithmError`; it is never accepted on a guess.
"""

from __future__ import annotations

import base64
import calendar
import hashlib
import hmac
import secrets
import time
from dataclasses import dataclass
from typing import Any, Mapping, Sequence

from ledger.net import (
    AnchorClientError,
    HttpRequest,
    HttpResponse,
    MalformedReplyError,
    NonceMismatchError,
    Transport,
    DigestMismatchError,
    UnsupportedAlgorithmError,
    VerificationError,
    require_body,
    require_content_type,
    require_status,
)

TIMESTAMP_QUERY_TYPE = "application/timestamp-query"
TIMESTAMP_REPLY_TYPE = "application/timestamp-reply"
MAX_TOKEN_BYTES = 1 << 20

OID_SHA1 = "1.3.14.3.2.26"
OID_SHA256 = "2.16.840.1.101.3.4.2.1"
OID_SHA384 = "2.16.840.1.101.3.4.2.2"
OID_SHA512 = "2.16.840.1.101.3.4.2.3"
OID_SIGNED_DATA = "1.2.840.113549.1.7.2"
OID_TSTINFO = "1.2.840.113549.1.9.16.1.4"
OID_CONTENT_TYPE_ATTR = "1.2.840.113549.1.9.3"
OID_MESSAGE_DIGEST_ATTR = "1.2.840.113549.1.9.4"
OID_RSA_ENCRYPTION = "1.2.840.113549.1.1.1"
OID_EXTENDED_KEY_USAGE = "2.5.29.37"
OID_SUBJECT_KEY_ID = "2.5.29.14"
OID_TIME_STAMPING = "1.3.6.1.5.5.7.3.8"

_DIGEST_OIDS = {
    OID_SHA1: "sha1",
    OID_SHA256: "sha256",
    OID_SHA384: "sha384",
    OID_SHA512: "sha512",
}
_SIGNATURE_HASHES = {
    "1.2.840.113549.1.1.5": "sha1",
    "1.2.840.113549.1.1.11": "sha256",
    "1.2.840.113549.1.1.12": "sha384",
    "1.2.840.113549.1.1.13": "sha512",
}
_UNSUPPORTED_SIGNATURE_OIDS = {
    "1.2.840.113549.1.1.10": "RSA-PSS",
    "1.2.840.10045.4.3.2": "ECDSA with SHA-256",
    "1.2.840.10045.4.3.3": "ECDSA with SHA-384",
    "1.2.840.10045.4.3.4": "ECDSA with SHA-512",
}


# --------------------------------------------------------------------------- #
# Strict DER helpers
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class _Tlv:
    tag: int
    value: bytes
    raw: bytes


def _der(tag: int, content: bytes) -> bytes:
    length = len(content)
    if length < 128:
        header = bytes([tag, length])
    else:
        encoded = length.to_bytes((length.bit_length() + 7) // 8, "big")
        header = bytes([tag, 0x80 | len(encoded)]) + encoded
    return header + content


def _der_int(value: int, tag: int = 0x02) -> bytes:
    if value < 0:
        raise ValueError("DER integers here must be non-negative")
    body = value.to_bytes(max(1, (value.bit_length() + 7) // 8), "big")
    if body[0] & 0x80:
        body = b"\x00" + body
    return _der(tag, body)


def _der_oid(dotted: str) -> bytes:
    parts = [int(part) for part in dotted.split(".")]
    if len(parts) < 2 or parts[0] < 0 or parts[1] < 0 or parts[0] > 2:
        raise ValueError("invalid object identifier %r" % dotted)
    first = 40 * parts[0] + parts[1]
    out = bytearray()
    for number in [first] + parts[2:]:
        if number < 0:
            raise ValueError("invalid object identifier %r" % dotted)
        chunk = [number & 0x7F]
        number >>= 7
        while number:
            chunk.append((number & 0x7F) | 0x80)
            number >>= 7
        out.extend(reversed(chunk))
    return _der(0x06, bytes(out))


def _der_null() -> bytes:
    return b"\x05\x00"


def _tlv(data: bytes, offset: int = 0) -> tuple[_Tlv, int]:
    start = offset
    if offset >= len(data):
        raise MalformedReplyError("truncated DER: no tag at offset %d" % offset)
    tag = data[offset]
    offset += 1
    if tag & 0x1F == 0x1F:
        raise MalformedReplyError("high-tag-number DER is not accepted")
    if offset >= len(data):
        raise MalformedReplyError("truncated DER: no length")
    first = data[offset]
    offset += 1
    if first < 0x80:
        length = first
    elif first == 0x80:
        raise MalformedReplyError("indefinite DER length is not accepted")
    else:
        count = first & 0x7F
        if count == 0 or count > 3:
            raise MalformedReplyError("unsupported DER length size %d" % count)
        if offset + count > len(data):
            raise MalformedReplyError("truncated DER length field")
        if data[offset] == 0:
            raise MalformedReplyError("non-minimal DER length")
        length = int.from_bytes(data[offset : offset + count], "big")
        offset += count
        if length < 128:
            raise MalformedReplyError("non-minimal DER length")
    end = offset + length
    if end > len(data):
        raise MalformedReplyError("truncated DER value")
    return _Tlv(tag, data[offset:end], data[start:end]), end


def _one(data: bytes, name: str) -> _Tlv:
    tlv, end = _tlv(data, 0)
    if end != len(data):
        raise MalformedReplyError("%s has %d trailing bytes" % (name, len(data) - end))
    return tlv


def _children(tlv: _Tlv | bytes, name: str = "value") -> list[_Tlv]:
    value = tlv.value if isinstance(tlv, _Tlv) else tlv
    items: list[_Tlv] = []
    offset = 0
    while offset < len(value):
        item, offset = _tlv(value, offset)
        items.append(item)
    return items


def _expect(tlv: _Tlv, tag: int, name: str) -> _Tlv:
    if tlv.tag != tag:
        raise MalformedReplyError("%s: expected tag 0x%02x, got 0x%02x" % (name, tag, tlv.tag))
    return tlv


def _as_int(tlv: _Tlv, name: str) -> int:
    _expect(tlv, 0x02, name)
    if not tlv.value:
        raise MalformedReplyError("%s: empty INTEGER" % name)
    if tlv.value[0] & 0x80:
        raise MalformedReplyError("%s: negative INTEGER is not accepted" % name)
    return int.from_bytes(tlv.value, "big")


def _as_oid(tlv: _Tlv, name: str) -> str:
    _expect(tlv, 0x06, name)
    value = tlv.value
    if not value:
        raise MalformedReplyError("%s: empty OBJECT IDENTIFIER" % name)
    first = value[0]
    parts = [min(first // 40, 2), first - 40 * min(first // 40, 2)]
    number = 0
    for byte in value[1:]:
        number = (number << 7) | (byte & 0x7F)
        if not byte & 0x80:
            parts.append(number)
            number = 0
    if number:
        raise MalformedReplyError("%s: truncated OBJECT IDENTIFIER" % name)
    return ".".join(str(part) for part in parts)


def _as_octets(tlv: _Tlv, name: str) -> bytes:
    _expect(tlv, 0x04, name)
    return tlv.value


def _as_bit_string(tlv: _Tlv, name: str) -> bytes:
    _expect(tlv, 0x03, name)
    if not tlv.value or tlv.value[0] != 0:
        raise MalformedReplyError("%s: only byte-aligned BIT STRINGs are accepted" % name)
    return tlv.value[1:]


def _parse_time(tlv: _Tlv, name: str) -> int:
    text = tlv.value.decode("ascii", "strict")
    try:
        if tlv.tag == 0x18:
            if len(text) != 15 or text[-1] != "Z" or not text[:14].isdigit():
                raise ValueError
            year = int(text[:4])
            rest = text[4:14]
        elif tlv.tag == 0x17:
            if len(text) != 13 or text[-1] != "Z" or not text[:12].isdigit():
                raise ValueError
            year = int(text[:2])
            year += 1900 if year >= 50 else 2000
            rest = text[2:12]
        else:
            raise MalformedReplyError("%s: expected UTCTime or GeneralizedTime" % name)
        month, day, hour, minute, second = (
            int(rest[0:2]),
            int(rest[2:4]),
            int(rest[4:6]),
            int(rest[6:8]),
            int(rest[8:10]),
        )
        return calendar.timegm((year, month, day, hour, minute, second, 0, 0, 0))
    except (UnicodeDecodeError, ValueError) as exc:
        raise MalformedReplyError("%s: cannot parse time %r" % (name, text)) from exc


def _iso(epoch: int) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(epoch))


# --------------------------------------------------------------------------- #
# Request
# --------------------------------------------------------------------------- #


def build_timestamp_query(digest: bytes, nonce: int | None) -> bytes:
    """Build a v1 TimeStampReq for a SHA-256 ``digest`` and optional nonce."""
    if not isinstance(digest, (bytes, bytearray)) or len(digest) != 32:
        raise ValueError("timestamp digest must be 32 bytes (SHA-256)")
    imprint = _der(
        0x30,
        _der(0x30, _der_oid(OID_SHA256) + _der_null()) + _der(0x04, bytes(digest)),
    )
    body = _der_int(1) + imprint
    if nonce is not None:
        if not isinstance(nonce, int) or isinstance(nonce, bool) or nonce < 0:
            raise ValueError("nonce must be a non-negative integer")
        body += _der_int(nonce)
    body += _der(0x01, b"\xff")  # certReq TRUE
    return _der(0x30, body)


def build_timestamp_request(
    url: str, digest: bytes, nonce: int | None, *, timeout: float = 15.0
) -> HttpRequest:
    """Build the exact POST that :class:`TimestampClient` would send."""
    body = build_timestamp_query(digest, nonce)
    return HttpRequest(
        method="POST",
        url=url,
        headers={
            "Content-Type": TIMESTAMP_QUERY_TYPE,
            "Accept": TIMESTAMP_REPLY_TYPE,
            "Content-Length": str(len(body)),
            "User-Agent": "dirgha-witness-anchor-client/1",
        },
        body=body,
    )


# --------------------------------------------------------------------------- #
# Reply verification
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class TimestampProof:
    """A verified RFC 3161 timestamp token and the binding it proves."""

    digest_hex: str
    nonce: int | None
    status: int
    serial_hex: str
    policy: str
    gen_time: str
    gen_time_epoch: int
    signer_sha256: str
    signer_not_before: str
    signer_not_after: str
    signer_trusted: bool
    token_b64: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "scheme": "rfc3161",
            "digest": self.digest_hex,
            "hash_algorithm": "sha256",
            "nonce": self.nonce,
            "status": self.status,
            "serial": self.serial_hex,
            "policy": self.policy,
            "gen_time": self.gen_time,
            "gen_time_epoch": self.gen_time_epoch,
            "signer_sha256": self.signer_sha256,
            "signer_not_before": self.signer_not_before,
            "signer_not_after": self.signer_not_after,
            "signer_trusted": self.signer_trusted,
            "token_b64": self.token_b64,
        }


@dataclass(frozen=True)
class _Certificate:
    raw: bytes
    serial: int
    issuer_raw: bytes
    not_before: int
    not_after: int
    spki: _Tlv
    eku: tuple[str, ...]
    key_id: bytes | None

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.raw).hexdigest()


def _parse_extension(ext: _Tlv) -> tuple[str, bytes]:
    parts = _children(ext, "extension")
    if len(parts) < 2 or len(parts) > 3:
        raise MalformedReplyError("extension must have 2 or 3 fields")
    oid = _as_oid(parts[0], "extension oid")
    if len(parts) == 3:
        _expect(parts[1], 0x01, "extension critical")
    return oid, _as_octets(parts[-1], "extension value")


def _parse_certificate(tlv: _Tlv) -> _Certificate:
    top = _children(_expect(tlv, 0x30, "certificate"), "certificate")
    if len(top) != 3:
        raise MalformedReplyError("certificate must be tbs/signatureAlgorithm/signature")
    tbs = _children(_expect(top[0], 0x30, "tbsCertificate"), "tbsCertificate")
    index = 0
    if tbs and tbs[0].tag == 0xA0:
        index = 1
    if len(tbs) < index + 6:
        raise MalformedReplyError("tbsCertificate is missing required fields")
    serial = _as_int(tbs[index], "certificate serial")
    issuer = _expect(tbs[index + 2], 0x30, "certificate issuer")
    validity = _children(_expect(tbs[index + 3], 0x30, "certificate validity"), "validity")
    if len(validity) != 2:
        raise MalformedReplyError("validity must have two times")
    not_before = _parse_time(validity[0], "notBefore")
    not_after = _parse_time(validity[1], "notAfter")
    spki = _expect(tbs[index + 5], 0x30, "subjectPublicKeyInfo")

    eku: tuple[str, ...] = ()
    key_id: bytes | None = None
    for extra in tbs[index + 6 :]:
        if extra.tag != 0xA3:
            continue
        holder = _children(extra, "extensions")
        if len(holder) != 1:
            raise MalformedReplyError("extensions must contain one SEQUENCE")
        for ext in _children(holder[0], "extensions"):
            oid, value = _parse_extension(ext)
            if oid == OID_EXTENDED_KEY_USAGE:
                inner = _one(value, "extendedKeyUsage")
                eku = tuple(
                    _as_oid(item, "eku usage")
                    for item in _children(_expect(inner, 0x30, "extendedKeyUsage"), "eku")
                )
            elif oid == OID_SUBJECT_KEY_ID:
                inner = _one(value, "subjectKeyIdentifier")
                key_id = _as_octets(inner, "subjectKeyIdentifier")
    return _Certificate(
        raw=tlv.raw,
        serial=serial,
        issuer_raw=issuer.raw,
        not_before=not_before,
        not_after=not_after,
        spki=spki,
        eku=eku,
        key_id=key_id,
    )


def _parse_tstinfo(der: bytes) -> dict[str, Any]:
    top = _children(_one(der, "TSTInfo"), "TSTInfo")
    if len(top) < 5:
        raise MalformedReplyError("TSTInfo is missing required fields")
    version = _as_int(top[0], "TSTInfo version")
    if version != 1:
        raise MalformedReplyError("unsupported TSTInfo version %d" % version)
    policy = _as_oid(top[1], "TSTInfo policy")
    imprint = _children(_expect(top[2], 0x30, "messageImprint"), "messageImprint")
    if len(imprint) != 2:
        raise MalformedReplyError("messageImprint must have algorithm and digest")
    algorithm = _children(_expect(imprint[0], 0x30, "messageImprint algorithm"), "algorithm")
    digest_oid = _as_oid(algorithm[0], "messageImprint algorithm oid")
    hashed = _as_octets(imprint[1], "messageImprint digest")
    serial = _as_int(top[3], "TSTInfo serial")
    gen_time = _parse_time(top[4], "genTime")
    nonce: int | None = None
    for extra in top[5:]:
        if extra.tag == 0x02:
            if nonce is not None:
                raise MalformedReplyError("TSTInfo has more than one nonce")
            nonce = _as_int(extra, "TSTInfo nonce")
        elif extra.tag in (0x30, 0x01, 0xA0, 0xA1):
            continue
        else:
            raise MalformedReplyError("unexpected TSTInfo field tag 0x%02x" % extra.tag)
    return {
        "policy": policy,
        "digest_oid": digest_oid,
        "hashed": hashed,
        "serial": serial,
        "gen_time": gen_time,
        "nonce": nonce,
    }


def _parse_signed_data(tlv: _Tlv) -> tuple[list[_Certificate], _Tlv, bytes]:
    parts = _children(_expect(tlv, 0x30, "SignedData"), "SignedData")
    if len(parts) < 4:
        raise MalformedReplyError("SignedData is missing required fields")
    encap = _children(_expect(parts[2], 0x30, "encapContentInfo"), "encapContentInfo")
    if len(encap) != 2:
        raise MalformedReplyError("encapContentInfo must have type and content")
    if _as_oid(encap[0], "eContentType") != OID_TSTINFO:
        raise MalformedReplyError("encapContentInfo is not a TSTInfo token")
    holder = _children(_expect(encap[1], 0xA0, "eContent"), "eContent")
    if len(holder) != 1:
        raise MalformedReplyError("eContent must hold exactly one value")
    tst_der = _as_octets(holder[0], "TSTInfo content")

    certificates: list[_Certificate] = []
    signer_infos: _Tlv | None = None
    for item in parts[3:]:
        if item.tag == 0xA0:
            for cert in _children(item, "certificates"):
                certificates.append(_parse_certificate(cert))
        elif item.tag == 0xA1:
            continue
        elif item.tag == 0x31:
            if signer_infos is not None:
                raise MalformedReplyError("SignedData has more than one signerInfos set")
            signer_infos = item
        else:
            raise MalformedReplyError("unexpected SignedData field tag 0x%02x" % item.tag)
    if signer_infos is None:
        raise MalformedReplyError("SignedData has no signerInfos")
    return certificates, signer_infos, tst_der


def _rsa_verify(spki: _Tlv, signature: bytes, message: bytes, hash_name: str) -> None:
    parts = _children(spki, "subjectPublicKeyInfo")
    if len(parts) != 2:
        raise MalformedReplyError("subjectPublicKeyInfo must have algorithm and key")
    algorithm = _children(_expect(parts[0], 0x30, "public key algorithm"), "public key algorithm")
    if not algorithm or _as_oid(algorithm[0], "public key oid") != OID_RSA_ENCRYPTION:
        raise UnsupportedAlgorithmError("timestamp signer key is not RSA")
    key_der = _as_bit_string(parts[1], "RSAPublicKey")
    key_parts = _children(_one(key_der, "RSAPublicKey"), "RSAPublicKey")
    if len(key_parts) != 2:
        raise MalformedReplyError("RSAPublicKey must have modulus and exponent")
    modulus = _as_int(key_parts[0], "RSA modulus")
    exponent = _as_int(key_parts[1], "RSA exponent")
    if modulus <= 0 or exponent <= 0:
        raise MalformedReplyError("RSA key has a non-positive component")
    size = (modulus.bit_length() + 7) // 8
    if len(signature) != size:
        raise VerificationError("RSA signature length does not match the modulus")
    value = int.from_bytes(signature, "big")
    if value >= modulus:
        raise VerificationError("RSA signature is out of range")
    encoded = pow(value, exponent, modulus).to_bytes(size, "big")
    digest_oid = {value: key for key, value in _DIGEST_OIDS.items()}[hash_name]
    digest = hashlib.new(hash_name, message).digest()
    digest_info = _der(
        0x30, _der(0x30, _der_oid(digest_oid) + _der_null()) + _der(0x04, digest)
    )
    padding = size - len(digest_info) - 3
    if padding < 8:
        raise VerificationError("RSA modulus is too small for the digest")
    expected = b"\x00\x01" + b"\xff" * padding + b"\x00" + digest_info
    if not hmac.compare_digest(encoded, expected):
        raise VerificationError("RSA signature does not verify over the signed attributes")


def _pick_certificate(certificates: Sequence[_Certificate], sid: _Tlv) -> _Certificate:
    if sid.tag == 0x30:
        parts = _children(sid, "issuerAndSerialNumber")
        if len(parts) != 2:
            raise MalformedReplyError("issuerAndSerialNumber must have two fields")
        issuer = _expect(parts[0], 0x30, "sid issuer").raw
        serial = _as_int(parts[1], "sid serial")
        matches = [cert for cert in certificates if cert.issuer_raw == issuer and cert.serial == serial]
    elif sid.tag == 0x80:
        key_id = sid.value
        matches = [cert for cert in certificates if cert.key_id == key_id]
    else:
        raise MalformedReplyError("unsupported SignerIdentifier tag 0x%02x" % sid.tag)
    if not matches:
        raise VerificationError("no embedded certificate matches the token signer")
    if len(matches) > 1:
        raise VerificationError("more than one embedded certificate matches the token signer")
    return matches[0]


def _verify_signer_info(
    signer_info: _Tlv,
    certificates: Sequence[_Certificate],
    tst_der: bytes,
    gen_time: int,
    trusted_cert_sha256: Sequence[str],
) -> _Certificate:
    parts = _children(_expect(signer_info, 0x30, "SignerInfo"), "SignerInfo")
    if len(parts) < 5:
        raise MalformedReplyError("SignerInfo is missing required fields")
    sid = parts[1]
    digest_algorithm = _children(
        _expect(parts[2], 0x30, "SignerInfo digestAlgorithm"), "digestAlgorithm"
    )
    if not digest_algorithm:
        raise MalformedReplyError("SignerInfo digestAlgorithm is empty")
    digest_oid = _as_oid(digest_algorithm[0], "SignerInfo digest algorithm")
    if digest_oid not in _DIGEST_OIDS:
        raise UnsupportedAlgorithmError("unsupported digest algorithm %s" % digest_oid)
    hash_name = _DIGEST_OIDS[digest_oid]

    index = 3
    signed_attrs: _Tlv | None = None
    if parts[index].tag == 0xA0:
        signed_attrs = parts[index]
        index += 1
    if len(parts) < index + 2:
        raise MalformedReplyError("SignerInfo is missing signature fields")
    signature_algorithm = _children(
        _expect(parts[index], 0x30, "SignerInfo signatureAlgorithm"), "signatureAlgorithm"
    )
    if not signature_algorithm:
        raise MalformedReplyError("SignerInfo signatureAlgorithm is empty")
    signature_oid = _as_oid(signature_algorithm[0], "signature algorithm")
    signature = _as_octets(parts[index + 1], "signature")

    if signed_attrs is None:
        raise VerificationError("RFC 3161 token has no signed attributes")
    attributes = _children(signed_attrs, "signedAttrs")
    content_type: str | None = None
    message_digest: bytes | None = None
    for attribute in attributes:
        attr = _children(_expect(attribute, 0x30, "attribute"), "attribute")
        if len(attr) != 2:
            raise MalformedReplyError("attribute must have oid and values")
        oid = _as_oid(attr[0], "attribute oid")
        values = _children(_expect(attr[1], 0x31, "attribute values"), "attribute values")
        if len(values) != 1:
            raise VerificationError("attribute %s must have exactly one value" % oid)
        if oid == OID_CONTENT_TYPE_ATTR:
            content_type = _as_oid(values[0], "contentType value")
        elif oid == OID_MESSAGE_DIGEST_ATTR:
            message_digest = _as_octets(values[0], "messageDigest value")
    if content_type != OID_TSTINFO:
        raise VerificationError("signed attributes do not bind a TSTInfo content type")
    if message_digest is None:
        raise VerificationError("signed attributes carry no messageDigest")
    if not hmac.compare_digest(message_digest, hashlib.new(hash_name, tst_der).digest()):
        raise VerificationError("messageDigest does not cover the TSTInfo bytes")

    if signature_oid in _UNSUPPORTED_SIGNATURE_OIDS:
        raise UnsupportedAlgorithmError(
            "%s timestamp signatures are not supported" % _UNSUPPORTED_SIGNATURE_OIDS[signature_oid]
        )
    if signature_oid == OID_RSA_ENCRYPTION:
        pass
    elif signature_oid in _SIGNATURE_HASHES:
        if _SIGNATURE_HASHES[signature_oid] != hash_name:
            raise VerificationError("signature algorithm and digest algorithm disagree")
    else:
        raise UnsupportedAlgorithmError("unsupported signature algorithm %s" % signature_oid)

    certificate = _pick_certificate(certificates, sid)
    if OID_TIME_STAMPING not in certificate.eku:
        raise VerificationError("signer certificate lacks the timeStamping extended key usage")
    if not (certificate.not_before <= gen_time <= certificate.not_after):
        raise VerificationError("signer certificate was not valid at genTime")

    signed_bytes = b"\x31" + signed_attrs.raw[1:]
    _rsa_verify(certificate.spki, signature, signed_bytes, hash_name)

    pins = {pin.lower() for pin in trusted_cert_sha256}
    if pins and certificate.sha256 not in pins:
        raise VerificationError(
            "signer certificate %s is not one of the pinned TSA certificates"
            % certificate.sha256
        )
    return certificate


def verify_timestamp_reply(
    body: bytes,
    expected_digest: bytes,
    expected_nonce: int | None = None,
    *,
    trusted_cert_sha256: Sequence[str] = (),
) -> TimestampProof:
    """Parse and fully verify an ``application/timestamp-reply`` body."""
    if not isinstance(body, (bytes, bytearray)) or not body:
        raise MalformedReplyError("timestamp reply is empty")
    if len(body) > MAX_TOKEN_BYTES:
        raise MalformedReplyError("timestamp reply is too large")
    if not isinstance(expected_digest, (bytes, bytearray)) or len(expected_digest) != 32:
        raise ValueError("expected digest must be 32 bytes (SHA-256)")
    top = _children(_one(bytes(body), "TimeStampResp"), "TimeStampResp")
    if len(top) < 1:
        raise MalformedReplyError("TimeStampResp has no status")
    status_info = _children(_expect(top[0], 0x30, "PKIStatusInfo"), "PKIStatusInfo")
    if not status_info:
        raise MalformedReplyError("PKIStatusInfo has no status")
    status = _as_int(status_info[0], "PKIStatus")
    if status not in (0, 1):
        raise VerificationError("timestamp request was refused with PKIStatus %d" % status)
    if len(top) < 2:
        raise MalformedReplyError("granted response carries no timestamp token")
    content_info = _children(_expect(top[1], 0x30, "ContentInfo"), "ContentInfo")
    if len(content_info) != 2:
        raise MalformedReplyError("ContentInfo must have type and content")
    if _as_oid(content_info[0], "contentType") != OID_SIGNED_DATA:
        raise MalformedReplyError("timestamp token is not CMS SignedData")
    holder = _children(_expect(content_info[1], 0xA0, "content"), "content")
    if len(holder) != 1:
        raise MalformedReplyError("ContentInfo content must hold one value")
    certificates, signer_infos, tst_der = _parse_signed_data(holder[0])
    signer_items = _children(signer_infos, "signerInfos")
    if len(signer_items) != 1:
        raise MalformedReplyError("exactly one SignerInfo is required")
    tst = _parse_tstinfo(tst_der)
    if tst["digest_oid"] != OID_SHA256:
        raise UnsupportedAlgorithmError("TSTInfo does not use SHA-256")
    if not hmac.compare_digest(tst["hashed"], bytes(expected_digest)):
        raise DigestMismatchError("TSTInfo messageImprint does not match the submitted digest")
    if expected_nonce is not None:
        if tst["nonce"] is None:
            raise NonceMismatchError("TSTInfo carries no nonce; replay protection is missing")
        if tst["nonce"] != expected_nonce:
            raise NonceMismatchError("TSTInfo nonce does not match the request")
    certificate = _verify_signer_info(
        signer_items[0], certificates, tst_der, tst["gen_time"], trusted_cert_sha256
    )
    return TimestampProof(
        digest_hex=bytes(expected_digest).hex(),
        nonce=tst["nonce"],
        status=status,
        serial_hex="%x" % tst["serial"],
        policy=tst["policy"],
        gen_time=_iso(tst["gen_time"]),
        gen_time_epoch=tst["gen_time"],
        signer_sha256=certificate.sha256,
        signer_not_before=_iso(certificate.not_before),
        signer_not_after=_iso(certificate.not_after),
        signer_trusted=bool(trusted_cert_sha256),
        token_b64=base64.b64encode(bytes(body)).decode("ascii"),
    )


# --------------------------------------------------------------------------- #
# Client
# --------------------------------------------------------------------------- #


class TimestampClient:
    """Single-attempt RFC 3161 submit over an injected transport."""

    def __init__(
        self,
        url: str,
        *,
        transport: Transport | None = None,
        timeout: float = 15.0,
        trusted_cert_sha256: Sequence[str] = (),
    ) -> None:
        if not url.lower().startswith(("https://", "http://")):
            raise ValueError("TSA URL must be http(s)")
        self.url = url
        self.transport = transport
        self.timeout = timeout
        self.trusted_cert_sha256 = tuple(trusted_cert_sha256)

    def dry_run(self, digest: bytes, nonce: int | None = None) -> tuple[HttpRequest, int]:
        """Build the request without sending anything; returns (request, nonce)."""
        chosen = secrets.randbits(63) if nonce is None else nonce
        return build_timestamp_request(self.url, digest, chosen, timeout=self.timeout), chosen

    def submit(self, digest: bytes, nonce: int | None = None) -> TimestampProof:
        chosen = secrets.randbits(63) if nonce is None else nonce
        request = build_timestamp_request(self.url, digest, chosen, timeout=self.timeout)
        transport = self.transport
        if transport is None:
            raise AnchorClientError(
                "no transport configured; pass a Transport callable or use --dry-run"
            )
        response = transport(request)  # exactly one attempt: never retried
        if not isinstance(response, HttpResponse):
            raise AnchorClientError("transport returned %r, not HttpResponse" % type(response).__name__)
        require_status(response, self.url)
        require_content_type(response, TIMESTAMP_REPLY_TYPE)
        body = require_body(response)
        return verify_timestamp_reply(
            body,
            bytes(digest),
            chosen,
            trusted_cert_sha256=self.trusted_cert_sha256,
        )
