import hashlib
from base64 import b64decode

TR_SIZE = 64
MU_SIZE = 64

# An ML-DSA public key has exactly one valid DER SubjectPublicKeyInfo encoding: a fixed
# header followed by the raw key. Matching the whole header and the exact length checks the
# algorithm OID, absent parameters, zero unused bits, key size (FIPS 204, Table 2) and
# canonical DER at once, without an ASN.1 parser. The ML-DSA-44 header is:
#
#   30 82 05 32                         SEQUENCE, 1330 bytes
#      30 0b                            SEQUENCE, 11 bytes (no parameters)
#         06 09 60 86 48 01 65 03 04 03 11   OID 2.16.840.1.101.3.4.3.17 (id-ml-dsa-44)
#      03 82 05 21                      BIT STRING, 1313 bytes
#         00                            0 unused bits, then the 1312-byte key
ML_DSA_SPKI_HEADERS = {
    # name: (DER header, public key size)
    "ML-DSA-44": (bytes.fromhex("30820532 300b 0609608648016503040311 03820521 00"), 1312),
    "ML-DSA-65": (bytes.fromhex("308207b2 300b 0609608648016503040312 038207a1 00"), 1952),
    "ML-DSA-87": (bytes.fromhex("30820a32 300b 0609608648016503040313 03820a21 00"), 2592),
}
ML_DSA_PUBLIC_KEY_SIZES = {key_size for _, key_size in ML_DSA_SPKI_HEADERS.values()}

# Standard Base64 of n bytes, with padding, is 4 * ceil(n / 3) characters.
ML_DSA_SPKI_B64_LENGTHS = {
    4 * ((len(header) + key_size + 2) // 3) for header, key_size in ML_DSA_SPKI_HEADERS.values()
}


def public_key_from_pkix(spki_der: bytes) -> bytes:
    """
    Return the raw public key from a DER-encoded ML-DSA SubjectPublicKeyInfo.

    Raises TypeError if spki_der is not bytes, and ValueError unless it is an ML-DSA-44,
    ML-DSA-65 or ML-DSA-87 public key in canonical DER.
    """
    if not isinstance(spki_der, bytes):
        raise TypeError("spki_der must be bytes")

    for header, key_size in ML_DSA_SPKI_HEADERS.values():
        if len(spki_der) == len(header) + key_size and spki_der.startswith(header):
            return spki_der[len(header) :]

    raise ValueError("Not a DER-encoded ML-DSA-44, ML-DSA-65 or ML-DSA-87 SubjectPublicKeyInfo")


def public_key_from_pkix_b64(spki_b64: str | bytes) -> bytes:
    """
    Return the raw public key from the Base64 of a DER-encoded ML-DSA SubjectPublicKeyInfo.

    Only standard, unwrapped Base64 is accepted: no whitespace, line breaks, PEM headers or
    URL-safe alphabet. Anything else raises ValueError.
    """
    # Check the length before decoding, so oversized input is never processed.
    if len(spki_b64) not in ML_DSA_SPKI_B64_LENGTHS:
        raise ValueError("Base64 input is not the length of an ML-DSA SubjectPublicKeyInfo")

    return public_key_from_pkix(b64decode(spki_b64, validate=True))


def generate(public_key: bytes, message: bytes, context: bytes = b"") -> bytes:
    """
    Compute external μ for pure ML-DSA (FIPS 204, Algorithms 2 and 7):

      tr = SHAKE256(public_key, 64)
      M' = 0x00 || len(context) || context || message
      μ  = SHAKE256(tr || M', 64)

    public_key is a raw ML-DSA-44, ML-DSA-65 or ML-DSA-87 public key.
    """
    # Catches the most likely mistake: passing an encoded key (DER, PEM) instead of the raw
    # key, which would otherwise give a μ whose signature never verifies.
    if len(public_key) not in ML_DSA_PUBLIC_KEY_SIZES:
        raise ValueError("public_key must be a raw ML-DSA-44, ML-DSA-65 or ML-DSA-87 public key")

    # len(context) is encoded into M', so it must count bytes. That is guaranteed for bytes,
    # but not for other buffers such as array.array, where len() counts items.
    if not isinstance(context, bytes):
        raise TypeError("context must be bytes")
    if len(context) > 255:
        raise ValueError("context length must be less than or equal to 255")

    tr = hashlib.shake_256(public_key).digest(TR_SIZE)

    # M' is absorbed in parts rather than concatenated, so the message is never copied.
    # Its first byte is 0 for pure ML-DSA (1 would mean HashML-DSA).
    h = hashlib.shake_256(tr)
    h.update(bytes([0, len(context)]))
    h.update(context)
    h.update(message)
    return h.digest(MU_SIZE)
