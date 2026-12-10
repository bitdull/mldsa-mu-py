import array
import base64
import json
import tracemalloc
from pathlib import Path

import pytest
from pyasn1.codec.der import encoder
from pyasn1.type import univ
from pyasn1_modules import rfc5280  # type: ignore[import-untyped]

from mldsa_mu import generate, public_key_from_pkix, public_key_from_pkix_b64
from mldsa_mu import mu as mu_module

try:
    from cryptography.exceptions import UnsupportedAlgorithm
    from cryptography.hazmat.primitives.asymmetric import mldsa
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
except ImportError:  # not installed, or too old to have ML-DSA
    HAVE_CRYPTOGRAPHY_MLDSA = False
else:
    try:
        mldsa.MLDSA44PrivateKey.generate()
        HAVE_CRYPTOGRAPHY_MLDSA = True
    except UnsupportedAlgorithm:  # built against a backend without ML-DSA
        HAVE_CRYPTOGRAPHY_MLDSA = False

VECTORS_PATH = Path(__file__).parent / "nist_acvp_vectors.json"

# Expected values are written out here rather than imported from mldsa_mu, so the tests
# check the library's constants instead of trusting them.
ML_DSA_44_OID = "2.16.840.1.101.3.4.3.17"
ML_DSA_65_OID = "2.16.840.1.101.3.4.3.18"
ML_DSA_87_OID = "2.16.840.1.101.3.4.3.19"
RSA_OID = "1.2.840.113549.1.1.1"

# (OID, public key size per FIPS 204 Table 2, SPKI DER size, SPKI Base64 length)
PARAM_SETS = [
    (ML_DSA_44_OID, 1312, 1334, 1780),
    (ML_DSA_65_OID, 1952, 1974, 2632),
    (ML_DSA_87_OID, 2592, 2614, 3488),
]
PARAM_SET_IDS = ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"]

NOT_ML_DSA_DER = "Not a DER-encoded ML-DSA"
NOT_ML_DSA_B64 = "Base64 input is not the length of an ML-DSA SubjectPublicKeyInfo"
NOT_RAW_KEY = "public_key must be a raw ML-DSA"

MiB = 2**20
PK_44 = bytes(range(256)) * 5 + bytes(32)  # 1312 bytes


def sample_pk(size: int) -> bytes:
    return bytes(range(256)) * (size // 256) + bytes(size % 256)


def make_spki_der(
    public_key: bytes, algorithm_oid: str = ML_DSA_44_OID, parameters: bytes | None = None
) -> bytes:
    """Build a SubjectPublicKeyInfo with pyasn1, an independent DER encoder."""
    spki = rfc5280.SubjectPublicKeyInfo()
    spki["algorithm"] = rfc5280.AlgorithmIdentifier()
    spki["algorithm"]["algorithm"] = univ.ObjectIdentifier(algorithm_oid)
    if parameters is not None:
        spki["algorithm"]["parameters"] = parameters
    spki["subjectPublicKey"] = univ.BitString.fromOctetString(public_key)  # 0 unused bits
    return encoder.encode(spki)


def valid_b64(oid: str = ML_DSA_44_OID, size: int = 1312) -> str:
    return base64.b64encode(make_spki_der(sample_pk(size), oid)).decode("ascii")


def replace_char(text: str, index: int, char: str) -> str:
    return text[:index] + char + text[index + 1 :]


def peak_traced_allocation(fn) -> int:
    """Run fn and return the peak number of bytes allocated while it ran."""
    tracemalloc.start()
    try:
        try:
            fn()
        except (TypeError, ValueError):
            pass
        return tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()


class NoInspectBytes(bytes):
    """Fails the test if the parser looks at the content of the input."""

    def startswith(self, *args, **kwargs):
        raise AssertionError("input content was inspected before its length was checked")


# ---------------------------------------------------------------------------------------
# Correctness against independent implementations
# ---------------------------------------------------------------------------------------


def _load_nist_vectors():
    with open(VECTORS_PATH) as f:
        return json.load(f)


class TestNistAcvpVectors:
    """
    Test against inputs from NIST ACVP-Server ML-DSA-sigGen-FIPS204 vectors.
    Source: https://github.com/usnistgov/ACVP-Server/tree/master/gen-val/json-files/ML-DSA-sigGen-FIPS204
    """

    @pytest.mark.parametrize(
        "vector", _load_nist_vectors(), ids=lambda v: f"{v['parameterSet']}-tc{v['tcId']}"
    )
    def test_mu_matches_expected(self, vector):
        pk = bytes.fromhex(vector["pk"])
        message = bytes.fromhex(vector["message"])
        context = bytes.fromhex(vector["context"]) if vector["context"] else b""

        assert generate(pk, message, context) == bytes.fromhex(vector["expected_mu"])


@pytest.mark.skipif(
    not HAVE_CRYPTOGRAPHY_MLDSA, reason="needs cryptography>=51 with ML-DSA support"
)
class TestAgainstCryptography:
    """Cross-check with pyca/cryptography's independent ML-DSA implementation."""

    KEY_CLASS_NAMES = ("MLDSA44PrivateKey", "MLDSA65PrivateKey", "MLDSA87PrivateKey")
    CASES = (
        (b"", b""),
        (b"hello world", b""),
        (b"hello world", b"my-protocol-v1"),
        (b"\x00" * 1000, bytes(range(255))),
        (bytes(range(256)) * 4096, b"ctx"),  # 1 MiB message
    )

    @pytest.mark.parametrize("key_class_name", KEY_CLASS_NAMES, ids=PARAM_SET_IDS)
    def test_signature_over_our_mu_verifies_against_message(self, key_class_name):
        """
        The strongest check: cryptography signs our μ as-is, then verifies the signature
        against the original message and context. This only passes if our μ is exactly
        the one ML-DSA computes internally.
        """
        private_key = getattr(mldsa, key_class_name).generate()
        public_key = private_key.public_key()
        raw_pk = public_key.public_bytes_raw()

        for message, context in self.CASES:
            signature = private_key.sign_mu(generate(raw_pk, message, context))
            public_key.verify(signature, message, context)  # raises if invalid

    @pytest.mark.parametrize("key_class_name", KEY_CLASS_NAMES, ids=PARAM_SET_IDS)
    def test_mu_matches_mu_hasher(self, key_class_name):
        public_key = getattr(mldsa, key_class_name).generate().public_key()
        raw_pk = public_key.public_bytes_raw()

        for message, context in self.CASES:
            hasher = mldsa.MLDSAMuHasher(public_key, context)
            hasher.update(message)
            assert generate(raw_pk, message, context) == hasher.finalize()

    @pytest.mark.parametrize("key_class_name", KEY_CLASS_NAMES, ids=PARAM_SET_IDS)
    def test_parses_cryptography_encodings(self, key_class_name):
        public_key = getattr(mldsa, key_class_name).generate().public_key()
        raw_pk = public_key.public_bytes_raw()

        der = public_key.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
        assert public_key_from_pkix(der) == raw_pk

        pem = public_key.public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo).decode()
        b64 = "".join(line for line in pem.splitlines() if not line.startswith("-----"))
        assert public_key_from_pkix_b64(b64) == raw_pk


# ---------------------------------------------------------------------------------------
# public_key_from_pkix
# ---------------------------------------------------------------------------------------


class TestPublicKeyFromPKIX:
    @pytest.mark.parametrize("oid,size,der_size,_", PARAM_SETS, ids=PARAM_SET_IDS)
    def test_extracts_public_key(self, oid, size, der_size, _):
        raw_pk = sample_pk(size)
        der = make_spki_der(raw_pk, oid)
        assert len(der) == der_size

        out = public_key_from_pkix(der)
        assert out == raw_pk
        assert type(out) is bytes

    def test_rejects_trailing_data(self):
        with pytest.raises(ValueError, match=NOT_ML_DSA_DER):
            public_key_from_pkix(make_spki_der(PK_44) + b"\x00")

    def test_rejects_truncated_input(self):
        with pytest.raises(ValueError, match=NOT_ML_DSA_DER):
            public_key_from_pkix(make_spki_der(PK_44)[:-1])

    def test_rejects_non_ml_dsa_oid(self):
        with pytest.raises(ValueError, match=NOT_ML_DSA_DER):
            public_key_from_pkix(make_spki_der(PK_44, RSA_OID))

    def test_rejects_algorithm_parameters(self):
        der = make_spki_der(PK_44, parameters=encoder.encode(univ.Null("")))
        with pytest.raises(ValueError, match=NOT_ML_DSA_DER):
            public_key_from_pkix(der)

    def test_rejects_unused_bits(self):
        der = bytearray(make_spki_der(PK_44))
        # The BIT STRING header is 03 82 05 21, followed by the unused-bits octet.
        der[der.index(bytes.fromhex("03820521")) + 4] = 0x04
        with pytest.raises(ValueError, match=NOT_ML_DSA_DER):
            public_key_from_pkix(bytes(der))

    @pytest.mark.parametrize("size", [0, 32, 1311, 1313, 1952])
    def test_rejects_wrong_key_length(self, size):
        with pytest.raises(ValueError, match=NOT_ML_DSA_DER):
            public_key_from_pkix(make_spki_der(b"\x01" * size, ML_DSA_44_OID))

    def test_rejects_non_minimal_length_encoding(self):
        der = make_spki_der(PK_44)
        assert der[:4] == bytes.fromhex("30820532")
        # Outer SEQUENCE length re-encoded in three octets instead of two (valid BER, not DER).
        with pytest.raises(ValueError, match=NOT_ML_DSA_DER):
            public_key_from_pkix(bytes.fromhex("3083000532") + der[4:])

    @pytest.mark.parametrize("der", [b"", b"\x30\x03\x02\x01\x01", b"\x01\x02\x03"])
    def test_rejects_garbage(self, der):
        with pytest.raises(ValueError, match=NOT_ML_DSA_DER):
            public_key_from_pkix(der)

    @pytest.mark.parametrize(
        "value",
        [
            bytearray(make_spki_der(PK_44)),
            memoryview(make_spki_der(PK_44)),
            array.array("B", make_spki_der(PK_44)),
            1334,
            10**12,
            [0x30] * 1334,
            iter(b"\x30" * 1334),
            make_spki_der(PK_44).hex(),
            None,
        ],
        ids=["bytearray", "memoryview", "array", "int", "huge-int", "list", "iter", "str", "None"],
    )
    def test_rejects_non_bytes(self, value):
        with pytest.raises(TypeError, match="spki_der must be bytes"):
            public_key_from_pkix(value)

    # --- Resource bounds

    def test_correct_length_input_is_inspected(self):
        """Sanity check for NoInspectBytes."""
        with pytest.raises(AssertionError, match="inspected"):
            public_key_from_pkix(NoInspectBytes(make_spki_der(PK_44)))

    @pytest.mark.parametrize("size", [0, 1333, 1335, 2615, 10 * MiB])
    def test_wrong_length_rejected_without_inspecting_content(self, size):
        with pytest.raises(ValueError, match=NOT_ML_DSA_DER):
            public_key_from_pkix(NoInspectBytes(size))

    def test_oversized_input_allocates_nothing(self):
        big = bytes(50 * MiB)  # allocated before tracing starts
        assert peak_traced_allocation(lambda: public_key_from_pkix(big)) < 64 * 1024


# ---------------------------------------------------------------------------------------
# public_key_from_pkix_b64
# ---------------------------------------------------------------------------------------


class TestPublicKeyFromPKIXB64:
    @pytest.mark.parametrize("encode", [False, True], ids=["str", "bytes"])
    @pytest.mark.parametrize("oid,size,_,b64_length", PARAM_SETS, ids=PARAM_SET_IDS)
    def test_accepts_valid_keys(self, oid, size, _, b64_length, encode):
        b64 = valid_b64(oid, size)
        assert len(b64) == b64_length

        assert public_key_from_pkix_b64(b64.encode() if encode else b64) == sample_pk(size)

    @pytest.mark.parametrize(
        "corrupt",
        [
            lambda t: replace_char(t, 100, "!"),  # outside the alphabet
            lambda t: replace_char(t, 100, "-"),  # URL-safe alphabet
            lambda t: replace_char(t, 100, "_"),  # URL-safe alphabet
            lambda t: replace_char(t, 100, " "),  # whitespace
            lambda t: replace_char(t, 100, "\n"),  # line break
            lambda t: replace_char(t, 100, "="),  # padding in the middle
            lambda t: replace_char(t, 100, "é"),  # non-ASCII
        ],
        ids=["bang", "dash", "underscore", "space", "newline", "inner-padding", "non-ascii"],
    )
    def test_rejects_malformed_base64_of_valid_length(self, corrupt):
        b64 = corrupt(valid_b64())
        assert len(b64) == 1780

        with pytest.raises(ValueError):
            public_key_from_pkix_b64(b64)

    def test_rejects_wrapped_base64(self):
        b64 = valid_b64()
        wrapped = "\n".join(b64[i : i + 64] for i in range(0, len(b64), 64))
        with pytest.raises(ValueError, match=NOT_ML_DSA_B64):
            public_key_from_pkix_b64(wrapped)

    def test_rejects_trailing_newline(self):
        with pytest.raises(ValueError, match=NOT_ML_DSA_B64):
            public_key_from_pkix_b64(valid_b64() + "\n")

    def test_rejects_pem(self):
        pem = "-----BEGIN PUBLIC KEY-----\n" + valid_b64() + "\n-----END PUBLIC KEY-----\n"
        with pytest.raises(ValueError, match=NOT_ML_DSA_B64):
            public_key_from_pkix_b64(pem)

    @pytest.mark.parametrize("filler", [" ", "\n", "-", "!"])
    def test_rejects_junk_padding_to_another_valid_length(self, filler):
        """
        An ML-DSA-44 key (1780 characters) padded with junk to the ML-DSA-65 length (2632)
        passes the length check. Lenient Base64 decoding would discard the junk and accept
        the key; strict decoding must reject it.
        """
        padded = valid_b64() + filler * (2632 - 1780)
        with pytest.raises(ValueError):
            public_key_from_pkix_b64(padded)

    def test_rejects_valid_base64_of_non_ml_dsa_der(self):
        b64 = base64.b64encode(bytes(1334)).decode("ascii")
        assert len(b64) == 1780

        with pytest.raises(ValueError, match=NOT_ML_DSA_DER):
            public_key_from_pkix_b64(b64)

    @pytest.mark.parametrize("value", [1780, None, ["A"] * 1780])
    def test_rejects_unsupported_types(self, value):
        with pytest.raises(TypeError):
            public_key_from_pkix_b64(value)

    # --- Resource bounds

    @pytest.mark.parametrize("value", ["A" * 1779, "A" * 3489, b"A" * 1781, b"A" * (10 * MiB)])
    def test_wrong_length_rejected_before_decoding(self, value, monkeypatch):
        def no_decode(*args, **kwargs):
            raise AssertionError("input was decoded before its length was checked")

        monkeypatch.setattr(mu_module, "b64decode", no_decode)
        with pytest.raises(ValueError, match=NOT_ML_DSA_B64):
            public_key_from_pkix_b64(value)

    @pytest.mark.parametrize("big", ["A" * (50 * MiB), b"A" * (50 * MiB)], ids=["str", "bytes"])
    def test_oversized_input_allocates_nothing(self, big):
        assert peak_traced_allocation(lambda: public_key_from_pkix_b64(big)) < 64 * 1024


# ---------------------------------------------------------------------------------------
# generate
# ---------------------------------------------------------------------------------------


class TestGenerate:
    @pytest.mark.parametrize("size", [1312, 1952, 2592])
    def test_accepts_raw_public_keys(self, size):
        mu = generate(sample_pk(size), b"m")
        assert type(mu) is bytes
        assert len(mu) == 64

    @pytest.mark.parametrize(
        "size",
        [0, 32, 64, 1311, 1313, 1334, 1974, 2614],
        ids=["empty", "32", "64", "1311", "1313", "spki-44", "spki-65", "spki-87"],
    )
    def test_rejects_wrong_public_key_length(self, size):
        with pytest.raises(ValueError, match=NOT_RAW_KEY):
            generate(b"\x01" * size, b"m")

    def test_rejects_encoded_public_key(self):
        """The mistake the length check exists for: passing the SPKI instead of the raw key."""
        with pytest.raises(ValueError, match=NOT_RAW_KEY):
            generate(make_spki_der(PK_44), b"m")

    def test_context_length_255_ok(self):
        assert len(generate(PK_44, b"m", b"\x00" * 255)) == 64

    def test_context_length_256_raises(self):
        with pytest.raises(ValueError, match="context length must be less than or equal to 255"):
            generate(PK_44, b"m", b"\x00" * 256)

    @pytest.mark.parametrize(
        "context",
        [
            bytearray(b"ctx"),
            memoryview(b"ctx"),
            array.array("H", [0x4141]),  # 1 item, 2 bytes
            array.array("Q", [0] * 255),  # len() is 255, but 2040 bytes
            memoryview(b"AB").cast("H"),
            "ctx",
            [1, 2, 3],
        ],
        ids=["bytearray", "memoryview", "array-H", "array-Q", "cast-memoryview", "str", "list"],
    )
    def test_rejects_non_bytes_context(self, context):
        with pytest.raises(TypeError, match="context must be bytes"):
            generate(PK_44, b"msg", context)

    def test_context_length_byte_separates_context_from_message(self):
        """Moving bytes between the end of the context and the start of the message changes μ."""
        assert generate(PK_44, b"Amsg", b"A") != generate(PK_44, b"msg", b"AA")

    @pytest.mark.parametrize("wrap", [bytearray, memoryview])
    def test_message_accepts_bytes_like(self, wrap):
        assert generate(PK_44, wrap(b"message"), b"ctx") == generate(PK_44, b"message", b"ctx")

    def test_large_message_is_not_copied(self):
        message = bytes(50 * MiB)  # allocated before tracing starts
        assert peak_traced_allocation(lambda: generate(PK_44, message, b"ctx")) < 64 * 1024
