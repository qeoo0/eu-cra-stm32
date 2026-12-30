"""CycloneDX 1.6 JSF 0.82 / Ed25519 author signature support (CISA 2026).

Supports two interoperable backends with identical canonical wire format:
  - `cryptography` (default when installed)
  - `openssl` CLI fallback (zero extra Python dependencies)

Engineering readiness tool — not legal advice.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

# RFC 8410 X.509 SubjectPublicKeyInfo prefix for raw 32-byte Ed25519 public keys
_ED25519_SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")


def b64url_encode(data: bytes) -> str:
    """Base64url encode bytes without '=' padding."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(text: str) -> bytes:
    """Base64url decode unpadded or padded ASCII text."""
    s = text.strip()
    pad = "=" * ((4 - len(s) % 4) % 4)
    return base64.urlsafe_b64decode((s + pad).encode("ascii"))


def _resolve_backend(backend: str = "auto") -> str:
    if backend == "auto":
        try:
            import cryptography.hazmat.primitives.asymmetric.ed25519  # noqa: F401

            return "cryptography"
        except ImportError:
            if shutil.which("openssl"):
                return "openssl"
            raise RuntimeError(
                "No Ed25519 backend available. Install `cryptography>=42.0` or `openssl`."
            )
    if backend == "cryptography":
        import cryptography.hazmat.primitives.asymmetric.ed25519  # noqa: F401

        return "cryptography"
    if backend == "openssl":
        if not shutil.which("openssl"):
            raise RuntimeError("OpenSSL CLI not found on PATH.")
        return "openssl"
    raise ValueError(f"Unsupported signing backend: {backend!r}")


def canonical_jsf_bytes(doc: dict[str, Any]) -> bytes:
    """Produce canonical UTF-8 JSON bytes for JSF 0.82 enveloped signing.

    Deep-copies `doc` and removes `signature.value` (keeping `algorithm`,
    optional `keyId`, `publicKey`, etc.) per JSF enveloped signature rules.
    """
    cloned = copy.deepcopy(doc)
    sig = cloned.get("signature")
    if isinstance(sig, dict):
        sig.pop("value", None)
    return json.dumps(
        cloned,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def _extract_raw_pub_from_spki_der(der: bytes) -> bytes:
    if len(der) != 44 or der[:12] != _ED25519_SPKI_PREFIX:
        raise ValueError("Expected 44-byte Ed25519 SubjectPublicKeyInfo DER.")
    return der[12:]


def _spki_der_from_raw_pub(raw_pub: bytes) -> bytes:
    if len(raw_pub) != 32:
        raise ValueError(f"Expected 32-byte raw Ed25519 public key, got {len(raw_pub)}.")
    return _ED25519_SPKI_PREFIX + raw_pub


def _der_to_pem_public(der: bytes) -> bytes:
    b64 = base64.encodebytes(der).decode("ascii")
    return f"-----BEGIN PUBLIC KEY-----\n{b64}-----END PUBLIC KEY-----\n".encode("ascii")


def _run_openssl(args: list[str]) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        ["openssl", *args],
        check=False,
        capture_output=True,
    )


def generate_ed25519_keypair(
    private_key_path: Path,
    public_key_path: Path,
    *,
    force: bool = False,
    backend: str = "auto",
) -> tuple[Path, Path]:
    """Generate an Ed25519 PKCS#8 private key (0600) and SPKI public key PEM pair."""
    if not force:
        if private_key_path.exists():
            raise FileExistsError(f"{private_key_path} already exists (use --force to overwrite).")
        if public_key_path.exists():
            raise FileExistsError(f"{public_key_path} already exists (use --force to overwrite).")

    private_key_path.parent.mkdir(parents=True, exist_ok=True)
    public_key_path.parent.mkdir(parents=True, exist_ok=True)
    chosen = _resolve_backend(backend)

    if chosen == "cryptography":
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        priv = Ed25519PrivateKey.generate()
        priv_pem = priv.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        pub_pem = priv.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        private_key_path.write_bytes(priv_pem)
        public_key_path.write_bytes(pub_pem)
    else:
        res1 = _run_openssl(
            ["genpkey", "-algorithm", "ED25519", "-out", str(private_key_path)]
        )
        if res1.returncode != 0:
            raise RuntimeError(
                f"openssl genpkey failed: {res1.stderr.decode('utf-8', errors='replace').strip()}"
            )
        res2 = _run_openssl(
            ["pkey", "-in", str(private_key_path), "-pubout", "-out", str(public_key_path)]
        )
        if res2.returncode != 0:
            raise RuntimeError(
                f"openssl pkey -pubout failed: {res2.stderr.decode('utf-8', errors='replace').strip()}"
            )

    try:
        os.chmod(private_key_path, 0o600)
    except OSError:
        pass
    return private_key_path, public_key_path


def _load_raw_pub_from_file(public_key_path: Path, backend: str) -> bytes:
    pem_bytes = public_key_path.read_bytes()
    if backend == "cryptography":
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

        pub = serialization.load_pem_public_key(pem_bytes)
        if not isinstance(pub, Ed25519PublicKey):
            raise ValueError(f"{public_key_path} is not an Ed25519 public key.")
        return pub.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )

    res = _run_openssl(
        ["pkey", "-in", str(public_key_path), "-pubin", "-outform", "DER"]
    )
    if res.returncode != 0:
        raise ValueError(
            f"Failed to read Ed25519 public key via openssl: "
            f"{res.stderr.decode('utf-8', errors='replace').strip()}"
        )
    return _extract_raw_pub_from_spki_der(res.stdout)


def _extract_raw_pub_from_private_key(private_key_path: Path, backend: str) -> bytes:
    if backend == "cryptography":
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        priv = serialization.load_pem_private_key(
            private_key_path.read_bytes(), password=None
        )
        if not isinstance(priv, Ed25519PrivateKey):
            raise ValueError(f"{private_key_path} is not an Ed25519 private key.")
        return priv.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )

    pub_res = _run_openssl(
        ["pkey", "-in", str(private_key_path), "-pubout", "-outform", "DER"]
    )
    if pub_res.returncode != 0:
        raise RuntimeError(
            f"openssl pkey -pubout failed: {pub_res.stderr.decode('utf-8', errors='replace').strip()}"
        )
    return _extract_raw_pub_from_spki_der(pub_res.stdout)


def _derive_raw_pub_and_sign(
    payload: bytes, private_key_path: Path, backend: str
) -> tuple[bytes, bytes]:
    if backend == "cryptography":
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        priv = serialization.load_pem_private_key(
            private_key_path.read_bytes(), password=None
        )
        if not isinstance(priv, Ed25519PrivateKey):
            raise ValueError(f"{private_key_path} is not an Ed25519 private key.")
        raw_pub = priv.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        sig = priv.sign(payload)
        return raw_pub, sig

    raw_pub = _extract_raw_pub_from_private_key(private_key_path, backend)

    # OpenSSL 3.x Ed25519 requires -rawin with file arguments (not stdin).
    with tempfile.NamedTemporaryFile(delete=False) as msg_f, tempfile.NamedTemporaryFile(
        delete=False
    ) as sig_f:
        msg_path = Path(msg_f.name)
        sig_path = Path(sig_f.name)
        msg_f.write(payload)
    try:
        sign_res = _run_openssl(
            [
                "pkeyutl",
                "-sign",
                "-inkey",
                str(private_key_path),
                "-rawin",
                "-in",
                str(msg_path),
                "-out",
                str(sig_path),
            ]
        )
        if sign_res.returncode != 0:
            raise RuntimeError(
                f"openssl pkeyutl -sign failed: "
                f"{sign_res.stderr.decode('utf-8', errors='replace').strip()}"
            )
        sig = sig_path.read_bytes()
    finally:
        msg_path.unlink(missing_ok=True)
        sig_path.unlink(missing_ok=True)
    return raw_pub, sig


def _verify_raw(payload: bytes, sig: bytes, raw_pub: bytes, backend: str) -> bool:
    if backend == "cryptography":
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

        pub = Ed25519PublicKey.from_public_bytes(raw_pub)
        try:
            pub.verify(sig, payload)
            return True
        except InvalidSignature:
            return False

    pub_pem = _der_to_pem_public(_spki_der_from_raw_pub(raw_pub))
    with (
        tempfile.NamedTemporaryFile(delete=False) as pub_f,
        tempfile.NamedTemporaryFile(delete=False) as msg_f,
        tempfile.NamedTemporaryFile(delete=False) as sig_f,
    ):
        pub_path = Path(pub_f.name)
        msg_path = Path(msg_f.name)
        sig_path = Path(sig_f.name)
        pub_f.write(pub_pem)
        msg_f.write(payload)
        sig_f.write(sig)
    try:
        res = _run_openssl(
            [
                "pkeyutl",
                "-verify",
                "-pubin",
                "-inkey",
                str(pub_path),
                "-rawin",
                "-in",
                str(msg_path),
                "-sigfile",
                str(sig_path),
            ]
        )
        return res.returncode == 0
    finally:
        pub_path.unlink(missing_ok=True)
        msg_path.unlink(missing_ok=True)
        sig_path.unlink(missing_ok=True)


def compute_jwk_thumbprint(raw_pub: bytes) -> str:
    """Return a deterministic RFC 7638 thumbprint keyId for an OKP/Ed25519 public key."""
    jwk_canon = json.dumps(
        {"crv": "Ed25519", "kty": "OKP", "x": b64url_encode(raw_pub)},
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    digest = hashlib.sha256(jwk_canon).digest()
    return f"ed25519:{b64url_encode(digest)[:16]}"


def sign_sbom_dict(
    sbom: dict[str, Any],
    private_key_path: Path,
    *,
    key_id: str | None = None,
    backend: str = "auto",
) -> dict[str, Any]:
    """Attach a CycloneDX 1.6 JSF 0.82 enveloped Ed25519 signature to `sbom`."""
    chosen = _resolve_backend(backend)
    signed = copy.deepcopy(sbom)
    signed.pop("signature", None)

    raw_pub = _extract_raw_pub_from_private_key(private_key_path, chosen)
    resolved_key_id = key_id.strip() if isinstance(key_id, str) and key_id.strip() else compute_jwk_thumbprint(raw_pub)

    sig_block: dict[str, Any] = {
        "algorithm": "Ed25519",
        "keyId": resolved_key_id,
        "publicKey": {
            "kty": "OKP",
            "crv": "Ed25519",
            "x": b64url_encode(raw_pub),
        },
    }
    signed["signature"] = sig_block
    payload = canonical_jsf_bytes(signed)
    _, sig_bytes = _derive_raw_pub_and_sign(payload, private_key_path, chosen)
    if len(sig_bytes) != 64:
        raise RuntimeError(f"Expected 64-byte Ed25519 signature, got {len(sig_bytes)}.")
    sig_block["value"] = b64url_encode(sig_bytes)
    return signed


def verify_sbom_dict(
    sbom: dict[str, Any],
    *,
    public_key_path: Path | None = None,
    backend: str = "auto",
) -> tuple[bool, str]:
    """Verify a CycloneDX 1.6 JSF 0.82 enveloped Ed25519 signature.

    Returns (is_valid, human_readable_detail).
    """
    sig = sbom.get("signature")
    if not isinstance(sig, dict):
        return False, "Missing JSF signature object."

    if sig.get("algorithm") != "Ed25519":
        return False, f"Unsupported signature algorithm: {sig.get('algorithm')!r} (expected 'Ed25519')."

    raw_val = sig.get("value")
    if not isinstance(raw_val, str) or not raw_val:
        return False, "Missing signature.value."
    try:
        sig_bytes = b64url_decode(raw_val)
    except Exception:  # noqa: BLE001
        return False, "Malformed base64url signature.value."
    if len(sig_bytes) != 64:
        return False, f"Invalid Ed25519 signature length: {len(sig_bytes)} (expected 64 bytes)."

    chosen = _resolve_backend(backend)
    embedded_raw_pub: bytes | None = None
    pub_obj = sig.get("publicKey")
    if isinstance(pub_obj, dict):
        if pub_obj.get("kty") != "OKP" or pub_obj.get("crv") != "Ed25519":
            return False, "Unsupported signature.publicKey type/curve (expected OKP/Ed25519)."
        x_val = pub_obj.get("x")
        if not isinstance(x_val, str) or not x_val:
            return False, "Missing signature.publicKey.x."
        try:
            embedded_raw_pub = b64url_decode(x_val)
        except Exception:  # noqa: BLE001
            return False, "Malformed base64url signature.publicKey.x."
        if len(embedded_raw_pub) != 32:
            return False, f"Invalid embedded Ed25519 public key length: {len(embedded_raw_pub)}."

    supplied_raw_pub: bytes | None = None
    if public_key_path is not None:
        try:
            supplied_raw_pub = _load_raw_pub_from_file(public_key_path, chosen)
        except Exception as exc:  # noqa: BLE001
            return False, f"Could not load supplied public key: {exc}"

    if embedded_raw_pub is not None and supplied_raw_pub is not None:
        if embedded_raw_pub != supplied_raw_pub:
            return (
                False,
                "Public key mismatch between embedded signature.publicKey and supplied --public-key",
            )
    raw_pub = supplied_raw_pub if supplied_raw_pub is not None else embedded_raw_pub
    if raw_pub is None:
        return False, "Missing publicKey in signature and no --public-key supplied"

    payload = canonical_jsf_bytes(sbom)
    if _verify_raw(payload, sig_bytes, raw_pub, chosen):
        key_id = sig.get("keyId") or f"{compute_jwk_thumbprint(raw_pub)} (derived)"
        return True, f"Valid JSF Ed25519 signature (keyId={key_id})"
    return False, "Invalid JSF Ed25519 signature (SBOM modified or wrong key)"
