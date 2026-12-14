"""Unit and API tests for classical cipher mocks, RSA/ECC/hybrid mocks, and PNG stego mock."""

from __future__ import annotations

import base64
import io
from pathlib import Path

import pytest
from PIL import Image

from backend.services.cipher_base import AbstractCipher
from backend.services.cipher_group1_service import (
    CaesarCipher,
    RailFenceCipher,
    VigenereCipher,
    brute_force_caesar,
)
from backend.services.cipher_group2_service import (
    PlayfairCipher,
    TranspositionCipher,
    analyze_character_frequency,
)
from backend.services.ecc_hybrid_service import ECCHybridService
from backend.services.file_sign_service import FileSignService
from backend.services.rsa_service import RSAService
from backend.services.stego_service import StegoService


def test_five_classical_ciphers_roundtrip_and_errors() -> None:
    """Verify mock encrypt/decrypt contract and validation for all 5 classical ciphers."""
    caesar = CaesarCipher()
    vigenere = VigenereCipher()
    rail = RailFenceCipher()
    playfair = PlayfairCipher()
    transposition = TranspositionCipher()

    for instance in (caesar, vigenere, rail, playfair, transposition):
        assert isinstance(instance, AbstractCipher)

    sample = "Secure File Vault 2026!"
    c_enc = caesar.encrypt(sample, 5)
    assert c_enc.startswith("[MOCK-CAESAR-ENC")
    assert caesar.decrypt(c_enc, 5) == sample

    v_enc = vigenere.encrypt(sample, "VAULT")
    assert v_enc.startswith("[MOCK-VIGENERE-ENC")
    assert vigenere.decrypt(v_enc, "VAULT") == sample

    rf_plain = "WEAREDISCOVEREDFLEEATONCE"
    rf_enc = rail.encrypt(rf_plain, 3)
    assert rf_enc.startswith("[MOCK-RAILFENCE-ENC")
    assert rail.decrypt(rf_enc, 3) == rf_plain

    pf_plain = "SECURITYLABS"
    pf_enc = playfair.encrypt(pf_plain, "MONARCHY")
    assert pf_enc.startswith("[MOCK-PLAYFAIR-ENC")
    assert playfair.decrypt(pf_enc, "MONARCHY") == pf_plain

    tr_plain = "ZERO KNOWLEDGE VAULT"
    tr_enc = transposition.encrypt(tr_plain, "SECRET")
    assert tr_enc.startswith("[MOCK-TRANSPOSITION-ENC")
    assert transposition.decrypt(tr_enc, "SECRET") == tr_plain

    with pytest.raises(ValueError):
        caesar.encrypt("ABC", "not-an-int")
    with pytest.raises(ValueError):
        vigenere.encrypt("ABC", "123")
    with pytest.raises(ValueError):
        rail.encrypt("ABC", 0)
    with pytest.raises(ValueError):
        playfair.encrypt("ABC", "999")
    with pytest.raises(ValueError):
        transposition.encrypt("ABC", "")


def test_caesar_bruteforce_and_frequency_analysis() -> None:
    """Verify 25-shift mock Caesar crack rows and static 26-letter frequency table."""
    candidates = brute_force_caesar("KHOOR")
    assert len(candidates) == 25
    assert all(
        {"shift", "plaintext", "score", "is_mock"} <= set(row.keys())
        and row["is_mock"] is True
        and row["plaintext"].startswith("[MOCK-CAESAR-SHIFT-")
        for row in candidates
    )

    freq = analyze_character_frequency("AABbbc123!")
    assert freq["total_letters"] == 100
    assert freq["is_mock"] is True
    assert len(freq["frequencies"]) == 26
    assert sum(row["count"] for row in freq["frequencies"]) == 100


def test_cipher_rest_endpoints(client) -> None:
    """Test /api/ciphers/encrypt, /decrypt, /caesar-crack, and /frequency."""
    for algo, text, key in (
        ("caesar", "HELLO VAULT", 3),
        ("vigenere", "HELLO VAULT", "KEY"),
        ("rail_fence", "HELLOVAULT", 3),
        ("playfair", "SECURITYLABS", "CIPHER"),
        ("transposition", "SECURE FILE VAULT", "KEY"),
    ):
        enc_resp = client.post(
            "/api/ciphers/encrypt",
            json={"algorithm": algo, "plaintext": text, "key": key},
        )
        assert enc_resp.status_code == 200
        ciphertext = enc_resp.get_json()["data"]["ciphertext"]
        assert "[MOCK-" in ciphertext

        dec_resp = client.post(
            "/api/ciphers/decrypt",
            json={"algorithm": algo, "ciphertext": ciphertext, "key": key},
        )
        assert dec_resp.status_code == 200
        assert dec_resp.get_json()["data"]["plaintext"] == text

    bad_resp = client.post(
        "/api/ciphers/encrypt",
        json={"algorithm": "unknown_algo", "plaintext": "abc", "key": "1"},
    )
    assert bad_resp.status_code == 400
    assert bad_resp.get_json()["error_code"] == "UNSUPPORTED_CIPHER"

    crack_resp = client.post(
        "/api/ciphers/caesar-crack",
        json={"ciphertext": "WKH YDXOW"},
    )
    assert crack_resp.status_code == 200
    crack_data = crack_resp.get_json()["data"]
    assert len(crack_data["candidates"]) == 25
    assert crack_data["best"]["is_mock"] is True

    freq_resp = client.post("/api/ciphers/frequency", json={"text": "AAAABBC"})
    assert freq_resp.status_code == 200
    assert freq_resp.get_json()["data"]["is_mock"] is True


def test_rsa_service_keygen_export_import_and_sign(tmp_path: Path) -> None:
    """Verify mock RSA keygen + fingerprint, export/import, and mock sign/verify."""
    rsa_svc = RSAService()
    assert rsa_svc.is_probable_prime(101) is True
    assert rsa_svc.is_probable_prime(100) is False
    assert rsa_svc.is_probable_prime(1) is False

    kp = rsa_svc.generate_keypair(bits=2048)
    assert kp["algorithm"] == "RSA"
    assert kp["bits"] == 2048
    assert kp["is_mock"] is True
    assert "BEGIN MOCK RSA PUBLIC KEY" in kp["public_key_pem"]
    assert len(kp["fingerprint"].split(":")) == 32
    assert rsa_svc.get_key_fingerprint(kp["public_key_pem"]) == kp["fingerprint"]

    export_file = tmp_path / "rsa_priv.enc.json"
    bundle = rsa_svc.export_private_key(kp, "StrongPass!99", output_path=str(export_file))
    assert bundle["format"] == "SFV-MOCK-KEY-V1"
    assert bundle["is_mock"] is True
    assert export_file.is_file()

    imported = rsa_svc.import_private_key(str(export_file), "StrongPass!99")
    assert imported["private_key_pem"] == kp["private_key_pem"]

    with pytest.raises(ValueError):
        rsa_svc.import_private_key(bundle, "WrongPassphrase")

    target_file = tmp_path / "manifest_target.bin"
    target_file.write_bytes(b"Confidential payload v1")
    sig = rsa_svc.sign_file(str(target_file), kp["private_key_pem"])
    assert sig.startswith(b"[MOCK-RSA-SIG]")
    assert rsa_svc.verify_file(str(target_file), sig, kp["public_key_pem"]) is True

    target_file.write_bytes(b"Tampered payload v2")
    assert rsa_svc.verify_file(str(target_file), sig, kp["public_key_pem"]) is False


def test_ecc_hybrid_and_benchmark_service_and_api(
    client, auth_headers, tmp_path: Path
) -> None:
    """Verify mock ECC ECDSA/ECDH, RSA/ECC hybrid encryption, benchmark, and API."""
    rsa_svc = RSAService()
    ecc_svc = ECCHybridService()
    sign_svc = FileSignService()

    rsa_kp = rsa_svc.generate_keypair(bits=2048)
    ecc_a = ecc_svc.generate_ecc_keypair("SECP256R1")
    ecc_b = ecc_svc.generate_ecc_keypair("SECP256R1")
    assert ecc_a["is_mock"] is True
    assert len(ecc_a["fingerprint"].split(":")) == 32

    shared_a = ecc_svc.ecdh_derive_shared_key(
        ecc_a["private_pem"], ecc_b["public_pem"]
    )
    shared_b = ecc_svc.ecdh_derive_shared_key(
        ecc_b["private_pem"], ecc_a["public_pem"]
    )
    assert len(shared_a) == 32
    assert shared_a == shared_b

    sample_file = tmp_path / "doc.txt"
    sample_file.write_bytes(b"Manifest integrity test")
    file_hash = sign_svc.compute_file_sha256(str(sample_file))
    manifest = sign_svc.sign_file_manifest(
        file_hash, {"filename": "doc.txt"}, ecc_a["private_pem"], algorithm="ECC"
    )
    assert manifest["is_mock"] is True
    assert sign_svc.verify_file_manifest(file_hash, manifest, ecc_a["public_pem"]) is True
    assert (
        sign_svc.verify_file_manifest("0" * 64, manifest, ecc_a["public_pem"]) is False
    )

    plain_file = tmp_path / "plain.bin"
    plain_file.write_bytes(b"Hybrid Mock Test Data")

    for scheme, pub, priv in (
        ("RSA", rsa_kp["public_key_pem"], rsa_kp["private_key_pem"]),
        ("ECC", ecc_a["public_pem"], ecc_a["private_pem"]),
    ):
        enc_path = tmp_path / f"cipher_{scheme}.bin"
        dec_path = tmp_path / f"dec_{scheme}.bin"
        meta = ecc_svc.hybrid_encrypt_file(
            str(plain_file), str(enc_path), pub, scheme=scheme
        )
        assert meta["is_mock"] is True
        assert enc_path.read_bytes().startswith(b"[MOCK-HYBRID]")
        ecc_svc.hybrid_decrypt_file(str(enc_path), str(dec_path), priv, meta)
        assert dec_path.read_bytes() == plain_file.read_bytes()

    bench_rows = ecc_svc.benchmark_rsa_vs_ecc(iterations=1)
    assert len(bench_rows) == 4
    expected_cols = {
        "algorithm",
        "key_size_bits",
        "keygen_ms",
        "sign_ms",
        "verify_ms",
        "equivalent_security",
        "is_mock",
    }
    for row in bench_rows:
        assert expected_cols <= set(row.keys())
        assert row["is_mock"] is True

    headers = auth_headers("user1", "User@123")

    gen_rsa = client.post(
        "/api/crypto/keys",
        headers=headers,
        json={"algorithm": "RSA", "key_size": 2048},
    )
    assert gen_rsa.status_code == 201
    rsa_data = gen_rsa.get_json()["data"]

    gen_ecc = client.post(
        "/api/crypto/keys",
        headers=headers,
        json={"algorithm": "ECC", "curve": "SECP256R1"},
    )
    assert gen_ecc.status_code == 201
    ecc_data = gen_ecc.get_json()["data"]

    exp_resp = client.post(
        "/api/crypto/keys/export",
        headers=headers,
        json={
            "private_key_pem": rsa_data["private_key_pem"],
            "passphrase": "VaultKeyPass!1",
        },
    )
    assert exp_resp.status_code == 200
    bundle = exp_resp.get_json()["data"]["encrypted_bundle"]

    imp_resp = client.post(
        "/api/crypto/keys/import",
        headers=headers,
        json={"encrypted_bundle": bundle, "passphrase": "VaultKeyPass!1"},
    )
    assert imp_resp.status_code == 200
    assert (
        imp_resp.get_json()["data"]["private_key"]["private_key_pem"]
        == rsa_data["private_key_pem"]
    )

    sign_resp = client.post(
        "/api/crypto/sign",
        headers=headers,
        json={
            "algorithm": "ECC",
            "private_key_pem": ecc_data["private_key_pem"],
            "data": "Signed via REST API",
        },
    )
    assert sign_resp.status_code == 200
    sig_b64 = sign_resp.get_json()["data"]["signature_b64"]

    verify_resp = client.post(
        "/api/crypto/verify",
        headers=headers,
        json={
            "algorithm": "ECC",
            "public_key_pem": ecc_data["public_key_pem"],
            "data": "Signed via REST API",
            "signature_b64": sig_b64,
        },
    )
    assert verify_resp.status_code == 200
    assert verify_resp.get_json()["data"]["valid"] is True

    hyb_enc = client.post(
        "/api/crypto/hybrid/encrypt",
        headers=headers,
        json={
            "scheme": "ECC",
            "recipient_public_key_pem": ecc_data["public_key_pem"],
            "plaintext": "Top Secret Hybrid Message",
        },
    )
    assert hyb_enc.status_code == 200
    hyb_bundle = hyb_enc.get_json()["data"]["encrypted_bundle"]

    hyb_dec = client.post(
        "/api/crypto/hybrid/decrypt",
        headers=headers,
        json={
            "private_key_pem": ecc_data["private_key_pem"],
            "encrypted_bundle": hyb_bundle,
        },
    )
    assert hyb_dec.status_code == 200
    assert hyb_dec.get_json()["data"]["plaintext"] == "Top Secret Hybrid Message"

    api_bench = client.get("/api/crypto/benchmark?iterations=1", headers=headers)
    assert api_bench.status_code == 200
    assert len(api_bench.get_json()["data"]["rows"]) == 4


def test_png_steganography_lsb_and_base64_api(
    client, auth_headers, tmp_path: Path
) -> None:
    """Verify mock StegoService PNG validation, Base64, capacity, and REST API."""
    stego = StegoService()
    encoded_b64 = stego.encode_base64_payload({"backup_key": "k-123", "owner": "user1"})
    decoded_obj = stego.decode_base64_payload(encoded_b64)
    assert decoded_obj == {"backup_key": "k-123", "owner": "user1"}

    cover_path = tmp_path / "cover.png"
    Image.new("RGB", (128, 128), color=(42, 84, 126)).save(cover_path, format="PNG")
    capacity = stego.calculate_png_capacity_bytes(str(cover_path))
    assert capacity == (128 * 128 * 3) // 8 - 4

    for mode, payload_text in (
        ("backup_key", encoded_b64),
        ("watermark", "SecureFileVault-Watermark-2026"),
    ):
        out_path = tmp_path / f"stego_{mode}.png"
        meta = stego.embed_lsb_png(
            str(cover_path), payload_text.encode("utf-8"), str(out_path), mode=mode
        )
        assert meta["mode"] == mode
        assert meta["is_mock"] is True
        assert meta["embedded_bytes"] == len(payload_text.encode("utf-8"))
        extracted = stego.extract_lsb_png(str(out_path))
        assert extracted.startswith(b"[MOCK]")

    with pytest.raises(ValueError):
        stego.embed_lsb_png(
            str(cover_path), b"X" * (capacity + 10), str(tmp_path / "fail.png")
        )

    headers = auth_headers("user1", "User@123")
    cover_b64 = base64.b64encode(cover_path.read_bytes()).decode("ascii")

    enc_resp = client.post(
        "/api/stego/encode",
        headers=headers,
        json={
            "image_b64": cover_b64,
            "mode": "backup_key",
            "secret": {"rsa_fingerprint": "AA:BB:CC", "key_hint": "vault"},
            "use_base64": True,
        },
    )
    assert enc_resp.status_code == 200
    stego_b64 = enc_resp.get_json()["data"]["stego_image_b64"]

    dec_resp = client.post(
        "/api/stego/decode",
        headers=headers,
        json={"image_b64": stego_b64, "decode_base64": False},
    )
    assert dec_resp.status_code == 200
    assert dec_resp.get_json()["data"]["raw_text"].startswith("[MOCK]")

    mp_resp = client.post(
        "/api/stego/encode?format=png",
        headers=headers,
        data={
            "image": (io.BytesIO(cover_path.read_bytes()), "cover.png"),
            "mode": "watermark",
            "secret": "WM-TEST",
            "use_base64": "false",
        },
        content_type="multipart/form-data",
    )
    assert mp_resp.status_code == 200
    assert mp_resp.mimetype == "image/png"
