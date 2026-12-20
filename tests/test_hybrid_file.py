
# import sys
# from pathlib import Path
# from tempfile import TemporaryDirectory

# # Thêm thư mục gốc Project-AIS vào Python import path
# PROJECT_ROOT = Path(__file__).resolve().parents[1]
# sys.path.insert(0, str(PROJECT_ROOT))

# from backend.services.ecc_hybrid_service import ECCHybridService


# def test_ecc_hybrid_file_round_trip():
#     # 1. Khởi tạo service và ECC keypair
#     service = ECCHybridService()
#     kp = service.generate_ecc_keypair()

#     # 2. Tạo dữ liệu nhị phân
#     original = bytes(range(256)) * 100

#     with TemporaryDirectory() as temp:
#         source = Path(temp) / "original.bin"
#         encrypted_file = Path(temp) / "encrypted.bin"
#         decrypted_file = Path(temp) / "decrypted.bin"

#         source.write_bytes(original)

#         # 3. Encrypt file
#         metadata = service.hybrid_encrypt_file(
#             str(source),
#             str(encrypted_file),
#             kp["public_pem"],
#             scheme="ECC",
#         )

#         # 4. Kiểm tra encryption
#         assert encrypted_file.exists()
#         assert metadata["is_mock"] is False

#         # 5. Decrypt file
#         service.hybrid_decrypt_file(
#             str(encrypted_file),
#             str(decrypted_file),
#             kp["private_pem"],
#             metadata,
#         )

#         # 6. So sánh dữ liệu
#         recovered = decrypted_file.read_bytes()

#         assert original == recovered
#         assert len(original) == len(recovered)
        
# if __name__ == "__main__":
#     test_ecc_hybrid_file_round_trip()
#     print("ECC Hybrid File Test: PASSED")



import sys
from pathlib import Path
from tempfile import TemporaryDirectory

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from backend.services.ecc_hybrid_service import ECCHybridService


def test_ecc_hybrid_file_round_trip():
    service = ECCHybridService()
    kp = service.generate_ecc_keypair()

    # Dữ liệu nhị phân 25.600 bytes
    original = bytes(range(256)) * 100

    with TemporaryDirectory() as temp:
        source = Path(temp) / "original.bin"
        encrypted_file = Path(temp) / "encrypted.bin"
        decrypted_file = Path(temp) / "decrypted.bin"

        source.write_bytes(original)

        # Encrypt
        metadata = service.hybrid_encrypt_file(
            str(source),
            str(encrypted_file),
            kp["public_pem"],
            scheme="ECC",
        )

        print("Encryption completed!")
        print("Encrypted exists:", encrypted_file.exists())
        print("Mock:", metadata["is_mock"])

        # Decrypt
        service.hybrid_decrypt_file(
            str(encrypted_file),
            str(decrypted_file),
            kp["private_pem"],
            metadata,
        )

        recovered = decrypted_file.read_bytes()

        print("Original size:", len(original))
        print("Recovered size:", len(recovered))
        print("Same data:", original == recovered)

        assert original == recovered
        assert metadata["is_mock"] is False


if __name__ == "__main__":
    test_ecc_hybrid_file_round_trip()
    print("\nECC Hybrid File Test: PASSED")

# python -m pytest tests/test_hybrid_file.py -v