
import pytest

from backend.models.models import db, User, FileRecord, FileShare
from backend.services.file_crypto_share_service import FileCryptoShareService


@pytest.fixture
def share_setup(app):
    with app.app_context():
        owner = User(
            username="owner_test",
            email="owner_test@example.com",
            password_hash="test_hash",
        )
        recipient = User(
            username="recipient_test",
            email="recipient_test@example.com",
            password_hash="test_hash",
        )

        db.session.add_all([owner, recipient])
        db.session.flush()

        file_record = FileRecord(
            owner_id=owner.id,
            original_filename="test.txt",
            stored_path="test.enc",
            file_size=100,
            metadata_b64="test",
            sha256_hash="test_hash",
            signature_b64="test",
            nonce_info="{}",
            owner_wrapped_key_b64="test_wrapped_key",
            verify_status="VALID",
        )

        db.session.add(file_record)
        db.session.flush()

        share = FileShare(
            file_id=file_record.id,
            recipient_id=recipient.id,
            recipient_wrapped_key_b64="test_wrapped_key",
            is_revoked=False,
        )

        db.session.add(share)
        db.session.commit()

        yield file_record.id, recipient.id, share.id

        db.session.rollback()


def test_revoke_active_share(app, share_setup):
    file_id, recipient_id, share_id = share_setup

    with app.app_context():
        service = FileCryptoShareService()

        result = service.revoke_file_share(file_id, recipient_id)

        assert result is True

        share = db.session.get(FileShare, share_id)
        assert share.is_revoked is True
        assert share.revoked_at is not None


def test_revoke_already_revoked_share(app, share_setup):
    file_id, recipient_id, share_id = share_setup

    with app.app_context():
        service = FileCryptoShareService()

        assert service.revoke_file_share(file_id, recipient_id) is True

        result = service.revoke_file_share(file_id, recipient_id)

        assert result is False


def test_revoke_nonexistent_share(app, share_setup):
    with app.app_context():
        service = FileCryptoShareService()

        result = service.revoke_file_share(999999, 999999)

        assert result is False


def test_revoke_invalid_file_id(app, share_setup):
    with app.app_context():
        service = FileCryptoShareService()

        with pytest.raises(ValueError):
            service.revoke_file_share("invalid", 1)
