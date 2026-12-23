"""Автоматические проверки авторизации, файлового каталога и метрик."""

import hashlib
import io
import json
import zipfile
from datetime import datetime, timedelta
from types import SimpleNamespace

import pytest
from werkzeug.security import check_password_hash

from app import create_app
from extensions import db
from models import AuditLog, Dataset, LifecycleRequest, MetricSnapshot, StorageMetricSetting, StorageRule, User, ensure_primary_admin
from services import (
    calculate_cost,
    calculate_metrics,
    encrypt_owner_uploads,
    import_managed_file,
    redundancy_candidates,
    reconcile_managed_files,
)
from time_utils import format_local_time, utc_from_timestamp, utc_now


@pytest.fixture()
def client(tmp_path):
    data_files = tmp_path / "data_files"
    app = create_app({
        "TESTING": True,
        "SQLALCHEMY_DATABASE_URI": f"sqlite:///{tmp_path / 'test.db'}",
        "DOCUMENT_STORE_DIR": tmp_path / "documents",
        "BACKUP_DIR": tmp_path / "backups",
        "DATA_FILES_DIR": data_files,
        "OWNER_UPLOADS_DIR": data_files / "owner_uploads",
        "DEMO_INSURE_DIR": data_files / "demo_insure",
        "DATA_ENCRYPTION_KEY_PATH": tmp_path / "secrets" / "file-encryption.key",
        "APP_SECRET_KEY_PATH": tmp_path / "secrets" / "session.key",
    })
    with app.test_client() as test_client:
        yield test_client
    with app.app_context():
        db.drop_all()


def login(client, email="owner@insure.local", password="owner123"):
    return client.post("/login", data={"email": email, "password": password}, follow_redirects=True)


def upload_file(client, filename, content, category="Другое"):
    return client.post(
        "/datasets/new",
        data={
            "file": (io.BytesIO(content), filename),
            "category": category,
            "description": "",
        },
        content_type="multipart/form-data",
        follow_redirects=True,
    )


def test_anonymous_user_cannot_open_dashboard(client):
    response = client.get("/")
    assert response.status_code == 302
    assert "/login" in response.headers["Location"]


def test_owner_can_register_dataset(client):
    login(client)
    with client.application.app_context():
        rule = StorageRule.query.filter_by(
            category="Договоры страхования (полисы)"
        ).first()
        rule.retention_days = 5 * 365
        db.session.commit()
    response = client.post(
        "/datasets/new",
        data={
            "file": (io.BytesIO(b"policy_id,premium\nPOL-1,1200\nPOL-2,800\n"), "policies.csv"),
            "category": "Договоры страхования (полисы)",
            "description": "Синтетические полисы",
            "retention_years": "100",
        },
        content_type="multipart/form-data",
        follow_redirects=True,
    )
    assert response.status_code == 200
    assert "policies.csv" in response.get_data(as_text=True)
    with client.application.app_context():
        dataset = Dataset.query.filter_by(name="policies.csv").first()
        assert dataset.managed_path.startswith(f"owner_uploads/{User.query.filter_by(email='owner@insure.local').first().id}/")
        assert dataset.description == "Синтетические полисы"
        assert dataset.retention_days == 5 * 365
        assert dataset.checksum == hashlib.sha256(b"policy_id,premium\nPOL-1,1200\nPOL-2,800\n").hexdigest()
        assert dataset.md5_checksum == hashlib.md5(b"policy_id,premium\nPOL-1,1200\nPOL-2,800\n").hexdigest()
        assert dataset.records_count == 2
        assert dataset.total_cells_count == 4
        assert dataset.department == "Страхование"
        assert dataset.compressed_size_bytes > 0


def test_owner_upload_is_encrypted_at_rest_and_decrypts_when_downloaded(client):
    content = b"policy_id,holder\nPOL-1,Private Name\n"
    login(client)
    upload_file(client, "private_policy.csv", content)

    with client.application.app_context():
        dataset = Dataset.query.filter_by(name="private_policy.csv").first()
        stored_path = client.application.config["DATA_FILES_DIR"] / dataset.managed_path
        assert dataset.file_encrypted
        assert stored_path.read_bytes() != content
        assert b"Private Name" not in stored_path.read_bytes()

    response = client.get(f"/datasets/{dataset.id}/download")
    assert response.status_code == 200
    assert response.data == content


def test_existing_owner_upload_is_encrypted_during_migration(client):
    content = b"policy_id,holder\nPOL-OLD,Private Name\n"
    login(client)
    upload_path = (
        client.application.config["OWNER_UPLOADS_DIR"] / "1" / "legacy.csv"
    )
    upload_path.parent.mkdir(parents=True)
    upload_path.write_bytes(content)
    with client.application.app_context():
        dataset = import_managed_file(
            client.application,
            upload_path,
            "owner_upload",
            owner="Анна Петрова",
            owner_id=1,
        )
        db.session.commit()
        dataset_id = dataset.id
        encrypt_owner_uploads(client.application)
        dataset = db.session.get(Dataset, dataset_id)
        assert dataset.file_encrypted
        assert upload_path.read_bytes() != content
    assert client.get(f"/datasets/{dataset_id}/download").data == content


def test_auditor_cannot_change_dataset(client):
    login(client, "auditor@insure.local", "auditor123")
    response = client.get("/datasets/new", follow_redirects=True)
    assert "нет права" in response.get_data(as_text=True)


def test_steward_cannot_register_dataset(client):
    login(client, "steward@insure.local", "steward123")
    response = client.get("/datasets/new", follow_redirects=True)
    assert "нет права" in response.get_data(as_text=True)
    assert "Регистрация набора" not in response.get_data(as_text=True)


def test_catalog_discovers_demo_directory_files_and_displays_all_metadata(client):
    demo_dir = client.application.config["DEMO_INSURE_DIR"]
    demo_dir.mkdir(parents=True, exist_ok=True)
    (demo_dir / "claims.csv").write_text(
        "claim_id,payout\nCLM-1,100\nCLM-2,200\n",
        encoding="utf-8",
    )
    login(client, "auditor@insure.local", "auditor123")
    response = client.get("/datasets")
    body = response.get_data(as_text=True)
    assert response.status_code == 200
    assert "claims.csv" in body
    assert "SHA-256" in body
    assert "Срок хранения" in body
    with client.application.app_context():
        dataset = Dataset.query.filter_by(name="claims.csv").first()
        assert dataset.source_kind == "demo"
        assert dataset.category == "Страховые случаи"
        assert dataset.owner == "Демонстрационные данные"


def test_dashboard_refresh_reimports_file_deleted_through_catalog(client):
    demo_dir = client.application.config["DEMO_INSURE_DIR"]
    demo_dir.mkdir(parents=True, exist_ok=True)
    sample_path = demo_dir / "claims.csv"
    sample_path.write_text("claim_id,payout\nCLM-1,100\n", encoding="utf-8")
    login(client, "admin@insure.local", "admin123")
    client.get("/datasets")
    with client.application.app_context():
        dataset = Dataset.query.filter_by(name="claims.csv").first()
        dataset_id = dataset.id

    deleted = client.post(f"/datasets/{dataset_id}/admin-delete", follow_redirects=True)
    assert "Файл удалён из хранилища" in deleted.get_data(as_text=True)
    assert not sample_path.exists()

    sample_path.write_text("claim_id,payout\nCLM-2,200\n", encoding="utf-8")
    dashboard = client.get("/?refresh=1")
    assert dashboard.status_code == 200
    assert "Обновить" in dashboard.get_data(as_text=True)
    catalog = client.get("/datasets")
    assert "claims.csv" in catalog.get_data(as_text=True)
    with client.application.app_context():
        dataset = db.session.get(Dataset, dataset_id)
        assert dataset.status == "active"
        assert dataset.records_count == 1
        assert dataset.checksum == hashlib.sha256(sample_path.read_bytes()).hexdigest()


def test_admin_can_archive_and_delete_files_from_archive_and_catalog(client):
    demo_dir = client.application.config["DEMO_INSURE_DIR"]
    demo_dir.mkdir(parents=True, exist_ok=True)
    sample_path = demo_dir / "admin_actions.csv"
    sample_path.write_text("id\n1\n", encoding="utf-8")
    login(client, "admin@insure.local", "admin123")
    client.get("/datasets")
    with client.application.app_context():
        dataset = Dataset.query.filter_by(name="admin_actions.csv").first()
        dataset_id = dataset.id

    catalog = client.get("/datasets").get_data(as_text=True)
    assert "Архивировать" in catalog
    assert "Удалить" in catalog
    client.post(f"/datasets/{dataset_id}/archive")
    archive = client.get("/archive").get_data(as_text=True)
    assert "Восстановить из архива" in archive
    assert "Удалить" in archive
    response = client.post(f"/archive/{dataset_id}/delete", follow_redirects=True)
    assert "Файл удалён из архива" in response.get_data(as_text=True)
    assert not sample_path.exists()
    with client.application.app_context():
        assert db.session.get(Dataset, dataset_id).status == "deleted"


def test_dashboard_anomaly_recommendation_names_affected_files(client):
    demo_dir = client.application.config["DEMO_INSURE_DIR"]
    demo_dir.mkdir(parents=True, exist_ok=True)
    (demo_dir / "claims_anomaly.csv").write_text(
        "claim_id,payout\nCLM-1,-10\n",
        encoding="utf-8",
    )
    login(client, "auditor@insure.local", "auditor123")
    body = client.get("/").get_data(as_text=True)
    assert "Проверить аномальные значения:" in body
    assert "Файлы: claims_anomaly.csv." in body


def test_auditor_exports_ecological_report_from_dashboard(client):
    login(client, "auditor@insure.local", "auditor123")
    dashboard = client.get("/")
    assert "Выгрузить отчёт об экологичности" in dashboard.get_data(as_text=True)
    response = client.get("/dashboard/export")
    report = response.get_data(as_text=True)
    assert response.status_code == 200
    assert response.mimetype == "text/csv"
    assert "Интегральный индекс экологичности" in report
    assert "Практические рекомендации" in report
    assert "Операция" not in report
    assert client.post("/dashboard/export").status_code == 405


def test_retention_creates_configured_deletion_request_and_requires_admin_approval(client):
    login(client)
    upload_file(client, "expired_claim.csv", b"claim_id\nCLM-OLD\n", "Страховые случаи")
    with client.application.app_context():
        dataset = Dataset.query.filter_by(name="expired_claim.csv").first()
        dataset.created_at = utc_now() - timedelta(days=10)
        rule = StorageRule.query.filter_by(category=dataset.category).first()
        rule.retention_days = 1
        rule.expiry_action = "deleted"
        db.session.commit()
        dataset_id = dataset.id
        file_path = client.application.config["DATA_FILES_DIR"] / dataset.managed_path

    client.get("/")
    with client.application.app_context():
        dataset = db.session.get(Dataset, dataset_id)
        lifecycle_request = LifecycleRequest.query.filter_by(
            dataset_id=dataset_id,
            action="deleted",
            status="pending",
        ).first()
        assert dataset.status == "active"
        assert lifecycle_request is not None
        assert lifecycle_request.requested_by == "system"
        assert AuditLog.query.filter_by(
            action="Запрос подтверждения удаления по сроку хранения"
        ).first() is not None
        request_id = lifecycle_request.id

    client.get("/logout")
    login(client, "admin@insure.local", "admin123")
    response = client.post(
        "/lifecycle",
        data={
            "dataset_id": str(dataset_id),
            "request_id": str(request_id),
            "action": "approve",
        },
        follow_redirects=True,
    )
    assert "Подтверждённая операция выполнена" in response.get_data(as_text=True)
    assert not file_path.exists()
    with client.application.app_context():
        assert db.session.get(Dataset, dataset_id).status == "deleted"
        assert AuditLog.query.filter_by(action="Исполнение подтверждённой операции").first()


def test_steward_storage_rule_is_editable_and_applies_to_new_uploads(client):
    login(client, "steward@insure.local", "steward123")
    page = client.get("/lifecycle").get_data(as_text=True)
    assert "Категория данных" in page
    assert "Срок хранения (в годах)" in page
    assert ">1.00<" not in page
    assert "Действие по истечении" in page
    assert "Редактировать" in page
    response = client.post(
        "/lifecycle",
        data={
            "action": "save_rule",
            "category": "Другое",
            "retention_years": "7",
            "expiry_action": "deleted",
        },
        follow_redirects=True,
    )
    assert "Правило хранения сохранено" in response.get_data(as_text=True)
    with client.application.app_context():
        rule = StorageRule.query.filter_by(category="Другое").first()
        assert rule.retention_days == 7 * 365
        assert rule.expiry_action == "deleted"

    client.get("/logout")
    login(client)
    upload_file(client, "rule_applied.csv", b"id\n1\n", "Другое")
    with client.application.app_context():
        dataset = Dataset.query.filter_by(name="rule_applied.csv").first()
        assert dataset.retention_days == 7 * 365


def test_expiry_archive_rule_creates_request_and_archives_only_after_approval(client):
    login(client)
    upload_file(client, "expired_archive.csv", b"id\n1\n", "Другое")
    with client.application.app_context():
        dataset = Dataset.query.filter_by(name="expired_archive.csv").first()
        dataset.created_at = utc_now() - timedelta(days=10)
        rule = StorageRule.query.filter_by(category="Другое").first()
        rule.retention_days = 1
        rule.expiry_action = "archive"
        dataset_id = dataset.id
        db.session.commit()

    client.get("/lifecycle")
    with client.application.app_context():
        dataset = db.session.get(Dataset, dataset_id)
        lifecycle_request = LifecycleRequest.query.filter_by(
            dataset_id=dataset_id,
            action="archive",
            status="pending",
        ).first()
        assert dataset.status == "active"
        assert lifecycle_request is not None
        request_id = lifecycle_request.id

    client.get("/logout")
    login(client, "admin@insure.local", "admin123")
    response = client.post(
        "/lifecycle",
        data={
            "dataset_id": str(dataset_id),
            "request_id": str(request_id),
            "action": "approve",
        },
        follow_redirects=True,
    )
    assert "Подтверждённая операция выполнена" in response.get_data(as_text=True)
    with client.application.app_context():
        assert db.session.get(Dataset, dataset_id).status == "archive"


def test_steward_can_confirm_duplicate_and_all_relevant_roles_see_confirmation(client):
    login(client)
    duplicate_content = b"policy_id,premium\nPOL-1,100\n"
    upload_file(client, "steward_duplicate_a.csv", duplicate_content)
    upload_file(client, "steward_duplicate_b.csv", duplicate_content)
    owner_before = client.get("/lifecycle").get_data(as_text=True)
    assert "Дубликат не подтвержден" in owner_before
    client.get("/logout")
    login(client, "admin@insure.local", "admin123")
    admin_before = client.get("/lifecycle").get_data(as_text=True)
    assert "Дубликат не подтвержден" in admin_before
    client.get("/logout")
    login(client, "steward@insure.local", "steward123")

    page = client.get("/lifecycle").get_data(as_text=True)
    assert "Каталогизация и проверки" not in page
    assert "Правила хранения" in page
    assert "Подтвердить дубликат" in page
    assert "Дубликат не подтвержден" in page
    with client.application.app_context():
        owner = User.query.filter_by(email="owner@insure.local").first()
        owner_datasets = Dataset.query.filter_by(owner_id=owner.id).all()
        duplicate_candidates = [
            item for item in redundancy_candidates(owner_datasets)
            if item["candidate_type"] == "Полный дубликат"
        ]
        assert duplicate_candidates
        duplicate_id = duplicate_candidates[0]["dataset_id"]
        duplicate_name = duplicate_candidates[0]["name"]

    confirmed = client.post(
        "/lifecycle",
        data={"dataset_id": str(duplicate_id), "action": "duplicate"},
        follow_redirects=True,
    )
    assert "Дубликат подтверждён" in confirmed.get_data(as_text=True)
    with client.application.app_context():
        duplicate = db.session.get(Dataset, duplicate_id)
        assert duplicate.duplicate_group == duplicate.checksum
    steward_page = client.get("/lifecycle").get_data(as_text=True)
    assert "Дубликат подтвержден" in steward_page
    client.get("/logout")
    login(client, "admin@insure.local", "admin123")
    admin_page = client.get("/lifecycle").get_data(as_text=True)
    assert duplicate_name in admin_page
    assert "Дубликат подтвержден" in admin_page
    client.get("/logout")
    login(client)
    owner_page = client.get("/lifecycle").get_data(as_text=True)
    assert duplicate_name in owner_page
    assert "Дубликат подтвержден" in owner_page
    assert "Подтвердить дубликат" not in owner_page


def test_full_incremental_backup_integrity_and_restore_dataset_file(client):
    demo_dir = client.application.config["DEMO_INSURE_DIR"]
    demo_dir.mkdir(parents=True, exist_ok=True)
    sample_path = demo_dir / "backup_claims.csv"
    sample_path.write_text("claim_id\nCLM-1\n", encoding="utf-8")
    login(client, "admin@insure.local", "admin123")
    client.get("/backup")
    full_page = client.post(
        "/backup",
        data={"action": "full"},
        follow_redirects=True,
    )
    assert "Резервная копия создана" in full_page.get_data(as_text=True)
    assert "История резервного копирования" in full_page.get_data(as_text=True)
    assert "Дата и время" in full_page.get_data(as_text=True)
    assert "Название файла (backup file)" in full_page.get_data(as_text=True)
    assert "Полное" in full_page.get_data(as_text=True)
    assert "SHA-256" in full_page.get_data(as_text=True)
    with client.application.app_context():
        full_name = sorted(
            path.name for path in client.application.config["BACKUP_DIR"].glob("*.zip")
        )[-1]

    sample_path.write_text("claim_id\nCLM-2\n", encoding="utf-8")
    client.get("/backup")
    client.post("/backup", data={"action": "incremental"})
    with client.application.app_context():
        incremental_name = sorted(
            path.name for path in client.application.config["BACKUP_DIR"].glob("*.zip")
        )[-1]
        backup_modified_at = Dataset.query.filter_by(name="backup_claims.csv").first().file_modified_at
    verified = client.post(
        "/backup",
        data={"action": "verify", "filename": incremental_name},
        follow_redirects=True,
    )
    assert "проверена" in verified.get_data(as_text=True)

    sample_path.write_text("claim_id\nCLM-CURRENT\n", encoding="utf-8")
    client.get("/datasets")
    restored = client.post(
        "/backup",
        data={"action": "restore", "filename": incremental_name},
        follow_redirects=True,
    )
    assert "восстановлено наборов" in restored.get_data(as_text=True)
    assert sample_path.read_text(encoding="utf-8") == "claim_id\nCLM-2\n"
    client.get("/datasets")
    with client.application.app_context():
        dataset = Dataset.query.filter_by(name="backup_claims.csv").first()
        assert dataset.checksum == hashlib.sha256(sample_path.read_bytes()).hexdigest()
        assert dataset.file_modified_at == backup_modified_at
    assert full_name.endswith("_full.zip")


def test_backup_verification_rejects_modified_file_content(client):
    demo_dir = client.application.config["DEMO_INSURE_DIR"]
    demo_dir.mkdir(parents=True, exist_ok=True)
    sample_path = demo_dir / "integrity_claim.csv"
    sample_path.write_bytes(b"claim_id\nCLM-1\n")
    login(client, "admin@insure.local", "admin123")
    client.post("/backup", data={"action": "full"})
    with client.application.app_context():
        backup_path = next(client.application.config["BACKUP_DIR"].glob("*.zip"))

    with zipfile.ZipFile(backup_path) as source:
        members = {
            name: source.read(name)
            for name in source.namelist()
        }
    file_member = next(name for name in members if name.startswith("files/"))
    members[file_member] = b"corrupted payload"
    with zipfile.ZipFile(backup_path, "w", compression=zipfile.ZIP_DEFLATED) as target:
        for name, content in members.items():
            target.writestr(name, content)

    response = client.post(
        "/backup",
        data={"action": "verify", "filename": backup_path.name},
        follow_redirects=True,
    )
    body = response.get_data(as_text=True).lower()
    assert "контрольная сумма файла не совпадает" in body
    assert "Операция завершена" not in response.get_data(as_text=True)


def test_missing_file_is_filtered_from_metrics_and_returns_as_active(client):
    login(client)
    client.post(
        "/datasets/new",
        data={
            "file": (io.BytesIO(b"a,b\n1,2\n"), "finance_sample.csv"),
            "category": "Финансовые данные",
            "description": "",
            "retention_years": "3",
        },
        content_type="multipart/form-data",
    )
    with client.application.app_context():
        dataset = Dataset.query.filter_by(name="finance_sample.csv").first()
        dataset_id = dataset.id
        saved_path = client.application.config["DATA_FILES_DIR"] / dataset.managed_path
        dataset.status = "archive"
        db.session.commit()
        saved_path.unlink()

    response = client.get("/datasets?status=missing")
    assert "finance_sample.csv" in response.get_data(as_text=True)
    with client.application.app_context():
        dataset = Dataset.query.filter_by(name="finance_sample.csv").first()
        missing_dataset_id = dataset.id
    edit_response = client.get(
        f"/datasets/{missing_dataset_id}/edit",
        follow_redirects=True,
    )
    assert "нельзя редактировать" in edit_response.get_data(as_text=True)
    dataset_document = (
        client.application.config["DOCUMENT_STORE_DIR"]
        / f"dataset_{dataset_id}.json"
    )
    assert json.loads(dataset_document.read_text(encoding="utf-8"))["status"] == "missing"
    with client.application.app_context():
        dataset = Dataset.query.filter_by(name="finance_sample.csv").first()
        assert dataset.status == "missing"
        assert dataset.previous_status == "archive"

    response = client.get("/")
    assert "0.0 МБ" in response.get_data(as_text=True)
    with client.application.app_context():
        saved_path.write_bytes(b"a,b\n1,2\n")
    client.get("/datasets")
    with client.application.app_context():
        dataset = Dataset.query.filter_by(name="finance_sample.csv").first()
        assert dataset.status == "active"
        assert dataset.previous_status is None
    assert json.loads(dataset_document.read_text(encoding="utf-8"))["status"] == "active"


def test_file_timestamps_are_stored_as_utc_and_displayed_in_fixed_utc_plus_three(client):
    demo_dir = client.application.config["DEMO_INSURE_DIR"]
    demo_dir.mkdir(parents=True, exist_ok=True)
    sample_path = demo_dir / "utc_claims.csv"
    sample_path.write_text("claim_id\nCLM-UTC\n", encoding="utf-8")
    login(client, "auditor@insure.local", "auditor123")
    client.get("/datasets")

    with client.application.app_context():
        dataset = Dataset.query.filter_by(name="utc_claims.csv").first()
        expected = utc_from_timestamp(sample_path.stat().st_ctime)
        assert dataset.created_at == expected
        assert dataset.timestamps_version == 1
        assert format_local_time(datetime(2026, 12, 20, 1, 16)) == "20.12.2026 04:16"


def test_legacy_file_timestamps_are_migrated_from_local_time_to_utc(client):
    demo_dir = client.application.config["DEMO_INSURE_DIR"]
    demo_dir.mkdir(parents=True, exist_ok=True)
    sample_path = demo_dir / "legacy_time.csv"
    sample_path.write_text("claim_id\nCLM-OLD\n", encoding="utf-8")
    login(client, "auditor@insure.local", "auditor123")
    client.get("/datasets")
    stat = sample_path.stat()
    expected_created = utc_from_timestamp(stat.st_ctime)
    expected_modified = utc_from_timestamp(stat.st_mtime)
    expected_accessed = utc_from_timestamp(stat.st_atime)

    with client.application.app_context():
        dataset = Dataset.query.filter_by(name="legacy_time.csv").first()
        metadata_updated_at = dataset.updated_at
        dataset.created_at = datetime.fromtimestamp(stat.st_ctime)
        dataset.file_modified_at = datetime.fromtimestamp(stat.st_mtime)
        dataset.last_accessed_at = datetime.fromtimestamp(stat.st_atime)
        dataset.timestamps_version = 0
        db.session.commit()
        dataset_id = dataset.id
        assert reconcile_managed_files(client.application)
        dataset = db.session.get(Dataset, dataset_id)
        assert dataset.created_at == expected_created
        assert dataset.file_modified_at == expected_modified
        assert dataset.last_accessed_at == expected_accessed
        assert dataset.timestamps_version == 1
        assert dataset.updated_at == metadata_updated_at


def test_archive_is_separate_read_only_and_admin_can_restore_it(client):
    demo_dir = client.application.config["DEMO_INSURE_DIR"]
    demo_dir.mkdir(parents=True, exist_ok=True)
    (demo_dir / "archived_claims.csv").write_text("claim_id\nCLM-ARCHIVE\n", encoding="utf-8")
    login(client)
    client.get("/datasets")
    with client.application.app_context():
        dataset = Dataset.query.filter_by(name="archived_claims.csv").first()
        dataset.status = "archive"
        dataset_id = dataset.id
        db.session.commit()

    catalog = client.get("/datasets").get_data(as_text=True)
    assert "archived_claims.csv" not in catalog
    archive_page = client.get("/archive")
    assert "archived_claims.csv" in archive_page.get_data(as_text=True)
    assert client.get(f"/datasets/{dataset_id}/download").status_code == 200
    assert client.get(f"/datasets/{dataset_id}/edit", follow_redirects=True).status_code == 200
    with client.application.app_context():
        assert db.session.get(Dataset, dataset_id).status == "archive"

    client.get("/logout")
    login(client, "admin@insure.local", "admin123")
    response = client.post(f"/archive/{dataset_id}/restore", follow_redirects=True)
    assert "Файл восстановлен" in response.get_data(as_text=True)
    with client.application.app_context():
        assert db.session.get(Dataset, dataset_id).status == "active"
    assert "archived_claims.csv" in client.get("/datasets").get_data(as_text=True)


def test_archive_search_filter_and_sort_use_metadata(client):
    demo_dir = client.application.config["DEMO_INSURE_DIR"]
    demo_dir.mkdir(parents=True, exist_ok=True)
    (demo_dir / "archive_policy_small.csv").write_text("policy_id\nP-1\n", encoding="utf-8")
    (demo_dir / "archive_policy_large.csv").write_text(
        "policy_id\n" + "P-2\n" * 50,
        encoding="utf-8",
    )
    (demo_dir / "archive_claim_large.csv").write_text(
        "claim_id\n" + "C-1\n" * 80,
        encoding="utf-8",
    )
    login(client, "auditor@insure.local", "auditor123")

    response = client.get(
        "/archive?q=ПОЛИСЫ&category=Договоры+страхования+(полисы)&sort=size"
    )
    body = response.get_data(as_text=True)
    assert response.status_code == 200
    assert "archive_policy_large.csv" in body
    assert "archive_policy_small.csv" in body
    assert "archive_claim_large.csv" not in body
    assert body.index("archive_policy_large.csv") < body.index("archive_policy_small.csv")


def test_dashboard_explains_csv_scope_quality_fallback_and_metric_calculations(client):
    login(client)
    upload_file(
        client,
        "claim_document.pdf",
        b"%PDF-1.7\nsynthetic document\n%%EOF",
        "Документы клиентов",
    )

    response = client.get("/")
    body = response.get_data(as_text=True)
    assert response.status_code == 200
    assert "Не рассчитывается: в выбранных данных нет распознанных CSV-ячеек" in body
    assert "не-CSV файлы исключены" in body
    assert "по умолчанию 90%" in body
    assert "Сжимаемость:" in body
    assert "Показать расчёты и смысл показателей" in body
    assert 'class="score-ring"' not in body
    assert "Единая взвешенная оценка экологичности по шкале от 0 до 100" in body
    assert "История интегрального индекса" not in body
    assert "Ось Y — единая шкала 0–100%" in body


def test_unexpected_and_invalid_requests_show_application_error_pages(client):
    @client.application.get("/test-internal-error")
    def deliberate_internal_error():
        raise RuntimeError("test-only failure")

    not_found = client.get("/page-that-does-not-exist")
    assert not_found.status_code == 404
    assert "Страница не найдена" in not_found.get_data(as_text=True)
    assert "The requested URL was not found" not in not_found.get_data(as_text=True)

    method_not_allowed = client.put("/login")
    assert method_not_allowed.status_code == 405
    assert "Действие недоступно" in method_not_allowed.get_data(as_text=True)

    login(client)
    bad_request = client.post(
        "/lifecycle",
        data={"dataset_id": "", "action": "archive"},
    )
    assert bad_request.status_code == 400
    assert "Некорректный запрос" in bad_request.get_data(as_text=True)

    client.application.config["MAX_CONTENT_LENGTH"] = 64
    too_large = client.post(
        "/datasets/new",
        data={
            "file": (io.BytesIO(b"x" * 2048), "too_large.pdf"),
            "category": "Документы клиентов",
            "retention_years": "1",
        },
        content_type="multipart/form-data",
    )
    assert too_large.status_code == 413
    assert "Файл слишком большой" in too_large.get_data(as_text=True)

    client.application.config["PROPAGATE_EXCEPTIONS"] = False
    internal_error = client.get("/test-internal-error")
    assert internal_error.status_code == 500
    assert "Внутренняя ошибка" in internal_error.get_data(as_text=True)
    assert "test-only failure" not in internal_error.get_data(as_text=True)


def test_owner_can_edit_only_metadata_and_filters_work(client):
    login(client)
    client.post(
        "/datasets/new",
        data={
            "file": (io.BytesIO(b"policy_id,premium\nPOL-1,1200\n"), "policy.csv"),
            "category": "Другое",
            "description": "",
            "retention_years": "1",
        },
        content_type="multipart/form-data",
    )
    with client.application.app_context():
        dataset = Dataset.query.filter_by(name="policy.csv").first()
        dataset_id = dataset.id
    response = client.post(
        f"/datasets/{dataset_id}/edit",
        data={
            "category": "Договоры страхования (полисы)",
            "description": "Проверенный файл",
            "retention_years": "100",
        },
        follow_redirects=True,
    )
    assert "policy.csv" in response.get_data(as_text=True)
    with client.application.app_context():
        dataset = db.session.get(Dataset, dataset_id)
        assert dataset.category == "Договоры страхования (полисы)"
        assert dataset.description == "Проверенный файл"
        assert dataset.retention_days == 365
    response = client.get("/datasets?status=active&category=Договоры+страхования+(полисы)")
    assert "policy.csv" in response.get_data(as_text=True)


def test_dashboard_records_sqlite_metric_history(client):
    login(client)
    response = client.get("/")
    assert response.status_code == 200
    assert "Динамика экологических метрик" in response.get_data(as_text=True)
    assert "Объём по типам файлов" in response.get_data(as_text=True)
    assert "Объём по подразделениям" in response.get_data(as_text=True)
    with client.application.app_context():
        snapshot = MetricSnapshot.query.first()
        assert snapshot is not None
        distributions = json.loads(snapshot.category_volumes_json)
        assert {"categories", "types", "departments"} <= distributions.keys()


def test_admin_sets_storage_cost_and_energy_coefficients(client):
    login(client, "steward@insure.local", "steward123")
    response = client.get("/admin/storage-metrics", follow_redirects=True)
    assert "нет права" in response.get_data(as_text=True)

    client.get("/logout")
    login(client, "admin@insure.local", "admin123")
    response = client.get("/admin/storage-metrics")
    assert response.status_code == 200
    response = client.post(
        "/admin/storage-metrics",
        data={
            "price_per_gb_month": "12.5",
            "kwh_per_gb_month": "0.007",
            "price_source": "Тестовый тариф",
            "energy_source": "Показатель тестовой инфраструктуры",
        },
        follow_redirects=True,
    )
    assert "Показатели стоимости и энергопотребления обновлены" in response.get_data(as_text=True)
    with client.application.app_context():
        setting = db.session.get(StorageMetricSetting, 1)
        assert setting.price_per_gb_month == 12.5
        assert setting.kwh_per_gb_month == 0.007
        assert setting.price_source == "Тестовый тариф"
    dashboard = client.get("/").get_data(as_text=True)
    assert "Энергопотребление хранения" in dashboard
    assert "Тестовый тариф" in dashboard


def test_owner_dashboard_snapshot_contains_only_owned_file_scope(client):
    login(client)
    upload_file(client, "my_claims.csv", b"claim_id\nCLM-OWN\n")
    upload_file(client, "other_claims.csv", b"claim_id\n" + b"X" * 2048)
    with client.application.app_context():
        other_owner = User.query.filter_by(email="steward@insure.local").first()
        other_dataset = Dataset.query.filter_by(name="other_claims.csv").first()
        other_dataset.owner_id = other_owner.id
        db.session.commit()

    page = client.get("/").get_data(as_text=True)
    assert "Пользователи системы" not in page
    with client.application.app_context():
        owner = User.query.filter_by(email="owner@insure.local").first()
        snapshot = MetricSnapshot.query.filter_by(scope_user_id=owner.id).order_by(MetricSnapshot.id.desc()).first()
        assert snapshot.dataset_count == 1
        metrics = json.loads(snapshot.metrics_json)
        assert metrics["total_mb"] < 0.01


def test_file_types_use_extensions_and_content_signatures(client):
    login(client)
    pdf_content = b"%PDF-1.7\nsynthetic PDF payload\n%%EOF"
    upload_file(client, "claim_document.pdf", pdf_content, "Документы клиентов")
    upload_file(client, "signature_only", pdf_content, "Документы клиентов")
    upload_file(
        client,
        "image.data",
        b"\x89PNG\r\n\x1a\n" + b"\x00" * 24,
        "Документы клиентов",
    )
    with client.application.app_context():
        legacy_pdf = Dataset.query.filter_by(name="claim_document.pdf").first()
        legacy_pdf.file_type = "UNKNOWN"
        legacy_pdf.mime_type = None
        db.session.commit()
    client.get("/datasets")

    with client.application.app_context():
        by_name = {
            item.name: item
            for item in Dataset.query.filter(
                Dataset.name.in_(("claim_document.pdf", "signature_only", "image.data"))
            ).all()
        }
        assert by_name["claim_document.pdf"].file_type == "PDF"
        assert by_name["claim_document.pdf"].mime_type == "application/pdf"
        assert by_name["signature_only"].file_type == "PDF"
        assert by_name["signature_only"].mime_type == "application/pdf"
        assert by_name["image.data"].file_type == "PNG"
        assert by_name["image.data"].mime_type == "image/png"


def test_file_preview_is_inline_and_updates_access_for_any_role(client):
    login(client)
    content = b"%PDF-1.7\nreadable test document\n%%EOF"
    upload_file(client, "reader.pdf", content, "Документы клиентов")
    with client.application.app_context():
        dataset = Dataset.query.filter_by(name="reader.pdf").first()
        dataset_id = dataset.id
        dataset.last_accessed_at = datetime(2020, 1, 1)
        metadata_updated_at = dataset.updated_at
        db.session.commit()

    client.get("/logout")
    login(client, "auditor@insure.local", "auditor123")
    response = client.get(f"/datasets/{dataset_id}/view")

    assert response.status_code == 200
    assert response.mimetype == "application/pdf"
    assert response.headers["Content-Disposition"].startswith("inline;")
    assert response.data == content
    with client.application.app_context():
        dataset = db.session.get(Dataset, dataset_id)
        assert dataset.last_accessed_at > datetime(2020, 1, 1)
        assert dataset.updated_at == metadata_updated_at


def test_metadata_editor_only_changes_allowed_fields(client):
    login(client)
    upload_file(client, "before.csv", b"a,b\n1,2\n")
    with client.application.app_context():
        dataset = Dataset.query.filter_by(name="before.csv").first()
        dataset_id = dataset.id
        old_access = datetime(2020, 1, 1)
        dataset.last_accessed_at = old_access
        dataset.updated_at = old_access
        db.session.commit()

    with client.application.app_context():
        dataset = db.session.get(Dataset, dataset_id)
        expected_md5 = dataset.md5_checksum
        expected_sha256 = dataset.checksum
    page = client.get(f"/datasets/{dataset_id}/edit").get_data(as_text=True)
    assert "Контрольная сумма MD5" in page
    assert "Контрольная сумма SHA-256" in page
    assert expected_md5 in page
    assert expected_sha256 in page
    assert "name=\"checksum\"" not in page
    assert "name=\"owner\"" not in page
    assert "name=\"retention_years\"" not in page

    client.post(
        f"/datasets/{dataset_id}/edit",
        data={
            "name": "after.csv",
            "description": "обновлённое описание",
            "category": "Страховые случаи",
            "department": "Урегулирование убытков",
            "retention_years": "9",
            "owner": "Подмена владельца",
            "mime_type": "text/html",
            "checksum": "подмена",
        },
    )

    with client.application.app_context():
        dataset = db.session.get(Dataset, dataset_id)
        assert dataset.name == "after.csv"
        assert dataset.description == "обновлённое описание"
        assert dataset.category == "Страховые случаи"
        assert dataset.department == "Урегулирование убытков"
        assert dataset.retention_days == 365
        assert dataset.owner != "Подмена владельца"
        assert dataset.mime_type != "text/html"
        assert dataset.checksum != "подмена"
        assert dataset.updated_at > old_access
        assert dataset.last_accessed_at == old_access


def test_admin_can_edit_demo_metadata_but_not_owner_uploads(client):
    demo_path = client.application.config["DEMO_INSURE_DIR"] / "demo_policy.csv"
    demo_path.write_text("policy_id\nPOL-1\n", encoding="utf-8")
    login(client, "admin@insure.local", "admin123")
    client.get("/datasets")
    with client.application.app_context():
        demo = Dataset.query.filter_by(name="demo_policy.csv").first()
        demo_id = demo.id

    response = client.post(
        f"/datasets/{demo_id}/edit",
        data={
            "name": "renamed_demo_policy.csv",
            "description": "обновлённые демо-метаданные",
            "category": "Договоры страхования (полисы)",
            "department": "Страхование",
            "retention_years": "12",
        },
        follow_redirects=True,
    )
    assert "renamed_demo_policy.csv" in response.get_data(as_text=True)
    with client.application.app_context():
        demo = db.session.get(Dataset, demo_id)
        assert demo.name == "renamed_demo_policy.csv"
        assert demo.description == "обновлённые демо-метаданные"

        owner = User.query.filter_by(email="owner@insure.local").first()
        owner_file = Dataset(
            name="private.csv",
            category="Другое",
            source_type="Локальный файл",
            owner=owner.full_name,
            owner_id=owner.id,
            file_type="CSV",
            checksum="private-checksum",
        )
        db.session.add(owner_file)
        db.session.commit()
        owner_file_id = owner_file.id

    response = client.get(f"/datasets/{owner_file_id}/edit", follow_redirects=True)
    assert "только демонстрационных файлов" in response.get_data(as_text=True)


def test_catalog_search_is_unicode_case_insensitive_and_access_sort_is_desc(client):
    login(client)
    upload_file(client, "older.csv", b"a\n1\n", "Страховые случаи")
    upload_file(client, "newer.csv", b"a\n2\n", "Страховые случаи")
    with client.application.app_context():
        older = Dataset.query.filter_by(name="older.csv").first()
        newer = Dataset.query.filter_by(name="newer.csv").first()
        older.last_accessed_at = datetime(2022, 1, 1)
        newer.last_accessed_at = datetime(2025, 1, 1)
        db.session.commit()

    response = client.get("/datasets?q=страховые+случаи")
    body = response.get_data(as_text=True)
    assert "older.csv" in body
    assert "newer.csv" in body
    response = client.get("/datasets?sort=date")
    body = response.get_data(as_text=True)
    assert body.index(">newer.csv</a>") < body.index(">older.csv</a>")


def test_owner_lifecycle_excludes_demo_and_legacy_seed_rows(client):
    login(client)
    with client.application.app_context():
        legacy = Dataset(
            name="Полисы ОСАГО 2025",
            category="Договоры страхования (полисы)",
            source_type="Синтетический набор",
            owner="Анна Петрова",
            file_type="CSV",
            checksum="legacy-checksum",
            owner_id=None,
        )
        db.session.add(legacy)
        db.session.commit()
        demo_dir = client.application.config["DEMO_INSURE_DIR"]
        (demo_dir / "archive_old_claims.csv").write_text("claim_id\nCLM-1\n", encoding="utf-8")

    response = client.get("/lifecycle")
    body = response.get_data(as_text=True)
    assert "Полисы ОСАГО 2025" not in body
    assert "archive_old_claims.csv" not in body


def test_owner_can_request_action_for_detected_duplicate_candidate(client):
    login(client)
    duplicate_content = b"policy_id,premium\nPOL-1,100\n"
    upload_file(client, "policy_records.csv", duplicate_content, "Договоры страхования (полисы)")
    upload_file(client, "policy_records_copy.csv", duplicate_content, "Договоры страхования (полисы)")
    page = client.get("/lifecycle").get_data(as_text=True)
    assert "Полный дубликат" in page
    with client.application.app_context():
        owner_id = User.query.filter_by(email="owner@insure.local").first().id
        owner_files = Dataset.query.filter_by(owner_id=owner_id).all()
        candidate_id = next(
            item["dataset_id"]
            for item in redundancy_candidates(owner_files)
            if item["candidate_type"] == "Полный дубликат"
        )

    client.post(
        "/lifecycle",
        data={"dataset_id": str(candidate_id), "action": "archive"},
        follow_redirects=True,
    )
    with client.application.app_context():
        request = LifecycleRequest.query.filter_by(dataset_id=candidate_id, action="archive").first()
        assert request is not None
        assert request.status == "pending"


def test_admin_can_archive_restore_and_delete_candidate_files(client):
    demo_dir = client.application.config["DEMO_INSURE_DIR"]
    demo_dir.mkdir(parents=True, exist_ok=True)
    content = b"policy_id,premium\nPOL-DEMO,150\n"
    (demo_dir / "candidate_policy_a.csv").write_bytes(content)
    (demo_dir / "candidate_policy_b.csv").write_bytes(content)
    login(client, "admin@insure.local", "admin123")
    client.get("/lifecycle")
    with client.application.app_context():
        files = Dataset.query.filter(Dataset.name.in_(("candidate_policy_a.csv", "candidate_policy_b.csv"))).all()
        candidate_ids = {
            item["dataset_id"]
            for item in redundancy_candidates(files)
            if item["candidate_type"] == "Полный дубликат"
        }
        assert len(candidate_ids) == 1
        candidate_id = candidate_ids.pop()

    response = client.post(
        "/lifecycle",
        data={"dataset_id": str(candidate_id), "action": "archive_candidate"},
        follow_redirects=True,
    )
    assert "Файл архивирован" in response.get_data(as_text=True)
    with client.application.app_context():
        candidate = db.session.get(Dataset, candidate_id)
        assert candidate.status == "archive"
    assert "candidate_policy_" in client.get("/archive").get_data(as_text=True)

    client.post(f"/archive/{candidate_id}/restore")
    with client.application.app_context():
        candidate = db.session.get(Dataset, candidate_id)
        assert candidate.status == "active"
        candidate_path = client.application.config["DATA_FILES_DIR"] / candidate.managed_path
    response = client.post(
        "/lifecycle",
        data={"dataset_id": str(candidate_id), "action": "delete_candidate"},
        follow_redirects=True,
    )
    assert "Файл удалён" in response.get_data(as_text=True)
    assert not candidate_path.exists()
    with client.application.app_context():
        assert db.session.get(Dataset, candidate_id).status == "deleted"


def test_redundancy_candidates_cover_duplicates_versions_and_dark_data():
    now = datetime(2025, 1, 1)

    def file_record(dataset_id, name, checksum, size_mb, modified, accessed, status="active"):
        return SimpleNamespace(
            id=dataset_id,
            name=name,
            owner="Демонстрационные данные",
            status=status,
            managed_path=f"demo_insure/{name}",
            checksum=checksum,
            size_mb=size_mb,
            file_modified_at=modified,
            created_at=modified,
            last_accessed_at=accessed,
            retention_days=3650,
            total_cells_count=0,
            empty_cells_count=0,
            anomaly_count=0,
            records_count=0,
            validation_failures=0,
            quality_score=0.9,
            compressed_size_bytes=0,
        )

    files = [
        file_record(1, "policy_records.csv", "duplicate-hash", 2, now, now),
        file_record(2, "policy_records_copy.csv", "duplicate-hash", 2, now, now, "archive"),
        file_record(3, "claims_2024.csv", "old-version", 3, datetime(2024, 1, 1), now),
        file_record(4, "claims_2025.csv", "new-version", 4, datetime(2025, 1, 1), now),
        file_record(5, "finance_summary.csv", "dark-file", 1, now, datetime(2020, 1, 1)),
    ]

    candidates = redundancy_candidates(files, now=now)
    metrics = calculate_metrics(files)
    candidate_types = {item["candidate_type"] for item in candidates}

    assert {"Полный дубликат", "Возможная старая версия", "Тёмные данные"} <= candidate_types
    assert metrics["duplicate_count"] == 2
    assert metrics["extra_duplicate_count"] == 1
    assert metrics["duplicate_pct"] == 40
    assert next(item for item in candidates if item["dataset_id"] == 2)["estimated_freed_kb"] == 2048
    assert next(item for item in candidates if item["dataset_id"] == 3)["estimated_freed_kb"] == 3072
    assert next(item for item in candidates if item["dataset_id"] == 5)["estimated_freed_kb"] == 1024


def test_metrics_explain_freshness_age_and_compression_for_non_csv_files():
    now = utc_now()
    pdf = SimpleNamespace(
        id=1,
        name="claim.pdf",
        checksum="pdf-checksum",
        size_bytes=1000,
        size_mb=1000 / (1024 * 1024),
        compressed_size_bytes=800,
        created_at=now - timedelta(days=200),
        last_accessed_at=None,
        retention_days=365,
        quality_score=0.9,
        total_cells_count=0,
        empty_cells_count=0,
        anomaly_count=0,
        records_count=0,
        validation_failures=0,
    )

    metrics = calculate_metrics([pdf])

    assert metrics["total_cells"] == 0
    assert metrics["anomaly_pct"] == 0
    assert metrics["quality"] == 90
    assert metrics["quality_fallback_score"] == 90
    assert metrics["inactive_count"] == 1
    assert metrics["inactive_pct"] == 100
    assert metrics["freshness"] == 70
    assert metrics["mean_age_days"] == metrics["max_age_days"] == 200
    assert metrics["compression_input_bytes"] == 1000
    assert metrics["compressed_output_bytes"] == 800
    assert metrics["compression_saving_kb"] == 0.195
    assert metrics["compressibility_pct"] == 20


def test_cost_forecast_counts_duplicate_and_compression_savings_once():
    now = utc_now()
    files = [
        SimpleNamespace(
            size_mb=1.0,
            checksum="same-content",
            last_accessed_at=now,
            compressed_size_bytes=512 * 1024,
        )
        for _ in range(2)
    ]

    cost = calculate_cost(files, price_per_gb=10, kwh_per_gb=0.2)

    assert cost["potential_saving_mb"] == 1.5
    assert cost["waste_cost"] <= cost["monthly_cost"]
    assert cost["duplicate_mb"] == 1.0
    assert cost["monthly_energy"] == round(2 / 1024 * 0.2, 9)
    assert cost["duplicate_energy"] == round(1 / 1024 * 0.2, 12)


def test_only_admin_can_open_role_management(client):
    login(client, "steward@insure.local", "steward123")
    response = client.get("/admin/users", follow_redirects=True)
    assert "нет права" in response.get_data(as_text=True)
    assert "Пользователи и роли" not in response.get_data(as_text=True)

    login(client, "admin@insure.local", "admin123")
    response = client.get("/admin/users")
    assert response.status_code == 200
    assert "Пользователи и роли" in response.get_data(as_text=True)


def test_passwords_are_password_hashes(client):
    with client.application.app_context():
        user = User.query.filter_by(email="owner@insure.local").first()
        assert user.password_hash.startswith(("pbkdf2:", "scrypt:", "sha256:"))
        assert check_password_hash(user.password_hash, "owner123")
        assert user.password_hash != "owner123"


def test_primary_admin_role_is_restored_and_cannot_be_changed(client):
    with client.application.app_context():
        admin = User.query.filter_by(email="admin@insure.local").first()
        admin.role = "steward"
        db.session.commit()
        assert check_password_hash(admin.password_hash, "admin123")
        admin_id = admin.id
        ensure_primary_admin()
        assert admin.role == "admin"

    login(client, "admin@insure.local", "admin123")
    response = client.post(
        "/admin/users",
        data={"action": "change_role", "user_id": admin_id, "role": "steward"},
        follow_redirects=True,
    )
    assert "роль главного администратора изменить нельзя" in response.get_data(as_text=True).lower()
    assert "Главный администратор — роль закреплена" in response.get_data(as_text=True)


def test_admin_can_create_user_with_selected_role_and_password(client):
    login(client, "admin@insure.local", "admin123")
    response = client.post(
        "/admin/users",
        data={
            "action": "create_user",
            "full_name": "Новый сотрудник",
            "email": "new.user@insure.local",
            "temporary_password": "temporary123",
            "role": "auditor",
        },
        follow_redirects=True,
    )
    assert response.status_code == 200
    assert "Пользователь создан" in response.get_data(as_text=True)
    with client.application.app_context():
        user = User.query.filter_by(email="new.user@insure.local").first()
        assert user.role == "auditor"
        assert check_password_hash(user.password_hash, "temporary123")

    new_client = client.application.test_client()
    response = login(new_client, "new.user@insure.local", "temporary123")
    assert response.status_code == 200


def test_admin_can_change_role_of_another_admin(client):
    login(client, "admin@insure.local", "admin123")
    with client.application.app_context():
        other_admin = User(
            full_name="Другой администратор",
            email="another.admin@insure.local",
            password_hash="unused-hash",
            role="admin",
        )
        db.session.add(other_admin)
        db.session.commit()
        user_id = other_admin.id

    response = client.post(
        "/admin/users",
        data={"action": "change_role", "user_id": user_id, "role": "steward"},
        follow_redirects=True,
    )
    assert response.status_code == 200
    with client.application.app_context():
        assert db.session.get(User, user_id).role == "steward"


@pytest.mark.parametrize(
    ("email", "password"),
    [
        ("owner@insure.local", "owner123"),
        ("steward@insure.local", "steward123"),
        ("admin@insure.local", "admin123"),
        ("auditor@insure.local", "auditor123"),
    ],
)
def test_every_role_can_change_own_password(client, email, password):
    login(client, email, password)
    response = client.post(
        "/profile",
        data={
            "current_password": password,
            "new_password": "changed123",
            "confirm_password": "changed123",
        },
        follow_redirects=True,
    )
    assert response.status_code == 200
    assert "Пароль успешно изменён" in response.get_data(as_text=True)
    with client.application.app_context():
        user = User.query.filter_by(email=email).first()
        assert check_password_hash(user.password_hash, "changed123")
        assert user.password_hash != "changed123"