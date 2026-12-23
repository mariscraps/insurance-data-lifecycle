"""Прикладные сервисы: метрики, рекомендации, JSON-документное хранилище и backup."""

import hashlib
import csv
import io
import json
import logging
import mimetypes
import os
import re
import uuid
import zipfile
import zlib
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path

from extensions import db
from models import AuditLog, Dataset, LifecycleRequest, MetricSnapshot, StorageRule
from security import encrypt_file, is_encrypted_file, read_file
from time_utils import utc_from_timestamp, utc_now, format_local_time


logger = logging.getLogger(__name__)
MIB = 1024 * 1024
KIB = 1024
VERSION_PREFIX = re.compile(
    r"^(?:(?:archive|old|backup|резерв(?:ная)?|стар(?:ый|ая)?)[\s._-]+)+",
    re.IGNORECASE,
)
VERSION_SUFFIX = re.compile(
    r"(?:[\s._-]+(?:copy|копия|version|версия|v|ver)[\s._-]*\d*"
    r"|[\s._-]+(?:old|archive|архив|backup|резерв(?:ная)?|final|new)"
    r"|[\s._-]+(?:19|20)\d{2}(?:\d{2}(?:\d{2})?)?)$",
    re.IGNORECASE,
)

DATA_CATEGORIES = (
    "Договоры страхования (полисы)",
    "Страховые случаи",
    "Документы клиентов",
    "Финансовые данные",
    "Справочники клиентов",
    "Отчётность и аналитика",
    "Логи и системные данные",
    "Другое",
)
DATA_DEPARTMENTS = (
    "Страхование",
    "Урегулирование убытков",
    "Клиентский сервис",
    "Финансы",
    "Аналитика",
    "ИТ и системное администрирование",
    "Не указано",
)

CATEGORY_DEPARTMENTS = {
    "Договоры страхования (полисы)": "Страхование",
    "Страховые случаи": "Урегулирование убытков",
    "Документы клиентов": "Клиентский сервис",
    "Финансовые данные": "Финансы",
    "Справочники клиентов": "Клиентский сервис",
    "Отчётность и аналитика": "Аналитика",
    "Логи и системные данные": "ИТ и системное администрирование",
    "Другое": "Не указано",
}

CATEGORY_HINTS = {
    "reference": "Справочники клиентов",
    "справоч": "Справочники клиентов",
    "policy": "Договоры страхования (полисы)",
    "polis": "Договоры страхования (полисы)",
    "полис": "Договоры страхования (полисы)",
    "contract": "Договоры страхования (полисы)",
    "claim": "Страховые случаи",
    "убыт": "Страховые случаи",
    "случ": "Страховые случаи",
    "client": "Документы клиентов",
    "клиент": "Документы клиентов",
    "finance": "Финансовые данные",
    "финанс": "Финансовые данные",
    "report": "Отчётность и аналитика",
    "отчет": "Отчётность и аналитика",
    "отчёт": "Отчётность и аналитика",
    "analytic": "Отчётность и аналитика",
    "log": "Логи и системные данные",
    "лог": "Логи и системные данные",
}


def inventory_path(app, dataset_id):
    return Path(app.config["DOCUMENT_STORE_DIR"]) / f"dataset_{dataset_id}.json"


def dataset_size_bytes(dataset):
    size_bytes = getattr(dataset, "size_bytes", None)
    if size_bytes is not None and (size_bytes > 0 or not getattr(dataset, "size_mb", 0)):
        return max(0, int(size_bytes))
    return max(0, round(getattr(dataset, "size_mb", 0) * MIB))


def save_document(app, dataset):
    """Сохраняет метаданные в MongoDB; JSON-файл остаётся локальным резервным слепком."""
    document = {
        "dataset_id": dataset.id,
        "name": dataset.name,
        "category": dataset.category,
        "source_type": dataset.source_type,
        "checksum": dataset.checksum,
        "captured_at": utc_now().isoformat(),
        "owner": dataset.owner,
        "description": dataset.description,
        "managed_path": dataset.managed_path,
        "status": dataset.status,
        "retention_days": dataset.retention_days,
        "md5_checksum": dataset.md5_checksum,
        "created_at": dataset.created_at.isoformat() if dataset.created_at else None,
        "file_modified_at": dataset.file_modified_at.isoformat() if dataset.file_modified_at else None,
        "last_accessed_at": dataset.last_accessed_at.isoformat() if dataset.last_accessed_at else None,
        "updated_at": dataset.updated_at.isoformat() if dataset.updated_at else None,
        "department": dataset.department,
        "compressed_size_bytes": dataset.compressed_size_bytes,
        "size_bytes": dataset_size_bytes(dataset),
        "mime_type": dataset.mime_type or "application/octet-stream",
        "metadata": {
            "type": dataset.file_type,
            "mime_type": dataset.mime_type or "application/octet-stream",
            "size_mb": dataset.size_mb,
            "records": dataset.records_count,
        },
    }
    inventory_path(app, dataset.id).write_text(json.dumps(document, ensure_ascii=False, indent=2), encoding="utf-8")
    if not app.config.get("MONGO_SYNC_ENABLED", True):
        return
    try:
        from pymongo import MongoClient
        from pymongo.errors import PyMongoError

        client = MongoClient(app.config["MONGO_URI"], serverSelectionTimeoutMS=500)
        with client:
            client.admin.command("ping")
            collection = client[app.config["MONGO_DB"]][app.config["MONGO_COLLECTION"]]
            collection.replace_one({"dataset_id": dataset.id}, document, upsert=True)
    except PyMongoError:
        logger.warning("MongoDB metadata sync failed for dataset_id=%s", dataset.id, exc_info=True)


def delete_document(app, dataset_id):
    """Remove a metadata projection after its SQLite dataset row is removed."""
    snapshot = inventory_path(app, dataset_id)
    if snapshot.is_file():
        snapshot.unlink()
    if not app.config.get("MONGO_SYNC_ENABLED", True):
        return
    try:
        from pymongo import MongoClient
        from pymongo.errors import PyMongoError

        client = MongoClient(app.config["MONGO_URI"], serverSelectionTimeoutMS=500)
        with client:
            client.admin.command("ping")
            collection = client[app.config["MONGO_DB"]][app.config["MONGO_COLLECTION"]]
            collection.delete_one({"dataset_id": dataset_id})
    except PyMongoError:
        logger.warning("MongoDB metadata removal failed for dataset_id=%s", dataset_id, exc_info=True)


def _csv_statistics(path, content=None):
    rows = 0
    total_cells = 0
    empty_cells = 0
    anomalies = 0
    validation_failures = 0
    expected_cells = None
    try:
        stream = (
            io.TextIOWrapper(io.BytesIO(content), encoding="utf-8-sig", errors="replace", newline="")
            if content is not None
            else path.open("r", encoding="utf-8-sig", errors="replace", newline="")
        )
        with stream:
            reader = csv.reader(stream)
            for row_number, row in enumerate(reader):
                if row_number == 0:
                    expected_cells = len(row)
                    continue
                rows += 1
                if expected_cells is not None and len(row) != expected_cells:
                    validation_failures += 1
                total_cells += len(row)
                for value in row:
                    if not value.strip():
                        empty_cells += 1
                        continue
                    try:
                        if float(value) < 0:
                            anomalies += 1
                    except ValueError:
                        continue
    except csv.Error:
        logger.warning("Could not parse CSV data file: %s", path, exc_info=True)
    return rows, total_cells, empty_cells, anomalies, validation_failures


def _detect_file_type(path, content=None):
    extension = path.suffix.lstrip(".").upper()
    mime_type = mimetypes.guess_type(path.name, strict=False)[0]
    if content is None:
        with path.open("rb") as stream:
            header = stream.read(4096)
    else:
        header = content[:4096]

    signatures = (
        (b"%PDF-", "PDF", "application/pdf"),
        (b"\x89PNG\r\n\x1a\n", "PNG", "image/png"),
        (b"\xff\xd8\xff", "JPEG", "image/jpeg"),
        (b"GIF87a", "GIF", "image/gif"),
        (b"GIF89a", "GIF", "image/gif"),
        (b"\x1f\x8b", "GZIP", "application/gzip"),
        (b"Rar!\x1a\x07", "RAR", "application/vnd.rar"),
        (b"7z\xbc\xaf\x27\x1c", "7Z", "application/x-7z-compressed"),
        (b"ID3", "MP3", "audio/mpeg"),
        (b"SQLite format 3\x00", "SQLITE", "application/vnd.sqlite3"),
    )
    signature = next(
        ((label, detected_mime) for marker, label, detected_mime in signatures if header.startswith(marker)),
        None,
    )
    if header.startswith(b"RIFF") and header[8:12] == b"WAVE":
        signature = ("WAV", "audio/wav")

    if header.startswith(b"PK\x03\x04"):
        try:
            source = io.BytesIO(content) if content is not None else path
            with zipfile.ZipFile(source) as archive:
                names = set(archive.namelist())
            if "word/document.xml" in names:
                signature = ("DOCX", "application/vnd.openxmlformats-officedocument.wordprocessingml.document")
            elif "xl/workbook.xml" in names:
                signature = ("XLSX", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")
            elif "ppt/presentation.xml" in names:
                signature = ("PPTX", "application/vnd.openxmlformats-officedocument.presentationml.presentation")
            elif signature is None:
                signature = ("ZIP", "application/zip")
        except (OSError, zipfile.BadZipFile):
            signature = ("ZIP", "application/zip")

    if signature:
        label, detected_mime = signature
        if label == "ZIP" and extension:
            return extension[:30], mime_type or detected_mime
        return label, detected_mime
    if extension:
        return extension[:30], mime_type or "application/octet-stream"
    if header and b"\x00" not in header:
        try:
            header.decode("utf-8")
            return "TXT", "text/plain"
        except UnicodeDecodeError:
            pass
    return "BIN", "application/octet-stream"


def _file_metadata(path, content=None):
    stat = path.stat()
    sha256 = hashlib.sha256()
    md5 = hashlib.md5()
    compressor = zlib.compressobj(level=6)
    compressed_size_bytes = 0
    if content is None:
        with path.open("rb") as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                sha256.update(chunk)
                md5.update(chunk)
                compressed_size_bytes += len(compressor.compress(chunk))
    else:
        sha256.update(content)
        md5.update(content)
        compressed_size_bytes = len(compressor.compress(content))
    compressed_size_bytes += len(compressor.flush())
    file_type, mime_type = _detect_file_type(path, content)
    if path.suffix.lower() == ".csv":
        rows, total_cells, empty_cells, anomalies, validation_failures = _csv_statistics(path, content)
    else:
        rows, total_cells, empty_cells, anomalies, validation_failures = 0, 0, 0, 0, 0
    size_bytes = len(content) if content is not None else stat.st_size
    return {
        "size_bytes": size_bytes,
        "size_mb": round(size_bytes / MIB, 6),
        "file_type": file_type,
        "mime_type": mime_type,
        "checksum": sha256.hexdigest(),
        "md5_checksum": md5.hexdigest(),
        "created_at": utc_from_timestamp(stat.st_ctime),
        "file_modified_at": utc_from_timestamp(stat.st_mtime),
        "last_accessed_at": utc_from_timestamp(stat.st_atime),
        "records_count": rows,
        "total_cells_count": total_cells,
        "empty_cells_count": empty_cells,
        "anomaly_count": anomalies,
        "validation_failures": validation_failures,
        "compressed_size_bytes": compressed_size_bytes,
    }


def _category_for_filename(filename):
    lowered = filename.casefold()
    for hint, category in CATEGORY_HINTS.items():
        if hint in lowered:
            return category
    return "Другое"


def _relative_managed_path(app, path):
    data_root = Path(app.config["DATA_FILES_DIR"]).resolve()
    resolved = path.resolve()
    try:
        return resolved.relative_to(data_root).as_posix()
    except ValueError as error:
        raise ValueError("File must be inside the managed data_files directory.") from error


def import_managed_file(app, path, source_kind, owner=None, owner_id=None, retention_days=365, description=""):
    path = Path(path).resolve()
    managed_path = _relative_managed_path(app, path)
    dataset = Dataset.query.filter_by(managed_path=managed_path).first()
    stat = path.stat()
    file_size_mb = round(stat.st_size / (1024 * 1024), 6)
    legacy_file_modified_at = datetime.fromtimestamp(stat.st_mtime)
    file_modified_at = utc_from_timestamp(stat.st_mtime)
    recorded_file_modified_at = (
        legacy_file_modified_at if dataset is not None and dataset.timestamps_version < 1
        else file_modified_at
    )
    if (
        dataset is not None
        and dataset.status in ("active", "archive")
        and dataset.file_type != "UNKNOWN"
        and dataset.mime_type is not None
        and dataset.size_mb == file_size_mb
        and dataset.file_modified_at == recorded_file_modified_at
    ):
        return dataset

    values = _file_metadata(path)
    if dataset is None:
        status = "archive" if path.name.casefold().startswith("archive_") else "active"
        dataset = Dataset(
            name=path.name,
            category=_category_for_filename(path.name),
            department=CATEGORY_DEPARTMENTS[_category_for_filename(path.name)],
            source_type="Локальный файл",
            owner=owner or "Демонстрационные данные",
            owner_id=owner_id,
            file_type=values["file_type"],
            checksum=values["checksum"],
            md5_checksum=values["md5_checksum"],
            managed_path=managed_path,
            source_kind=source_kind,
            description=description,
            retention_days=retention_days,
            status=status,
            quality_score=0.9,
            **{key: values[key] for key in (
                "size_mb", "records_count", "created_at", "file_modified_at",
                "last_accessed_at", "total_cells_count", "empty_cells_count", "anomaly_count",
                "validation_failures", "compressed_size_bytes", "size_bytes",
            )},
            timestamps_version=1,
        )
        db.session.add(dataset)
    else:
        dataset.name = path.name
        dataset.source_type = "Локальный файл"
        for key, value in values.items():
            setattr(dataset, key, value)
        dataset.updated_at = utc_now()
        if dataset.status in ("missing", "deleted"):
            dataset.status = "active"
            dataset.previous_status = None
    db.session.flush()
    return dataset


def sync_demo_files(app):
    directory = Path(app.config["DEMO_INSURE_DIR"])
    directory.mkdir(parents=True, exist_ok=True)
    imported = []
    for path in sorted(directory.rglob("*")):
        if path.is_file() and not path.name.startswith("."):
            managed_path = _relative_managed_path(app, path)
            existing = Dataset.query.filter_by(managed_path=managed_path).first()
            stat = path.stat()
            recorded_file_modified_at = (
                datetime.fromtimestamp(stat.st_mtime)
                if existing is not None and existing.timestamps_version < 1
                else utc_from_timestamp(stat.st_mtime)
            )
            if (
                existing is not None
                and existing.status in ("active", "archive")
                and existing.file_type != "UNKNOWN"
                and existing.mime_type is not None
                and existing.size_mb == round(stat.st_size / (1024 * 1024), 6)
                and existing.file_modified_at == recorded_file_modified_at
            ):
                continue
            imported.append(import_managed_file(app, path, "demo"))
    if imported:
        db.session.commit()
        for dataset in imported:
            save_document(app, dataset)
    return imported


def reconcile_managed_files(app):
    """Reconcile files and normalize legacy physical timestamps into UTC."""
    data_root = Path(app.config["DATA_FILES_DIR"]).resolve()
    datasets = Dataset.query.filter(Dataset.managed_path.isnot(None)).all()
    changed_datasets = []
    for dataset in datasets:
        dataset_changed = False
        path = (data_root / Path(dataset.managed_path)).resolve()
        try:
            path.relative_to(data_root)
        except ValueError:
            logger.error("Dataset %s has a path outside data_files; marking it missing", dataset.id)
            exists = False
        else:
            exists = path.is_file()
        if exists:
            content = None
            if dataset.source_kind == "owner_upload":
                if (
                    not dataset.file_encrypted
                    or not is_encrypted_file(path, app)
                ):
                    encrypt_file(path, app)
                    dataset.file_encrypted = True
                    dataset_changed = True
                content = read_file(path, app)
            stat = path.stat()
            modified_at = utc_from_timestamp(stat.st_mtime)
            size_bytes = len(content) if content is not None else stat.st_size
            legacy_timestamps = dataset.timestamps_version < 1
            if (
                legacy_timestamps
                or
                dataset.file_modified_at != modified_at
                or dataset.size_mb != round(size_bytes / (1024 * 1024), 6)
                or dataset_size_bytes(dataset) != size_bytes
                or dataset.file_type == "UNKNOWN"
                or dataset.mime_type is None
            ):
                values = _file_metadata(path, content)
                for key, value in values.items():
                    setattr(dataset, key, value)
                dataset.timestamps_version = 1
                if not legacy_timestamps:
                    dataset.updated_at = utc_now()
                dataset_changed = True
            if dataset.status == "missing":
                dataset.status = "active"
                dataset.previous_status = None
                dataset_changed = True
        elif dataset.status not in ("missing", "deleted"):
            dataset.previous_status = dataset.status
            dataset.status = "missing"
            dataset_changed = True
        elif dataset.status == "missing" and dataset.timestamps_version < 1:
            for field in ("created_at", "file_modified_at", "last_accessed_at"):
                value = getattr(dataset, field, None)
                if value is not None:
                    setattr(dataset, field, value - timedelta(hours=3))
            dataset.timestamps_version = 1
            dataset_changed = True
        if dataset_changed:
            changed_datasets.append(dataset)
    if changed_datasets:
        db.session.commit()
        for dataset in changed_datasets:
            save_document(app, dataset)
    return bool(changed_datasets)


def encrypt_owner_uploads(app):
    data_root = Path(app.config["DATA_FILES_DIR"]).resolve()
    changed = False
    for dataset in Dataset.query.filter_by(source_kind="owner_upload").all():
        if not dataset.managed_path:
            continue
        path = (data_root / Path(dataset.managed_path)).resolve()
        try:
            path.relative_to(data_root)
        except ValueError as error:
            raise ValueError(
                f"Owner upload {dataset.id} points outside the managed storage."
            ) from error
        if path.is_file() and not dataset.file_encrypted:
            encrypt_file(path, app)
            dataset.file_encrypted = True
            changed = True
    if changed:
        db.session.commit()


def apply_retention_policies(app):
    """Apply category retention and queue the configured expiry action for approval."""
    now = utc_now()
    rules = {rule.category: rule for rule in StorageRule.query.all()}
    changed = False
    for dataset in Dataset.query.filter(
        Dataset.managed_path.isnot(None),
        Dataset.status.in_(("active", "archive")),
    ).all():
        rule = rules.get(dataset.category)
        if rule is not None and dataset.retention_days != rule.retention_days:
            dataset.retention_days = rule.retention_days
            dataset.updated_at = now
            changed = True
        if (
            dataset.created_at is None
            or now <= dataset.created_at + timedelta(days=dataset.retention_days)
        ):
            continue
        expiry_action = rule.expiry_action if rule is not None else "archive"
        pending_deletion = LifecycleRequest.query.filter_by(
            dataset_id=dataset.id,
            action=expiry_action,
            status="pending",
        ).first()
        existing_request = LifecycleRequest.query.filter_by(
            dataset_id=dataset.id,
            action=expiry_action,
        ).first()
        if pending_deletion is None and existing_request is None:
            db.session.add(LifecycleRequest(
                dataset_id=dataset.id,
                requested_by="system",
                action=expiry_action,
            ))
            db.session.add(AuditLog(
                user_email="system",
                action=(
                    "Запрос архивирования по сроку хранения"
                    if expiry_action == "archive"
                    else "Запрос подтверждения удаления по сроку хранения"
                ),
                entity="Dataset",
                details=dataset.name,
            ))
            changed = True
    if changed:
        db.session.commit()
        for dataset in Dataset.query.filter(
            Dataset.managed_path.isnot(None),
            Dataset.status.in_(("active", "archive")),
        ).all():
            save_document(app, dataset)


def category_volumes(datasets):
    grouped = defaultdict(float)
    for dataset in datasets:
        grouped[dataset.category] += dataset_size_bytes(dataset) / MIB
    return [
        {"category": category, "size_mb": round(size, 3)}
        for category, size in sorted(grouped.items(), key=lambda item: (-item[1], item[0]))
    ]


def volume_distributions(datasets):
    return {
        "categories": category_volumes(datasets),
        "types": _grouped_volumes(datasets, "file_type"),
        "departments": _grouped_volumes(datasets, "department"),
    }


def _grouped_volumes(datasets, attribute):
    grouped = defaultdict(float)
    for dataset in datasets:
        grouped[getattr(dataset, attribute) or "Не указано"] += dataset_size_bytes(dataset) / MIB
    return [
        {"category": name, "size_mb": round(size, 3)}
        for name, size in sorted(grouped.items(), key=lambda item: (-item[1], item[0]))
    ]


def _version_key(name):
    stem = Path(name).stem.casefold().strip()
    stem = VERSION_PREFIX.sub("", stem)
    while True:
        normalized = VERSION_SUFFIX.sub("", stem).strip(" ._-")
        if normalized == stem:
            return stem or Path(name).stem.casefold()
        stem = normalized


def redundancy_candidates(datasets, inactive_days=180, now=None):
    now = now or utc_now()
    managed = [
        item for item in datasets
        if item.managed_path and item.status in ("active", "archive")
    ]
    candidates = []

    def add_candidate(item, kind, reason, freed_kb):
        candidates.append({
            "dataset_id": item.id,
            "name": item.name,
            "owner": item.owner,
            "candidate_type": kind,
            "reason": reason,
            "checksum": item.checksum,
            "duplicate_confirmed": (
                kind == "Полный дубликат"
                and getattr(item, "duplicate_group", None) == item.checksum
            ),
            "status": item.status,
            "size_kb": round(dataset_size_bytes(item) / KIB, 3),
            "estimated_freed_kb": round(max(0, freed_kb), 3),
            "last_accessed_at": item.last_accessed_at,
        })

    checksum_groups = defaultdict(list)
    for item in managed:
        checksum_groups[item.checksum].append(item)

    duplicate_candidate_ids = set()
    for group in checksum_groups.values():
        if len(group) < 2:
            continue
        keeper = max(
            group,
            key=lambda item: (
                item.status == "active",
                item.last_accessed_at or datetime.min,
                item.file_modified_at or item.created_at or datetime.min,
                item.id or 0,
            ),
        )
        for item in group:
            if item.id == keeper.id:
                continue
            duplicate_candidate_ids.add(item.id)
            add_candidate(
                item,
                "Полный дубликат",
                f"Совпадает SHA-256 с записью «{keeper.name}».",
                dataset_size_bytes(item) / KIB,
            )

    version_groups = defaultdict(list)
    for item in managed:
        version_groups[
            (
                getattr(item, "owner_id", None),
                (item.owner or "").casefold(),
                getattr(item, "category", ""),
                _version_key(item.name),
            )
        ].append(item)
    for group_key, group in version_groups.items():
        distinct_versions = {}
        for item in group:
            current = distinct_versions.get(item.checksum)
            item_date = item.file_modified_at or item.created_at or datetime.min
            current_date = (
                current.file_modified_at or current.created_at or datetime.min
                if current is not None
                else datetime.min
            )
            if (
                current is None
                or (item.id not in duplicate_candidate_ids, item_date)
                > (current.id not in duplicate_candidate_ids, current_date)
            ):
                distinct_versions[item.checksum] = item
        if len(distinct_versions) < 2:
            continue
        latest = max(
            distinct_versions.values(),
            key=lambda item: item.file_modified_at or item.created_at or datetime.min,
        )
        for item in distinct_versions.values():
            if item.id == latest.id or item.id in duplicate_candidate_ids:
                continue
            add_candidate(
                item,
                "Возможная старая версия",
                f"Имя относится к группе «{group_key[3]}»; более новая версия — «{latest.name}».",
                dataset_size_bytes(item) / KIB,
            )

    cutoff = now - timedelta(days=inactive_days)
    for item in managed:
        if item.last_accessed_at is None or item.last_accessed_at < cutoff:
            add_candidate(
                item,
                "Тёмные данные",
                f"Не открывался более {inactive_days} дней.",
                dataset_size_bytes(item) / KIB,
            )

    return sorted(
        candidates,
        key=lambda item: (
            item["candidate_type"],
            -item["estimated_freed_kb"],
            item["name"].casefold(),
        ),
    )


def calculate_metrics(datasets, inactive_days=180):
    """Считает нормированные метрики по четырём группам и сводный индекс 0..100."""
    if not datasets:
        return {
            "volume": 0, "redundancy": 0, "freshness": 0, "quality": 0, "index": 0,
            "total_mb": 0, "mean_age_days": 0, "max_age_days": 0, "expired_pct": 0,
            "expired_count": 0, "inactive_pct": 0, "inactive_count": 0,
            "inactive_days_threshold": inactive_days,
            "missing_fields_pct": 0, "verification_fail_pct": 0, "anomaly_pct": 0,
            "total_cells": 0, "empty_cells": 0, "anomaly_cells": 0,
            "total_records": 0, "failed_records": 0, "csv_file_count": 0,
            "quality_basis": "Нет файлов для оценки",
            "quality_fallback_score": 0, "quality_fallback_file_count": 0,
            "duplicate_mb": 0, "duplicate_kb": 0, "duplicate_count": 0,
            "extra_duplicate_count": 0, "duplicate_pct": 0,
            "backup_derived_mb": 0, "backup_derived_pct": 0,
            "compressibility_pct": 0, "compression_saving_mb": 0,
            "compression_input_bytes": 0, "compressed_output_bytes": 0,
            "compression_file_count": 0,
            "compression_saving_kb": 0,
            "duplicate_weighted": 0, "backup_weighted": 0,
            "compressibility_weighted": 0, "index_volume_contribution": 0,
            "index_redundancy_contribution": 0, "index_freshness_contribution": 0,
            "index_quality_contribution": 0, "recommendations": [],
        }
    sizes = {id(item): dataset_size_bytes(item) for item in datasets}
    total_bytes = sum(sizes.values())
    denominator_bytes = total_bytes or 1
    checksum_groups = defaultdict(list)
    for item in datasets:
        checksum_groups[item.checksum].append(item)
    duplicate_bytes = sum(
        sum(sizes[id(item)] for item in items) - max(sizes[id(item)] for item in items)
        for items in checksum_groups.values() if len(items) > 1
    )
    duplicate_count = sum(len(items) for items in checksum_groups.values() if len(items) > 1)
    extra_duplicate_count = sum(len(items) - 1 for items in checksum_groups.values() if len(items) > 1)
    backup_keywords = ("backup", "copy", "резерв", "копия", "производн", "derived")
    backup_derived_bytes = sum(
        sizes[id(item)] for item in datasets
        if any(keyword in item.name.casefold() for keyword in backup_keywords)
    )
    compression_candidates = [
        item for item in datasets
        if sizes[id(item)] > getattr(item, "compressed_size_bytes", 0) > 0
    ]
    compression_input_bytes = sum(sizes[id(item)] for item in compression_candidates)
    compressed_output_bytes = sum(
        getattr(item, "compressed_size_bytes", 0) for item in compression_candidates
    )
    compression_saving_bytes = compression_input_bytes - compressed_output_bytes
    duplicate_pct = min(duplicate_count / len(datasets) * 100, 100)
    backup_derived_pct = min(backup_derived_bytes / denominator_bytes * 100, 100)
    compressibility_pct = min(compression_saving_bytes / denominator_bytes * 100, 100)
    now = utc_now()
    stale = [
        item for item in datasets
        if item.last_accessed_at is None
        or item.last_accessed_at < now - timedelta(days=inactive_days)
    ]
    ages = [
        max(0, (now - item.created_at).total_seconds() / 86400)
        for item in datasets if item.created_at is not None
    ]
    expired = [
        item for item in datasets
        if item.created_at is not None
        and now > item.created_at + timedelta(days=item.retention_days)
    ]
    total_mb = total_bytes / MIB
    backup_derived_mb = backup_derived_bytes / MIB
    compression_saving_mb = compression_saving_bytes / MIB
    volume = min(total_mb / 20000 * 100, 100)
    duplicate_weighted = duplicate_pct * 0.55
    backup_weighted = backup_derived_pct * 0.20
    compressibility_weighted = compressibility_pct * 0.25
    redundancy = min(duplicate_weighted + backup_weighted + compressibility_weighted, 100)
    inactive_pct = len(stale) / len(datasets) * 100
    expired_pct = len(expired) / len(datasets) * 100
    freshness = min(inactive_pct * 0.7 + expired_pct * 0.3, 100)
    total_cells = sum(getattr(item, "total_cells_count", 0) for item in datasets)
    missing_cells = sum(getattr(item, "empty_cells_count", 0) for item in datasets)
    anomaly_cells = sum(getattr(item, "anomaly_count", 0) for item in datasets)
    total_records = sum(getattr(item, "records_count", 0) for item in datasets)
    failed_records = sum(getattr(item, "validation_failures", 0) for item in datasets)
    csv_file_count = sum(
        getattr(item, "total_cells_count", 0) > 0 or getattr(item, "records_count", 0) > 0
        for item in datasets
    )
    missing_fields_pct = missing_cells / total_cells * 100 if total_cells else 0
    verification_fail_pct = min(failed_records / total_records * 100, 100) if total_records else 0
    anomaly_pct = anomaly_cells / total_cells * 100 if total_cells else 0
    quality = max(0, 100 - (
        missing_fields_pct * 0.35 + verification_fail_pct * 0.35 + anomaly_pct * 0.30
    ))
    quality_basis = "CSV-ячеек и записей, прошедших проверку"
    quality_fallback_score = 0
    quality_fallback_file_count = 0
    if not total_cells and not total_records:
        quality_fallback_score = (
            sum(item.quality_score for item in datasets) / len(datasets) * 100
        )
        quality = quality_fallback_score
        quality_fallback_file_count = len(datasets)
        quality_basis = "оценка качества для файлов без распознанных CSV-данных (по умолчанию 90%)"
    index_volume_contribution = max(0, 100 - volume) * 0.20
    index_redundancy_contribution = max(0, 100 - redundancy) * 0.25
    index_freshness_contribution = max(0, 100 - freshness) * 0.20
    index_quality_contribution = quality * 0.35
    # Индекс показывает экологичность: низкий объём избыточности и высокая свежесть/качество лучше.
    index = (
        index_volume_contribution
        + index_redundancy_contribution
        + index_freshness_contribution
        + index_quality_contribution
    )
    recommendations = []
    if duplicate_bytes:
        recommendations.append(
            f"Проверить {duplicate_count} записей в группах дубликатов "
            f"({extra_duplicate_count} лишних копий): "
            f"потенциально высвободится {duplicate_bytes / KIB:.3f} КБ."
        )
    if compression_saving_bytes:
        recommendations.append(
            f"Сжать файлы: оценка высвобождаемого объёма — {compression_saving_bytes / KIB:.3f} КБ."
        )
    if stale:
        recommendations.append(f"Проверить {len(stale)} неактуальных набора и перевести их в архив.")
    if expired:
        recommendations.append(f"На согласование удаления направлено {len(expired)} набора с истёкшим сроком хранения.")
    if missing_fields_pct:
        recommendations.append(f"Заполнить пустые поля: найдено {missing_fields_pct:.1f}% пустых ячеек.")
    if verification_fail_pct:
        recommendations.append(f"Повторно проверить записи: {verification_fail_pct:.1f}% не прошли верификацию.")
    if anomaly_pct:
        anomaly_files = ", ".join(
            item.name for item in datasets
            if getattr(item, "anomaly_count", 0) > 0
        )
        recommendations.append(
            f"Проверить аномальные значения: обнаружено {anomaly_pct:.1f}% ячеек. "
            f"Файлы: {anomaly_files}."
        )
    return {
        "volume": round(volume, 1), "redundancy": round(redundancy, 1),
        "freshness": round(freshness, 1), "quality": round(quality, 1),
        "index": round(index, 1), "recommendations": recommendations,
        "total_mb": round(total_mb, 3),
        "mean_age_days": round(sum(ages) / len(ages), 2) if ages else 0,
        "max_age_days": round(max(ages, default=0), 2), "expired_pct": round(expired_pct, 1),
        "expired_count": len(expired),
        "inactive_pct": round(inactive_pct, 1), "inactive_count": len(stale),
        "inactive_days_threshold": inactive_days,
        "missing_fields_pct": round(missing_fields_pct, 1),
        "verification_fail_pct": round(verification_fail_pct, 1),
        "anomaly_pct": round(anomaly_pct, 1),
        "total_cells": total_cells, "empty_cells": missing_cells,
        "anomaly_cells": anomaly_cells, "total_records": total_records,
        "failed_records": failed_records, "csv_file_count": csv_file_count,
        "quality_basis": quality_basis,
        "quality_fallback_score": round(quality_fallback_score, 2),
        "quality_fallback_file_count": quality_fallback_file_count,
        "duplicate_mb": round(duplicate_bytes / MIB, 6),
        "duplicate_kb": round(duplicate_bytes / KIB, 3),
        "duplicate_count": duplicate_count,
        "extra_duplicate_count": extra_duplicate_count,
        "duplicate_pct": round(duplicate_pct, 1),
        "backup_derived_mb": round(backup_derived_mb, 3),
        "backup_derived_pct": round(backup_derived_pct, 1),
        "compressibility_pct": round(compressibility_pct, 1),
        "compression_saving_mb": round(compression_saving_mb, 3),
        "compression_input_bytes": compression_input_bytes,
        "compressed_output_bytes": compressed_output_bytes,
        "compression_file_count": len(compression_candidates),
        "compression_saving_kb": round(compression_saving_bytes / KIB, 3),
        "duplicate_weighted": round(duplicate_weighted, 2),
        "backup_weighted": round(backup_weighted, 2),
        "compressibility_weighted": round(compressibility_weighted, 2),
        "index_volume_contribution": round(index_volume_contribution, 2),
        "index_redundancy_contribution": round(index_redundancy_contribution, 2),
        "index_freshness_contribution": round(index_freshness_contribution, 2),
        "index_quality_contribution": round(index_quality_contribution, 2),
    }


def store_metric_snapshot(app, scope_user_id, datasets, metrics):
    import json

    from extensions import db

    category_data = volume_distributions(datasets)
    snapshot = MetricSnapshot(
        scope_user_id=scope_user_id,
        metrics_json=json.dumps(metrics, ensure_ascii=False),
        category_volumes_json=json.dumps(category_data, ensure_ascii=False),
        dataset_count=len(datasets),
    )
    db.session.add(snapshot)
    db.session.commit()

    recent = (
        MetricSnapshot.query
        .filter_by(scope_user_id=scope_user_id)
        .order_by(MetricSnapshot.created_at.desc())
        .limit(30)
        .all()
    )
    projection = {
        "_id": f"user:{scope_user_id}" if scope_user_id is not None else "global",
        "latest": {
            "snapshot_id": snapshot.id,
            "created_at": snapshot.created_at.isoformat(),
            "metrics": metrics,
            "category_volumes": category_data,
            "dataset_count": len(datasets),
        },
        "history": [
            {
                "snapshot_id": item.id,
                "created_at": item.created_at.isoformat(),
                "metrics": json.loads(item.metrics_json),
                "category_volumes": json.loads(item.category_volumes_json),
                "dataset_count": item.dataset_count,
            }
            for item in reversed(recent)
        ],
    }
    if app.config.get("MONGO_SYNC_ENABLED", True):
        try:
            from pymongo import MongoClient
            from pymongo.errors import PyMongoError

            client = MongoClient(app.config["MONGO_URI"], serverSelectionTimeoutMS=1000)
            with client:
                client.admin.command("ping")
                client[app.config["MONGO_DB"]][app.config["MONGO_METRICS_COLLECTION"]].replace_one(
                    {"_id": projection["_id"]}, projection, upsert=True
                )
        except PyMongoError:
            logger.warning(
                "MongoDB dashboard projection update failed for scope=%s; SQLite snapshot is retained.",
                projection["_id"],
                exc_info=True,
            )
    return snapshot


def trend_points(snapshots):
    if not snapshots:
        return []
    metric_series = (
        ("index", "Интегральный индекс", "#1c788b"),
        ("volume", "Объёмная токсичность", "#e79a50"),
        ("redundancy", "Избыточность", "#8775b4"),
        ("freshness", "Неактуальность", "#2ba497"),
        ("quality", "Качество", "#4977b8"),
    )
    last_index = max(len(snapshots) - 1, 1)
    all_metrics = [json.loads(item.metrics_json) for item in snapshots]
    series = []
    for key, label, color in metric_series:
        values = [metrics.get(key, 0) for metrics in all_metrics]
        points = [
            {
                "x": round(30 + index * 180 / last_index, 2),
                "y": round(90 - min(max(value, 0), 100) * 0.75, 2),
                "value": value,
                "date": format_local_time(snapshots[index].created_at),
            }
            for index, value in enumerate(values)
        ]
        series.append({"label": label, "color": color, "points": points})
    tick_indices = sorted(set((0, len(snapshots) // 2, len(snapshots) - 1)))
    x_ticks = [
        {
            "x": round(30 + index * 180 / last_index, 2),
            "label": format_local_time(snapshots[index].created_at, "%d.%m %H:%M"),
        }
        for index in tick_indices
    ]
    return {
        "series": series,
        "x_ticks": x_ticks,
    }


def calculate_cost(datasets, price_per_gb, kwh_per_gb):
    sizes = {id(item): dataset_size_bytes(item) for item in datasets}
    total_bytes = sum(sizes.values())
    bytes_per_gb = 1024 * MIB
    total_gb = total_bytes / bytes_per_gb
    checksum_groups = defaultdict(list)
    for item in datasets:
        checksum_groups[item.checksum].append(item)
    duplicate_extra_ids = set()
    redundant_bytes = 0
    for items in checksum_groups.values():
        if len(items) < 2:
            continue
        redundant_bytes += max(
            0,
            sum(sizes[id(item)] for item in items) - max(sizes[id(item)] for item in items),
        )
        keeper = max(
            items,
            key=lambda item: (
                getattr(item, "status", "active") == "active",
                getattr(item, "last_accessed_at", None) or datetime.min,
                getattr(item, "file_modified_at", None)
                or getattr(item, "created_at", None)
                or datetime.min,
                getattr(item, "id", 0) or 0,
            ),
        )
        duplicate_extra_ids.update(id(item) for item in items if item is not keeper)

    cutoff = utc_now() - timedelta(days=180)
    stale_items = [
        item for item in datasets
        if (
            getattr(item, "last_accessed_at", None) is None
            or item.last_accessed_at < cutoff
        )
        and id(item) not in duplicate_extra_ids
    ]
    stale_ids = {id(item) for item in stale_items}
    stale_bytes = sum(sizes[id(item)] for item in stale_items)
    compression_saving_bytes = sum(
        max(0, sizes[id(item)] - getattr(item, "compressed_size_bytes", 0))
        for item in datasets
        if id(item) not in duplicate_extra_ids and id(item) not in stale_ids
        and getattr(item, "compressed_size_bytes", 0) > 0
    )
    waste_bytes = min(total_bytes, redundant_bytes + stale_bytes)
    potential_saving_bytes = min(
        total_bytes,
        redundant_bytes + stale_bytes + compression_saving_bytes,
    )
    monthly_cost = total_gb * price_per_gb
    monthly_energy = total_gb * kwh_per_gb
    duplicate_cost = redundant_bytes / bytes_per_gb * price_per_gb
    stale_cost = stale_bytes / bytes_per_gb * price_per_gb
    waste_cost = waste_bytes / bytes_per_gb * price_per_gb
    duplicate_energy = redundant_bytes / bytes_per_gb * kwh_per_gb
    stale_energy = stale_bytes / bytes_per_gb * kwh_per_gb
    waste_energy = waste_bytes / bytes_per_gb * kwh_per_gb
    return {
        "total_gb": round(total_gb, 2),
        "total_mb": round(total_bytes / MIB, 3),
        "monthly_cost": round(monthly_cost, 6),
        "monthly_energy": round(monthly_energy, 9),
        "duplicate_mb": round(redundant_bytes / MIB, 6),
        "stale_mb": round(stale_bytes / MIB, 6),
        "waste_mb": round(waste_bytes / MIB, 6),
        "duplicate_cost": round(duplicate_cost, 8),
        "stale_cost": round(stale_cost, 8),
        "waste_cost": round(waste_cost, 8),
        "duplicate_cost_pct": round(duplicate_cost / monthly_cost * 100, 2) if monthly_cost else 0,
        "stale_cost_pct": round(stale_cost / monthly_cost * 100, 2) if monthly_cost else 0,
        "waste_cost_pct": round(waste_cost / monthly_cost * 100, 2) if monthly_cost else 0,
        "duplicate_energy": round(duplicate_energy, 12),
        "stale_energy": round(stale_energy, 12),
        "waste_energy": round(waste_energy, 12),
        "duplicate_energy_pct": round(duplicate_energy / monthly_energy * 100, 2) if monthly_energy else 0,
        "stale_energy_pct": round(stale_energy / monthly_energy * 100, 2) if monthly_energy else 0,
        "waste_energy_pct": round(waste_energy / monthly_energy * 100, 2) if monthly_energy else 0,
        "potential_saving_mb": round(potential_saving_bytes / MIB, 3),
        "potential_saving_cost": round(potential_saving_bytes / bytes_per_gb * price_per_gb, 8),
        "potential_saving_energy": round(potential_saving_bytes / bytes_per_gb * kwh_per_gb, 12),
        "price_per_gb_month": price_per_gb,
        "kwh_per_gb_month": kwh_per_gb,
    }


def _backup_digest(value):
    encoded = json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _backup_path(app, filename):
    if not filename or Path(filename).name != filename or not filename.endswith(".zip"):
        raise ValueError("Недопустимое имя резервной копии")
    target = Path(app.config["BACKUP_DIR"]) / filename
    if not target.is_file():
        raise FileNotFoundError(filename)
    return target


def _read_backup(app, filename):
    target = _backup_path(app, filename)
    try:
        with zipfile.ZipFile(target) as archive:
            manifest = json.loads(archive.read("manifest.json").decode("utf-8"))
            if not isinstance(manifest, dict) or manifest.get("schema_version") != 1:
                raise ValueError("Неподдерживаемый формат резервной копии")
            recorded_digest = manifest.pop("manifest_sha256", None)
            if not recorded_digest or _backup_digest(manifest) != recorded_digest:
                raise ValueError("Контрольная сумма манифеста не совпадает")
            if manifest.get("backup_type") not in ("full", "incremental"):
                raise ValueError("Неизвестный тип резервной копии")
            entries = manifest.get("entries")
            if not isinstance(entries, list):
                raise ValueError("Некорректный список записей резервной копии")
            for entry in entries:
                if not isinstance(entry, dict) or not isinstance(entry.get("record"), dict):
                    raise ValueError("Некорректная запись резервной копии")
                member = entry.get("file_member")
                checksum = entry.get("file_sha256")
                entry["file_bytes"] = None
                if member is not None:
                    if not isinstance(member, str) or not member.startswith("files/"):
                        raise ValueError("Недопустимый путь файла в резервной копии")
                    content = archive.read(member)
                    if not checksum or hashlib.sha256(content).hexdigest() != checksum:
                        raise ValueError("Контрольная сумма файла не совпадает")
                    entry["file_bytes"] = content
                elif checksum is not None and not isinstance(checksum, str):
                    raise ValueError("Некорректная контрольная сумма файла")
    except (zipfile.BadZipFile, KeyError, json.JSONDecodeError, UnicodeDecodeError) as error:
        raise ValueError("Повреждённая или некорректная резервная копия") from error
    return manifest


def _load_backup_state(app, filename, seen=None):
    seen = set() if seen is None else seen
    if filename in seen:
        raise ValueError("Обнаружен цикл в цепочке резервных копий")
    seen.add(filename)
    manifest = _read_backup(app, filename)
    parent = manifest.get("parent")
    if manifest["backup_type"] == "full":
        if parent is not None:
            raise ValueError("Полная копия не должна ссылаться на родительскую")
        state = {}
    else:
        if not isinstance(parent, str):
            raise ValueError("Для инкрементальной копии отсутствует родитель")
        state = _load_backup_state(app, parent, seen)

    for entry in manifest["entries"]:
        record = entry["record"]
        dataset_id = record.get("id")
        if not isinstance(dataset_id, int):
            raise ValueError("В резервной копии отсутствует корректный идентификатор набора")
        previous = state.get(dataset_id)
        checksum = entry.get("file_sha256")
        content = entry.get("file_bytes")
        if checksum is not None and content is None:
            if previous is None or previous["file_sha256"] != checksum:
                raise ValueError("В цепочке резервных копий отсутствует файл")
            content = previous["file_bytes"]
        state[dataset_id] = {
            "record": record,
            "file_sha256": checksum,
            "file_bytes": content,
        }
    return state


def make_backup(app, datasets, backup_type="full"):
    if backup_type not in ("full", "incremental"):
        raise ValueError("Неизвестный тип резервного копирования")
    backup_dir = Path(app.config["BACKUP_DIR"])
    backup_dir.mkdir(parents=True, exist_ok=True)
    previous_backups = sorted(backup_dir.glob("backup_*.zip"), key=lambda item: item.name)
    parent = previous_backups[-1].name if previous_backups else None
    if backup_type == "incremental" and parent is None:
        raise ValueError("Для инкрементальной копии сначала создайте полную копию")
    previous_state = _load_backup_state(app, parent) if backup_type == "incremental" else {}
    data_root = Path(app.config["DATA_FILES_DIR"]).resolve()
    entries = []
    file_contents = {}

    for dataset in datasets:
        record = {
            column.name: getattr(dataset, column.name)
            for column in Dataset.__table__.columns
        }
        for key, value in record.items():
            if isinstance(value, datetime):
                record[key] = value.isoformat()
        checksum = None
        content = None
        if dataset.managed_path and dataset.status not in ("missing", "deleted"):
            path = (data_root / Path(dataset.managed_path)).resolve()
            try:
                path.relative_to(data_root)
            except ValueError as error:
                raise ValueError("Путь набора данных выходит за пределы хранилища") from error
            if path.is_file():
                digest = hashlib.sha256()
                with path.open("rb") as stream:
                    chunks = []
                    for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                        digest.update(chunk)
                        chunks.append(chunk)
                checksum = digest.hexdigest()
                content = b"".join(chunks)
        previous = previous_state.get(dataset.id)
        if backup_type == "incremental" and previous is not None:
            previous_record = previous["record"]
            unchanged_record = _backup_digest(record) == _backup_digest(previous_record)
            unchanged_file = checksum == previous["file_sha256"]
            if unchanged_record and unchanged_file:
                continue
        member = None
        if content is not None and (
            backup_type == "full"
            or previous is None
            or checksum != previous["file_sha256"]
        ):
            member = f"files/{dataset.id}"
            file_contents[member] = content
        entries.append({
            "record": record,
            "file_sha256": checksum,
            "file_member": member,
        })

    manifest = {
        "schema_version": 1,
        "backup_type": backup_type,
        "parent": parent if backup_type == "incremental" else None,
        "created_at": utc_now().isoformat(),
        "entries": entries,
    }
    manifest["manifest_sha256"] = _backup_digest(manifest)
    timestamp = utc_now().strftime("%Y%m%d_%H%M%S_%f")
    target = backup_dir / f"backup_{timestamp}_{backup_type}.zip"
    with zipfile.ZipFile(target, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr(
            "manifest.json",
            json.dumps(manifest, ensure_ascii=False, indent=2),
        )
        for member, content in file_contents.items():
            archive.writestr(member, content)
    return target.name


def verify_backup(app, filename):
    """Validate the selected backup and all of its parent copies without restoring."""
    state = _load_backup_state(app, filename)
    return {
        "datasets": len(state),
        "files": sum(entry["file_bytes"] is not None for entry in state.values()),
    }


def restore_backup(app, filename):
    """Restore catalog rows and managed file contents from a verified backup chain."""
    state = _load_backup_state(app, filename)
    data_root = Path(app.config["DATA_FILES_DIR"]).resolve()
    allowed = {column.name for column in Dataset.__table__.columns}
    current_datasets = Dataset.query.all()
    current_paths = {
        item.managed_path for item in current_datasets if item.managed_path
    }
    desired_files = {}
    file_timestamps = {}
    records = []
    for entry in state.values():
        record = entry["record"]
        values = {key: value for key, value in record.items() if key in allowed}
        managed_path = values.get("managed_path")
        content = entry["file_bytes"]
        if managed_path and content is not None:
            path = (data_root / Path(managed_path)).resolve()
            try:
                path.relative_to(data_root)
            except ValueError as error:
                raise ValueError("Путь восстановления выходит за пределы хранилища") from error
            desired_files[path] = content
            file_timestamps[path] = (
                values.get("last_accessed_at"),
                values.get("file_modified_at"),
            )
        for key in ("created_at", "updated_at", "last_accessed_at", "file_modified_at"):
            if values.get(key):
                values[key] = datetime.fromisoformat(values[key])
        records.append(Dataset(**values))

    for relative_path in current_paths:
        path = (data_root / Path(relative_path)).resolve()
        try:
            path.relative_to(data_root)
        except ValueError as error:
            raise ValueError("Текущий путь набора данных выходит за пределы хранилища") from error
        if path not in desired_files and path.is_file():
            path.unlink()
    for path, content in desired_files.items():
        path.parent.mkdir(parents=True, exist_ok=True)
        temporary_path = path.with_name(f".{path.name}.{uuid.uuid4().hex}.tmp")
        temporary_path.write_bytes(content)
        os.replace(temporary_path, path)
        accessed_at, modified_at = file_timestamps[path]
        if accessed_at and modified_at:
            accessed_time = datetime.fromisoformat(accessed_at).replace(
                tzinfo=timezone.utc
            ).timestamp()
            modified_time = datetime.fromisoformat(modified_at).replace(
                tzinfo=timezone.utc
            ).timestamp()
            os.utime(path, (accessed_time, modified_time))

    db.session.query(Dataset).delete()
    db.session.add_all(records)
    db.session.commit()
    encrypt_owner_uploads(app)
    restored_ids = {dataset.id for dataset in records}
    for dataset in current_datasets:
        if dataset.id not in restored_ids:
            delete_document(app, dataset.id)
    for dataset in records:
        save_document(app, dataset)
    return records


def find_redundancy(datasets):
    """Группирует полные дубликаты по SHA-256 и выделяет «тёмные» данные."""
    groups = {}
    for dataset in datasets:
        groups.setdefault(dataset.checksum, []).append(dataset)
    duplicates = [items for items in groups.values() if len(items) > 1]
    dark_data = [item for item in datasets if (utc_now() - item.last_accessed_at).days > 180]
    return duplicates, dark_data


def checksum_for_text(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()