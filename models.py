"""Модели предметной области страховой компании."""

from werkzeug.security import generate_password_hash

from extensions import db
from time_utils import utc_now


class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    full_name = db.Column(db.String(120), nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    role = db.Column(db.String(30), nullable=False, default="owner")


class Dataset(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(160), nullable=False)
    category = db.Column(db.String(80), nullable=False)
    source_type = db.Column(db.String(40), nullable=False)
    owner = db.Column(db.String(120), nullable=False)
    file_type = db.Column(db.String(30), nullable=False)
    mime_type = db.Column(db.String(255), nullable=True)
    size_mb = db.Column(db.Float, nullable=False, default=0)
    records_count = db.Column(db.Integer, nullable=False, default=0)
    checksum = db.Column(db.String(64), nullable=False)
    created_at = db.Column(db.DateTime, nullable=False, default=utc_now)
    updated_at = db.Column(db.DateTime, nullable=False, default=utc_now)
    last_accessed_at = db.Column(db.DateTime, nullable=False, default=utc_now)
    retention_days = db.Column(db.Integer, nullable=False, default=365)
    status = db.Column(db.String(20), nullable=False, default="active")
    quality_score = db.Column(db.Float, nullable=False, default=0.9)
    validation_failures = db.Column(db.Integer, nullable=False, default=0)
    duplicate_group = db.Column(db.String(64), nullable=True)
    managed_path = db.Column(db.String(500), nullable=True, unique=True)
    source_kind = db.Column(db.String(20), nullable=False, default="legacy")
    owner_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=True)
    file_encrypted = db.Column(db.Boolean, nullable=False, default=False)
    description = db.Column(db.Text, nullable=False, default="")
    md5_checksum = db.Column(db.String(32), nullable=True)
    previous_status = db.Column(db.String(20), nullable=True)
    file_modified_at = db.Column(db.DateTime, nullable=True)
    total_cells_count = db.Column(db.Integer, nullable=False, default=0)
    empty_cells_count = db.Column(db.Integer, nullable=False, default=0)
    anomaly_count = db.Column(db.Integer, nullable=False, default=0)
    department = db.Column(db.String(100), nullable=False, default="Не указано")
    compressed_size_bytes = db.Column(db.Integer, nullable=False, default=0)
    size_bytes = db.Column(db.Integer, nullable=False, default=0)
    timestamps_version = db.Column(db.Integer, nullable=False, default=1)


class AuditLog(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_email = db.Column(db.String(120), nullable=False)
    action = db.Column(db.String(120), nullable=False)
    entity = db.Column(db.String(120), nullable=False)
    details = db.Column(db.Text, nullable=False, default="")
    created_at = db.Column(db.DateTime, nullable=False, default=utc_now)


class LifecycleRequest(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    dataset_id = db.Column(db.Integer, db.ForeignKey("dataset.id"), nullable=False)
    requested_by = db.Column(db.String(120), nullable=False)
    action = db.Column(db.String(20), nullable=False)
    status = db.Column(db.String(20), nullable=False, default="pending")
    reviewed_by = db.Column(db.String(120), nullable=True)
    created_at = db.Column(db.DateTime, nullable=False, default=utc_now)
    updated_at = db.Column(db.DateTime, nullable=False, default=utc_now)


class StorageRule(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    category = db.Column(db.String(80), unique=True, nullable=False)
    retention_days = db.Column(db.Integer, nullable=False)
    duplicate_policy = db.Column(db.String(30), nullable=False, default="confirm")
    expiry_action = db.Column(db.String(20), nullable=False, default="archive")
    updated_by = db.Column(db.String(120), nullable=False)
    updated_at = db.Column(db.DateTime, nullable=False, default=utc_now)


class MetricSnapshot(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    scope_user_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=True, index=True)
    metrics_json = db.Column(db.Text, nullable=False)
    category_volumes_json = db.Column(db.Text, nullable=False, default="{}")
    dataset_count = db.Column(db.Integer, nullable=False, default=0)
    created_at = db.Column(db.DateTime, nullable=False, default=utc_now, index=True)


class StorageMetricSetting(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    price_per_gb_month = db.Column(db.Float, nullable=False)
    kwh_per_gb_month = db.Column(db.Float, nullable=False)
    price_source = db.Column(db.String(250), nullable=False)
    energy_source = db.Column(db.String(250), nullable=False)
    updated_by = db.Column(db.String(120), nullable=False)
    updated_at = db.Column(db.DateTime, nullable=False, default=utc_now)


def ensure_storage_metric_setting(price_per_gb_month, kwh_per_gb_month, price_source, energy_source):
    setting = db.session.get(StorageMetricSetting, 1)
    if setting is None:
        setting = StorageMetricSetting(
            id=1,
            price_per_gb_month=price_per_gb_month,
            kwh_per_gb_month=kwh_per_gb_month,
            price_source=price_source,
            energy_source=energy_source,
            updated_by="system",
        )
        db.session.add(setting)
        db.session.commit()
    return setting


def seed_demo_data():
    """Создаёт демонстрационный набор, если база ещё пуста."""
    if User.query.count():
        return
    db.session.add_all([
        User(full_name="Анна Петрова", email="owner@insure.local", password_hash=generate_password_hash("owner123"), role="owner"),
        User(full_name="Илья Смирнов", email="steward@insure.local", password_hash=generate_password_hash("steward123"), role="steward"),
        User(full_name="Мария Волкова", email="admin@insure.local", password_hash=generate_password_hash("admin123"), role="admin"),
        User(full_name="Олег Кузнецов", email="auditor@insure.local", password_hash=generate_password_hash("auditor123"), role="auditor"),
    ])
    db.session.commit()


def ensure_primary_admin():
    """Keep the original administrator account available for role management."""
    email = "admin@insure.local"
    user = User.query.filter_by(email=email).first()
    if user is None:
        user = User(
            full_name="Мария Волкова",
            email=email,
            password_hash=generate_password_hash("admin123"),
            role="admin",
        )
        db.session.add(user)
    elif user.role != "admin":
        user.role = "admin"
    db.session.commit()