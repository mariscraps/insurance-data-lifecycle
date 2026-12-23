"""Точка входа Flask-приложения.

Запуск: ``python app.py``. Данные создаются автоматически при первом запуске.
"""

from sqlalchemy import event
from sqlalchemy.engine import Engine

from pathlib import Path

from flask import Flask

from config import Config
from extensions import db
from security import initialize_file_encryption
from models import (
    StorageRule,
    ensure_primary_admin,
    ensure_storage_metric_setting,
    seed_demo_data,
)
from routes import register_routes
from services import (
    DATA_CATEGORIES,
    apply_retention_policies,
    encrypt_owner_uploads,
    reconcile_managed_files,
    sync_demo_files,
)
from time_utils import format_local_time
from sqlalchemy import inspect, text


def create_app(test_config=None):
    app = Flask(__name__)
    app.config.from_object(Config)
    if test_config:
        app.config.update(test_config)

    initialize_file_encryption(app)
    Path(app.config["DOCUMENT_STORE_DIR"]).mkdir(parents=True, exist_ok=True)
    Path(app.config["BACKUP_DIR"]).mkdir(parents=True, exist_ok=True)
    Path(app.config["DATA_FILES_DIR"]).mkdir(parents=True, exist_ok=True)
    Path(app.config["OWNER_UPLOADS_DIR"]).mkdir(parents=True, exist_ok=True)
    Path(app.config["DEMO_INSURE_DIR"]).mkdir(parents=True, exist_ok=True)
    if app.config.get("TESTING"):
        app.config["MONGO_SYNC_ENABLED"] = False
    db.init_app(app)

    # Включаем поддержку внешних ключей в SQLite
    @event.listens_for(Engine, "connect")
    def set_sqlite_pragma(dbapi_connection, connection_record):
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

    app.jinja_env.filters["local_time"] = format_local_time
    register_routes(app)

    with app.app_context():
        db.create_all()
        dataset_columns = {column["name"] for column in inspect(db.engine).get_columns("dataset")}
        migrations = {
            "managed_path": "VARCHAR(500)",
            "source_kind": "VARCHAR(20) NOT NULL DEFAULT 'legacy'",
            "owner_id": "INTEGER",
            "file_encrypted": "BOOLEAN NOT NULL DEFAULT 0",
            "description": "TEXT NOT NULL DEFAULT ''",
            "md5_checksum": "VARCHAR(32)",
            "previous_status": "VARCHAR(20)",
            "file_modified_at": "DATETIME",
            "total_cells_count": "INTEGER NOT NULL DEFAULT 0",
            "empty_cells_count": "INTEGER NOT NULL DEFAULT 0",
            "anomaly_count": "INTEGER NOT NULL DEFAULT 0",
            "department": "VARCHAR(100) NOT NULL DEFAULT 'Не указано'",
            "compressed_size_bytes": "INTEGER NOT NULL DEFAULT 0",
            "mime_type": "VARCHAR(255)",
            "size_bytes": "INTEGER NOT NULL DEFAULT 0",
            "timestamps_version": "INTEGER NOT NULL DEFAULT 0",
        }
        for column_name, column_definition in migrations.items():
            if column_name not in dataset_columns:
                db.session.execute(text(f"ALTER TABLE dataset ADD COLUMN {column_name} {column_definition}"))
        rule_columns = {
            column["name"] for column in inspect(db.engine).get_columns("storage_rule")
        }
        if "expiry_action" not in rule_columns:
            db.session.execute(text(
                "ALTER TABLE storage_rule ADD COLUMN expiry_action "
                "VARCHAR(20) NOT NULL DEFAULT 'archive'"
            ))
        db.session.commit()
        for category in DATA_CATEGORIES:
            if not StorageRule.query.filter_by(category=category).first():
                db.session.add(StorageRule(
                    category=category,
                    retention_days=365,
                    expiry_action="archive",
                    updated_by="system",
                ))
        db.session.commit()
        seed_demo_data()
        ensure_primary_admin()
        ensure_storage_metric_setting(
            app.config["STORAGE_PRICE_PER_GB_MONTH"],
            app.config["STORAGE_KWH_PER_GB_MONTH"],
            app.config["STORAGE_PRICE_SOURCE"],
            app.config["STORAGE_ENERGY_SOURCE"],
        )
        encrypt_owner_uploads(app)
        sync_demo_files(app)
        reconcile_managed_files(app)
        apply_retention_policies(app)

    return app


app = create_app()


if __name__ == "__main__":
    app.run(debug=False)