"""Конфигурация учебной системы управления жизненным циклом данных."""

from pathlib import Path
import os


BASE_DIR = Path(__file__).resolve().parent


class Config:
    SECRET_KEY = os.environ.get("SECRET_KEY")
    SQLALCHEMY_DATABASE_URI = f"sqlite:///{BASE_DIR / 'data' / 'insurance_lifecycle.db'}"
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    DOCUMENT_STORE_DIR = BASE_DIR / "data" / "document_store"
    BACKUP_DIR = BASE_DIR / "data" / "backups"
    DATA_FILES_DIR = BASE_DIR / "data_files"
    OWNER_UPLOADS_DIR = DATA_FILES_DIR / "owner_uploads"
    DEMO_INSURE_DIR = DATA_FILES_DIR / "demo_insure"
    DATA_ENCRYPTION_KEY = os.environ.get("DATA_ENCRYPTION_KEY")
    SECRET_STORAGE_DIR = Path(
        os.environ.get("LOCALAPPDATA", str(Path.home()))
    ) / "DataCycleInsurance"
    APP_SECRET_KEY_PATH = SECRET_STORAGE_DIR / "session.key"
    DATA_ENCRYPTION_KEY_PATH = SECRET_STORAGE_DIR / "file-encryption.key"
    MAX_CONTENT_LENGTH = 100 * 1024 * 1024
    MONGO_URI = "mongodb://127.0.0.1:27017"
    MONGO_DB = "datacycle"
    MONGO_COLLECTION = "dataset_documents"
    MONGO_METRICS_COLLECTION = "dashboard_metric_projection"
    MONGO_SYNC_ENABLED = True
    STORAGE_PRICE_PER_GB_MONTH = 8.50
    STORAGE_KWH_PER_GB_MONTH = 0.004
    STORAGE_PRICE_SOURCE = "Учебное значение по умолчанию; замените фактическим тарифом хранения."
    STORAGE_ENERGY_SOURCE = "Учебное значение по умолчанию; замените показателем инфраструктуры."