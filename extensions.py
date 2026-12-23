"""Расширения Flask вынесены отдельно, чтобы не создавать циклические импорты."""

from flask_sqlalchemy import SQLAlchemy


db = SQLAlchemy()