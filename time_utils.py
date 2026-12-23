"""UTC-naive timestamps for SQLite and fixed UTC+3 presentation."""

from datetime import datetime, timedelta, timezone


UTC = timezone.utc
DISPLAY_TIMEZONE = timezone(timedelta(hours=3))


def utc_now():
    return datetime.now(UTC).replace(tzinfo=None)


def utc_from_timestamp(timestamp):
    return datetime.fromtimestamp(timestamp, UTC).replace(tzinfo=None)


def format_local_time(value, date_format="%d.%m.%Y %H:%M"):
    if value is None:
        return "—"
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    return value.astimezone(DISPLAY_TIMEZONE).strftime(date_format)
