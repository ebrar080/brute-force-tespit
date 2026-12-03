from datetime import timezone
from zoneinfo import ZoneInfo

ISTANBUL = ZoneInfo("Europe/Istanbul")


def to_tr(value):
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(ISTANBUL)


def format_tr(value):
    value = to_tr(value)
    return value.strftime("%d.%m.%Y %H:%M:%S") if value else "-"
