"""Bound foreground decline text for the tool result and protected audit."""

EVENT_TYPE = 'native_delegation_declined'
REASON_LIMIT = 240


def normalize_reason(value: object) -> str | None:
    if type(value) is not str:
        return None
    text = ''.join(character if character.isprintable() else ' ' for character in value[:REASON_LIMIT])
    return text if text.strip() else None


def audit_fields(event: dict[str, object]) -> dict[str, str]:
    if event.get('event_type') != EVENT_TYPE:
        return {}
    reason = normalize_reason(event.get('decline_reason'))
    return {} if reason is None else {'decline_reason': reason}
