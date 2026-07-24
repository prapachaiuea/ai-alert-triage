import json

from .models import Alert


def parse_alert(raw_input: str) -> Alert:
    """Parse either a JSON alert object or a raw log line into an Alert.

    IOC extraction always runs against raw_text regardless of format, so
    JSON field values don't need individual mapping here - this just
    determines how the alert is presented in the report.
    """
    stripped = raw_input.strip()

    if stripped.startswith(("{", "[")):
        try:
            data = json.loads(stripped)
        except json.JSONDecodeError as exc:
            raise ValueError(f"Input looks like JSON but failed to parse: {exc}") from exc
        if not isinstance(data, dict):
            raise ValueError("JSON input must be an object, not a list or scalar value.")
        return Alert(raw_text=raw_input, source_format="json", fields=data)

    if not stripped:
        raise ValueError("Alert input is empty.")

    return Alert(raw_text=raw_input, source_format="raw", fields={})
