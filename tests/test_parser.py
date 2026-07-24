import pytest

from triage.parser import parse_alert


def test_parses_valid_json_alert():
    alert = parse_alert('{"alert_id": "ALT-1", "src_ip": "10.0.0.1"}')
    assert alert.source_format == "json"
    assert alert.fields["alert_id"] == "ALT-1"


def test_parses_raw_log_line():
    alert = parse_alert("Jul 24 14:32:10 host sshd[123]: Failed password for admin from 198.51.100.23")
    assert alert.source_format == "raw"
    assert alert.fields == {}
    assert "198.51.100.23" in alert.raw_text


def test_rejects_malformed_json():
    with pytest.raises(ValueError, match="failed to parse"):
        parse_alert('{"alert_id": "ALT-1", broken}')


def test_rejects_json_array():
    with pytest.raises(ValueError, match="must be an object"):
        parse_alert("[1, 2, 3]")


def test_rejects_empty_input():
    with pytest.raises(ValueError, match="empty"):
        parse_alert("   ")
