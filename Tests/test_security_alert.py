from soc_framework.models.schemas import SecurityAlert
from datetime import datetime
import pytest
from pydantic import ValidationError

def test_valid_security_alert():
    alert = SecurityAlert(
        alert_id="SOC01",
        timestamp=datetime.now(),
        title="alert1",
        description="repeated attempts at unrestricted access",
        source_ip="127.0.0.1",
        destination_ip="127.0.0.1",
        hostname="eduroam"
    )

    assert alert.alert_id == "SOC01"
    assert alert.title == "alert1"


@pytest.mark.parametrize("invalid_id", [
    "SOC0",
    "SOC001",
    ""
])

def test_invalid_alert_id(invalid_id):
    with pytest.raises(ValidationError):
        alert = SecurityAlert(
            alert_id=invalid_id,
            timestamp=datetime.now(),
            title="alert1",
            description="repeated attempts at unrestricted access",
            source_ip="127.0.0.1",
            destination_ip="127.0.0.1",
            hostname="eduroam"
        )

@pytest.mark.parametrize("invalid_timestamp", [
    "notd",
    "2025-13-01 10:20:30",
    "2025-02-30 10:20:30",
    ""
])

def test_invalid_timestamp(invalid_timestamp):
    with pytest.raises(ValidationError):
        alert = SecurityAlert(
            alert_id="SOC01",
            timestamp=invalid_timestamp,
            title="alert1",
            description="repeated attempts at unrestricted access",
            source_ip="127.0.0.1",
            destination_ip="127.0.0.1",
            hostname="eduroam"
        )

@pytest.mark.parametrize("invalid_title", [
    "",
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
])

def test_invalid_title(invalid_title):
    with pytest.raises(ValidationError):
        alert = SecurityAlert(
            alert_id="SOC01",
            timestamp=datetime.now,
            title=invalid_title,
            description="repeated attempts at unrestricted access",
            source_ip="127.0.0.1",
            destination_ip="127.0.0.1",
            hostname="eduroam"
        )

def test_invalid_description():
    with pytest.raises(ValidationError):
        alert = SecurityAlert(
            alert_id="SOC01",
            timestamp=datetime.now(),
            title="alert1",
            description="",
            source_ip="127.0.0.1",
            destination_ip="127.0.0.1",
            hostname="eduroam"

        )

@pytest.mark.parametrize("invalid_ip", [
    "not_an_ip",
    "192.168.1.999",
    "12345",
    "hello"
])

def test_invalid_source_ip(invalid_ip):
    with pytest.raises(ValidationError):
        alert = SecurityAlert(
            alert_id="SOC01",
            timestamp=datetime.now,
            title="alert1",
            description="repeated attempts at unrestricted access",
            source_ip=invalid_ip,
            destination_ip="127.0.0.1",
            hostname="eduroam"
        )

@pytest.mark.parametrize("invalid_ip", [
    "not_an_ip",
    "192.168.1.999",
    "12345",
    "hello"
])

def test_invalid_source_ip(invalid_ip):
    with pytest.raises(ValidationError):
        alert = SecurityAlert(
            alert_id="SOC01",
            timestamp=datetime.now,
            title="alert1",
            description="repeated attempts at unrestricted access",
            source_ip="127.0.0.1",
            destination_ip=invalid_ip,
            hostname="eduroam"
        )
