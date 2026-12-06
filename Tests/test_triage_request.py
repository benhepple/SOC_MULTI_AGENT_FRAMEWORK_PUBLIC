from soc_framework.models.schemas import TriageRequest
from soc_framework.models.schemas import SecurityAlert
from datetime import datetime
import pytest
from pydantic import ValidationError

valid_alert = SecurityAlert(
    alert_id="SOC01",
    timestamp=datetime.now(),
    title="alert1",
    description="repeated attempts at unrestricted access",
    source_ip="127.0.0.1",
    destination_ip="127.0.0.1",
    hostname="eduroam"
)

def test_valid_triage_request():
    triage_request = TriageRequest(
        alert = valid_alert
    )

def test_invalid_triage_request1():
    with pytest.raises(ValidationError):
        TriageRequest(
            alert = ""
        )

def test_invalid_triage_request2():
    with pytest.raises(ValidationError):
        TriageRequest(
            alert = SecurityAlert(
                alert_id="SOC0111",
                timestamp=datetime.now(),
                title="alert1",
                description="repeated attempts at unrestricted access",
                source_ip="ipaddress",
                destination_ip="127.0.0.1",
                hostname="eduroam"
                )
        )

