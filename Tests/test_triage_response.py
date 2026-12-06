from soc_framework.models.schemas import TriageResponse
import pytest
from pydantic import ValidationError

@pytest.mark.parametrize("valid_severity", [
    "low",
    "medium",
    "high",
    "critical"
])

def test_triage_response(valid_severity):
    TriageResponse(
        alert_id="SOC01",
        severity=valid_severity,
        classification="Credential access",
        summary="Repeated failed logins followed by a successful login.",
        rationale=[],
        confidence=0.9,
        human_review=False,
    )

#TO-DO