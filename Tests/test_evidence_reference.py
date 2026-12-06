from soc_framework.models.schemas import EvidenceReference
import pytest
from pydantic import ValidationError

@pytest.mark.parametrize("valid_id", [
    "SOC001",
    "SOC",
    "SOCSOC0001"
])

def test_valid_evidence_reference(valid_id):
    evidence_reference = EvidenceReference(
        source_id=valid_id,
        observation="this looks good"
    )

@pytest.mark.parametrize("invalid_id", [
    "",
    "SOC00000111",
])
def test_invalid_source_id(invalid_id):
    with pytest.raises(ValidationError):
        EvidenceReference(
            source_id=invalid_id,
            observation="this looks good"
        )

def test_invalid_observation():
    with pytest.raises(ValidationError):
        EvidenceReference(
            source_id="SOC001",
            observation=""
        )