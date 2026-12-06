import pytest
from pydantic import ValidationError

from soc_framework.models.schemas import DiscoveryOutput, InvestigationResults


@pytest.mark.parametrize("status", ["completed", "incomplete", "failed"])
def test_investigation_results_accepts_valid_statuses(status):
    result = InvestigationResults(
        investigation_id="INV01",
        discovery=DiscoveryOutput(investigation_id="INV01"),
        status=status,
    )

    assert result.investigation_id == "INV01"
    assert result.discovery.investigation_id == "INV01"
    assert result.status == status


def test_investigation_results_rejects_unsupported_status():
    with pytest.raises(ValidationError):
        InvestigationResults(
            investigation_id="INV01",
            discovery=DiscoveryOutput(investigation_id="INV01"),
            status="running",
        )