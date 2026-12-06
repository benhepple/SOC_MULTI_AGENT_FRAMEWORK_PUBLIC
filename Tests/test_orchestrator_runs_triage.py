from soc_framework.agents.triage_agent import TriageAgent
from soc_framework.orchestration.orchestrator import SOCOrchestrator
from soc_framework.models.schemas import SecurityAlert, InvestigationResults
from datetime import datetime
import pytest
from pydantic import ValidationError

def test_orchestrator_runs_triage():
    alert = SecurityAlert(
        alert_id="SOC01",
        timestamp=datetime.now(),
        title="alert1",
        description="failed login then successful login",
        source_ip="127.0.0.1",
        destination_ip="127.0.0.1",
        hostname="eduroam"
    )
    agent = TriageAgent()

    orchestrator = SOCOrchestrator(agent)

    result = orchestrator.run(alert)

    assert isinstance(result, InvestigationResults)
    assert result.alert.alert_id=="SOC01"
    assert result.triage.alert_id=="SOC01"
    assert result.triage.severity=="high"

def test_orchestrator_runs_triage_fail():
    with pytest.raises(ValidationError):
        alert = SecurityAlert(
            alert_id="SOC0",
            timestamp=datetime.now(),
            title="alert1",
            description="failed login",
            source_ip="127.0.0.1",
            destination_ip="127.0.0.1",
            hostname="eduroam"
            )
        agent = TriageAgent()

        orchestrator = SOCOrchestrator(agent)

        orchestrator.run(alert)
