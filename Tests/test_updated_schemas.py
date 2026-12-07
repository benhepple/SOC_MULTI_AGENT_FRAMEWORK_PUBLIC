from datetime import datetime
from pathlib import Path

import pytest
from pydantic import ValidationError

from soc_framework.models.schemas import (
    AlertLogAssessment,
    DiscoveryOutput,
    EvidenceReference,
    InvestigationResults,
    LogAnalysisOutput,
    ResponsePlanningOutput,
    ResponseRecommendation,
    StageFailureOutput,
    StartInvestigation,
    TriageResponse,
    TSharkExecutionResult,
)


def make_tshark_result(**overrides):
    values = {
        "command_id": "cmd-01",
        "investigation_id": "INV01",
        "arguments": ["-r", "capture.pcap"],
        "status": "success",
        "return_code": 0,
        "stdout": "",
        "stderr": "",
        "execution_time": 0.25,
        "output_truncated": False,
        "extract_ids": [],
    }
    values.update(overrides)
    return TSharkExecutionResult(**values)


def make_triage_response(**overrides):
    values = {
        "alert_id": "ALT01",
        "severity": "high",
        "classification": "Credential access",
        "summary": "Repeated failed logins followed by a successful login.",
        "rationale": ["A successful login followed repeated failures."],
        "confidence": 0.9,
        "human_review": False,
        "timestamp": datetime(2026, 1, 1),
    }
    values.update(overrides)
    return TriageResponse(**values)


def make_response_recommendation(**overrides):
    values = {
        "suggested_action": "Disable the compromised account.",
        "priority": "high",
        "rationale": ["The account may have been compromised."],
    }
    values.update(overrides)
    return ResponseRecommendation(**values)


def make_response_planning_output(**overrides):
    values = {
        "investigation_id": "INV01",
        "summary": "Contain the suspected account compromise.",
    }
    values.update(overrides)
    return ResponsePlanningOutput(**values)


@pytest.mark.parametrize("status", ["success", "failure", "error"])
def test_tshark_execution_result_accepts_supported_statuses(status):
    result = make_tshark_result(status=status)

    assert result.status == status


def test_tshark_execution_result_rejects_unsupported_status_and_negative_duration():
    with pytest.raises(ValidationError):
        make_tshark_result(status="running")

    with pytest.raises(ValidationError):
        make_tshark_result(execution_time=-0.1)


def test_start_investigation_parses_path_and_allows_optional_hash():
    investigation = StartInvestigation(
        investigation_id="INV01",
        pcap_path="captures/sample.pcap",
        objective="Investigate suspicious network activity.",
    )

    assert investigation.pcap_path == Path("captures/sample.pcap")
    assert investigation.pcap_sha256 is None


@pytest.mark.parametrize(
    "overrides",
    [
        {"investigation_id": "INV1"},
        {"objective": ""},
        {"objective": "x" * 101},
    ],
)
def test_start_investigation_rejects_invalid_id_or_objective(overrides):
    values = {
        "investigation_id": "INV01",
        "pcap_path": "sample.pcap",
        "objective": "Investigate suspicious activity.",
    }
    values.update(overrides)

    with pytest.raises(ValidationError):
        StartInvestigation(**values)


def test_evidence_reference_rejects_extra_fields():
    with pytest.raises(ValidationError):
        EvidenceReference(
            source_id="PCAP01",
            observation="Suspicious connection observed.",
            confidence=0.9,
        )


@pytest.mark.parametrize("severity", [None, "low", "medium", "high", "critical"])
def test_triage_response_accepts_supported_severities_and_default_lists(severity):
    response = make_triage_response(severity=severity)

    assert response.severity == severity
    assert response.evidence == []
    assert response.uncertainties == []


@pytest.mark.parametrize("confidence", [-0.01, 1.01])
def test_triage_response_rejects_confidence_outside_zero_to_one(confidence):
    with pytest.raises(ValidationError):
        make_triage_response(confidence=confidence)


def test_triage_response_parses_nested_evidence_and_forbids_extra_fields():
    response = make_triage_response(
        evidence=[
            {"source_id": "PCAP01", "observation": "Connection to an unusual host."}
        ]
    )

    assert isinstance(response.evidence[0], EvidenceReference)
    with pytest.raises(ValidationError):
        make_triage_response(unexpected="value")


def test_discovery_output_defaults_lists_and_parses_triage_responses():
    discovery = DiscoveryOutput(
        investigation_id="INV01",
        triage_responses=[make_triage_response()],
    )

    assert discovery.triage_responses[0].alert_id == "ALT01"
    assert discovery.observations == []


@pytest.mark.parametrize("assessment", ["supported", "unsupported", "inconclusive"])
def test_alert_log_assessment_accepts_supported_assessments(assessment):
    result = AlertLogAssessment(
        alert_id="ALT01",
        assessment=assessment,
        summary="The available log evidence was reviewed.",
    )

    assert result.assessment == assessment
    assert result.evidence == []
    assert result.uncertainties == []


def test_alert_log_assessment_rejects_unsupported_assessment():
    with pytest.raises(ValidationError):
        AlertLogAssessment(
            alert_id="ALT01",
            assessment="likely",
            summary="The available log evidence was reviewed.",
        )


def test_log_analysis_output_parses_nested_assessments():
    output = LogAnalysisOutput(
        investigation_id="INV01",
        alert_assessments=[
            {
                "alert_id": "ALT01",
                "assessment": "supported",
                "summary": "Log records support the triage finding.",
            }
        ],
    )

    assert isinstance(output.alert_assessments[0], AlertLogAssessment)


@pytest.mark.parametrize("priority", ["low", "medium", "high", "critical"])
def test_response_recommendation_accepts_priorities_and_default_values(priority):
    recommendation = make_response_recommendation(priority=priority)

    assert recommendation.priority == priority
    assert recommendation.requires_human is False
    assert recommendation.evidence == []
    assert recommendation.related_alert_id == []


def test_response_recommendation_rejects_invalid_priority_and_extra_fields():
    with pytest.raises(ValidationError):
        make_response_recommendation(priority="urgent")

    with pytest.raises(ValidationError):
        make_response_recommendation(unexpected="value")


def test_response_planning_output_defaults_lists_and_parses_recommendations():
    output = make_response_planning_output(
        recommendations=[make_response_recommendation()],
    )

    assert output.recommendations[0].priority == "high"
    assert output.comments_limitations == []


@pytest.mark.parametrize("stage", ["Triage", "LogAnalysis", "ResponsePlanning"])
def test_stage_failure_output_accepts_supported_stages(stage):
    failure = StageFailureOutput(
        stage=stage,
        error_type="RuntimeError",
        message="The stage did not complete.",
    )

    assert failure.stage == stage


def test_stage_failure_output_rejects_unknown_stage():
    with pytest.raises(ValidationError):
        StageFailureOutput(
            stage="Capture",
            error_type="RuntimeError",
            message="The stage did not complete.",
        )


@pytest.mark.parametrize("status", ["completed", "contradicted", "failed"])
def test_investigation_results_accepts_supported_statuses_and_defaults_failures(status):
    result = InvestigationResults(
        investigation_id="INV01",
        response_planning=make_response_planning_output(),
        status=status,
    )

    assert result.status == status
    assert result.failures == []
    assert result.discovery is None
    assert result.log_analysis is None


def test_investigation_results_parses_nested_outputs_and_rejects_extra_fields():
    result = InvestigationResults(
        investigation_id="INV01",
        discovery={"investigation_id": "INV01"},
        log_analysis={"investigation_id": "INV01"},
        response_planning=make_response_planning_output(),
        status="failed",
        failures=[
            {
                "stage": "Triage",
                "error_type": "RuntimeError",
                "message": "Triage did not complete.",
            }
        ],
    )

    assert isinstance(result.discovery, DiscoveryOutput)
    assert isinstance(result.log_analysis, LogAnalysisOutput)
    assert isinstance(result.failures[0], StageFailureOutput)

    with pytest.raises(ValidationError):
        InvestigationResults(
            investigation_id="INV01",
            response_planning=make_response_planning_output(),
            status="completed",
            unexpected="value",
        )

#tests written with Junie AI