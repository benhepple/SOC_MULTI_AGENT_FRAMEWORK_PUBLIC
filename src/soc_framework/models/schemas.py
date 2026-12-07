from datetime import datetime
from pydantic import BaseModel, Field, ConfigDict, IPvAnyAddress
from typing import Literal
from pathlib import Path

#====================================================================================
#-------------------------TSHARK SCHEMA----------------------------------------------

class TSharkExecutionResult(BaseModel):
    command_id: str
    investigation_id: str
    arguments: list[str]
    status: Literal["success", "failure", "error"]
    return_code: int | None
    stdout: str
    stderr: str
    execution_time: float = Field(ge=0)
    output_truncated: bool
    extract_ids: list[str]

#====================================================================================
#--------------------------INVESTIGATION START-----------------------------------------

class StartInvestigation(BaseModel):
    investigation_id: str = Field(min_length=5, max_length=5)
    pcap_path: Path
    pcap_sha256: str | None = None
    objective: str = Field(min_length=1, max_length=100)

#=====================================================================================
#----------------------REFERENCE FOR EVIDENCE----------------------------------------

class EvidenceReference(BaseModel):
    source_id: str = Field(min_length=3, max_length=10)
    observation: str = Field(min_length=1, max_length=1000)
    model_config = ConfigDict(extra="forbid")

#=====================================================================================
#-----------------------INDIVIDUAL ALERTS FROM TRIAGE AGENT---------------------------------------

class TriageResponse(BaseModel):
    alert_id: str = Field(min_length=5, max_length=5)
    severity: Literal["low", "medium", "high", "critical"] | None = None
    classification: str = Field(min_length=1, max_length=1000)
    summary: str = Field(min_length=1, max_length=1000)
    rationale: list[str]
    evidence: list[EvidenceReference] = Field(default_factory=list)
    confidence: float = Field(ge=0, le=1)
    uncertainties: list[str] = Field(default_factory=list)
    human_review: bool
    timestamp: datetime
    model_config = ConfigDict(extra="forbid")

#======================================================================================
#------------------------OUTPUT OF TRIAGE AGENT------------------------------------------

class DiscoveryOutput(BaseModel):
    investigation_id: str = Field(min_length=5, max_length=5)
    triage_responses: list[TriageResponse] = Field(default_factory=list)
    observations: list[str] = Field(default_factory=list)
    model_config = ConfigDict(extra="forbid")

#=====================================================================================
#------------INDIVIDUAL ASSESSMENTS OF ALERTS FROM LOG ANALYSIS-----------------------

class AlertLogAssessment(BaseModel):
    alert_id: str = Field(min_length=5, max_length=5)
    assessment: Literal["supported","unsupported","inconclusive"]
    summary: str = Field(min_length=1, max_length=1000)
    evidence: list[EvidenceReference] = Field(default_factory=list)
    uncertainties: list[str] = Field(default_factory=list)
    model_config = ConfigDict(extra="forbid")

#=====================================================================================
#--------------OUTPUT OF LOG ANALYSIS AGENT-------------------------------------------

class LogAnalysisOutput(BaseModel):
    investigation_id: str = Field(min_length=5, max_length=5)
    alert_assessments: list[AlertLogAssessment] = Field(default_factory=list)
    model_config = ConfigDict(extra="forbid")

#====================================================================================
#---------INDIVIDUAL ALERT RESPONSE SUGGESTIONS FROM RESPONSE PLANNING AGENT---------

#implement next sprint
class ResponseRecommendation(BaseModel):
    suggested_action: str = Field(min_length=1, max_length=1000)
    priority: Literal["low", "medium", "high", "critical"]
    rationale: list[str]
    evidence: list[EvidenceReference] = Field(default_factory=list)
    related_alert_id: list[str] = Field(default_factory=list)
    requires_human: bool = Field(default_factory=bool)
    model_config = ConfigDict(extra="forbid")

#=====================================================================================
#-------------------OUTPUT OF REPSPONSE PLANNING AGENT--------------------------------

class ResponsePlanningOutput(BaseModel):
    investigation_id: str = Field(min_length=5, max_length=5)
    summary: str = Field(min_length=1, max_length=1000)
    recommendations: list[ResponseRecommendation] = Field(default_factory=list)
    comments_limitations: list[str] = Field(default_factory=list)
    model_config = ConfigDict(extra="forbid")

#=====================================================================================
#-------------------------FAILURE INFO SCHEMA-----------------------------------------

class StageFailureOutput(BaseModel):
    stage: Literal["Triage", "LogAnalysis", "ResponsePlanning"]
    error_type: str = Field(min_length=1, max_length=100)
    message: str = Field(min_length=1, max_length=1000)

#=====================================================================================
#------------------------FINAL PROGRAM OUTPUT-----------------------------------------

class InvestigationResults(BaseModel):
    investigation_id: str = Field(min_length=5, max_length=5)
    discovery: DiscoveryOutput | None=None
    log_analysis: LogAnalysisOutput | None=None
    response_planning: ResponsePlanningOutput
    status: Literal["completed", "contradicted", "failed"]
    failures: list[StageFailureOutput] = Field(default_factory=list)
    model_config = ConfigDict(extra="forbid")







#======================================================================================
#----------------------UNUSED-----------------------------------------------------------


#class SecurityAlert(BaseModel):
#    alert_id: str = Field(min_length=5, max_length=5)
#    timestamp: datetime
#    title: str = Field(min_length=1, max_length=50)
#    description: str = Field(min_length=1, max_length=1000)
#    source_ip: IPvAnyAddress | None = None
#    destination_ip: IPvAnyAddress | None = None
#    hostname: str = Field(None, max_length=255)
#    model_config = ConfigDict(extra="forbid")

#class TriageRequest(BaseModel):
#    alert: SecurityAlert | None = None

#class DiscoveryOutput(BaseModel):
#    investigation_id: str = Field(min_length=5, max_length=5)
#    temp_alerts: list[SecurityAlert] = Field(default_factory=list)
#    triage_responses: list[TriageResponse] = Field(default_factory=list)
#    observations: list[str] = Field(default_factory=list)
#    evidence: list[EvidenceReference] = Field(default_factory=list)
#    uncertainties: list[str] = Field(default_factory=list)
#    model_config = ConfigDict(extra="forbid")

#class CaptureOverview(BaseModel):
#    packet_count: int
#    start_time: datetime
#    end_time: datetime
#    duration_seconds: float