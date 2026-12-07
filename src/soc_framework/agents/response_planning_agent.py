from soc_framework.models.schemas import *

class ResponsePlanningAgent(BaseModel):
    def __init__(self):
        self.name="Response Planning Agent"
        self.instructions="""
        
        PROMPT
        
        
        """

    def run(self, investigation: StartInvestigation, discovery: DiscoveryOutput, log_analysis: LogAnalysisOutput) -> ResponsePlanningOutput:
        investigation_id = investigation.investigation_id
        if discovery.investigation_id != investigation_id:
            raise ValueError("Discovery ID incorrect")

        if log_analysis.investigation_id != investigation_id:
            raise ValueError("Log analysis ID incorrect")

        discovered_alert_ids = {alert.alert_id for alert in discovery.temp_alerts}

        for assesment in log_analysis.alert_assessments:
            if assesment.alert_id not in discovered_alert_ids:
                raise ValueError("Unknown alert ID")

        if not discovery.temp_alerts:
            return ResponsePlanningOutput(
                investigation_id=investigation_id,
                summary="No alerts found, no response generated",
                recommendations=[]
            )