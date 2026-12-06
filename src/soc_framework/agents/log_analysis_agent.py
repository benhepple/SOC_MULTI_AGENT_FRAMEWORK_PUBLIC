from soc_framework.models.schemas import *

class LogAnalysisAgent:
    def __init__(self):
        self.name = "Log Analysis Agent"

        self.instructions = """ 
        
        prompt
        
        """

    def run(self, investigation: StartInvestigation, discovery: DiscoveryOutput) -> LogAnalysisOutput:
        if investigation.investigation_id != discovery.investigation_id:
            raise ValueError("IDs dont match")

        if not discovery.temp_alerts:
            return LogAnalysisOutput(
                investigation_id=investigation.investigation_id,
                alert_assessments=[]
            )

