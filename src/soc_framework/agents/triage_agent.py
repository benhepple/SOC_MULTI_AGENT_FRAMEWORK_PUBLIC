from soc_framework.models.schemas import StartInvestigation, DiscoveryOutput

class TriageAgent:
    def __init__(self):
        self.name = "Triage Agent"
        self.instructions = """LLM PROMPT"""

    def run(self, investigation: StartInvestigation) -> DiscoveryOutput:
        raise NotImplementedError("Yet to be connected to LLM")