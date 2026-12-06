from soc_framework.agents.triage_agent import TriageAgent
from soc_framework.models.schemas import InvestigationResults, StartInvestigation, StageFailureOutput
from soc_framework.agents.log_analysis_agent import LogAnalysisAgent
from soc_framework.agents.response_planning_agent import ResponsePlanningAgent


class SOCOrchestrator:
    def __init__(self, triage_agent: TriageAgent, response_planning_agent: ResponsePlanningAgent, log_analysis_agent: LogAnalysisAgent):
        self.triage_agent = triage_agent
        self.response_planning_agent = response_planning_agent
        self.log_analysis_agent = log_analysis_agent

    def run(self, investigation:StartInvestigation) -> InvestigationResults:

        failures = []

        investigation_id = investigation.investigation_id

        try:
            discovery_result = self.triage_agent.run(investigation)
            if discovery_result.investigation_id != investigation.investigation_id:
                raise ValueError('Discovery IDs do not match')

        except Exception as e:
            failures.append(
                StageFailureOutput(
                    stage="Discovery",
                    error_type=e.__name__,
                    message=e.__str__()
                )
            )

            return InvestigationResults(
                investigation_id=investigation.investigation_id,
                failures=failures,
                status="failed"
            )


        try:
            log_analysis = self.log_analysis_agent.run(investigation, discovery_result)

            if log_analysis.investigation_id != investigation.investigation_id:
                raise ValueError('Log Analysis IDs do not match')
        except Exception as e:
            failures.append(
                StageFailureOutput(
                    stage= "LogAnalysis",
                    error_type=e.__name__,
                    message=e.__str__()
                )
            )

            return InvestigationResults(
                investigation_id=investigation.investigation_id,
                discovery=discovery_result,
                failures=failures,
                status="failed"
            )

        try:
            response_planning = self.response_planning_agent.run(investigation, discovery_result, log_analysis)
            if response_planning.investigation_id != investigation.investigation_id:
                raise ValueError('Response Planning IDs do not match')

        except Exception as e:
            failures.append(
                StageFailureOutput(
                    stage="ResponsePlanning",
                    error_type=e.__name__,
                    message=e.__str__()
                )
            )

            return InvestigationResults(
                investigation_id=investigation.investigation_id,
                discovery=discovery_result,
                log_analysis=log_analysis,
                failures=failures,
                status="failed"
            )


        result = InvestigationResults(
            investigation_id = investigation.investigation_id,
            discovery=discovery_result,
            log_analysis=log_analysis,
            response_planning=response_planning,
            failures=failures,
            status="completed"
        )

        return result
