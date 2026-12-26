"""The legacy graph has no principal. D04 is served by the investigation router."""


class AnomalyAgent:
    def __init__(self, llm=None, anomaly_tool=None, mysql_tool=None):
        pass

    def __call__(self, state):
        return {"analysis_status": "unavailable", "error_code": "WORKFLOW_UNAVAILABLE",
                "final_response": "인증된 사용자별 변화 요약을 이용해 주세요."}
