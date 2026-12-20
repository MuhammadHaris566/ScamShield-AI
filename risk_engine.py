from datetime import datetime, timezone
from uuid import uuid4
from typing import Optional, List, Literal
from pydantic import BaseModel
import json

class EvidenceItem(BaseModel):

    source: str
    finding: str
    points: int
    evidence_type: str

class AdvancedRiskReport(BaseModel):

    report_id: str
    timestamp: str
    input_type: str

    risk_score: Optional[int]
    risk_level: Literal[
        "HIGH", "MEDIUM", "LOW", "UNKNOWN"
    ]

    verification_status: str
    scam_type: str
    summary: str

    evidence: List[EvidenceItem]
    warning_signs: List[str]
    recommended_actions: List[str]

    references: List[dict]
    limitations: List[str]

    execution_trace: List[str]

def calculate_risk_score(state):

    evidence = []
    uncertainty = bool(state.get("errors"))
    ai_scores = []

    risk_weights = {
        "HIGH": 70,
        "MEDIUM": 40,
        "LOW": 10
    }

    # 1. AI-based evidence

    for key in [
        "text_analysis",
        "screenshot_analysis"
    ]:

        analysis = state.get(key, {})

        if not analysis:
            continue

        level = analysis.get(
            "risk_level", "UNKNOWN"
        )

        if level == "UNKNOWN":
            uncertainty = True
            continue

        points = risk_weights.get(level, 0)

        ai_scores.append(points)

        evidence.append({
            "source": key,
            "finding": f"AI assessment: {level}",
            "points": points,
            "evidence_type": "AI_INFERENCE"
        })

    # Avoid double counting AI assessments

    base_score = max(ai_scores, default=0)

    # 2. External URL evidence

    threat_detected = False
    structural_points = 0
    reputation_checked = False

    for result in state.get("url_results", []):

        reputation = result.get(
            "reputation_check", {}
        )

        status = reputation.get(
            "status", "UNKNOWN"
        )

        if status == "THREAT_DETECTED":

            threat_detected = True
            reputation_checked = True

            evidence.append({
                "source": "Google Safe Browsing",
                "finding": "Known threat detected",
                "points": 100,
                "evidence_type": "EXTERNAL_VERIFICATION"
            })

        elif status == "NO_KNOWN_THREAT":

            reputation_checked = True

            evidence.append({
                "source": "Google Safe Browsing",
                "finding": "No known threat reported",
                "points": 0,
                "evidence_type": "EXTERNAL_VERIFICATION"
            })

        else:
            uncertainty = True

        warnings = result.get(
            "structural_analysis", {}
        ).get("warning_signs", [])

        for warning in warnings:

            points = min(
                5, 20 - structural_points
            )

            structural_points += points

            evidence.append({
                "source": "URL Structure Analyzer",
                "finding": warning,
                "points": points,
                "evidence_type": "HEURISTIC"
            })

    # 3. Check incomplete URL processing

    if len(state.get("detected_urls", [])) > len(
        state.get("url_results", [])
    ):
        uncertainty = True

    # 4. Calculate final score

    score = min(
        100, base_score + structural_points
    )

    if threat_detected:
        score = 100

    sufficient_evidence = (
        bool(ai_scores)
        or reputation_checked
        or structural_points > 0
    )

    # 5. Assign risk category

    if score >= 70:
        risk_level = "HIGH"

    elif score >= 30 or structural_points > 0:
        risk_level = "MEDIUM"
        score = max(score, 30)

    elif uncertainty or not sufficient_evidence:
        risk_level = "UNKNOWN"

    else:
        risk_level = "LOW"

    if risk_level == "UNKNOWN":
        score = None

    return {
        "risk_score": score,
        "risk_level": risk_level,
        "uncertainty": uncertainty,
        "threat_detected": threat_detected,
        "evidence": evidence
    }

def get_verification_status(state):

    results = state.get("url_results", [])

    if not state.get("detected_urls", []):

        return "NO_URL_DETECTED"

    statuses = [
        result.get(
            "reputation_check", {}
        ).get("status", "UNKNOWN")
        for result in results
    ]

    if "THREAT_DETECTED" in statuses:

        return "KNOWN_THREAT_DETECTED"

    if (
        not statuses
        or all(s == "UNKNOWN" for s in statuses)
    ):

        return "VERIFICATION_UNAVAILABLE"

    if (
        "UNKNOWN" in statuses
        or len(results) < len(
            state.get("detected_urls", [])
        )
    ):

        return "PARTIALLY_CHECKED"

    if all(
        s == "NO_KNOWN_THREAT"
        for s in statuses
    ):

        return "NO_KNOWN_THREAT"

    return "UNVERIFIED"

def generate_advanced_report(state):

    risk = calculate_risk_score(state)

    original_report = state.get(
        "final_report", {}
    )

    text_analysis = state.get(
        "text_analysis", {}
    )

    screenshot_analysis = state.get(
        "screenshot_analysis", {}
    )

    warnings = []

    warnings += text_analysis.get(
        "warning_signs", []
    )

    warnings += screenshot_analysis.get(
        "warning_signs", []
    )

    warnings += screenshot_analysis.get(
        "visual_indicators", []
    )

    for result in state.get("url_results", []):

        warnings += result.get(
            "structural_analysis", {}
        ).get("warning_signs", [])

    limitations = original_report.get(
        "limitations", []
    ).copy()

    limitations.append(
        "Risk score is a heuristic indicator, "
        "not a calibrated fraud probability."
    )

    if risk["uncertainty"]:

        limitations.append(
            "Some evidence or verification "
            "results are unavailable."
        )

    limitations.append(
        "General knowledge retrieval does not "
        "independently verify specific claims."
    )

    report = {
        "report_id": (
            "SS-" + uuid4().hex[:10].upper()
        ),

        "timestamp": datetime.now(
            timezone.utc
        ).isoformat(),

        "input_type": state.get(
            "input_type", "unknown"
        ),

        "risk_score": risk["risk_score"],

        "risk_level": risk["risk_level"],

        "verification_status":
            get_verification_status(state),

        "scam_type": original_report.get(
            "scam_type", "Unconfirmed"
        ),

        "summary": original_report.get(
            "summary", "Assessment unavailable."
        ),

        "evidence": risk["evidence"],

        "warning_signs": list(
            dict.fromkeys(warnings)
        ),

        "recommended_actions":
            original_report.get(
                "recommended_actions", []
            ),

        "references": original_report.get(
            "references", []
        ),

        "limitations": list(
            dict.fromkeys(limitations)
        ),

        "execution_trace": state.get(
            "execution_log", []
        ) + ["Advanced risk assessment completed"]
    }

    return AdvancedRiskReport.model_validate(
        report
    ).model_dump()

def display_scamshield_report(report):

    print("=" * 60)
    print("             SCAMSHIELD AI")
    print("       DIGITAL FRAUD ASSESSMENT")
    print("=" * 60)

    print("Report ID:", report["report_id"])
    print("Risk Level:", report["risk_level"])
    print("Risk Score:", report["risk_score"])
    print("Scam Type:", report["scam_type"])

    print(
        "Verification:",
        report["verification_status"]
    )

    print("\nSUMMARY")
    print(report["summary"])

    print("\nWARNING SIGNS")

    for i, warning in enumerate(
        report["warning_signs"], 1
    ):
        print(f"{i}. {warning}")

    print("\nRECOMMENDED ACTIONS")

    for i, action in enumerate(
        report["recommended_actions"], 1
    ):
        print(f"{i}. {action}")

    print("\nKNOWLEDGE REFERENCES")

    for reference in report["references"]:

        print(
            reference["title"],
            "-", reference["url"]
        )

    print("\nLIMITATIONS")

    for limitation in report["limitations"]:

        print("-", limitation)

    print("=" * 60)

def save_report(report):

    filename = (
        report["report_id"] + ".json"
    )

    with open(
        filename,
        "w",
        encoding="utf-8"
    ) as file:

        json.dump(
            report,
            file,
            indent=4,
            ensure_ascii=False
        )

    return filename
