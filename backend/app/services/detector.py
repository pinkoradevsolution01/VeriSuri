import json
from pathlib import Path
import joblib
from backend.app.schemas import Assessment, AssessmentExplanation, HighlightedSignal, RiskLevel
from backend.app.services.rules import message_evidence
from backend.evaluate import release_failures

MODEL_PATH = Path(__file__).resolve().parents[2] / "models" / "verisuri_v1.joblib"
METRICS_PATH = Path(__file__).resolve().parents[2] / "models" / "verisuri_v1.metrics.json"

class HybridDetector:
    """Local character-TF-IDF model combined with transparent fraud rules."""
    def __init__(self) -> None:
        self.model = None
        self.version = "verisuri-rules-v1"
        self.model_release_approved = False
        self._evaluation_metrics: dict | None = None
        # A demo or unreviewed local artifact must never influence a live score.
        if MODEL_PATH.exists() and METRICS_PATH.exists():
            try:
                metrics = json.loads(METRICS_PATH.read_text(encoding="utf-8"))
                failures = release_failures(metrics, min_f1=.80, min_recall=.85, min_precision=.80, max_false_positive_rate=.10)
                if metrics.get("release_status") == "approved" and not failures:
                    self.model = joblib.load(MODEL_PATH)
                    self.version = str(metrics.get("version", "verisuri-hybrid-v1"))
                    self.model_release_approved = True
                    self._evaluation_metrics = metrics
            except Exception:
                self.model = None

    def public_evaluation_summary(self) -> dict:
        """Publish only aggregate release evidence; raw messages never leave storage."""
        if not self._evaluation_metrics:
            return {
                "available": False,
                "message": "No approved text model evaluation is deployed. VeriSuri is using transparent rules-based screening.",
            }
        metrics = self._evaluation_metrics
        fields = ("test_rows", "accuracy", "precision", "recall", "f1", "false_positive_rate", "brier_score", "roc_auc")
        scope = lambda values: {field: values[field] for field in fields if field in values}
        unknown = metrics.get("unknown_link_performance", {})
        return {
            "available": True,
            "model_version": self.version,
            "release_status": "approved",
            "overall": scope(metrics),
            "by_language": {name: scope(values) for name, values in metrics.get("by_language", {}).items()},
            "by_scam_type": {
                name: {field: values[field] for field in (*fields, "scam_test_rows") if field in values}
                for name, values in metrics.get("by_scam_type", {}).items()
            },
            "unknown_link_performance": {
                **scope(unknown),
                "by_language": {name: scope(values) for name, values in unknown.get("by_language", {}).items()},
            },
            "privacy_note": "Published values are aggregate evaluation metrics only; no training or test messages, URLs, identifiers, consent references, or moderation references are exposed.",
        }

    def analyze(self, text: str) -> Assessment:
        signals, rule_score, matches = message_evidence(text)
        highlights = [HighlightedSignal(start=start, end=end, text=snippet, label=label, source="VeriSuri Filipino/English local rules") for start, end, snippet, label in matches]
        model_score = None
        if self.model is not None:
            model_score = round(float(self.model.predict_proba([text])[0][1]) * 100)
            signals.append("Custom VeriSuri text model completed a local assessment")
        score = round(model_score * .65 + rule_score * .35) if model_score is not None else rule_score
        probability = model_score if model_score is not None else None
        basis = "Calibrated probability from the approved VeriSuri model." if model_score is not None else None
        return build_assessment(score, signals, self.version, "hybrid-model" if model_score is not None else "rule-engine", "message", text, highlights=highlights, calibrated_scam_probability=probability, confidence_basis=basis)

def _brand_name(target: str | None) -> str | None:
    if not target:
        return None
    value = target.lower()
    brands = {"gcash": "GCash", "maya": "Maya", "bdo": "BDO", "bpi": "BPI", "metrobank": "Metrobank", "unionbank": "UnionBank"}
    return next((name for term, name in brands.items() if term in value), None)


def _recommendations(score: int, context: str, target: str | None) -> tuple[str, list[str]]:
    brand = _brand_name(target)
    if context == "link":
        if score >= 30:
            brand_line = f"Do not enter {brand} credentials, OTPs, PINs, or card details." if brand else "Do not enter credentials, OTPs, PINs, or card details."
            official_line = f"Verify any offer only in the official {brand} app or by typing its official website yourself." if brand else "Verify any offer only through the organisation's official app or website that you type yourself."
            return "Treat this link as unsafe.", ["Do not open the link or submit information through it.", brand_line, official_line]
        return "Continue carefully with this link.", ["Do not provide credentials, OTPs, or payment details through an unfamiliar link.", "Independently confirm the sender and destination using an official app or website.", "Stop immediately if the page asks for secrets or urgent payment."]
    if context == "message":
        if score >= 30:
            return "Treat this message as suspicious.", ["Do not reply, click links, or send money because of this message.", "Never share passwords, OTPs, PINs, or card details.", "Verify the claim through the organisation's official app, website, or known phone number."]
        return "Continue carefully with this message.", ["Verify unexpected requests through an official channel before acting.", "Never share passwords, OTPs, PINs, or card details in response to a message.", "Check every included link separately before opening it."]
    if context == "payment":
        if score >= 30:
            return "Do not send money yet.", ["Pause this payment while you verify the recipient independently.", "Contact the person or business through a known official channel, not the contact details in the request.", "Never share OTPs, PINs, passwords, or card details to complete a payment."]
        return "No confirmed report was found—verify before paying.", ["Confirm the recipient's identity using an independent, known contact method.", "Review the account name in the official payment app before sending money.", "Never disclose OTPs, PINs, passwords, or card details."]
    if context == "report":
        if score >= 30:
            return "Treat this reported identifier as unsafe.", ["Do not send money or continue the transaction.", "Keep screenshots and transaction details if you need to report the incident.", "Verify through an official provider channel before taking any further action."]
        return "No confirmed community report was found.", ["A no-match result is not a guarantee that the identifier is safe.", "Verify the person or business independently before sending money.", "Report suspicious activity so it can be reviewed by a moderator."]
    return "Use caution and verify independently.", ["Do not share sensitive information.", "Use official channels to verify unexpected requests.", "Stop if you are pressured to act urgently."]


def _explanations(signals: list[str]) -> list[AssessmentExplanation]:
    """Translate machine/rule signals into attributable plain-language evidence."""
    explanations: list[AssessmentExplanation] = []
    for signal in signals:
        lower = signal.lower()
        category, label, source = "rule", signal, "VeriSuri local Python rules"
        if "secret credential" in lower:
            label = "Requests an OTP, PIN, password, or other secret"
        elif "account verification" in lower:
            label = "Requests account verification"
        elif "urgency" in lower:
            label = "Uses urgency or pressure"
        elif "prize or refund" in lower:
            label = "Uses a prize, cashback, or refund lure"
        elif "directs the recipient" in lower:
            label = "Pushes the recipient to open a link"
        elif "external url" in lower:
            label = "Contains an external URL"
        elif "forceful formatting" in lower:
            label = "Uses unusually forceful formatting"
        elif "imitate a philippine financial brand" in lower:
            label = "Possible Philippine financial-brand lookalike"
        elif "hyphenated domain" in lower:
            label = "Brand name appears in a hyphenated domain"
        elif "ip address" in lower:
            label = "Uses an IP address instead of a domain"
        elif "valid hostname" in lower:
            label = "The URL has no valid hostname"
        elif "does not use https" in lower:
            label = "The URL does not use HTTPS"
        elif "@ symbol" in lower:
            label = "The URL uses an @ symbol that can disguise its destination"
        elif "deep subdomain" in lower:
            label = "The URL uses an unusually deep subdomain"
        elif "higher-risk domain ending" in lower:
            label = "The URL uses a higher-risk domain ending"
        elif "closely resembles" in lower:
            label = "Domain label resembles a financial brand"
        elif "url shortener" in lower:
            label = "A URL shortener hides the final destination"
        elif "lure terms" in lower:
            label = "URL contains account, reward, or verification lure terms"
        elif "unusually long url" in lower:
            label = "An unusually long URL can conceal its destination"
        elif "redirect parameter" in lower:
            label = "Redirect parameter can obscure the final destination"
        elif "very new domain" in lower:
            label = "Domain registration evidence indicates a very new domain"
        elif "recently registered domain" in lower:
            label = "Domain registration evidence indicates a recently registered domain"
        elif "changed the destination host" in lower:
            label = "Redirect inspection changed the destination host"
        elif lower.startswith("phishtank"):
            category, label, source = "threat_feed", "Matched a known phishing URL", "PhishTank threat feed"
        elif lower.startswith("cert polska"):
            category, label, source = "threat_feed", "Matched a known dangerous domain", "CERT Polska threat feed"
        elif lower.startswith("phishdestroy"):
            category, label, source = "threat_feed", "Threat intelligence found phishing or scam indicators", "PhishDestroy threat intelligence"
        elif lower.startswith("google web risk"):
            category, label, source = "threat_feed", "Matched a Google Web Risk threat category", "Google Web Risk"
        elif lower.startswith("matched ") and "confirmed community report" in lower:
            category, label, source = "community", "Matched moderated community report(s)", "VeriSuri moderated community data"
        elif lower.startswith("no confirmed community report"):
            category, label, source = "community", "No confirmed community-report match", "VeriSuri moderated community data"
        elif lower.startswith("custom verisuri text model"):
            category, label, source = "model", "Approved text model assessment completed", "Approved VeriSuri model"
        elif lower.startswith("approved verisuri url model"):
            category, label, source = "model", "URL-model screening assessment completed", "Approved VeriSuri URL model"
        elif "threat feeds could not" in lower:
            category, label, source = "service", "Live threat feeds were unavailable", "VeriSuri service status"
        explanations.append(AssessmentExplanation(category=category, label=label, detail=signal, source=source))
    return explanations


def _evidence_confidence(signals: list[str]) -> str:
    evidence = " ".join(signals).casefold()
    if any(marker in evidence for marker in ("phishtank matched", "cert polska matched", "google web risk matched", "confirmed community report", "moderator-confirmed unsolicited app-download")):
        return "high"
    if any(marker in evidence for marker in ("phishdestroy matched", "phishdestroy found", "external source reported", "custom verisuri text model")):
        return "moderate"
    return "limited"


def build_assessment(score: int, signals: list[str], version: str, source: str, context: str = "general", target: str | None = None, highlights: list[HighlightedSignal] | None = None, calibrated_scam_probability: int | None = None, confidence_basis: str | None = None) -> Assessment:
    recommendation_title, recommendations = _recommendations(score, context, target)
    explanations = _explanations(signals)
    evidence_confidence = _evidence_confidence(signals)
    fields = dict(signals=signals, explanations=explanations, highlights=highlights or [], calibrated_scam_probability=calibrated_scam_probability, confidence_basis=confidence_basis, evidence_confidence=evidence_confidence, verification_required=True, verification_message="Verify independently through an official app, website you type yourself, or known provider contact before acting.", recommendation_title=recommendation_title, recommendations=recommendations, engine_version=version, source=source)
    if score >= 65:
        title = "High-confidence risk evidence found" if evidence_confidence == "high" else "High risk indicators found"
        return Assessment(score=score, level=RiskLevel.high, verdict=title, summary="Do not send money or share credentials until independently verified.", **fields)
    if score >= 30:
        return Assessment(score=score, level=RiskLevel.medium, verdict="Use caution", summary="Some scam indicators were found. Verify using an official app or number.", **fields)
    return Assessment(score=score, level=RiskLevel.medium, verdict="Use caution — no strong scam signal found", summary="This result is uncertain and does not mean the message, link, recipient, or offer is safe. Verify independently before acting.", **fields)
