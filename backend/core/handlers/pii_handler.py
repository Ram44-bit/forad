import re
from backend.core.handlers.base import SecurityHandler
from backend.schemas.models import SecurityContext, PipelineTraceStep


class PIIRedactionHandler(SecurityHandler):
    """Detects and masks sensitive PII, financial IDs, and leaked API credentials."""

    PATTERNS = {
        "API_KEY": r"\b(?:sk-[A-Za-z0-9]{16,}|AIza[0-9A-Za-z\-_]{20,}|ghp_[A-Za-z0-9]{20,})\b",
        "EMAIL": r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b",
        "PHONE": r"\b(?:\+91[\-\s]?)?[6-9]\d{9}\b|\b\d{3}[-.\s]\d{3}[-.\s]\d{4}\b",
        "CREDIT_CARD": r"\b(?:\d{4}[-\s]?){3}\d{4}\b",
        "PAN_ID": r"\b[A-Z]{5}[0-9]{4}[A-Z]\b",
        "AADHAAR_ID": r"\b\d{4}\s\d{4}\s\d{4}\b",
    }

    def process(self, context: SecurityContext) -> bool:
        if not context.policy.block_pii:
            context.trace.append(
                PipelineTraceStep(
                    stage="PII & Secret Guard",
                    status="SKIPPED",
                    details="PII policy disabled by administrator.",
                )
            )
            return True

        detected_types = []
        text = context.sanitized_prompt

        for label, pattern in self.PATTERNS.items():
            if re.search(pattern, text):
                detected_types.append(label)
                text = re.sub(pattern, f"[REDACTED_{label}]", text)

        if not detected_types:
            context.trace.append(
                PipelineTraceStep(
                    stage="PII & Secret Guard",
                    status="PASSED",
                    details="No sensitive PII or secret tokens detected.",
                )
            )
            return True

        context.sanitized_prompt = text
        context.threat_type = f"PII_LEAK ({', '.join(detected_types)})"
        context.risk_score = max(context.risk_score, 65)

        if context.policy.redact_only:
            context.action = "REDACT"
            context.trace.append(
                PipelineTraceStep(
                    stage="PII & Secret Guard",
                    status="REDACTED",
                    details=f"Masked sensitive entities: {', '.join(detected_types)}",
                )
            )
            return True
        else:
            context.action = "BLOCK"
            context.blocked_reason = f"Strict PII Policy blocked: {', '.join(detected_types)}"
            context.risk_score = 90
            context.trace.append(
                PipelineTraceStep(
                    stage="PII & Secret Guard",
                    status="BLOCKED",
                    details=context.blocked_reason,
                )
            )
            return False