from pydantic import BaseModel, Field
from typing import List, Optional, Literal
from dataclasses import dataclass, field


class ChatRequest(BaseModel):
    client_id: str = Field(default="demo-user-01", description="Caller API key or user ID")
    prompt: str = Field(..., min_length=1, description="User input prompt")
    system_prompt: Optional[str] = Field(
        default="You are a helpful, secure enterprise AI assistant.",
        description="Protected system instructions",
    )


class PolicyConfig(BaseModel):
    block_pii: bool = True
    redact_only: bool = True  # True = mask PII and continue; False = block completely
    block_injection: bool = True
    use_ai_classifier: bool = True


class PipelineTraceStep(BaseModel):
    stage: str
    status: Literal["PASSED", "REDACTED", "BLOCKED", "SKIPPED"]
    details: str


class ChatResponse(BaseModel):
    request_id: str
    action: Literal["ALLOW", "REDACT", "BLOCK"]
    threat_type: Optional[str] = None
    risk_score: int = 0
    sanitized_prompt: str
    ai_response: Optional[str] = None
    latency_ms: float
    trace: List[PipelineTraceStep]


@dataclass
class SecurityContext:
    """Mutable context passed down the Chain of Responsibility."""
    client_id: str
    original_prompt: str
    sanitized_prompt: str
    system_prompt: str
    policy: PolicyConfig
    action: Literal["ALLOW", "REDACT", "BLOCK"] = "ALLOW"
    threat_type: Optional[str] = None
    risk_score: int = 0
    blocked_reason: Optional[str] = None
    trace: List[PipelineTraceStep] = field(default_factory=list)