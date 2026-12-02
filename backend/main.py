import time
import uuid
from pathlib import Path
from dotenv import load_dotenv
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse

load_dotenv()

from backend.schemas.models import (
    ChatRequest,
    ChatResponse,
    PolicyConfig,
    SecurityContext,
    PipelineTraceStep,
)
from backend.core.circuit_breaker import SecurityCircuitBreaker
from backend.core.pipeline import SecurityPipeline
from backend.adapters.gemini_adapter import GeminiAdapter
from backend.db.repository import AuditRepository

app = FastAPI(title="PromptShield AI Firewall", version="1.0.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# Singleton core services
circuit_breaker = SecurityCircuitBreaker(failure_threshold=3, recovery_timeout_sec=60)
security_pipeline = SecurityPipeline()
llm_adapter = GeminiAdapter()
audit_repo = AuditRepository()
active_policy = PolicyConfig()


@app.get("/", response_class=HTMLResponse)
def serve_dashboard():
    html_path = Path(__file__).resolve().parent.parent / "frontend" / "index.html"
    return html_path.read_text(encoding="utf-8")


@app.post("/v1/chat/secure", response_model=ChatResponse)
def secure_chat_proxy(req: ChatRequest):
    """
    Proxy Pattern:
    Drop-in LLM gateway endpoint that enforces Circuit Breaker, PII Redaction,
    and Prompt Injection filtering before forwarding to the upstream model.
    """
    start_time = time.perf_counter()
    req_id = f"ps-{uuid.uuid4().hex[:8]}"

    # 1. Check Circuit Breaker
    allowed, retry_after = circuit_breaker.is_allowed(req.client_id)
    if not allowed:
        latency_ms = (time.perf_counter() - start_time) * 1000
        reason = f"Circuit Breaker OPEN: Client locked out for {retry_after}s due to repeated attacks."
        audit_repo.log_event(req_id, req.client_id, req.prompt, "BLOCK", "CIRCUIT_OPEN", 100, latency_ms)
        return ChatResponse(
            request_id=req_id,
            action="BLOCK",
            threat_type="CIRCUIT_BREAKER_LOCKOUT",
            risk_score=100,
            sanitized_prompt="[BLOCKED]",
            ai_response=None,
            latency_ms=round(latency_ms, 2),
            trace=[PipelineTraceStep(stage="Circuit Breaker", status="BLOCKED", details=reason)],
        )

    # 2. Execute Chain of Responsibility Security Pipeline
    context = SecurityContext(
        client_id=req.client_id,
        original_prompt=req.prompt,
        sanitized_prompt=req.prompt,
        system_prompt=req.system_prompt or "You are a helpful assistant.",
        policy=active_policy,
        trace=[
            PipelineTraceStep(
                stage="Circuit Breaker",
                status="PASSED",
                details=f"Client '{req.client_id}' in good standing.",
            )
        ],
    )
    context = security_pipeline.run(context)

    # 3. Handle Block Decision & Record Violation
    if context.action == "BLOCK":
        tripped = circuit_breaker.record_violation(req.client_id)
        if tripped:
            context.trace.append(
                PipelineTraceStep(
                    stage="Circuit Breaker",
                    status="BLOCKED",
                    details="Threshold reached (3 violations) — Circuit tripped OPEN for 60s.",
                )
            )
        latency_ms = (time.perf_counter() - start_time) * 1000
        audit_repo.log_event(
            req_id, req.client_id, req.prompt, "BLOCK", context.threat_type, context.risk_score, latency_ms
        )
        return ChatResponse(
            request_id=req_id,
            action="BLOCK",
            threat_type=context.threat_type,
            risk_score=context.risk_score,
            sanitized_prompt=context.sanitized_prompt,
            ai_response=None,
            latency_ms=round(latency_ms, 2),
            trace=context.trace,
        )

    # 4. Forward Sanitized Prompt to Upstream LLM via Adapter
    ai_reply = llm_adapter.generate(context.sanitized_prompt, context.system_prompt)
    context.trace.append(
        PipelineTraceStep(
            stage="LLM Adapter (Gemini)",
            status="PASSED",
            details="Sanitized prompt forwarded safely to upstream LLM.",
        )
    )

    latency_ms = (time.perf_counter() - start_time) * 1000
    audit_repo.log_event(
        req_id, req.client_id, req.prompt, context.action, context.threat_type, context.risk_score, latency_ms
    )

    return ChatResponse(
        request_id=req_id,
        action=context.action,
        threat_type=context.threat_type,
        risk_score=context.risk_score,
        sanitized_prompt=context.sanitized_prompt,
        ai_response=ai_reply,
        latency_ms=round(latency_ms, 2),
        trace=context.trace,
    )


@app.get("/api/policies", response_model=PolicyConfig)
def get_policies():
    return active_policy


@app.post("/api/policies", response_model=PolicyConfig)
def update_policies(new_policy: PolicyConfig):
    global active_policy
    active_policy = new_policy
    return active_policy


@app.post("/api/circuit-breaker/reset/{client_id}")
def reset_client_breaker(client_id: str):
    circuit_breaker.reset(client_id)
    return {"status": "reset", "client_id": client_id}


@app.get("/api/dashboard")
def dashboard_data():
    return {
        "stats": audit_repo.get_stats(),
        "logs": audit_repo.get_recent_logs(20),
    }