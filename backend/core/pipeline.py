from backend.core.handlers.pii_handler import PIIRedactionHandler
from backend.core.handlers.injection_handler import PromptInjectionHandler
from backend.schemas.models import SecurityContext


class SecurityPipeline:
    """Assembles and executes the Chain of Responsibility."""

    def __init__(self):
        self.pii_handler = PIIRedactionHandler()
        self.injection_handler = PromptInjectionHandler()
        self.pii_handler.set_next(self.injection_handler)

    def run(self, context: SecurityContext) -> SecurityContext:
        return self.pii_handler.handle(context)