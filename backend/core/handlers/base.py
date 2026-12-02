from abc import ABC, abstractmethod
from typing import Optional
from backend.schemas.models import SecurityContext


class SecurityHandler(ABC):
    """
    Chain of Responsibility Pattern:
    Each handler inspects/transforms SecurityContext and either passes
    control to `_next_handler` or short-circuits on a critical threat.
    """

    def __init__(self):
        self._next_handler: Optional["SecurityHandler"] = None

    def set_next(self, handler: "SecurityHandler") -> "SecurityHandler":
        self._next_handler = handler
        return handler

    def handle(self, context: SecurityContext) -> SecurityContext:
        should_continue = self.process(context)
        if should_continue and self._next_handler:
            return self._next_handler.handle(context)
        return context

    @abstractmethod
    def process(self, context: SecurityContext) -> bool:
        """Return True to continue chain, False to short-circuit and block."""
        pass