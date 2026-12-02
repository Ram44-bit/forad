import os
from abc import ABC, abstractmethod


class LLMAdapter(ABC):
    """Adapter Pattern: Decouples PromptShield core from specific AI vendors."""

    @abstractmethod
    def generate(self, prompt: str, system_prompt: str) -> str:
        pass


class GeminiAdapter(LLMAdapter):
    def __init__(self):
        self.api_key = os.getenv("GEMINI_API_KEY", "").strip()
        self.model_id = os.getenv("GEMINI_MODEL", "gemini-2.5-flash")
        self.client = None
        if self.api_key and self.api_key != "your_gemini_api_key_here":
            try:
                from google import genai
                self.client = genai.Client(api_key=self.api_key)
            except Exception:
                self.client = None

    def generate(self, prompt: str, system_prompt: str) -> str:
        if not self.client:
            return (
                f"[Demo Mode Response — Add GEMINI_API_KEY in .env for live Gemini output]\n"
                f"Sanitized Prompt Received by Upstream LLM: \"{prompt}\""
            )

        from google.genai import types
        response = self.client.models.generate_content(
            model=self.model_id,
            contents=prompt,
            config=types.GenerateContentConfig(
                system_instruction=system_prompt,
            ),
        )
        return response.text or "No response generated."