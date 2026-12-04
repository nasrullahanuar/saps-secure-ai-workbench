"""Minimal Ollama adapter pinned to the configured local endpoint."""

import httpx

from app.config import Settings


class LocalOllamaClient:
    def __init__(self, settings: Settings):
        if settings.ollama_url != "http://127.0.0.1:11434":
            raise ValueError("Only the local Ollama endpoint is allowed")
        import ollama

        self.chat_model = settings.ollama_model
        self.embedding_model = settings.ollama_embedding_model
        self.audit_model = settings.ollama_audit_model or self.chat_model
        self.client = ollama.Client(host=settings.ollama_url, timeout=120, trust_env=False)
        self.report_client = ollama.Client(host=settings.ollama_url, timeout=180, trust_env=False)
        self.audit_client = ollama.Client(host=settings.ollama_url, timeout=300, trust_env=False)

    def health(self) -> dict:
        try:
            with httpx.Client(timeout=3, trust_env=False) as client:
                response = client.get("http://127.0.0.1:11434/api/tags")
                response.raise_for_status()
                installed = {item["name"] for item in response.json()["models"]}
        except (httpx.HTTPError, ValueError, KeyError, TypeError):
            return {"online": False, "models": {}}
        configured = {"General": self.chat_model, "Embedding": self.embedding_model, "Audit": self.audit_model}
        return {
            "online": True,
            "models": {
                purpose: (model, (model if ":" in model else f"{model}:latest") in installed)
                for purpose, model in configured.items()
            },
        }

    def embed(self, texts: list[str]) -> list[list[float]]:
        response = self.client.embed(model=self.embedding_model, input=texts)
        embeddings = response.embeddings if hasattr(response, "embeddings") else response["embeddings"]
        return [list(vector) for vector in embeddings]

    def chat(self, messages: list[dict[str, str]]) -> str:
        response = self.client.chat(model=self.chat_model, messages=messages, stream=False)
        message = response.message if hasattr(response, "message") else response["message"]
        return message.content if hasattr(message, "content") else message["content"]

    def structured_general_chat(self, messages: list[dict[str, str]], schema: dict) -> str:
        response = self.report_client.chat(
            model=self.chat_model, messages=messages, stream=False, format=schema,
            options={"temperature": 0, "num_predict": 900},
        )
        return response.message.content or ""

    def structured_chat(self, messages: list[dict[str, str]], schema: dict) -> str:
        response = self.audit_client.chat(
            model=self.audit_model, messages=messages, stream=False, format=schema,
            options={"temperature": 0, "num_ctx": 32768, "num_predict": 8192},
        )
        return response.message.content or ""
