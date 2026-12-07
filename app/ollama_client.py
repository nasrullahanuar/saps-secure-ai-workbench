"""Minimal Ollama adapter pinned to the configured local endpoint."""

import json

import httpx

from app.config import Settings


def claims_schema(references: list[str]) -> dict:
    """JSON schema in which a claim can only name a source that retrieval returned."""
    claim = {
        "type": "object",
        "properties": {"text": {"type": "string"}, "source": {"type": "string", "enum": references}},
        "required": ["text", "source"],
    }
    return {
        "type": "object",
        "properties": {"claims": {"type": "array", "items": claim, "minItems": 1, "maxItems": 15}},
        "required": ["claims"],
    }


def format_claims(content: str, references: list[str]) -> str:
    """Render one cited line per claim. The model chose each source; nothing is guessed here."""
    lines = []
    try:
        for claim in json.loads(content)["claims"]:
            text = " ".join(claim["text"].split())
            if claim["source"] not in references:
                raise ValueError("unknown source")
            if text:
                lines.append(f"- {text} [{claim['source']}]")
    except (ValueError, KeyError, TypeError, AttributeError):
        raise ValueError("The local model returned an incomplete or uncited answer. Try again.") from None
    return "\n".join(lines)


class LocalOllamaClient:
    def __init__(self, settings: Settings):
        if settings.ollama_url != "http://127.0.0.1:11434":
            raise ValueError("Only the local Ollama endpoint is allowed")
        import ollama

        self.chat_model = settings.ollama_model
        self.embedding_model = settings.ollama_embedding_model
        self.audit_model = settings.ollama_audit_model or self.chat_model
        # A 3B model on a CPU-only laptop can need over 2 minutes for a multi-file audit draft.
        self.client = ollama.Client(host=settings.ollama_url, timeout=300, trust_env=False)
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

    def chat(self, messages: list[dict[str, str]], references: list[str]) -> str:
        """Make the model pick an authorized source for every claim, then format the citations."""
        response = self.client.chat(
            model=self.chat_model, messages=messages, stream=False,
            format=claims_schema(references),
            options={"temperature": 0, "num_ctx": 8192, "num_predict": 1500},
        )
        message = response.message if hasattr(response, "message") else response["message"]
        content = message.content if hasattr(message, "content") else message["content"]
        return format_claims(content, references)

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
