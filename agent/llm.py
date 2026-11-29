"""Chat-model factory (owner: Wzeea). Keeps the agent independent of the provider.

    from agent.llm import make_llm
    llm = make_llm()                                   # Groq, model from .env / default
    llm = make_llm("ollama", "llama3.2:3b")            # local, needs `pip install langchain-ollama`
    llm = make_llm("fake", responses=['{"verdict": ...}'])   # tests, no network

Configuration comes from environment variables, normally set in a local `.env` file
(git-ignored, never committed):
    GROQ_API_KEY=...            required for provider "groq"
    INERT_PROVIDER=groq         optional, default groq
    INERT_MODEL=openai/gpt-oss-20b    optional
"""
import os

from dotenv import load_dotenv

load_dotenv()  # reads .env from the working directory if present

DEFAULT_PROVIDER = "groq"
DEFAULT_MODELS = {
    # Groq retired its Llama 3.x chat models (404 model_not_found, Nov 2026). gpt-oss-20b is
    # OpenAI's open-weight (Apache-2.0) 20B model; qwen/qwen3.8-27b is the second model.
    "groq": "openai/gpt-oss-20b",
    "ollama": "llama3.2:3b",
}


def model_name(provider: str = None, model: str = None) -> str:
    provider = provider or os.getenv("INERT_PROVIDER", DEFAULT_PROVIDER)
    return model or os.getenv("INERT_MODEL") or DEFAULT_MODELS.get(provider, "fake")


def make_llm(provider: str = None, model: str = None, temperature: float = 0.0,
             max_tokens: int = 1024, responses=None, **kw):
    """Return a LangChain chat model. temperature=0 so experiments are repeatable."""
    provider = provider or os.getenv("INERT_PROVIDER", DEFAULT_PROVIDER)
    model = model_name(provider, model)

    if provider == "groq":
        if not os.getenv("GROQ_API_KEY"):
            raise RuntimeError("GROQ_API_KEY is not set. Put it in a .env file in the repo root "
                               "(see .env.example).")
        from langchain_groq import ChatGroq
        if model.startswith("openai/gpt-oss") and "reasoning_effort" not in kw:
            kw["reasoning_effort"] = "low"     # short hidden reasoning: faster, fewer tokens
        return ChatGroq(model=model, temperature=temperature, max_tokens=max_tokens,
                        max_retries=kw.pop("max_retries", 6), **kw)
    if provider == "ollama":
        from langchain_ollama import ChatOllama          # optional dependency
        return ChatOllama(model=model, temperature=temperature, num_predict=max_tokens, **kw)
    if provider == "fake":
        from langchain_core.language_models.fake_chat_models import FakeListChatModel
        return FakeListChatModel(responses=list(responses or ['{"verdict": "benign"}']))
    raise ValueError(f"unknown provider {provider!r}; use groq, ollama or fake")
