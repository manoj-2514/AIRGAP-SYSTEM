"""Settings come from environment variables (see .env.example). Defaults are the safe ones."""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse

from .netutil import is_loopback_host


class ConfigError(RuntimeError):
    pass


def load_dotenv(path: Path, env: dict) -> list[str]:
    """Minimal .env reader: KEY=VALUE lines, # comments, optional quotes/`export`. Never overrides real env vars."""
    loaded: list[str] = []
    if not path.is_file():
        return loaded
    for raw in path.read_text(encoding="utf-8-sig").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        if line.startswith("export "):
            line = line[7:].lstrip()
        key, _, val = line.partition("=")
        key, val = key.strip(), val.strip()
        if val[:1] in ("'", '"') and val.endswith(val[:1]) and len(val) >= 2:
            val = val[1:-1]
        else:
            val = val.split(" #", 1)[0].strip()
        # Slack webhook credentials are process-environment-only; never load them from .env.
        if key == "CLARIX_SLACK_WEBHOOK_URL":
            continue
        if key and key not in env:
            env[key] = val
            loaded.append(key)
    return loaded


def _bool(v: str | None, default: bool) -> bool:
    return default if v is None else v.strip().lower() in ("1", "true", "yes", "on")


@dataclass(frozen=True)
class Settings:
    host: str = "127.0.0.1"
    port: int = 8000
    data_dir: Path = Path("./data")
    ollama_url: str = "http://127.0.0.1:11434"
    default_model: str = "llama3"
    embed_model: str = "nomic-embed-text"
    embed_backend: str = "auto"  # auto | ollama | hash
    cors_origins: tuple[str, ...] = ("http://localhost:5173", "http://127.0.0.1:5173", "http://localhost:4173", "http://127.0.0.1:4173")
    api_tokens: dict = field(default_factory=dict)  # token -> operator id; empty = dev mode (no auth)
    api_roles: dict = field(default_factory=dict)  # token -> admin | operator | viewer
    failed_login_limit_per_min: int = 5
    approval_timeout_s: int = 300
    airgap_enforce: bool = True
    demo_endpoints: bool = True
    max_upload_bytes: int = 20 * 1024 * 1024
    max_json_bytes: int = 1024 * 1024
    telemetry_interval_s: float = 30.0
    rate_limit_per_min: int = 60
    chat_timeout_s: float = 240.0
    num_ctx: int = 4096
    keep_alive: str = "30m"
    chat_num_predict: int = 400
    rag_num_predict: int = 350
    rag_relative_cut: float = 0.8
    rag_debug: bool = False
    rag_min_score_neural: float = 0.50   # cosine; drops clearly irrelevant passages. Tune for your embedding model
    rag_min_score_lexical: float = 0.10  # for the word-overlap fallback embedder
    slack_webhook_url: str = field(default="", repr=False)
    slack_enabled: bool = False

    @property
    def workspace(self) -> Path:
        return self.data_dir / "workspace"

    @property
    def db_path(self) -> Path:
        return self.data_dir / "clarix.db"

    @property
    def auth_enabled(self) -> bool:
        return bool(self.api_tokens)

    @classmethod
    def from_env(cls, env: dict | None = None) -> "Settings":
        if env is None:
            for candidate in (Path(os.environ.get("CLARIX_ENV_FILE", ".env")), Path(__file__).resolve().parents[1] / ".env"):
                load_dotenv(candidate, os.environ)
        e = os.environ if env is None else env
        tokens: dict[str, str] = {}
        roles: dict[str, str] = {}
        if e.get("CLARIX_API_TOKEN"):
            if e["CLARIX_API_TOKEN"] in tokens:
                raise ConfigError("A token cannot be assigned to more than one user or role")
            tokens[e["CLARIX_API_TOKEN"]] = "operator"
            roles[e["CLARIX_API_TOKEN"]] = "operator"
        for pair in filter(None, (e.get("CLARIX_OPERATOR_TOKENS") or "").split(",")):
            name, _, tok = pair.partition(":")
            if not name.strip() or len(tok.strip()) < 16:
                raise ConfigError("CLARIX_OPERATOR_TOKENS entries must look like 'alice:<token of 16+ chars>'")
            if tok.strip() in tokens:
                raise ConfigError("A token cannot be assigned to more than one user or role")
            tokens[tok.strip()] = name.strip()
            roles[tok.strip()] = "operator"
        for role, variable in (("admin", "CLARIX_ADMIN_TOKENS"), ("viewer", "CLARIX_VIEWER_TOKENS")):
            for pair in filter(None, (e.get(variable) or "").split(",")):
                name, _, tok = pair.partition(":")
                if not name.strip() or len(tok.strip()) < 16:
                    raise ConfigError(f"{variable} entries must look like 'alice:<token of 16+ chars>'")
                if tok.strip() in tokens:
                    raise ConfigError("A token cannot be assigned to more than one user or role")
                tokens[tok.strip()] = name.strip()
                roles[tok.strip()] = role
        s = cls(
            host=e.get("CLARIX_HOST", "127.0.0.1"),
            port=int(e.get("CLARIX_PORT", "8000")),
            data_dir=Path(e.get("CLARIX_DATA_DIR", "./data")),
            ollama_url=e.get("CLARIX_OLLAMA_URL", "http://127.0.0.1:11434").rstrip("/"),
            default_model=e.get("CLARIX_DEFAULT_MODEL", "llama3"),
            embed_model=e.get("CLARIX_EMBED_MODEL", "nomic-embed-text"),
            embed_backend=e.get("CLARIX_EMBED_BACKEND", "auto"),
            cors_origins=tuple(x.strip() for x in e.get("CLARIX_CORS_ORIGINS", ",".join(cls.cors_origins)).split(",") if x.strip()),
            api_tokens=tokens,
            api_roles=roles,
            failed_login_limit_per_min=int(e.get("CLARIX_FAILED_LOGIN_LIMIT_PER_MIN", "5")),
            approval_timeout_s=int(e.get("CLARIX_APPROVAL_TIMEOUT_S", "300")),
            airgap_enforce=_bool(e.get("CLARIX_AIRGAP_ENFORCE"), True),
            demo_endpoints=_bool(e.get("CLARIX_DEMO_ENDPOINTS"), True),
            max_upload_bytes=int(e.get("CLARIX_MAX_UPLOAD_MB", "20")) * 1024 * 1024,
            telemetry_interval_s=float(e.get("CLARIX_TELEMETRY_INTERVAL_S", "30")),
            rate_limit_per_min=int(e.get("CLARIX_RATE_LIMIT_PER_MIN", "60")),
            chat_timeout_s=float(e.get("CLARIX_CHAT_TIMEOUT_S", "240")),
            num_ctx=int(e.get("CLARIX_NUM_CTX", "4096")),
            keep_alive=e.get("CLARIX_KEEP_ALIVE", "30m"),
            chat_num_predict=int(e.get("CLARIX_CHAT_NUM_PREDICT", "400")),
            rag_num_predict=int(e.get("CLARIX_RAG_NUM_PREDICT", "350")),
            rag_relative_cut=float(e.get("CLARIX_RAG_RELATIVE_CUT", "0.8")),
            rag_debug=_bool(e.get("CLARIX_RAG_DEBUG"), False),
            rag_min_score_neural=float(e.get("CLARIX_RAG_MIN_SCORE_NEURAL", "0.50")),
            rag_min_score_lexical=float(e.get("CLARIX_RAG_MIN_SCORE_LEXICAL", "0.10")),
            slack_webhook_url=e.get("CLARIX_SLACK_WEBHOOK_URL", "").strip(),
            slack_enabled=bool(e.get("CLARIX_SLACK_WEBHOOK_URL", "").strip()) and _bool(e.get("CLARIX_SLACK_ENABLED"), True),
        )
        s.validate(allow_non_loopback=_bool(e.get("CLARIX_ALLOW_NON_LOOPBACK"), False))
        return s

    def validate(self, allow_non_loopback: bool = False) -> None:
        if not is_loopback_host(self.host) and not allow_non_loopback:
            raise ConfigError(
                f"CLARIX_HOST={self.host!r} is not loopback. This service is designed for an air-gapped host; "
                "set CLARIX_ALLOW_NON_LOOPBACK=1 only if you accept exposing it on a LAN."
            )
        parsed = urlparse(self.ollama_url)
        if parsed.scheme not in ("http", "https") or not is_loopback_host(parsed.hostname or ""):
            raise ConfigError("CLARIX_OLLAMA_URL must point at a loopback address (e.g. http://127.0.0.1:11434).")
        if self.embed_backend not in ("auto", "ollama", "hash"):
            raise ConfigError("CLARIX_EMBED_BACKEND must be auto, ollama or hash.")
        if self.approval_timeout_s < 10:
            raise ConfigError("CLARIX_APPROVAL_TIMEOUT_S must be at least 10.")
        for tok in self.api_tokens:
            if len(tok) < 16:
                raise ConfigError("API tokens must be at least 16 characters.")
        if self.failed_login_limit_per_min < 1:
            raise ConfigError("CLARIX_FAILED_LOGIN_LIMIT_PER_MIN must be at least 1.")
        if not 0.0 <= self.rag_relative_cut <= 1.0:
            raise ConfigError("CLARIX_RAG_RELATIVE_CUT must be between 0 and 1.")
        if any(role not in ("admin", "operator", "viewer") for role in self.api_roles.values()):
            raise ConfigError("Configured token roles must be admin, operator, or viewer.")
