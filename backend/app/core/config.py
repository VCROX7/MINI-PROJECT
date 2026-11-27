import os
from typing import List, Union
from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(__file__))), ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    PROJECT_NAME: str = "SentinelIQ Backend API"
    VERSION: str = "1.0.0"
    ENVIRONMENT: str = "development"
    DEBUG: bool = True
    API_V1_STR: str = "/api/v1"

    HOST: str = "0.0.0.0"
    PORT: int = 8000

    # CORS Configuration
    CORS_ORIGINS: Union[str, List[str]] = [
        "http://localhost:3000",
        "http://127.0.0.1:3000",
        "http://localhost:3001",
    ]

    @field_validator("CORS_ORIGINS", mode="before")
    @classmethod
    def assemble_cors_origins(cls, v: Union[str, List[str]]) -> List[str]:
        if isinstance(v, str):
            return [origin.strip() for origin in v.split(",") if origin.strip()]
        elif isinstance(v, list):
            return v
        return ["http://localhost:3000", "http://127.0.0.1:3000"]

    # Database & Supabase Configuration
    DATABASE_URL: str = "sqlite:///./sentinel.db"
    DB_POOL_SIZE: int = 10
    DB_MAX_OVERFLOW: int = 20
    DB_POOL_TIMEOUT: int = 30
    DB_POOL_RECYCLE: int = 1800  # Reconnect every 30 minutes to avoid stale dropped connections
    DB_SSL_MODE: str = "require"  # Required for Supabase PostgreSQL connections

    # Master Key for Decrypting Secrets at Rest (Fernet)
    SENTINEL_MASTER_KEY: Union[str, None] = None

    # Supabase metadata placeholders (server-side only)
    SUPABASE_URL: Union[str, None] = None
    SUPABASE_KEY: Union[str, None] = None
    SUPABASE_DB_PASSWORD: Union[str, None] = None

    def _decrypt_if_encrypted(self, value: Union[str, None]) -> Union[str, None]:
        if value and value.startswith("enc:fernet:"):
            from app.core.crypto import SecretCipher
            cipher = SecretCipher(master_key=self.SENTINEL_MASTER_KEY)
            return cipher.decrypt(value)
        return value

    @property
    def database_url_decrypted(self) -> str:
        return self._decrypt_if_encrypted(self.DATABASE_URL) or self.DATABASE_URL

    @property
    def normalized_database_url(self) -> str:
        """
        Normalizes database URL for SQLAlchemy compatibility:
        Converts legacy postgres:// or standard postgresql:// to postgresql+psycopg2://
        """
        url = self.database_url_decrypted
        if url.startswith("postgres://"):
            url = url.replace("postgres://", "postgresql+psycopg2://", 1)
        elif url.startswith("postgresql://") and not url.startswith("postgresql+"):
            url = url.replace("postgresql://", "postgresql+psycopg2://", 1)
        return url

    @property
    def supabase_key_decrypted(self) -> Union[str, None]:
        return self._decrypt_if_encrypted(self.SUPABASE_KEY)

    @property
    def supabase_password_decrypted(self) -> Union[str, None]:
        return self._decrypt_if_encrypted(self.SUPABASE_DB_PASSWORD)

    @property
    def is_postgres(self) -> bool:
        return "postgres" in self.database_url_decrypted.lower()

    # File Scanner
    MAX_UPLOAD_SIZE_BYTES: int = 50 * 1024 * 1024  # 50 MB
    ALLOWED_FILE_EXTENSIONS: str = ".exe,.dll,.pdf,.docx,.doc,.zip,.apk,.bin,.sh,.py,.js"
    SANDBOX_STORAGE_DIR: str = "./sandbox_storage"

    # URL Scanner & SSRF Controls
    ENABLE_ACTIVE_DNS_LOOKUP: bool = False
    URL_REQUEST_TIMEOUT_SECONDS: int = 5
    SSRF_PROTECTION_ENABLED: bool = True

    # Level 5 AI SOC Copilot Configuration
    AI_PROVIDER: str = "fallback"  # "groq", "openai", "gemini", "anthropic", "openai_compatible", "fallback"
    AI_API_KEY: Union[str, None] = None
    AI_MODEL: str = "gpt-4o-mini"
    AI_API_BASE: Union[str, None] = None
    AI_REQUEST_TIMEOUT_SECONDS: float = 10.0
    AI_MAX_TOKENS: int = 1024
    AI_TEMPERATURE: float = 0.2

    # Groq Provider Configuration
    GROQ_API_KEY: Union[str, None] = None
    GROQ_MODEL: str = "qwen/qwen3.8-27b"
    GROQ_API_BASE: str = "https://api.groq.com/openai/v1"
    GROQ_TIMEOUT_SECONDS: float = 15.0
    GROQ_MAX_TOKENS: int = 800

    @property
    def ai_api_key_decrypted(self) -> Union[str, None]:
        return self._decrypt_if_encrypted(self.AI_API_KEY)

    @property
    def groq_api_key_decrypted(self) -> Union[str, None]:
        key = self.GROQ_API_KEY or (self.AI_API_KEY if (self.AI_PROVIDER or "").lower() == "groq" else None)
        return self._decrypt_if_encrypted(key)

    # Level 6 Threat Intelligence & Advanced Analytics
    PHISHTANK_API_KEY: Union[str, None] = None
    URLHAUS_API_KEY: Union[str, None] = None
    THREAT_INTEL_CACHE_TTL_SECONDS: int = 3600
    THREAT_INTEL_TIMEOUT_SECONDS: float = 3.0

    @property
    def phishtank_api_key_decrypted(self) -> Union[str, None]:
        return self._decrypt_if_encrypted(self.PHISHTANK_API_KEY)

    @property
    def urlhaus_api_key_decrypted(self) -> Union[str, None]:
        return self._decrypt_if_encrypted(self.URLHAUS_API_KEY)


settings = Settings()
