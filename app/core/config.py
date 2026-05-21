from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "PromptShield API"
    app_version: str = "2.0.0"
    rules_version: str = "2026.05.1"
    environment: str = "development"
    debug: bool = False

    host: str = "0.0.0.0"
    port: int = 8000

    api_key: str = ""
    require_api_key: bool = False
    rapidapi_proxy_secret: str = ""

    default_decision_threshold_warn: int = 40
    default_decision_threshold_block: int = 70

    # Reserved for future real ML integration; balanced/paranoid use heuristics regardless.
    enable_ml_judge: bool = False

    database_url: str = "sqlite:///./data/promptshield.db"
    store_prompts: bool = False
    scan_retention_days: int = 90

    webhook_signing_secret: str = ""
    default_review_webhook_url: str = ""

    max_custom_rules: int = 10
    max_batch_size_basic: int = 1
    max_batch_size_pro: int = 10
    max_batch_size_ultra: int = 25
    max_batch_size_mega: int = 100

    max_prompt_length_basic: int = 10_000
    max_prompt_length_pro: int = 50_000
    max_prompt_length_ultra: int = 100_000
    max_prompt_length_mega: int = 100_000


@lru_cache
def get_settings() -> Settings:
    return Settings()
