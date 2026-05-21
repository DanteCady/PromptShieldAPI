from functools import lru_cache

from app.services.scanner import PromptScanner


@lru_cache
def get_scanner() -> PromptScanner:
    return PromptScanner()
