from functools import lru_cache

from app.services.scan_pipeline import ScanPipeline
from app.services.scanner import PromptScanner
from app.services.storage import StorageService


@lru_cache
def get_scanner() -> PromptScanner:
    return PromptScanner()


@lru_cache
def get_pipeline() -> ScanPipeline:
    return ScanPipeline()


@lru_cache
def get_storage() -> StorageService:
    return StorageService()
