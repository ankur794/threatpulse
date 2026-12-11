"""Central configuration using Pydantic BaseSettings."""

from pathlib import Path
from pydantic_settings import BaseSettings, SettingsConfigDict


PROJECT_ROOT = Path(__file__).resolve().parent.parent


class DataSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="DATA_")
    dir: Path = PROJECT_ROOT / "data"
    raw_dir: Path = PROJECT_ROOT / "data" / "raw"
    processed_dir: Path = PROJECT_ROOT / "data" / "processed"
    sample_dir: Path = PROJECT_ROOT / "data" / "sample"
    cache_dir: Path = PROJECT_ROOT / "data" / "cache"


class ModelSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="MODEL_")
    dir: Path = PROJECT_ROOT / "models"
    anomaly_contamination: float = 0.1
    anomaly_n_estimators: int = 200
    classifier_n_estimators: int = 300
    classifier_max_depth: int = 8
    test_size: float = 0.2
    random_state: int = 42


class ThreatIntelSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="")
    otx_api_key: str = ""
    otx_base_url: str = "https://otx.alienvault.com"
    intel_cache_ttl: int = 86400
    demo_mode: bool = True


class RiskScoringSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="RISK_WEIGHT_")
    anomaly: float = 0.30
    classification: float = 0.25
    intel: float = 0.25
    frequency: float = 0.20
    # Severity thresholds
    critical_threshold: int = 85
    high_threshold: int = 70
    medium_threshold: int = 50
    low_threshold: int = 25


class DashboardSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="DASHBOARD_")
    port: int = 8501
    theme: str = "dark"
    page_title: str = "ThreatPulse"
    page_icon: str = "🛡️"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=str(PROJECT_ROOT / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )
    data: DataSettings = DataSettings()
    model: ModelSettings = ModelSettings()
    threat_intel: ThreatIntelSettings = ThreatIntelSettings()
    risk_scoring: RiskScoringSettings = RiskScoringSettings()
    dashboard: DashboardSettings = DashboardSettings()


settings = Settings()
