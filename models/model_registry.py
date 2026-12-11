"""Model registry — save, load, and version ML models."""

import joblib
from pathlib import Path
from datetime import datetime
from loguru import logger

from config.settings import settings


class ModelRegistry:
    """Persist and load trained models."""

    def __init__(self, model_dir: Path | None = None):
        self.model_dir = model_dir or settings.model.dir
        self.model_dir.mkdir(parents=True, exist_ok=True)

    def save(self, model: object, name: str, metadata: dict | None = None) -> Path:
        """Save a model with optional metadata."""
        path = self.model_dir / f"{name}.joblib"
        payload = {
            "model": model,
            "name": name,
            "saved_at": datetime.now().isoformat(),
            "metadata": metadata or {},
        }
        joblib.dump(payload, path)
        logger.info(f"Saved model '{name}' to {path}")
        return path

    def load(self, name: str) -> object:
        """Load a model by name."""
        path = self.model_dir / f"{name}.joblib"
        if not path.exists():
            raise FileNotFoundError(f"Model not found: {path}")
        payload = joblib.load(path)
        logger.info(f"Loaded model '{name}' (saved {payload.get('saved_at', 'unknown')})")
        return payload["model"]

    def load_with_metadata(self, name: str) -> dict:
        """Load a model with its full metadata."""
        path = self.model_dir / f"{name}.joblib"
        if not path.exists():
            raise FileNotFoundError(f"Model not found: {path}")
        return joblib.load(path)

    def exists(self, name: str) -> bool:
        return (self.model_dir / f"{name}.joblib").exists()

    def list_models(self) -> list[str]:
        return [p.stem for p in self.model_dir.glob("*.joblib")]
