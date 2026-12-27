from pathlib import Path

from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    data_dir: Path = Path("/app/data")
    ollama_url: str = "http://host.docker.internal:11434"
    llm_model: str = "qwen2.5:3b"
    llm_timeout_s: float = 120
    embedding_model: str = "intfloat/multilingual-e5-small"

    @property
    def t1_bundle(self) -> Path:
        return self.data_dir / "ia" / "t1_bundle.joblib"

    @property
    def regression(self) -> Path:
        return self.data_dir / "ia" / "severity_model.joblib"

    @property
    def regression_predictions(self) -> Path:
        return self.data_dir / "ia" / "predictions_cvss3.parquet"


settings = Settings()
