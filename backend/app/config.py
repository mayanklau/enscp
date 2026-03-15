from functools import lru_cache
from typing import List
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    # App
    APP_ENV: str = "development"
    SECRET_KEY: str = "dev-secret-change-in-production"
    CORS_ORIGINS: List[str] = ["http://localhost:5173", "http://localhost:3000"]
    LOG_LEVEL: str = "INFO"

    # Database
    DATABASE_URL: str = "postgresql+asyncpg://enscp:enscp@localhost:5432/enscp"
    DATABASE_SYNC_URL: str = "postgresql://enscp:enscp@localhost:5432/enscp"
    DB_POOL_SIZE: int = 20
    DB_MAX_OVERFLOW: int = 40

    # Redis
    REDIS_URL: str = "redis://localhost:6379/0"

    # Model Serving
    OLLAMA_BASE_URL: str = "http://localhost:11434"
    ROUTER_MODEL: str = "phi3.5:mini"
    AGENT_MODEL: str = "phi4"
    VLLM_BASE_URL: str = ""
    LLM_TIMEOUT: int = 60
    LLM_MAX_TOKENS: int = 2048
    LLM_TEMPERATURE: float = 0.1

    # Vector DB
    QDRANT_HOST: str = "localhost"
    QDRANT_PORT: int = 6333
    EMBEDDING_MODEL: str = "all-MiniLM-L6-v2"
    RAG_TOP_K: int = 8
    RAG_SCORE_THRESHOLD: float = 0.6

    # OpenSearch
    OPENSEARCH_HOST: str = "localhost"
    OPENSEARCH_PORT: int = 9200
    OPENSEARCH_USER: str = "admin"
    OPENSEARCH_PASSWORD: str = "Admin@123!"
    AUDIT_INDEX: str = "enscp-audit"

    # MLflow
    MLFLOW_TRACKING_URI: str = "http://localhost:5000"

    # HashiCorp Vault
    VAULT_ADDR: str = "http://localhost:8200"
    VAULT_TOKEN: str = ""
    VAULT_ENABLED: bool = False

    # Anthropic (Synthetic Data Generation only)
    ANTHROPIC_API_KEY: str = ""

    # --- Vendor Credentials ---

    # Palo Alto PAN-OS
    PANOS_HOST: str = ""
    PANOS_USERNAME: str = ""
    PANOS_PASSWORD: str = ""
    PANOS_API_KEY: str = ""

    # Fortinet
    FORTIOS_HOST: str = ""
    FORTIOS_API_KEY: str = ""

    # Check Point
    CHECKPOINT_HOST: str = ""
    CHECKPOINT_API_KEY: str = ""

    # Proofpoint
    PROOFPOINT_BASE_URL: str = "https://tap-api-v2.proofpoint.com"
    PROOFPOINT_PRINCIPAL: str = ""
    PROOFPOINT_SECRET: str = ""

    # Mimecast
    MIMECAST_BASE_URL: str = "https://api.mimecast.com"
    MIMECAST_APP_ID: str = ""
    MIMECAST_APP_KEY: str = ""
    MIMECAST_ACCESS_KEY: str = ""
    MIMECAST_SECRET_KEY: str = ""

    # Zscaler
    ZSCALER_ZIA_CLOUD: str = ""
    ZSCALER_ZIA_API_KEY: str = ""
    ZSCALER_USERNAME: str = ""
    ZSCALER_PASSWORD: str = ""

    # Cisco ISE
    CISCO_ISE_HOST: str = ""
    CISCO_ISE_USERNAME: str = ""
    CISCO_ISE_PASSWORD: str = ""

    # AWS
    AWS_ACCESS_KEY_ID: str = ""
    AWS_SECRET_ACCESS_KEY: str = ""
    AWS_REGION: str = "us-east-1"

    # Azure
    AZURE_SUBSCRIPTION_ID: str = ""
    AZURE_TENANT_ID: str = ""
    AZURE_CLIENT_ID: str = ""
    AZURE_CLIENT_SECRET: str = ""

    # GCP
    GCP_PROJECT_ID: str = ""
    GCP_SERVICE_ACCOUNT_JSON: str = ""

    # F5
    F5_HOST: str = ""
    F5_USERNAME: str = ""
    F5_PASSWORD: str = ""

    # Darktrace
    DARKTRACE_HOST: str = ""
    DARKTRACE_PUBLIC_TOKEN: str = ""
    DARKTRACE_PRIVATE_TOKEN: str = ""

    # Vectra
    VECTRA_HOST: str = ""
    VECTRA_API_TOKEN: str = ""

    # --- Integrations ---
    SPLUNK_HOST: str = ""
    SPLUNK_HEC_TOKEN: str = ""
    SENTINEL_WORKSPACE_ID: str = ""
    SENTINEL_SHARED_KEY: str = ""
    SERVICENOW_INSTANCE: str = ""
    SERVICENOW_USERNAME: str = ""
    SERVICENOW_PASSWORD: str = ""
    MISP_URL: str = ""
    MISP_KEY: str = ""
    VIRUSTOTAL_API_KEY: str = ""
    ABUSEIPDB_API_KEY: str = ""

    @property
    def is_production(self) -> bool:
        return self.APP_ENV == "production"

    @property
    def llm_base_url(self) -> str:
        """Use vLLM in production, Ollama in dev."""
        if self.is_production and self.VLLM_BASE_URL:
            return self.VLLM_BASE_URL
        return self.OLLAMA_BASE_URL + "/v1"


@lru_cache()
def get_settings() -> Settings:
    return Settings()


settings = get_settings()
