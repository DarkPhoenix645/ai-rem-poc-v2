# app/config.py
from pydantic_settings import BaseSettings
from typing import Set

class Settings(BaseSettings):
    """Loads environment variables from the .env file."""
    DATABASE_URL: str
    
    POSTGRES_USER: str
    POSTGRES_PASSWORD: str
    POSTGRES_DB: str
    
    CHROMA_DB_PATH: str
    SCRAPED_DATA_DIR: str 
    CHROMADB_COLLECTION: str
    EMBEDDING_MODEL: str
    CHUNK_SIZE: int = 1000
    CHUNK_OVERLAP: int = 200

    AWS_ACCESS_KEY_ID: str
    AWS_SECRET_ACCESS_KEY: str
    AWS_REGION: str
    
    GEMINI_API_KEY: str

    class Config:
        env_file = ".env"

settings = Settings()