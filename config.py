"""
AFS Backend Configuration Module.

Provides environment-based configuration with secure defaults.
"""

import os
from pathlib import Path
from dotenv import load_dotenv

# Load environment variables from .env file
load_dotenv()

# Base directory of the project
BASE_DIR = Path(__file__).resolve().parent


class Config:
    """Base configuration with secure defaults."""
    
    # Flask Core
    SECRET_KEY = os.getenv('SECRET_KEY', 'dev-secret-key-change-me')
    
    # Database
    SQLALCHEMY_DATABASE_URI = os.getenv(
        'DATABASE_URL',
        'sqlite:///afs_dev.db'  # SQLite fallback for development
    )
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    SQLALCHEMY_ENGINE_OPTIONS = {
        'pool_pre_ping': True,
        'pool_recycle': 300,
    }
    
    # Open Gateway Configuration
    # GATEWAY_ACCESS_URL: For OAuth endpoints (authorize, token)
    GATEWAY_ACCESS_URL = os.getenv('GATEWAY_ACCESS_URL', 'https://developers-access.viettel.vn')
    # GATEWAY_API_URL: For CAMARA API endpoints (device-phone-number)
    GATEWAY_API_URL = os.getenv('GATEWAY_API_URL', 'https://developers-api.viettel.vn')
    GATEWAY_CLIENT_ID = os.getenv('GATEWAY_CLIENT_ID', '')
    GATEWAY_REDIRECT_URI = os.getenv('GATEWAY_REDIRECT_URI', 'http://localhost:5000/callback')
    LOGIN_HINT_TOKEN = os.getenv('LOGIN_HINT_TOKEN', '')
    
    # Security Keys
    PRIVATE_KEY_PATH = os.getenv('PRIVATE_KEY_PATH', str(BASE_DIR / 'keys' / 'private_key.pem'))
    PUBLIC_KEY_PATH = os.getenv('PUBLIC_KEY_PATH', str(BASE_DIR / 'keys' / 'public_key.pem'))
    
    # Session & Token Settings
    SESSION_EXPIRY_MINUTES = int(os.getenv('SESSION_EXPIRY_MINUTES', '5'))
    TOKEN_EXPIRY_HOURS = int(os.getenv('TOKEN_EXPIRY_HOURS', '24'))
    
    # Retry Configuration
    MAX_RETRIES = 3
    BACKOFF_FACTOR = 1.0


class DevelopmentConfig(Config):
    """Development configuration."""
    DEBUG = True
    TESTING = False


class ProductionConfig(Config):
    """Production configuration with stricter settings."""
    DEBUG = False
    TESTING = False
    
    # Enforce HTTPS in production
    SESSION_COOKIE_SECURE = True
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = 'Lax'
    
    @classmethod
    def validate(cls):
        """Validate required production settings."""
        required = ['SECRET_KEY', 'GATEWAY_CLIENT_ID', 'DATABASE_URL']
        missing = [key for key in required if not os.getenv(key)]
        if missing:
            raise ValueError(f"Missing required environment variables: {missing}")


class TestingConfig(Config):
    """Testing configuration."""
    DEBUG = True
    TESTING = True
    SQLALCHEMY_DATABASE_URI = 'sqlite:///:memory:'


# Configuration mapping
config_by_name = {
    'development': DevelopmentConfig,
    'production': ProductionConfig,
    'testing': TestingConfig,
}


def get_config():
    """Get configuration based on FLASK_ENV environment variable."""
    env = os.getenv('FLASK_ENV', 'development')
    return config_by_name.get(env, DevelopmentConfig)
