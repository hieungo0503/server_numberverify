"""
AFS Backend Database Initialization Module.

Provides SQLAlchemy database instance and session management.
"""

from flask_sqlalchemy import SQLAlchemy
from sqlalchemy.orm import DeclarativeBase


class Base(DeclarativeBase):
    """Base class for all SQLAlchemy models."""
    pass


# Initialize SQLAlchemy with custom Base
db = SQLAlchemy(model_class=Base)


def init_db(app):
    """
    Initialize the database with the Flask application.
    
    Args:
        app: Flask application instance.
    """
    db.init_app(app)
    
    with app.app_context():
        # Import models to register them with SQLAlchemy
        from models import User, AuthSession  # noqa: F401
        
        # Create all tables
        db.create_all()


def cleanup_expired_sessions():
    """
    Remove expired authentication sessions from the database.
    
    Sessions older than SESSION_EXPIRY_MINUTES are considered expired.
    This should be called periodically (e.g., via a background job).
    """
    from datetime import datetime, timedelta
    from flask import current_app
    from models import AuthSession
    
    expiry_minutes = current_app.config.get('SESSION_EXPIRY_MINUTES', 5)
    cutoff_time = datetime.utcnow() - timedelta(minutes=expiry_minutes)
    
    expired_sessions = AuthSession.query.filter(
        AuthSession.created_at < cutoff_time
    ).all()
    
    for session in expired_sessions:
        db.session.delete(session)
    
    db.session.commit()
    
    return len(expired_sessions)
