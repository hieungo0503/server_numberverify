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
        from models import User  # noqa: F401
        
        # Create all tables
        db.create_all()

