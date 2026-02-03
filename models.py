"""
AFS Backend Database Models Module.

Defines SQLAlchemy ORM models for User and AuthSession entities.
"""

import uuid as uuid_lib
from datetime import datetime, timezone, timedelta
from sqlalchemy import String, Boolean, DateTime, TypeDecorator, CHAR
from sqlalchemy.orm import Mapped, mapped_column
from sqlalchemy.dialects.postgresql import UUID as PG_UUID

from db import db


class GUID(TypeDecorator):
    """
    Platform-independent GUID type.
    
    Uses PostgreSQL's UUID type when available, otherwise uses
    CHAR(36) storing as stringified UUIDs.
    """
    impl = CHAR(36)
    cache_ok = True
    
    def load_dialect_impl(self, dialect):
        if dialect.name == 'postgresql':
            return dialect.type_descriptor(PG_UUID(as_uuid=True))
        else:
            return dialect.type_descriptor(CHAR(36))
    
    def process_bind_param(self, value, dialect):
        if value is None:
            return value
        elif dialect.name == 'postgresql':
            return value if isinstance(value, uuid_lib.UUID) else uuid_lib.UUID(value)
        else:
            return str(value) if isinstance(value, uuid_lib.UUID) else value
    
    def process_result_value(self, value, dialect):
        if value is None:
            return value
        if isinstance(value, uuid_lib.UUID):
            return value
        return uuid_lib.UUID(value)


def utcnow():
    """Return current UTC time (timezone-aware)."""
    return datetime.now(timezone.utc)


class User(db.Model):
    """
    User model representing authenticated users identified by MSISDN.
    
    Attributes:
        id: Internal UUID for the user.
        msisdn: Mobile phone number in international format (e.g., 84...).
        status: Account status (active, suspended, etc.).
        created_at: Timestamp when the user was first created.
        last_login: Timestamp of the user's last successful login.
    """
    __tablename__ = 'users'
    
    id: Mapped[uuid_lib.UUID] = mapped_column(
        GUID(),
        primary_key=True,
        default=uuid_lib.uuid4,
        comment='Internal User ID'
    )
    msisdn: Mapped[str] = mapped_column(
        String(15),
        unique=True,
        nullable=False,
        index=True,
        comment='Phone number in international format (84...)'
    )
    status: Mapped[str] = mapped_column(
        String(20),
        default='active',
        nullable=False,
        comment='Account status (active, suspended, etc.)'
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utcnow,
        nullable=False,
        comment='Account creation timestamp'
    )
    last_login: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
        comment='Last successful login timestamp'
    )
    
    def __repr__(self) -> str:
        return f'<User {self.msisdn}>'
    
    def to_dict(self) -> dict:
        """Convert user to dictionary representation."""
        return {
            'id': str(self.id),
            'msisdn': self.msisdn,
            'status': self.status,
            'created_at': self.created_at.isoformat() if self.created_at else None,
            'last_login': self.last_login.isoformat() if self.last_login else None,
        }
    
    def update_last_login(self) -> None:
        """Update the last login timestamp to current time."""
        self.last_login = utcnow()


class AuthSession(db.Model):
    """
    Authentication session model for OAuth state management.
    
    Stores temporary OAuth states to prevent CSRF attacks.
    Sessions expire after a configurable timeout (default: 5 minutes).
    
    Attributes:
        state: UUID state value included in the JAR.
        created_at: Timestamp when the session was created.
        is_used: Flag indicating if the state has been consumed.
    """
    __tablename__ = 'auth_sessions'
    
    state: Mapped[uuid_lib.UUID] = mapped_column(
        GUID(),
        primary_key=True,
        default=uuid_lib.uuid4,
        comment='State ID included in JWT Authorization Request'
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utcnow,
        nullable=False,
        comment='Session creation timestamp'
    )
    is_used: Mapped[bool] = mapped_column(
        Boolean,
        default=False,
        nullable=False,
        comment='Flag to prevent replay attacks'
    )
    
    def __repr__(self) -> str:
        return f'<AuthSession {self.state}>'
    
    def mark_as_used(self) -> None:
        """Mark this authentication session as used."""
        self.is_used = True
    
    def is_expired(self, expiry_minutes: int = 5) -> bool:
        """
        Check if the session has expired.
        
        Args:
            expiry_minutes: Number of minutes after which a session expires.
            
        Returns:
            True if the session is expired, False otherwise.
        """
        expiry_time = self.created_at + timedelta(minutes=expiry_minutes)
        now = utcnow()
        
        # Handle timezone-naive datetimes (e.g., from SQLite)
        if expiry_time.tzinfo is None:
            now = now.replace(tzinfo=None)
        
        return now > expiry_time
    
    def is_valid(self, expiry_minutes: int = 5) -> bool:
        """
        Check if the session is valid for use.
        
        A session is valid if it hasn't been used and hasn't expired.
        
        Args:
            expiry_minutes: Number of minutes after which a session expires.
            
        Returns:
            True if the session is valid, False otherwise.
        """
        return not self.is_used and not self.is_expired(expiry_minutes)
