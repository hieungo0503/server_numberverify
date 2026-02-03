"""
AFS Backend Database Models Module.

Defines SQLAlchemy ORM models for User entity.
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

