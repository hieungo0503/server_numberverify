"""
AFS Backend Security Module.

Provides comprehensive security utilities for:
- RSA key management
- JWT signing (JAR, Client Assertion)
- State generation and validation
- Session token generation
"""

import uuid
import time
from datetime import datetime, timedelta, timezone
from typing import Optional, Tuple
from pathlib import Path

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.backends import default_backend


class SecurityManager:
    """
    Manages security operations for AFS Backend.
    
    Handles RSA key loading, JWT creation, and cryptographic operations
    required for OAuth 2.0 / OIDC flows with Viettel Open Gateway.
    """
    
    def __init__(
        self,
        private_key_path: str,
        public_key_path: Optional[str] = None,
        client_id: Optional[str] = None,
        key_id: Optional[str] = None,
        token_expiry_hours: int = 24
    ):
        """
        Initialize SecurityManager with RSA keys.
        
        Args:
            private_key_path: Path to the RSA private key PEM file.
            public_key_path: Optional path to the RSA public key PEM file.
            client_id: OAuth client ID for JWT claims.
            key_id: Optional key identifier for JWT headers (kid claim).
            token_expiry_hours: Session token expiry in hours.
        """
        self.private_key_path = private_key_path
        self.public_key_path = public_key_path
        self.client_id = client_id
        self.key_id = key_id
        self.token_expiry_hours = token_expiry_hours
        
        self._private_key = None
        self._public_key = None
    
    @property
    def private_key(self):
        """Lazy-load and cache the private key."""
        if self._private_key is None:
            self._private_key = self._load_private_key()
        return self._private_key
    
    @property
    def public_key(self):
        """Lazy-load and cache the public key."""
        if self._public_key is None and self.public_key_path:
            self._public_key = self._load_public_key()
        return self._public_key
    
    def _load_private_key(self):
        """
        Load RSA private key from PEM file.
        
        Returns:
            RSA private key object.
            
        Raises:
            FileNotFoundError: If private key file doesn't exist.
            ValueError: If key format is invalid.
        """
        key_path = Path(self.private_key_path)
        if not key_path.exists():
            raise FileNotFoundError(f"Private key not found: {self.private_key_path}")
        
        with open(key_path, 'rb') as key_file:
            private_key = serialization.load_pem_private_key(
                key_file.read(),
                password=None,
                backend=default_backend()
            )
        return private_key
    
    def _load_public_key(self):
        """
        Load RSA public key from PEM file.
        
        Returns:
            RSA public key object.
            
        Raises:
            FileNotFoundError: If public key file doesn't exist.
        """
        key_path = Path(self.public_key_path)
        if not key_path.exists():
            raise FileNotFoundError(f"Public key not found: {self.public_key_path}")
        
        with open(key_path, 'rb') as key_file:
            public_key = serialization.load_pem_public_key(
                key_file.read(),
                backend=default_backend()
            )
        return public_key
    
    def generate_state(self) -> str:
        """
        Generate a unique state UUID for CSRF protection.
        
        Returns:
            UUID string to be used as OAuth state parameter.
        """
        return str(uuid.uuid4())
    
    def create_jar(
        self,
        redirect_uri: str,
        state: str,
        scope: str = 'openid phone',
        response_type: str = 'code',
        login_hint_token: Optional[str] = None,
        additional_claims: Optional[dict] = None
    ) -> str:
        """
        Create a signed JWT Authorization Request (JAR).
        
        JAR is used to securely transmit authorization request parameters
        to the Open Gateway as a signed JWT.
        
        Args:
            redirect_uri: OAuth callback URI.
            state: CSRF state token.
            scope: OAuth scopes (default: 'openid phone').
            response_type: OAuth response type (default: 'code').
            login_hint_token: Optional login hint for user identification.
            additional_claims: Optional additional JWT claims.
            
        Returns:
            Signed JWT string.
        """
        now = int(time.time())
        
        payload = {
            'iss': self.client_id,
            'aud': 'https://gateway.viettel.com',
            'client_id': self.client_id,
            'redirect_uri': redirect_uri,
            'scope': scope,
            'response_type': response_type,
            'state': state,
            'iat': now,
            'exp': now + 300,  # 5 minutes expiry
            'jti': str(uuid.uuid4()),  # Unique token ID
        }
        
        if login_hint_token:
            payload['login_hint_token'] = login_hint_token
        
        if additional_claims:
            payload.update(additional_claims)
        
        return jwt.encode(
            payload,
            self.private_key,
            algorithm='RS256'
        )
    
    def create_client_assertion(
        self,
        token_endpoint: str,
        expiry_seconds: int = 300
    ) -> str:
        """
        Create a signed Client Assertion JWT for token exchange.
        
        Used to authenticate the client when exchanging authorization
        code for access tokens.
        
        Args:
            token_endpoint: The token endpoint URL (audience).
            expiry_seconds: JWT expiry in seconds (default: 5 minutes).
            
        Returns:
            Signed JWT string for client authentication.
        """
        now = int(time.time())
        
        payload = {
            'iss': self.client_id,
            'sub': self.client_id,
            'aud': token_endpoint,
            'iat': now,
            'exp': now + expiry_seconds,
            'jti': str(uuid.uuid4()), 
        }
        
        # Only include kid header if key_id is set
        headers = {}
        if self.key_id:
            headers['kid'] = self.key_id
        
        return jwt.encode(
            payload,
            self.private_key,
            headers=headers if headers else None,
            algorithm='RS256'
        )
    
    def create_session_token(
        self,
        user_id: str,
        msisdn: str,
        additional_claims: Optional[dict] = None
    ) -> str:
        """
        Create a session token for authenticated users.
        
        Args:
            user_id: Internal user UUID.
            msisdn: User's phone number.
            additional_claims: Optional additional claims.
            
        Returns:
            Signed JWT session token.
        """
        now = datetime.now(timezone.utc)
        expiry = now + timedelta(hours=self.token_expiry_hours)
        
        payload = {
            'sub': user_id,
            'msisdn': msisdn,
            'iat': int(now.timestamp()),
            'exp': int(expiry.timestamp()),
            'jti': str(uuid.uuid4()),
            'type': 'session',
        }
        
        if additional_claims:
            payload.update(additional_claims)
        
        return jwt.encode(
            payload,
            self.private_key,
            algorithm='RS256'
        )
    
    def verify_session_token(self, token: str) -> Tuple[bool, Optional[dict]]:
        """
        Verify and decode a session token.
        
        Args:
            token: JWT session token to verify.
            
        Returns:
            Tuple of (is_valid, payload_or_none).
        """
        try:
            # If we have public key, use it; otherwise use private key for HS256
            key = self.public_key if self.public_key else self.private_key
            
            payload = jwt.decode(
                token,
                key,
                algorithms=['RS256'],
                options={'require': ['sub', 'exp', 'iat']}
            )
            return True, payload
        except jwt.ExpiredSignatureError:
            return False, {'error': 'Token expired'}
        except jwt.InvalidTokenError as e:
            return False, {'error': str(e)}
    
    def reload_keys(self) -> None:
        """
        Reload RSA keys from files.
        
        Useful for key rotation without restarting the application.
        """
        self._private_key = None
        self._public_key = None
        # Keys will be reloaded on next access


def create_security_manager(app_config) -> SecurityManager:
    """
    Factory function to create SecurityManager from Flask config.
    
    Args:
        app_config: Flask application configuration object.
        
    Returns:
        Configured SecurityManager instance.
    """
    return SecurityManager(
        private_key_path=app_config.get('PRIVATE_KEY_PATH'),
        public_key_path=app_config.get('PUBLIC_KEY_PATH'),
        client_id=app_config.get('GATEWAY_CLIENT_ID'),
        key_id=app_config.get('GATEWAY_KEY_ID'),
        token_expiry_hours=app_config.get('TOKEN_EXPIRY_HOURS', 24)
    )
