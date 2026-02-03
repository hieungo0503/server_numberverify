"""
Unit tests for AFS Backend Security Module.
"""

import pytest
import jwt
import uuid
from datetime import datetime, timedelta, timezone

from utils.security import SecurityManager


class TestSecurityManager:
    """Tests for SecurityManager class."""
    
    def test_generate_state(self, test_keys):
        """Test state generation produces valid UUIDs."""
        manager = SecurityManager(
            private_key_path=test_keys['private_key_path'],
            client_id='test-client'
        )
        
        state = manager.generate_state()
        
        # Should be a valid UUID
        assert uuid.UUID(state)
        
        # Each call should generate unique state
        state2 = manager.generate_state()
        assert state != state2
    
    def test_create_jar(self, test_keys):
        """Test JAR (JWT Authorization Request) creation."""
        manager = SecurityManager(
            private_key_path=test_keys['private_key_path'],
            public_key_path=test_keys['public_key_path'],
            client_id='test-client'
        )
        
        jar = manager.create_jar(
            redirect_uri='http://localhost/callback',
            state='test-state-123',
            scope='openid phone'
        )
        
        # Should be a valid JWT
        assert jar
        assert jar.count('.') == 2  # Header.Payload.Signature
        
        # Decode and verify claims
        decoded = jwt.decode(
            jar,
            manager.public_key,
            algorithms=['RS256'],
            options={'verify_aud': False}
        )
        
        assert decoded['client_id'] == 'test-client'
        assert decoded['redirect_uri'] == 'http://localhost/callback'
        assert decoded['state'] == 'test-state-123'
        assert decoded['scope'] == 'openid phone'
        assert decoded['response_type'] == 'code'
        assert 'iat' in decoded
        assert 'exp' in decoded
        assert 'jti' in decoded
    
    def test_create_jar_with_login_hint(self, test_keys):
        """Test JAR creation with login_hint_token."""
        manager = SecurityManager(
            private_key_path=test_keys['private_key_path'],
            public_key_path=test_keys['public_key_path'],
            client_id='test-client'
        )
        
        jar = manager.create_jar(
            redirect_uri='http://localhost/callback',
            state='test-state',
            login_hint_token='hint-token-123'
        )
        
        decoded = jwt.decode(
            jar,
            manager.public_key,
            algorithms=['RS256'],
            options={'verify_aud': False}
        )
        
        assert decoded['login_hint_token'] == 'hint-token-123'
    
    def test_create_client_assertion(self, test_keys):
        """Test Client Assertion JWT creation."""
        manager = SecurityManager(
            private_key_path=test_keys['private_key_path'],
            public_key_path=test_keys['public_key_path'],
            client_id='test-client'
        )
        
        token_endpoint = 'https://gateway.test.com/oauth/token'
        assertion = manager.create_client_assertion(token_endpoint)
        
        # Decode and verify
        decoded = jwt.decode(
            assertion,
            manager.public_key,
            algorithms=['RS256'],
            audience=token_endpoint
        )
        
        assert decoded['iss'] == 'test-client'
        assert decoded['sub'] == 'test-client'
        assert decoded['aud'] == token_endpoint
        assert 'iat' in decoded
        assert 'exp' in decoded
        assert 'jti' in decoded
        
        # Verify no kid header by default
        headers = jwt.get_unverified_header(assertion)
        assert 'kid' not in headers

    def test_create_client_assertion_with_key_id(self, test_keys):
        """Test Client Assertion creation with key_id (kid header)."""
        manager = SecurityManager(
            private_key_path=test_keys['private_key_path'],
            public_key_path=test_keys['public_key_path'],
            client_id='test-client',
            key_id='test-key-id'
        )
        
        token_endpoint = 'https://gateway.test.com/oauth/token'
        assertion = manager.create_client_assertion(token_endpoint)
        
        # Decode and verify payload
        decoded = jwt.decode(
            assertion,
            manager.public_key,
            algorithms=['RS256'],
            audience=token_endpoint
        )
        
        assert decoded['iss'] == 'test-client'
        assert decoded['sub'] == 'test-client'
        
        # Verify kid header
        headers = jwt.get_unverified_header(assertion)
        assert 'kid' in headers
        assert headers['kid'] == 'test-key-id'
    
    def test_create_session_token(self, test_keys):
        """Test session token creation and verification."""
        manager = SecurityManager(
            private_key_path=test_keys['private_key_path'],
            public_key_path=test_keys['public_key_path'],
            client_id='test-client',
            token_expiry_hours=24
        )
        
        user_id = str(uuid.uuid4())
        msisdn = '84912345678'
        
        token = manager.create_session_token(user_id, msisdn)
        
        # Verify token
        is_valid, payload = manager.verify_session_token(token)
        
        assert is_valid
        assert payload['sub'] == user_id
        assert payload['msisdn'] == msisdn
        assert payload['type'] == 'session'
    
    def test_verify_expired_token(self, test_keys):
        """Test verification rejects expired tokens."""
        manager = SecurityManager(
            private_key_path=test_keys['private_key_path'],
            public_key_path=test_keys['public_key_path'],
            client_id='test-client',
            token_expiry_hours=0  # Immediate expiry
        )
        
        # Create token that expires immediately
        import time
        now = datetime.now(timezone.utc)
        past = now - timedelta(hours=1)
        
        payload = {
            'sub': 'user-123',
            'msisdn': '84912345678',
            'iat': int(past.timestamp()),
            'exp': int(past.timestamp()) + 1,  # Already expired
            'type': 'session'
        }
        
        token = jwt.encode(payload, manager.private_key, algorithm='RS256')
        
        is_valid, result = manager.verify_session_token(token)
        
        assert not is_valid
        assert 'expired' in result.get('error', '').lower()
    
    def test_reload_keys(self, test_keys):
        """Test key reloading functionality."""
        manager = SecurityManager(
            private_key_path=test_keys['private_key_path'],
            public_key_path=test_keys['public_key_path'],
            client_id='test-client'
        )
        
        # Access keys to load them
        _ = manager.private_key
        _ = manager.public_key
        
        # Reload
        manager.reload_keys()
        
        # Keys should be reloadable
        assert manager.private_key is not None
        assert manager.public_key is not None
