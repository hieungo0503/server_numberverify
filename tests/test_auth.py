"""
Integration tests for AFS Backend Authentication Flow.
"""

import pytest
import uuid
from unittest.mock import patch, MagicMock

from db import db
from models import User


class TestHealthEndpoint:
    """Tests for health check endpoint."""
    
    def test_health_check_success(self, client):
        """Test health endpoint returns healthy status."""
        response = client.get('/health')
        
        assert response.status_code == 200
        
        data = response.get_json()
        assert data['status'] == 'healthy'
        assert data['service'] == 'AFS Backend'
        assert data['database'] == 'connected'


class TestLoginEndpoint:
    """Tests for /login endpoint."""
    
    def test_login_success(self, client, app):
        """Test successful login initiation."""
        response = client.post('/login', json={})
        
        assert response.status_code == 200
        
        data = response.get_json()
        assert 'authorization_request' in data
        assert 'gateway-access.test.com' in data['authorization_request']
    
    def test_login_with_custom_scope(self, client):
        """Test login with custom scope."""
        response = client.post('/login', json={'scope': 'openid phone email'})
        
        assert response.status_code == 200
        assert 'authorization_request' in response.get_json()


class TestCallbackEndpoint:
    """Tests for /callback endpoint."""
    
    def test_callback_missing_code(self, client):
        """Test callback with missing code parameter."""
        response = client.get('/callback', query_string={})
        assert response.status_code == 400
        
        data = response.get_json()
        assert data['error'] == 'invalid_request'
    
    def test_callback_oauth_error(self, client):
        """Test callback with OAuth error."""
        response = client.get('/callback', query_string={
            'error': 'access_denied',
            'error_description': 'User denied consent'
        })
        
        assert response.status_code == 400
        
        data = response.get_json()
        assert data['error'] == 'access_denied'
    
    @patch('routes.auth.get_gateway_client')
    def test_callback_success_existing_user(self, mock_gateway, client, app, sample_user):
        """Test successful callback for existing user."""
        # Setup mock
        mock_client = MagicMock()
        mock_client.exchange_code_for_token.return_value = ('access-token', 'id-token')
        mock_client.get_device_phone_number.return_value = sample_user.msisdn
        mock_gateway.return_value = mock_client
        
        response = client.get('/callback', query_string={
            'code': 'valid-code'
        })
        
        assert response.status_code == 200
        
        data = response.get_json()
        assert 'token' in data
        assert 'user' in data
        assert data['user']['msisdn'] == sample_user.msisdn
    
    @patch('routes.auth.get_gateway_client')
    def test_callback_new_user_requires_registration(self, mock_gateway, client, app):
        """Test callback returns 401 for new users."""
        # Setup mock
        mock_client = MagicMock()
        mock_client.exchange_code_for_token.return_value = ('access-token', 'id-token')
        mock_client.get_device_phone_number.return_value = '84999888777'  # New MSISDN
        mock_gateway.return_value = mock_client
        
        response = client.get('/callback', query_string={
            'code': 'valid-code'
        })
        
        assert response.status_code == 401
        
        data = response.get_json()
        assert data['error'] == 'registration_required'
        assert data['msisdn'] == '84999888777'


class TestRegisterEndpoint:
    """Tests for /register endpoint."""
    
    def test_register_success(self, client, app):
        """Test successful user registration."""
        response = client.post('/register', json={
            'msisdn': '84123456789'
        })
        
        assert response.status_code == 201
        
        data = response.get_json()
        assert 'token' in data
        assert 'user' in data
        assert data['user']['msisdn'] == '84123456789'
        assert data['user']['status'] == 'active'
        
        # Verify user was created in database
        with app.app_context():
            user = User.query.filter_by(msisdn='84123456789').first()
            assert user is not None
    
    def test_register_missing_msisdn(self, client):
        """Test registration without MSISDN."""
        response = client.post('/register', json={})
        
        assert response.status_code == 400
        assert response.get_json()['error'] == 'invalid_request'
    
    def test_register_duplicate_msisdn(self, client, sample_user):
        """Test registration with existing MSISDN."""
        response = client.post('/register', json={
            'msisdn': sample_user.msisdn
        })
        
        assert response.status_code == 409
        assert response.get_json()['error'] == 'user_exists'

