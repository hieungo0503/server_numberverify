"""
Pytest configuration and fixtures for AFS Backend tests.
"""

import os
import uuid
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.backends import default_backend

from app import create_app
from db import db


@pytest.fixture(scope='session')
def test_keys(tmp_path_factory):
    """Generate temporary RSA key pair for testing."""
    keys_dir = tmp_path_factory.mktemp('keys')
    
    # Generate RSA key pair
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
        backend=default_backend()
    )
    public_key = private_key.public_key()
    
    # Save private key
    private_key_path = keys_dir / 'private_key.pem'
    with open(private_key_path, 'wb') as f:
        f.write(private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption()
        ))
    
    # Save public key
    public_key_path = keys_dir / 'public_key.pem'
    with open(public_key_path, 'wb') as f:
        f.write(public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        ))
    
    return {
        'private_key_path': str(private_key_path),
        'public_key_path': str(public_key_path)
    }


@pytest.fixture(scope='function')
def app(test_keys):
    """Create application for testing."""
    # Set environment variables BEFORE creating the app
    os.environ['FLASK_ENV'] = 'testing'
    os.environ['PRIVATE_KEY_PATH'] = test_keys['private_key_path']
    os.environ['PUBLIC_KEY_PATH'] = test_keys['public_key_path']
    os.environ['GATEWAY_CLIENT_ID'] = 'test-client-id'
    os.environ['GATEWAY_ACCESS_URL'] = 'https://gateway-access.test.com'
    os.environ['GATEWAY_API_URL'] = 'https://gateway-api.test.com'
    os.environ['GATEWAY_REDIRECT_URI'] = 'http://localhost:5000/callback'
    
    # Create app with testing config that uses our env vars
    application = create_app('testing')
    
    # Explicitly set config from env vars (in case they weren't picked up)
    application.config['PRIVATE_KEY_PATH'] = test_keys['private_key_path']
    application.config['PUBLIC_KEY_PATH'] = test_keys['public_key_path']
    application.config['GATEWAY_CLIENT_ID'] = 'test-client-id'
    application.config['GATEWAY_ACCESS_URL'] = 'https://gateway-access.test.com'
    application.config['GATEWAY_API_URL'] = 'https://gateway-api.test.com'
    application.config['GATEWAY_REDIRECT_URI'] = 'http://localhost:5000/callback'
    
    with application.app_context():
        db.create_all()
        yield application
        db.session.remove()
        db.drop_all()


@pytest.fixture(scope='function')
def client(app):
    """Create test client."""
    return app.test_client()


@pytest.fixture(scope='function')
def runner(app):
    """Create CLI test runner."""
    return app.test_cli_runner()


@pytest.fixture
def sample_user(app):
    """Create a sample user for testing."""
    from models import User
    
    with app.app_context():
        user = User(msisdn='84912345678', status='active')
        db.session.add(user)
        db.session.commit()
        
        # Refresh to get the generated id
        db.session.refresh(user)
        
        yield user


@pytest.fixture
def sample_auth_session(app):
    """Create a sample auth session for testing."""
    from models import AuthSession
    
    with app.app_context():
        session = AuthSession()
        db.session.add(session)
        db.session.commit()
        
        # Refresh to get the generated state
        db.session.refresh(session)
        
        yield session
