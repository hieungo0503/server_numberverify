"""
AFS Backend Authentication Routes Module.

Provides Flask Blueprint with endpoints for:
- POST /login: Initiate authentication flow
- GET /callback: Handle OAuth callback from Open Gateway
"""

import logging
from datetime import datetime

from flask import Blueprint, request, jsonify, current_app, g

from db import db
from models import User, AuthSession
from utils.security import SecurityManager
from gateway_client import (
    GatewayClient,
    GatewayError,
    GatewayTimeoutError,
    GatewayAuthError
)


logger = logging.getLogger(__name__)

# Create Blueprint
auth_bp = Blueprint('auth', __name__)


def get_security_manager() -> SecurityManager:
    """Get or create SecurityManager from app context."""
    if 'security_manager' not in g:
        g.security_manager = SecurityManager(
            private_key_path=current_app.config['PRIVATE_KEY_PATH'],
            public_key_path=current_app.config.get('PUBLIC_KEY_PATH'),
            client_id=current_app.config['GATEWAY_CLIENT_ID'],
            token_expiry_hours=current_app.config.get('TOKEN_EXPIRY_HOURS', 24)
        )
    return g.security_manager


def get_gateway_client() -> GatewayClient:
    """Get or create GatewayClient from app context."""
    if 'gateway_client' not in g:
        g.gateway_client = GatewayClient(
            gateway_access_url=current_app.config['GATEWAY_ACCESS_URL'],
            gateway_api_url=current_app.config['GATEWAY_API_URL'],
            client_id=current_app.config['GATEWAY_CLIENT_ID'],
            redirect_uri=current_app.config['GATEWAY_REDIRECT_URI'],
            security_manager=get_security_manager(),
            max_retries=current_app.config.get('MAX_RETRIES', 3),
            backoff_factor=current_app.config.get('BACKOFF_FACTOR', 1.0)
        )
    return g.gateway_client


@auth_bp.route('/login', methods=['POST'])
def login():
    """
    Initiate authentication flow.
    
    Creates a new auth session with state for CSRF protection,
    generates a signed JAR, and returns the authorization URL.
    
    Request Body (optional):
        {
            "scope": "openid phone",  // Optional, default: "openid phone"
            "login_hint_token": "..."  // Optional
        }
    
    Response:
        {
            "authorization_request": "https://gateway.../authorize?...",
            "state": "uuid-state"  // For client-side state tracking
        }
    
    Status Codes:
        200: Success
        500: Internal server error
    """
    try:
        # Parse optional request body
        data = request.get_json(silent=True) or {}
        scope = data.get('scope', 'openid phone')
        login_hint_token = data.get('login_hint_token') or current_app.config.get('LOGIN_HINT_TOKEN')
        
        # Generate state and create auth session
        security_manager = get_security_manager()
        state = security_manager.generate_state()
        
        # Store state in database for validation
        auth_session = AuthSession(state=state)
        db.session.add(auth_session)
        db.session.commit()
        
        # Build authorization URL with signed JAR
        gateway_client = get_gateway_client()
        authorization_url = gateway_client.build_authorization_url(
            state=state,
            scope=scope,
            login_hint_token=login_hint_token
        )
        
        logger.info(f"Login initiated with state: {state[:8]}...")
        
        return jsonify({
            'authorization_request': authorization_url,
            'state': state  # Client can use this for frontend state management
        }), 200
        
    except Exception as e:
        logger.error(f"Login initiation failed: {e}", exc_info=True)
        db.session.rollback()
        return jsonify({
            'error': 'internal_error',
            'message': 'Failed to initiate login'
        }), 500


@auth_bp.route('/callback', methods=['GET'])
def callback():
    """
    Handle OAuth callback from Open Gateway.
    
    Validates the state (CSRF check), exchanges code for tokens,
    retrieves the device phone number, and returns a session token.
    
    Query Parameters:
        code: Authorization code from Open Gateway
        state: State for CSRF validation
        error: (Optional) Error code if authorization failed
        error_description: (Optional) Human-readable error description
    
    Response (Success):
        {
            "token": "jwt-session-token",
            "user": {
                "id": "uuid",
                "msisdn": "84...",
                "status": "active"
            }
        }
    
    Status Codes:
        200: Success
        400: Invalid state/code or authorization denied
        401: User requires registration
        503: Gateway service unavailable
    """
    # Check for OAuth errors
    error = request.args.get('error')
    if error:
        error_desc = request.args.get('error_description', 'Authorization denied')
        logger.warning(f"OAuth error: {error} - {error_desc}")
        return jsonify({
            'error': error,
            'message': error_desc
        }), 400
    
    # Get required parameters
    code = request.args.get('code')
    state = request.args.get('state')
    
    if not code or not state:
        return jsonify({
            'error': 'invalid_request',
            'message': 'Missing code or state parameter'
        }), 400
    
    try:
        # Validate state (CSRF check)
        auth_session = db.session.get(AuthSession, state)
        expiry_minutes = current_app.config.get('SESSION_EXPIRY_MINUTES', 5)
        
        if not auth_session:
            logger.warning(f"Invalid state received: {state[:8]}...")
            return jsonify({
                'error': 'invalid_state',
                'message': 'Invalid state - potential CSRF attack'
            }), 400
        
        if not auth_session.is_valid(expiry_minutes):
            logger.warning(f"State already used or expired: {state[:8]}...")
            return jsonify({
                'error': 'invalid_state',
                'message': 'State expired or already used'
            }), 400
        
        # Mark state as used (prevent replay attacks)
        auth_session.mark_as_used()
        db.session.commit()
        
        # Exchange code for tokens
        gateway_client = get_gateway_client()
        access_token, id_token = gateway_client.exchange_code_for_token(code)
        
        if not access_token:
            return jsonify({
                'error': 'token_error',
                'message': 'Failed to obtain access token'
            }), 400
        
        # Get device phone number
        msisdn = gateway_client.get_device_phone_number(access_token)
        
        if not msisdn:
            logger.warning("MSISDN not available - user not on 4G/5G")
            return jsonify({
                'error': 'network_error',
                'message': 'Device not on 4G/5G network. Please enable mobile data and try again.'
            }), 400
        
        # Query or create user
        user = User.query.filter_by(msisdn=msisdn).first()
        
        if not user:
            # New user - require registration
            logger.info(f"New user detected: {msisdn[:5]}...")
            return jsonify({
                'error': 'registration_required',
                'message': 'User not registered',
                'msisdn': msisdn
            }), 401
        
        # Check user status
        if user.status != 'active':
            logger.warning(f"Inactive user attempted login: {user.id}")
            return jsonify({
                'error': 'account_inactive',
                'message': f'Account is {user.status}'
            }), 403
        
        # Update last login
        user.update_last_login()
        db.session.commit()
        
        # Create session token
        security_manager = get_security_manager()
        session_token = security_manager.create_session_token(
            user_id=str(user.id),
            msisdn=user.msisdn
        )
        
        logger.info(f"User authenticated successfully: {user.id}")
        
        return jsonify({
            'token': session_token,
            'user': user.to_dict()
        }), 200
        
    except GatewayTimeoutError as e:
        logger.error(f"Gateway timeout: {e}")
        return jsonify({
            'error': 'service_unavailable',
            'message': 'Authentication service temporarily unavailable. Please try again later.'
        }), 503
        
    except GatewayAuthError as e:
        logger.error(f"Gateway auth error: {e}")
        return jsonify({
            'error': 'auth_error',
            'message': 'Authentication failed'
        }), 400
        
    except GatewayError as e:
        logger.error(f"Gateway error: {e}")
        return jsonify({
            'error': 'gateway_error',
            'message': str(e)
        }), 502
        
    except Exception as e:
        logger.error(f"Callback processing failed: {e}", exc_info=True)
        db.session.rollback()
        return jsonify({
            'error': 'internal_error',
            'message': 'An unexpected error occurred'
        }), 500


@auth_bp.route('/register', methods=['POST'])
def register():
    """
    Register a new user with verified MSISDN.
    
    This endpoint should be called after receiving a 401 from /callback
    with registration_required error.
    
    Request Body:
        {
            "msisdn": "84..."  // Phone number from the 401 response
        }
    
    Response:
        {
            "token": "jwt-session-token",
            "user": { ... }
        }
    
    Status Codes:
        201: User created successfully
        400: Invalid request
        409: User already exists
    """
    data = request.get_json()
    
    if not data or not data.get('msisdn'):
        return jsonify({
            'error': 'invalid_request',
            'message': 'MSISDN is required'
        }), 400
    
    msisdn = data['msisdn']
    
    try:
        # Check if user already exists
        existing_user = User.query.filter_by(msisdn=msisdn).first()
        if existing_user:
            return jsonify({
                'error': 'user_exists',
                'message': 'User with this MSISDN already exists'
            }), 409
        
        # Create new user
        user = User(msisdn=msisdn, status='active')
        user.update_last_login()
        db.session.add(user)
        db.session.commit()
        
        # Create session token
        security_manager = get_security_manager()
        session_token = security_manager.create_session_token(
            user_id=str(user.id),
            msisdn=user.msisdn
        )
        
        logger.info(f"New user registered: {user.id}")
        
        return jsonify({
            'token': session_token,
            'user': user.to_dict()
        }), 201
        
    except Exception as e:
        logger.error(f"Registration failed: {e}", exc_info=True)
        db.session.rollback()
        return jsonify({
            'error': 'internal_error',
            'message': 'Registration failed'
        }), 500
