"""
AFS Backend Gateway Client Module.

Provides a wrapper for interacting with Viettel Open Gateway APIs,
including OAuth authorization, token exchange, and device info retrieval.
"""

import time
import logging
from typing import Optional, Dict, Any, Tuple
from urllib.parse import urlencode

import requests
from requests.exceptions import RequestException, Timeout, ConnectionError

from utils.security import SecurityManager


logger = logging.getLogger(__name__)


class GatewayError(Exception):
    """Base exception for Gateway-related errors."""
    
    def __init__(self, message: str, status_code: Optional[int] = None, details: Optional[dict] = None):
        super().__init__(message)
        self.status_code = status_code
        self.details = details or {}


class GatewayTimeoutError(GatewayError):
    """Raised when Gateway requests timeout after retries."""
    pass


class GatewayAuthError(GatewayError):
    """Raised when authentication with Gateway fails."""
    pass


class GatewayClient:
    """
    Client for Viettel Open Gateway API interactions.
    
    Handles OAuth 2.0 / OIDC flows including:
    - Building authorization URLs with JAR
    - Token exchange with client assertion
    - Device phone number retrieval
    
    Implements retry logic with exponential backoff for resilience.
    """
    
    # API Endpoints (relative to base URL)
    AUTHORIZE_ENDPOINT = '/security-domain/oauth/authorize'
    TOKEN_ENDPOINT = '/security-domain/oauth/token'
    DEVICE_PHONE_ENDPOINT = '/afp/number-verification/v1/device-phone-number'
    
    def __init__(
        self,
        gateway_access_url: str,
        gateway_api_url: str,
        client_id: str,
        redirect_uri: str,
        security_manager: SecurityManager,
        max_retries: int = 3,
        backoff_factor: float = 1.0,
        timeout: int = 30
    ):
        """
        Initialize GatewayClient.
        
        Args:
            gateway_access_url: Base URL for OAuth endpoints (authorize, token).
                               e.g., 'https://developers-access.viettel.vn'
            gateway_api_url: Base URL for CAMARA API endpoints (device-phone-number).
                            e.g., 'https://developers-api.viettel.vn'
            client_id: OAuth client ID.
            redirect_uri: Registered OAuth callback URI.
            security_manager: SecurityManager instance for JWT operations.
            max_retries: Maximum retry attempts for transient errors.
            backoff_factor: Multiplier for exponential backoff.
            timeout: Request timeout in seconds.
        """
        self.gateway_access_url = gateway_access_url.rstrip('/')
        self.gateway_api_url = gateway_api_url.rstrip('/')
        self.client_id = client_id
        self.redirect_uri = redirect_uri
        self.security_manager = security_manager
        self.max_retries = max_retries
        self.backoff_factor = backoff_factor
        self.timeout = timeout
        
        # Configure session with connection pooling
        self.session = requests.Session()
        self.session.headers.update({
            'Accept': 'application/json',
            'User-Agent': 'AFS-Backend/1.0'
        })
    
    def _get_access_url(self, endpoint: str) -> str:
        """Construct full URL for OAuth endpoints (authorize, token)."""
        return f"{self.gateway_access_url}{endpoint}"
    
    def _get_api_url(self, endpoint: str) -> str:
        """Construct full URL for CAMARA API endpoints."""
        return f"{self.gateway_api_url}{endpoint}"
    
    def _request_with_retry(
        self,
        method: str,
        url: str,
        **kwargs
    ) -> requests.Response:
        """
        Make HTTP request with exponential backoff retry logic.
        
        Args:
            method: HTTP method ('GET', 'POST', etc.).
            url: Full request URL.
            **kwargs: Additional arguments for requests.
            
        Returns:
            Response object.
            
        Raises:
            GatewayTimeoutError: If all retries are exhausted.
            GatewayError: For non-retryable errors.
        """
        kwargs.setdefault('timeout', self.timeout)
        last_exception = None
        
        for attempt in range(self.max_retries):
            try:
                response = self.session.request(method, url, **kwargs)
                
                # Return on success or client errors (non-retryable)
                if response.status_code < 500:
                    return response
                
                # Log server error and retry
                logger.warning(
                    f"Gateway returned {response.status_code} on attempt {attempt + 1}/{self.max_retries}"
                )
                last_exception = GatewayError(
                    f"Gateway error: {response.status_code}",
                    status_code=response.status_code
                )
                
            except (Timeout, ConnectionError) as e:
                logger.warning(
                    f"Gateway request failed on attempt {attempt + 1}/{self.max_retries}: {e}"
                )
                last_exception = e
            
            # Exponential backoff before retry
            if attempt < self.max_retries - 1:
                sleep_time = self.backoff_factor * (2 ** attempt)
                logger.debug(f"Retrying in {sleep_time} seconds...")
                time.sleep(sleep_time)
        
        # All retries exhausted
        raise GatewayTimeoutError(
            f"Gateway request failed after {self.max_retries} retries",
            details={'last_error': str(last_exception)}
        )
    
    def build_authorization_url(
        self,
        state: str,
        scope: str = 'number-verification:device-phone-number',
        login_hint_token: Optional[str] = None,
        use_jar: bool = False
    ) -> str:
        """
        Build the OAuth authorization URL.
        
        Args:
            state: CSRF state token.
            scope: OAuth scopes (default: 'number-verification:device-phone-number').
            login_hint_token: Optional login hint.
            use_jar: If True, use JAR (JWT Authorization Request). Default: False.
            
        Returns:
            Full authorization URL to redirect the user to.
        """
        if use_jar:
            return self.build_authorization_url_with_jar(state, scope, login_hint_token)
        else:
            return self.build_authorization_url_simple(state, scope, login_hint_token)
    
    def build_authorization_url_simple(
        self,
        state: str,
        scope: str = 'number-verification:device-phone-number',
        login_hint_token: Optional[str] = None
    ) -> str:
        """
        Build OAuth authorization URL with simple query parameters.
        
        This is the current implementation without signed JAR.
        
        Example URL:
            https://gateway.viettel.com/security-domain/oauth/authorize?
            client_id=859c9bc7-b617-4cda-8165-6b1208e21e54&
            response_type=code&
            redirect_uri=https%3A%2F%2Fgoogle.com&
            scope=number-verification:device-phone-number&
            state=...
        
        Args:
            state: CSRF state token.
            scope: OAuth scopes (default: 'number-verification:device-phone-number').
            login_hint_token: Optional login hint.
            
        Returns:
            Full authorization URL to redirect the user to.
        """
        params = {
            'client_id': self.client_id,
            'response_type': 'code',
            'redirect_uri': self.redirect_uri,
            'scope': scope,
            'state': state,
        }
        
        # Add login_hint_token if provided
        if login_hint_token:
            params['login_hint_token'] = login_hint_token
        
        authorize_url = self._get_access_url(self.AUTHORIZE_ENDPOINT)
        full_url = f"{authorize_url}?{urlencode(params)}"
        logger.debug(f"Built authorization URL (simple): {full_url}")
        return full_url
    
    def build_authorization_url_with_jar(
        self,
        state: str,
        scope: str = 'number-verification:device-phone-number',
        login_hint_token: Optional[str] = None
    ) -> str:
        """
        Build OAuth authorization URL with signed JAR (JWT Authorization Request).
        
        This is for future use when the Gateway requires signed requests.
        The JAR contains all authorization parameters as signed JWT claims.
        
        Example URL:
            https://gateway.viettel.com/security-domain/oauth/authorize?
            client_id=859c9bc7-b617-4cda-8165-6b1208e21e54&
            response_type=code&
            redirect_uri=https%3A%2F%2Fgoogle.com&
            scope=number-verification:device-phone-number&
            request=<signed_jwt>
        
        Args:
            state: CSRF state token.
            scope: OAuth scopes (default: 'number-verification:device-phone-number').
            login_hint_token: Optional login hint.
            
        Returns:
            Full authorization URL with signed JAR to redirect the user to.
        """
        # Create signed JAR containing authorization parameters
        jar = self.security_manager.create_jar(
            redirect_uri=self.redirect_uri,
            state=state,
            scope=scope,
            login_hint_token=login_hint_token
        )
        
        # Build URL with both query params and JAR
        # Query params provide basic info, JAR provides signed verification
        params = {
            'client_id': self.client_id,
            'response_type': 'code',
            'redirect_uri': self.redirect_uri,
            'scope': scope,
            'request': jar,  # Signed JWT Authorization Request
        }
        
        authorize_url = self._get_access_url(self.AUTHORIZE_ENDPOINT)
        full_url = f"{authorize_url}?{urlencode(params)}"
        logger.debug(f"Built authorization URL (with JAR): {authorize_url}?client_id=...&request=<JAR>")
        return full_url
    
    def exchange_code_for_token(
        self,
        authorization_code: str
    ) -> Tuple[str, Optional[str]]:
        """
        Exchange authorization code for access and ID tokens.
        
        Args:
            authorization_code: OAuth authorization code from callback.
            
        Returns:
            Tuple of (access_token, id_token).
            
        Raises:
            GatewayAuthError: If token exchange fails.
        """
        token_url = self._get_access_url(self.TOKEN_ENDPOINT)
        
        # Create client assertion for authentication
        client_assertion = self.security_manager.create_client_assertion(
            token_endpoint=token_url
        )
        
        data = {
            'grant_type': 'authorization_code',
            'code': authorization_code,
            'redirect_uri': self.redirect_uri,
            'client_id': self.client_id,
            'client_assertion_type': 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
            'client_assertion': client_assertion,
        }
        
        response = self._request_with_retry(
            'POST',
            token_url,
            data=data,
            headers={'Content-Type': 'application/x-www-form-urlencoded'}
        )
        
        if response.status_code != 200:
            error_detail = response.json() if response.content else {}
            raise GatewayAuthError(
                f"Token exchange failed: {response.status_code}",
                status_code=response.status_code,
                details=error_detail
            )
        
        token_data = response.json()
        return (
            token_data.get('access_token'),
            token_data.get('id_token')
        )
    
    def get_device_phone_number(self, access_token: str) -> Optional[str]:
        """
        Retrieve the device phone number (MSISDN) using the access token.
        
        Args:
            access_token: OAuth access token.
            
        Returns:
            Phone number in international format (e.g., '84912345678'),
            or None if not available.
            
        Raises:
            GatewayError: If the request fails.
        """
        device_url = self._get_api_url(self.DEVICE_PHONE_ENDPOINT)
        
        response = self._request_with_retry(
            'GET',
            device_url,
            headers={'Authorization': f'Bearer {access_token}'}
        )
        
        if response.status_code != 200:
            if response.status_code == 404:
                # Device not on 4G/5G network
                logger.warning("Device phone number not available (not on 4G/5G)")
                return None
            
            raise GatewayError(
                f"Failed to get device phone number: {response.status_code}",
                status_code=response.status_code
            )
        
        data = response.json()
        return data.get('devicePhoneNumber')
    
    def close(self):
        """Close the HTTP session."""
        self.session.close()
    
    def __enter__(self):
        return self
    
    def __exit__(self, exc_type, exc_val, exc_tb):
        self.close()


def create_gateway_client(app_config, security_manager: SecurityManager) -> GatewayClient:
    """
    Factory function to create GatewayClient from Flask config.
    
    Args:
        app_config: Flask application configuration object.
        security_manager: SecurityManager instance.
        
    Returns:
        Configured GatewayClient instance.
    """
    return GatewayClient(
        gateway_access_url=app_config.get('GATEWAY_ACCESS_URL'),
        gateway_api_url=app_config.get('GATEWAY_API_URL'),
        client_id=app_config.get('GATEWAY_CLIENT_ID'),
        redirect_uri=app_config.get('GATEWAY_REDIRECT_URI'),
        security_manager=security_manager,
        max_retries=app_config.get('MAX_RETRIES', 3),
        backoff_factor=app_config.get('BACKOFF_FACTOR', 1.0)
    )
