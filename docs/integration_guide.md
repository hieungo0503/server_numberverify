# Third-Party Integration Guide

Hướng dẫn dành cho nhà phát triển bên thứ 3 để tích hợp giải pháp xác thực MSISDN qua Viettel Open Gateway.

---

## Tổng Quan

Tài liệu này cung cấp các hàm tham khảo và hướng dẫn chi tiết để bạn có thể tự xây dựng hệ thống xác thực MSISDN của riêng mình, sử dụng các pattern và best practices từ AFS Backend.

### Yêu Cầu

- Python 3.10+ hoặc tương đương trong ngôn ngữ của bạn
- RSA Key Pair (2048-bit)
- Client ID từ Viettel Open Gateway Portal
- Registered Redirect URI

### Dependencies

```bash
pip install PyJWT cryptography requests
```

---

## 1. Security Helper Functions

### 1.1 Load RSA Keys

```python
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.backends import default_backend
from pathlib import Path

def load_private_key(key_path: str):
    """
    Load RSA private key from PEM file.
    
    Args:
        key_path: Path to private_key.pem
        
    Returns:
        RSA private key object
    """
    with open(Path(key_path), 'rb') as f:
        return serialization.load_pem_private_key(
            f.read(),
            password=None,
            backend=default_backend()
        )

def load_public_key(key_path: str):
    """
    Load RSA public key from PEM file.
    
    Args:
        key_path: Path to public_key.pem
        
    Returns:
        RSA public key object
    """
    with open(Path(key_path), 'rb') as f:
        return serialization.load_pem_public_key(
            f.read(),
            backend=default_backend()
        )
```

### 1.2 Generate State (CSRF Protection)

```python
import uuid

def generate_state() -> str:
    """
    Generate unique state for CSRF protection.
    
    Returns:
        UUID string
        
    Usage:
        state = generate_state()
        # Store in session/database before redirect
    """
    return str(uuid.uuid4())
```

### 1.3 Create JAR (JWT Authorization Request)

```python
import jwt
import time
import uuid

def create_jar(
    private_key,
    client_id: str,
    redirect_uri: str,
    state: str,
    scope: str = 'openid phone',
    gateway_access_url: str = 'https://developers-access.viettel.vn'
) -> str:
    """
    Create a signed JWT Authorization Request.
    
    JAR chứa các tham số OAuth được ký bằng RS256,
    đảm bảo tính toàn vẹn và xác thực client.
    
    Args:
        private_key: RSA private key object
        client_id: OAuth client ID từ Gateway Portal
        redirect_uri: Callback URL đã đăng ký
        state: CSRF state token
        scope: OAuth scopes (default: 'openid phone')
        gateway_url: Gateway base URL
        
    Returns:
        Signed JWT string
        
    Example:
        jar = create_jar(
            private_key=load_private_key('./keys/private_key.pem'),
            client_id='my-app',
            redirect_uri='https://myapp.com/callback',
            state='abc-123'
        )
    """
    now = int(time.time())
    
    payload = {
        'iss': client_id,
        'aud': gateway_access_url,
        'client_id': client_id,
        'redirect_uri': redirect_uri,
        'scope': scope,
        'response_type': 'code',
        'state': state,
        'iat': now,
        'exp': now + 300,  # 5 minutes
        'jti': str(uuid.uuid4()),
    }
    
    return jwt.encode(payload, private_key, algorithm='RS256')
```

### 1.4 Create Client Assertion

```python
def create_client_assertion(
    private_key,
    client_id: str,
    token_endpoint: str,
    key_id: str = None,
    expiry_seconds: int = 300
) -> str:
    """
    Create Client Assertion JWT for token exchange.
    
    Sử dụng để xác thực client khi đổi authorization code
    lấy access token.
    
    Args:
        private_key: RSA private key object
        client_id: OAuth client ID
        token_endpoint: Full token endpoint URL
        key_id: Key identifier for JWT header (kid claim)
        expiry_seconds: JWT expiry time (default: 5 minutes)
        
    Returns:
        Signed JWT string
        
    Example:
        assertion = create_client_assertion(
            private_key=private_key,
            client_id='my-app',
            token_endpoint='https://developers-access.viettel.vn/security-domain/oauth/token',
            key_id='my-key-id'
        )
    """
    now = int(time.time())
    
    payload = {
        'iss': client_id,
        'sub': client_id,
        'aud': token_endpoint,
        'iat': now,
        'exp': now + expiry_seconds,
        'jti': str(uuid.uuid4()),
    }
    
    # Add key_id to JWT headers if provided
    headers = {'kid': key_id} if key_id else None
    
    return jwt.encode(payload, private_key, algorithm='RS256', headers=headers)
```

### 1.5 Create Session Token

```python
from datetime import datetime, timedelta, timezone

def create_session_token(
    private_key,
    user_id: str,
    msisdn: str,
    expiry_hours: int = 24
) -> str:
    """
    Create session token for authenticated user.
    
    Args:
        private_key: RSA private key object
        user_id: Internal user ID
        msisdn: User's phone number
        expiry_hours: Token validity period
        
    Returns:
        Signed JWT session token
        
    Example:
        token = create_session_token(
            private_key=private_key,
            user_id='user-uuid',
            msisdn='84912345678'
        )
    """
    now = datetime.now(timezone.utc)
    expiry = now + timedelta(hours=expiry_hours)
    
    payload = {
        'sub': user_id,
        'msisdn': msisdn,
        'iat': int(now.timestamp()),
        'exp': int(expiry.timestamp()),
        'jti': str(uuid.uuid4()),
        'type': 'session',
    }
    
    return jwt.encode(payload, private_key, algorithm='RS256')
```

### 1.6 Verify Session Token

```python
def verify_session_token(token: str, public_key) -> tuple:
    """
    Verify and decode session token.
    
    Args:
        token: JWT session token
        public_key: RSA public key object
        
    Returns:
        Tuple of (is_valid, payload_or_error)
        
    Example:
        is_valid, payload = verify_session_token(token, public_key)
        if is_valid:
            user_id = payload['sub']
    """
    try:
        payload = jwt.decode(
            token,
            public_key,
            algorithms=['RS256'],
            options={'require': ['sub', 'exp', 'iat']}
        )
        return True, payload
    except jwt.ExpiredSignatureError:
        return False, {'error': 'Token expired'}
    except jwt.InvalidTokenError as e:
        return False, {'error': str(e)}
```

---

## 2. Gateway API Functions

### 2.1 Build Authorization URL

```python
from urllib.parse import urlencode

def build_authorization_url(
    gateway_access_url: str,
    client_id: str,
    jar: str
) -> str:
    """
    Build OAuth authorization URL with JAR.
    
    Args:
        gateway_base_url: Gateway base URL
        client_id: OAuth client ID
        jar: Signed JAR from create_jar()
        
    Returns:
        Full authorization URL to redirect user
        
    Example:
        url = build_authorization_url(
            gateway_base_url='https://gateway.viettel.com',
            client_id='my-app',
            jar=jar
        )
        # Redirect user to this URL
    """
    params = {
        'client_id': client_id,
        'request': jar,
    }
    
    return f"{gateway_access_url}/security-domain/oauth/authorize?{urlencode(params)}"
```

### 2.2 Exchange Code for Token

```python
import requests

def exchange_code_for_token(
    token_endpoint: str,
    code: str,
    redirect_uri: str,
    client_id: str,
    client_assertion: str
) -> tuple:
    """
    Exchange authorization code for tokens.
    
    Args:
        token_endpoint: Gateway token endpoint URL
        code: Authorization code from callback
        redirect_uri: Registered redirect URI
        client_id: OAuth client ID
        client_assertion: JWT from create_client_assertion()
        
    Returns:
        Tuple of (access_token, id_token)
        
    Example:
        access_token, id_token = exchange_code_for_token(
            token_endpoint='https://gateway.viettel.com/oauth/token',
            code=request.args.get('code'),
            redirect_uri='https://myapp.com/callback',
            client_id='my-app',
            client_assertion=assertion
        )
    """
    data = {
        'grant_type': 'authorization_code',
        'code': code,
        'redirect_uri': redirect_uri,
        'client_id': client_id,
        'client_assertion_type': 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
        'client_assertion': client_assertion,
    }
    
    response = requests.post(
        token_endpoint,
        data=data,
        headers={'Content-Type': 'application/x-www-form-urlencoded'}
    )
    
    if response.status_code != 200:
        raise Exception(f"Token exchange failed: {response.text}")
    
    token_data = response.json()
    return (token_data.get('access_token'), token_data.get('id_token'))
```

### 2.3 Get Device Phone Number (MSISDN)

```python
def get_device_phone_number(
    gateway_api_url: str,
    access_token: str
) -> str:
    """
    Get user's phone number from device network.
    
    Args:
        gateway_api_url: Gateway API URL (https://developers-api.viettel.vn)
        access_token: OAuth access token
        
    Returns:
        Phone number in format "84..." or None
        
    Example:
        msisdn = get_device_phone_number(
            gateway_api_url='https://developers-api.viettel.vn',
            access_token=access_token
        )
        if msisdn:
            print(f"User phone: {msisdn}")
        else:
            print("User not on 4G/5G network")
    """
    url = f"{gateway_api_url}/camara/number-verification/v1/device-phone-number"
    
    response = requests.get(
        url,
        headers={'Authorization': f'Bearer {access_token}'}
    )
    
    if response.status_code == 404:
        return None  # Device not on 4G/5G
    
    if response.status_code != 200:
        raise Exception(f"Failed to get phone number: {response.text}")
    
    return response.json().get('devicePhoneNumber')
```

### 2.4 API Call with Retry

```python
import time
from requests.exceptions import Timeout, ConnectionError

def api_call_with_retry(
    method: str,
    url: str,
    max_retries: int = 3,
    backoff_factor: float = 1.0,
    **kwargs
) -> requests.Response:
    """
    Make API call with exponential backoff retry.
    
    Args:
        method: HTTP method ('GET', 'POST', etc.)
        url: Full API URL
        max_retries: Maximum retry attempts
        backoff_factor: Multiplier for backoff time
        **kwargs: Additional requests parameters
        
    Returns:
        Response object
        
    Example:
        response = api_call_with_retry(
            'POST',
            'https://developers-access.viettel.vn/security-domain/oauth/token',
            data={'grant_type': 'authorization_code', ...}
        )
    """
    for attempt in range(max_retries):
        try:
            response = requests.request(method, url, **kwargs)
            if response.status_code < 500:
                return response
        except (Timeout, ConnectionError):
            pass
        
        if attempt < max_retries - 1:
            sleep_time = backoff_factor * (2 ** attempt)
            time.sleep(sleep_time)
    
    raise Exception(f"API call failed after {max_retries} retries")
```

---

## 3. Complete Integration Flow

### 3.1 Flask Example

```python
from flask import Flask, request, redirect, jsonify

app = Flask(__name__)

# Load keys at startup
private_key = load_private_key('./keys/private_key.pem')
public_key = load_public_key('./keys/public_key.pem')

# Configuration
CLIENT_ID = 'your-client-id'
KEY_ID = 'your-key-id'  # Key identifier for JWT headers
REDIRECT_URI = 'https://your-app.com/callback'
GATEWAY_ACCESS_URL = 'https://developers-access.viettel.vn'  # For OAuth endpoints
GATEWAY_API_URL = 'https://developers-api.viettel.vn'  # For CAMARA API endpoints

# In-memory state storage (use Redis/DB in production)
pending_states = {}

@app.route('/login', methods=['POST'])
def login():
    # 1. Generate state
    state = generate_state()
    pending_states[state] = True
    
    # 2. Create signed JAR
    jar = create_jar(
        private_key=private_key,
        client_id=CLIENT_ID,
        redirect_uri=REDIRECT_URI,
        state=state
    )
    
    # 3. Build authorization URL
    auth_url = build_authorization_url(GATEWAY_ACCESS_URL, CLIENT_ID, jar)
    
    return jsonify({'authorization_request': auth_url, 'state': state})


@app.route('/callback')
def callback():
    code = request.args.get('code')
    state = request.args.get('state')
    
    # 1. Validate state
    if state not in pending_states:
        return jsonify({'error': 'invalid_state'}), 400
    
    del pending_states[state]  # Mark as used
    
    # 2. Create client assertion
    token_endpoint = f"{GATEWAY_ACCESS_URL}/security-domain/oauth/token"
    assertion = create_client_assertion(
        private_key=private_key,
        client_id=CLIENT_ID,
        token_endpoint=token_endpoint,
        key_id=KEY_ID
    )
    
    # 3. Exchange code for tokens
    access_token, id_token = exchange_code_for_token(
        token_endpoint=token_endpoint,
        code=code,
        redirect_uri=REDIRECT_URI,
        client_id=CLIENT_ID,
        client_assertion=assertion
    )
    
    # 4. Get phone number
    msisdn = get_device_phone_number(GATEWAY_API_URL, access_token)
    
    if not msisdn:
        return jsonify({'error': 'network_error'}), 400
    
    # 5. Create session token
    # (In production, look up or create user in database)
    session_token = create_session_token(
        private_key=private_key,
        user_id='user-123',
        msisdn=msisdn
    )
    
    return jsonify({'token': session_token, 'msisdn': msisdn})
```

---

## 4. Error Handling

### Common Errors

| Error Code | Mô Tả | Xử Lý |
|------------|-------|-------|
| `invalid_state` | State không hợp lệ | Yêu cầu login lại |
| `network_error` | User không dùng 4G/5G | Hiển thị thông báo bật mobile data |
| `registration_required` | User chưa đăng ký | Redirect đến trang đăng ký |
| `token_expired` | Session hết hạn | Refresh hoặc login lại |

### Error Response Format

```python
def handle_error(error_code: str, message: str, status: int):
    return jsonify({
        'error': error_code,
        'message': message
    }), status
```

---

## 5. Security Best Practices

1. **HTTPS Only**: Tất cả communication phải qua HTTPS
2. **Key Rotation**: Rotate RSA keys định kỳ (6 tháng)
3. **State Expiry**: State chỉ valid trong 5 phút
4. **Token Storage**: Lưu session token trong HTTP-only cookies
5. **Rate Limiting**: Giới hạn request để chống brute force

---

## 6. Key Generation

```bash
# Generate RSA 2048-bit key pair
openssl genrsa -out private_key.pem 2048
openssl rsa -in private_key.pem -pubout -out public_key.pem
```

Hoặc bằng Python:

```python
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.backends import default_backend

def generate_key_pair(private_path: str, public_path: str):
    """Generate and save RSA key pair."""
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
        backend=default_backend()
    )
    
    # Save private key
    with open(private_path, 'wb') as f:
        f.write(private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption()
        ))
    
    # Save public key
    with open(public_path, 'wb') as f:
        f.write(private_key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        ))

# Usage
generate_key_pair('./keys/private_key.pem', './keys/public_key.pem')
```

---

## Contact

Liên hệ đội ngũ AFS để được hỗ trợ:
- Đăng ký Client ID
- Exchange public keys
- Technical support

© Viettel Group
