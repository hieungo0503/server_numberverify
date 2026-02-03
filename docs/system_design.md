# Anti-Fraud Server (AFS) - System Design Document

**Version:** 1.0.0  
**Audience:** Backend Developers, DevOps Engineers, System Architects, Third-Party Developers.

---

## 1. System Overview

### 1.1 Objectives
The AFS Backend serves as an intermediary Service Provider (SP), enabling user authentication via Mobile Subscriber Integrated Services Digital Network Number (MSISDN) using Viettel Open Gateway's 4G/5G infrastructure. This system eliminates the need for traditional passwords, enhancing security and user experience.

Additionally, the project aims to provide comprehensive guidance for third-party developers to integrate this authentication solution into their own systems or servers, including reference implementations and helper functions for key operations such as creating JWT Authorization Requests (JAR), handling successful/failed authentications, and error management.

### 1.2 Scope
This document details the internal architecture, data flows, database schema, and security measures required for implementing the AFS Backend. It also includes an integration guide for third-party developers, with API specifications and code examples to facilitate adoption.

---

## 2. System Architecture

### 2.1 Technology Stack
- **Language/Framework:** Python 3.10+ / Flask.
- **Database:** PostgreSQL (with SQLAlchemy ORM).
- **Security:** PyJWT, Cryptography (RS256 signing).
- **External Integration:** Viettel Open Gateway (OAuth 2.0 / OIDC).
- **WSGI/Web Server:** Gunicorn, NGINX.

### 2.2 Core Modules
1. **Auth Module (`routes/auth.py`)**: Handles endpoints such as `/login` and `/callback`.
2. **Gateway Client (`gateway_client.py`)**: Wrapper for interacting with Open Gateway APIs (e.g., Authorize, Token Exchange, Device Info).
3. **Security Module (`utils/security.py`)**: Manages RSA Key Pairs, JWT signing (JAR, Client Assertion), and state validation.
4. **Database Models (`models.py`)**: Defines schemas for User and Session entities.

---

## 3. Database Design

### 3.1 `users` Table
Stores user information identified by MSISDN.

| Column       | Type         | Constraints                  | Description                          |
|--------------|--------------|------------------------------|--------------------------------------|
| `id`         | UUID         | PK, Default: uuid4           | Internal User ID.                    |
| `msisdn`     | VARCHAR(15)  | Unique, Not Null             | Phone number (format: 84...).        |
| `status`     | VARCHAR(20)  | Default: 'active'            | Status (e.g., active, suspended).    |
| `created_at` | TIMESTAMP    | Default: now()               | Creation timestamp.                  |
| `last_login` | TIMESTAMP    | Nullable                     | Last login timestamp.                |

### 3.2 `auth_sessions` Table (Optional - for State Management)
Stores temporary OAuth states to prevent CSRF attacks. For large-scale deployments, consider using Redis for better performance; however, a database is viable for initial setups.

| Column       | Type         | Constraints                  | Description                          |
|--------------|--------------|------------------------------|--------------------------------------|
| `state`      | UUID         | PK                           | State ID included in JAR.            |
| `created_at` | TIMESTAMP    | Default: now()               | Used for expiring old sessions (>5 minutes). |
| `is_used`    | BOOLEAN      | Default: False               | Prevents replay attacks.             |

---

## 4. Detailed Processing Flows (Internal Flows)

### 4.1 Login Flow
This outlines the core backend logic for user authentication.

```mermaid
sequenceDiagram
    participant App
    participant BE as AFS Backend (Flask)
    participant DB as Database
    participant GW as Open Gateway

    Note over BE, GW: Setup Phase: Exchange Public Keys & Client ID

    App->>BE: POST /login
    BE->>BE: Generate State (UUID)
    BE->>BE: Create JAR (Signed JWT)
    BE-->>App: Return { authorization_request: URL }

    App->>GW: Redirect to URL
    GW-->>App: Redirect with Code + State
    App->>BE: GET /callback?code=...&state=...
    
    BE->>BE: Validate State (CSRF Check)
    BE->>BE: Create Client Assertion (Signed JWT)
    BE->>GW: POST /oauth/token (Code + Assertion)
    GW-->>BE: Return Access Token + ID Token
    
    BE->>GW: GET /device-phone-number (Bearer Token)
    GW-->>BE: Return { devicePhoneNumber: "849..." }
    
    BE->>DB: Query User by MSISDN
    alt User Exists
        BE->>BE: Create App Session Token
        BE-->>App: 200 OK { token: "..." }
    else User New
        BE-->>App: 401 Unauthorized / Require Registration
    end
```

### 4.2 Error Handling Strategy
- **Gateway Timeout/500 Errors:** Implement retries up to 3 attempts with exponential backoff. If failures persist, return a 503 Service Unavailable to the App.
- **Invalid State:** Immediately reject with 400 Bad Request, indicating a potential CSRF attack.
- **Null MSISDN:** If the user is not on 4G/5G, return a specific error to allow the App to fallback to a WiFi flow (if available) or prompt the user to enable 4G.

---

## 5. Configuration & Security

### 5.1 Environment Variables
The backend requires the following environment variables:

```bash
# App Config
FLASK_ENV=production
SECRET_KEY=<random_string_for_flask_session>

# Database
DATABASE_URL=postgresql://user:pass@localhost:5432/afs_db

# Open Gateway Config
# GATEWAY_ACCESS_URL: For OAuth endpoints (authorize, token)
GATEWAY_ACCESS_URL=https://developers-access.viettel.vn
# GATEWAY_API_URL: For CAMARA API endpoints (device-phone-number)
GATEWAY_API_URL=https://developers-api.viettel.vn
GATEWAY_CLIENT_ID=<client_id_from_portal>
GATEWAY_REDIRECT_URI=https://api.myapp.com/callback
LOGIN_HINT_TOKEN=<optional>

# Security Keys
PRIVATE_KEY_PATH=/secrets/private_key.pem # Mount from secret manager
PUBLIC_KEY_PATH=/secrets/public_key.pem
```

### 5.2 Key Rotation Policy
- Rotate the Private Key used for signing JAR and Client Assertions periodically (e.g., every 6 months).
- Implement an endpoint or operational procedure to update the new Public Key on the Open Gateway Developer Portal.

---

## 6. Development Guidelines (Local Setup)

1. **Clone Repository & Virtual Environment:**
   ```bash
   git clone <repo>
   python -m venv venv && source venv/bin/activate
   pip install -r requirements.txt
   ```

2. **Generate Local Keys:**
   ```bash
   openssl genrsa -out private_key.pem 2048
   openssl rsa -in private_key.pem -outform PEM -pubout -out public_key.pem
   ```

3. **Run with Debug Mode:**
   ```bash
   flask run --debug
   ```

---

## 7. Third-Party Integration Guide

This section provides guidance for third-party developers to integrate the AFS authentication solution into their own applications or servers. The AFS Backend exposes a public API for initiating and completing authentication flows. Developers can use the provided endpoints and reference the example helper functions below to handle requests, validations, and error scenarios.

### 7.1 API Endpoints
The AFS Backend provides the following public endpoints for authentication:

- **POST /login**  
  Initiates the authentication flow.  
  **Request Body:** (Optional) JSON with custom parameters (e.g., `{"scope": "openid phone"}`).  
  **Response:** JSON with `{"authorization_request": "https://gateway.example.com/authorize?..."}` (URL to redirect the user to).  
  **Status Codes:** 200 OK (success), 400 Bad Request (invalid input), 500 Internal Server Error.

- **GET /callback**  
  Handles the redirect from Open Gateway after user consent.  
  **Query Parameters:** `code` (authorization code), `state` (CSRF state).  
  **Response:** JSON with `{"token": "session_token"}` on success, or error details.  
  **Status Codes:** 200 OK (success), 400 Bad Request (invalid state/code), 401 Unauthorized (new user requires registration), 503 Service Unavailable (gateway issues).

### 7.2 Security Considerations for Integration
- Use HTTPS for all communications.
- Validate all responses from AFS to prevent injection attacks.
- Store session tokens securely (e.g., in HTTP-only cookies).
- Register your redirect URI with AFS admins during setup.
- Exchange public keys with AFS for JWT validation if extending the flow.

### 7.3 Example Helper Functions
Below are Python reference implementations for key operations. These can be adapted to your server-side code (e.g., in Flask, Django, or Node.js equivalents). Assume dependencies like `requests`, `jwt`, and `cryptography` are installed.

#### 7.3.1 Function to Initiate Login (Create JAR and Request Authorization URL)
This function simulates calling `/login` to get the authorization URL. For advanced users, it includes logic to generate a signed JAR locally if needed (though AFS handles this internally).

```python
import uuid
import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.backends import default_backend
import requests

def initiate_login(afs_url: str, client_id: str, redirect_uri: str, private_key_path: str) -> str:
    """
    Calls AFS /login to initiate authentication and returns the authorization URL.
    
    :param afs_url: Base URL of AFS Backend (e.g., 'https://afs.example.com').
    :param client_id: Your registered client ID.
    :param redirect_uri: Your registered callback URI.
    :param private_key_path: Path to your RSA private key for optional JAR signing.
    :return: Authorization redirect URL.
    """
    # Generate state for CSRF protection
    state = str(uuid.uuid4())
    
    # Optional: Create signed JAR (JWT Authorization Request) if customizing
    with open(private_key_path, 'rb') as key_file:
        private_key = serialization.load_pem_private_key(
            key_file.read(),
            password=None,
            backend=default_backend()
        )
    
    jar_payload = {
        'client_id': client_id,
        'redirect_uri': redirect_uri,
        'scope': 'openid phone',
        'response_type': 'code',
        'state': state
    }
    jar = jwt.encode(jar_payload, private_key, algorithm='RS256')
    
    # Call AFS /login (AFS will handle JAR if not provided)
    response = requests.post(
        f'{afs_url}/login',
        json={'jar': jar}  # Optional: Send pre-signed JAR
    )
    
    if response.status_code == 200:
        return response.json().get('authorization_request')
    else:
        raise Exception(f'Login initiation failed: {response.text}')
```

#### 7.3.2 Function to Handle Callback (Validate Authentication Success/Failure)
This function processes the callback, validates the response, and handles success or failure.

```python
import requests

def handle_callback(afs_url: str, code: str, state: str, expected_state: str) -> dict:
    """
    Handles the /callback from Open Gateway, validates state, and retrieves session token.
    
    :param afs_url: Base URL of AFS Backend.
    :param code: Authorization code from query params.
    :param state: State from query params.
    :param expected_state: Locally stored state for CSRF validation.
    :return: Dict with 'token' on success or 'error' details.
    """
    if state != expected_state:
        return {'error': 'Invalid state - potential CSRF attack', 'status': 400}
    
    response = requests.get(
        f'{afs_url}/callback',
        params={'code': code, 'state': state}
    )
    
    if response.status_code == 200:
        return {'token': response.json().get('token'), 'status': 200}
    elif response.status_code == 401:
        return {'error': 'User requires registration', 'status': 401}
    elif response.status_code == 400:
        return {'error': 'Invalid request', 'status': 400}
    elif response.status_code == 503:
        return {'error': 'Service unavailable - try again later', 'status': 503}
    else:
        return {'error': response.text, 'status': response.status_code}
```

#### 7.3.3 Function for Error Handling and Retry Logic
This utility function can wrap API calls to AFS with retry logic.

```python
import time
import requests

def api_call_with_retry(method: str, url: str, max_retries: int = 3, backoff_factor: float = 1.0, **kwargs) -> requests.Response:
    """
    Wraps requests to AFS with exponential backoff retries on transient errors.
    
    :param method: HTTP method ('get', 'post', etc.).
    :param url: Full API URL.
    :param max_retries: Max retry attempts.
    :param backoff_factor: Multiplier for exponential backoff.
    :param kwargs: Additional args for requests (e.g., json, params).
    :return: Response object.
    """
    for attempt in range(max_retries):
        try:
            response = requests.request(method, url, **kwargs)
            if response.status_code < 500:
                return response
        except requests.exceptions.RequestException:
            pass
        
        # Exponential backoff
        sleep_time = backoff_factor * (2 ** attempt)
        time.sleep(sleep_time)
    
    raise Exception(f'API call failed after {max_retries} retries')
```

### 7.4 Integration Steps
1. **Register with AFS:** Obtain `client_id`, register `redirect_uri`, and exchange public keys.
2. **Initiate Login:** Call `initiate_login` from your server and redirect the user to the returned URL.
3. **Handle Callback:** On redirect back, call `handle_callback` to validate and get the session token.
4. **Error Management:** Use `api_call_with_retry` for robust calls; handle specific status codes as shown.
5. **Testing:** Use the local setup in Section 6 to test integrations against a dev instance.

For further customization or SDKs in other languages, contact the AFS team.