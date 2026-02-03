# AFS Backend - Chi Tiết Luồng Hoạt Động

Tài liệu này mô tả chi tiết cách hệ thống AFS Backend hoạt động, bao gồm luồng xác thực đầy đủ với mã nguồn minh họa.

---

## Tổng Quan Hệ Thống

AFS Backend là một Service Provider (SP) trung gian, cho phép xác thực người dùng thông qua MSISDN (số điện thoại) sử dụng hạ tầng 4G/5G của Viettel Open Gateway.

```mermaid
flowchart LR
    A[Mobile App] --> B[AFS Backend]
    B --> C[Viettel Open Gateway]
    B --> D[(PostgreSQL)]
```

---

## Kết Quả Test

Tất cả 20 test cases đã pass thành công:

```
============================= 20 passed in 1.50s ==============================
```

---

## Chi Tiết Luồng Xác Thực

### Bước 1: App Gọi `/login`

```mermaid
sequenceDiagram
    participant App
    participant AFS as AFS Backend
    participant DB as Database
    
    App->>AFS: POST /login
    AFS->>AFS: Generate State UUID
    AFS->>AFS: Create JAR (Signed JWT)
    AFS->>DB: Save AuthSession
    AFS-->>App: {authorization_request: URL}
```

**Source Code - routes/auth.py:**

```python
@auth_bp.route('/login', methods=['POST'])
def login():
    try:
        data = request.get_json(silent=True) or {}
        scope = data.get('scope', 'openid phone')
        
        # 1. Generate state for CSRF protection
        security_manager = get_security_manager()
        state = security_manager.generate_state()
        
        # 2. Store state in database
        auth_session = AuthSession(state=state)
        db.session.add(auth_session)
        db.session.commit()
        
        # 3. Build authorization URL with signed JAR
        gateway_client = get_gateway_client()
        authorization_url = gateway_client.build_authorization_url(
            state=state,
            scope=scope
        )
        
        return jsonify({
            'authorization_request': authorization_url,
            'state': state
        }), 200
```

---

### Bước 2: Tạo JAR (JWT Authorization Request)

JAR là một JWT được ký bằng RSA private key để truyền tham số authorization một cách bảo mật.

```python
def create_jar(self, redirect_uri, state, scope='openid phone'):
    now = int(time.time())
    
    payload = {
        'iss': self.client_id,
        'aud': 'https://gateway.viettel.com',
        'client_id': self.client_id,
        'redirect_uri': redirect_uri,
        'scope': scope,
        'response_type': 'code',
        'state': state,
        'iat': now,
        'exp': now + 300,
        'jti': str(uuid.uuid4()),
    }
    
    return jwt.encode(payload, self.private_key, algorithm='RS256')
```

---

### Bước 3: Xử Lý Callback

```mermaid
sequenceDiagram
    participant App
    participant AFS as AFS Backend
    participant DB as Database
    participant GW as Open Gateway
    
    App->>AFS: GET /callback?code=...&state=...
    AFS->>DB: Validate State
    AFS->>AFS: Mark State as Used
    AFS->>GW: Exchange Code for Token
    GW-->>AFS: Access Token + ID Token
    AFS->>GW: Get Device Phone Number
    GW-->>AFS: MSISDN (84...)
    AFS->>DB: Query User by MSISDN
    AFS-->>App: {token: "...", user: {...}}
```

```python
@auth_bp.route('/callback', methods=['GET'])
def callback():
    code = request.args.get('code')
    state = request.args.get('state')
    
    # 1. CSRF validation
    auth_session = db.session.get(AuthSession, state)
    if not auth_session or not auth_session.is_valid():
        return jsonify({'error': 'invalid_state'}), 400
    
    # 2. Mark state as used
    auth_session.mark_as_used()
    db.session.commit()
    
    # 3. Exchange code for tokens
    gateway_client = get_gateway_client()
    access_token, id_token = gateway_client.exchange_code_for_token(code)
    
    # 4. Get device phone number
    msisdn = gateway_client.get_device_phone_number(access_token)
    
    # 5. Query or create user
    user = User.query.filter_by(msisdn=msisdn).first()
    
    if not user:
        return jsonify({'error': 'registration_required', 'msisdn': msisdn}), 401
    
    # 6. Create session token
    session_token = security_manager.create_session_token(
        user_id=str(user.id),
        msisdn=user.msisdn
    )
    
    return jsonify({'token': session_token, 'user': user.to_dict()}), 200
```

---

## Database Models

### User

| Column       | Type         | Description                    |
|--------------|--------------|--------------------------------|
| `id`         | UUID         | Primary key                    |
| `msisdn`     | VARCHAR(15)  | Phone number (unique)          |
| `status`     | VARCHAR(20)  | active/suspended               |
| `created_at` | TIMESTAMP    | Account creation time          |
| `last_login` | TIMESTAMP    | Last login time                |

### AuthSession

| Column       | Type         | Description                    |
|--------------|--------------|--------------------------------|
| `state`      | UUID         | Primary key (CSRF token)       |
| `created_at` | TIMESTAMP    | Session creation time          |
| `is_used`    | BOOLEAN      | Replay attack prevention       |

---

## Retry Logic

```python
def _request_with_retry(self, method, url, **kwargs):
    for attempt in range(self.max_retries):  # Default: 3
        try:
            response = self.session.request(method, url, **kwargs)
            if response.status_code < 500:
                return response
        except (Timeout, ConnectionError):
            pass
        
        # Exponential backoff: 1s, 2s, 4s...
        sleep_time = self.backoff_factor * (2 ** attempt)
        time.sleep(sleep_time)
    
    raise GatewayTimeoutError("Request failed after retries")
```

---

## Cấu Trúc Files

| File | Mô Tả |
|------|-------|
| `app.py` | Flask application factory |
| `config.py` | Environment configuration |
| `models.py` | SQLAlchemy models |
| `gateway_client.py` | Open Gateway API wrapper |
| `utils/security.py` | RSA, JWT handling |
| `routes/auth.py` | Auth endpoints |
