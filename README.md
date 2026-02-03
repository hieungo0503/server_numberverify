# AFS Backend - Anti-Fraud Server

Hệ thống xác thực MSISDN chuyên nghiệp sử dụng Viettel Open Gateway cho mạng 4G/5G.

## Tính Năng

- ✅ **Xác thực MSISDN**: Xác thực không mật khẩu qua mạng di động
- ✅ **OAuth 2.0 / OIDC**: Tích hợp bảo mật với Viettel Open Gateway
- ✅ **JWT Security**: Token ký RS256 cho JAR, client assertions, session
- ✅ **CSRF Protection**: Bảo vệ state-based cho OAuth flows
- ✅ **Retry Logic**: Exponential backoff cho API calls ổn định
- ✅ **20 Test Cases**: Bao phủ toàn bộ chức năng

## Cấu Trúc Dự Án

```
Server_v3/
├── app.py                 # Flask application entry point
├── config.py              # Configuration management
├── db.py                  # Database initialization
├── models.py              # SQLAlchemy ORM models
├── gateway_client.py      # Open Gateway API wrapper
├── requirements.txt       # Python dependencies
├── .env.example           # Environment variables template
├── routes/
│   └── auth.py            # Authentication endpoints
├── utils/
│   └── security.py        # RSA keys, JWT, state management
├── tests/
│   ├── conftest.py        # Pytest fixtures
│   ├── test_security.py   # Security module tests
│   └── test_auth.py       # Authentication flow tests
└── keys/                  # RSA key pair (generate locally)
```

## Luồng Xác Thực

```
┌─────────┐       ┌─────────────┐       ┌──────────────┐
│   App   │       │ AFS Backend │       │ Open Gateway │
└────┬────┘       └──────┬──────┘       └──────┬───────┘
     │  POST /login      │                     │
     │──────────────────>│                     │
     │                   │ Generate State      │
     │                   │ Create JAR (JWT)    │
     │                   │ Save to Database    │
     │<──────────────────│                     │
     │ {authorization_   │                     │
     │  request: URL}    │                     │
     │                   │                     │
     │ Redirect user ────────────────────────>│
     │                   │                     │ User Auth
     │<────────────────────────────────────────│
     │ Redirect with code & state              │
     │                   │                     │
     │ GET /callback     │                     │
     │──────────────────>│                     │
     │                   │ Validate State      │
     │                   │ Exchange Code ──────>│
     │                   │<────────────────────│
     │                   │ Get MSISDN ─────────>│
     │                   │<────────────────────│
     │                   │ Create Session Token │
     │<──────────────────│                     │
     │ {token, user}     │                     │
     └                   └                     └
```

## Quick Start

### 1. Setup

```bash
python -m venv venv
.\venv\Scripts\activate      # Windows
source venv/bin/activate     # Linux/Mac
pip install -r requirements.txt
```

### 2. Generate Keys

```bash
mkdir keys
openssl genrsa -out keys/private_key.pem 2048
openssl rsa -in keys/private_key.pem -pubout -out keys/public_key.pem
```

### 3. Configure

```bash
copy .env.example .env
# Edit .env with your configuration
```

### 4. Run Tests

```bash
python -m pytest tests/ -v
```

### 5. Start Server

```bash
set FLASK_APP=app.py
flask run --debug --port 5000
```

## API Endpoints

| Method | Endpoint     | Mô Tả                          |
|--------|--------------|--------------------------------|
| GET    | /health      | Health check                   |
| POST   | /login       | Khởi tạo xác thực              |
| GET    | /callback    | Xử lý OAuth callback           |
| POST   | /register    | Đăng ký user mới               |

### POST /login

**Request:**
```json
{
    "scope": "openid phone",
    "login_hint_token": "optional"
}
```

**Response:**
```json
{
    "authorization_request": "https://gateway.../authorize?...",
    "state": "uuid-state"
}
```

### GET /callback

**Parameters:** `code`, `state`

**Success (200):**
```json
{
    "token": "jwt-session-token",
    "user": {
        "id": "uuid",
        "msisdn": "84912345678",
        "status": "active"
    }
}
```

**Errors:**
- `400` - Invalid state/code
- `401` - User cần đăng ký
- `503` - Gateway unavailable

### POST /register

**Request:**
```json
{
    "msisdn": "84912345678"
}
```

**Response (201):**
```json
{
    "token": "jwt-session-token",
    "user": { ... }
}
```

| Variable               | Mô Tả                                              |
|------------------------|----------------------------------------------------|
| FLASK_ENV              | development / production                           |
| SECRET_KEY             | Flask secret key                                   |
| DATABASE_URL           | PostgreSQL connection string                       |
| GATEWAY_ACCESS_URL     | Viettel Gateway URL cho OAuth (authorize, token)   |
| GATEWAY_API_URL        | Viettel Gateway URL cho CAMARA API                 |
| GATEWAY_CLIENT_ID      | OAuth client ID                                    |
| GATEWAY_REDIRECT_URI   | OAuth callback URI                                 |
| PRIVATE_KEY_PATH       | Path to RSA private key                            |
| PUBLIC_KEY_PATH        | Path to RSA public key                             |

## Production Deployment

### Gunicorn

```bash
gunicorn -w 4 -b 0.0.0.0:8000 app:app
```

### Systemd Service

```ini
[Unit]
Description=AFS Backend
After=network.target

[Service]
User=www-data
WorkingDirectory=/opt/afs
ExecStart=/opt/afs/venv/bin/gunicorn -w 4 -b 0.0.0.0:8000 app:app
Restart=always

[Install]
WantedBy=multi-user.target
```

## License

© Viettel Group
