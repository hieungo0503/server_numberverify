# AFS Backend - Key Generation
# Run these commands to generate RSA keys:
#
# mkdir keys
# openssl genrsa -out keys/private_key.pem 2048
# openssl rsa -in keys/private_key.pem -outform PEM -pubout -out keys/public_key.pem
#
# For Windows without openssl, use Python:
#
# python -c "from cryptography.hazmat.primitives import serialization; from cryptography.hazmat.primitives.asymmetric import rsa; from cryptography.hazmat.backends import default_backend; import os; os.makedirs('keys', exist_ok=True); key = rsa.generate_private_key(65537, 2048, default_backend()); open('keys/private_key.pem', 'wb').write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption())); open('keys/public_key.pem', 'wb').write(key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))"
