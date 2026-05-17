import os
import json
import base64
import uuid
from flask import Flask, request, render_template, session, jsonify
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import serialization, hashes

app = Flask(__name__)
app.secret_key = os.getenv('FLASK_SECRET_KEY', 'super-secret-key-123')

# In-memory storage for demo purposes
# Format: { session_id: {'backend_private_key': rsa_key, 'frontend_public_key': rsa_pub_key} }
SESSIONS = {}

@app.route('/')
def index():
    if 'session_id' not in session:
        session['session_id'] = str(uuid.uuid4())
    return render_template('index.html')

@app.route('/api/exchange', methods=['POST'])
def key_exchange():
    sid = session.get('session_id')
    if not sid:
        return jsonify({'error': 'No session'}), 400
        
    data = request.json
    frontend_pub_pem = data.get('public_key')
    
    if not frontend_pub_pem:
        return jsonify({'error': 'Missing public key'}), 400
        
    # Load frontend public key
    try:
        frontend_pub_key = serialization.load_pem_public_key(
            frontend_pub_pem.encode('utf-8')
        )
    except Exception as e:
        return jsonify({'error': 'Invalid public key format'}), 400
        
    # Generate backend key pair
    backend_private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
    )
    backend_public_key = backend_private_key.public_key()
    
    # Store in session state
    SESSIONS[sid] = {
        'frontend_public_key': frontend_pub_key,
        'backend_private_key': backend_private_key
    }
    
    # Export backend public key
    backend_pub_pem = backend_public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode('utf-8')
    
    return jsonify({
        'status': 'success',
        'public_key': backend_pub_pem
    })

@app.route('/api/send', methods=['POST'])
def send_data():
    sid = session.get('session_id')
    if not sid or sid not in SESSIONS:
        return jsonify({'error': 'No active key exchange session'}), 400
        
    session_data = SESSIONS[sid]
    frontend_pub_key = session_data['frontend_public_key']
    backend_private_key = session_data['backend_private_key']
    
    data = request.json
    encrypted_msg_b64 = data.get('encrypted_message')
    
    if not encrypted_msg_b64:
        return jsonify({'error': 'Missing encrypted message'}), 400
        
    # 1. Decrypt the message using backend private key
    try:
        encrypted_bytes = base64.b64decode(encrypted_msg_b64)
        decrypted_bytes = backend_private_key.decrypt(
            encrypted_bytes,
            padding.PKCS1v15() # JSEncrypt uses PKCS1v15 padding
        )
        decrypted_message = decrypted_bytes.decode('utf-8')
    except Exception as e:
        return jsonify({'error': f'Decryption failed: {str(e)}'}), 400
        
    # 2. Process message
    print(f"[{sid}] Received: {decrypted_message}")
    
    # 3. Create status message and encrypt with frontend public key
    status_msg = f"Backend successfully received and decrypted: '{decrypted_message}'"
    
    try:
        encrypted_status_bytes = frontend_pub_key.encrypt(
            status_msg.encode('utf-8'),
            padding.PKCS1v15()
        )
        encrypted_status_b64 = base64.b64encode(encrypted_status_bytes).decode('utf-8')
    except Exception as e:
        return jsonify({'error': f'Failed to encrypt status: {str(e)}'}), 500
        
    return jsonify({
        'status': 'success',
        'encrypted_status': encrypted_status_b64
    })

if __name__ == '__main__':
    app.run(debug=True, port=5000, threaded=True)
