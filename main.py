import jwt
import time
from flask import Flask, request, jsonify

app = Flask(__name__)
app.config['SECRET_KEY'] = 'my-secret-key'

def generate_jwt_token(user_id):
    payload = {
        'user_id': user_id,
        'exp': time.time() + 3600
    }
    token = jwt.encode(payload, app.config['SECRET_KEY'], algorithm='HS256')
    return token

def verify_jwt_token(token):
    try:
        payload = jwt.decode(token, app.config['SECRET_KEY'], algorithms=['HS256'])
        return payload['user_id']
    except jwt.ExpiredSignatureError:
        return None
    except jwt.InvalidTokenError:
        return None

@app.route('/login', methods=['POST'])
def login():
    data = request.json
    user_id = data.get('user_id')
    token = generate_jwt_token(user_id)
    return jsonify({'token': token})

@app.route('/protected', methods=['GET'])
def protected():
    token = request.headers.get('Authorization')
    user_id = verify_jwt_token(token)
    if user_id is None:
        return jsonify({'error': 'Invalid token'}), 401
    return jsonify({'message': 'Hello, user ' + str(user_id)})

@app.route('/refresh-token', methods=['POST'])
def refresh_token():
    token = request.json.get('token')
    user_id = verify_jwt_token(token)
    if user_id is None:
        return jsonify({'error': 'Invalid token'}), 401
    new_token = generate_jwt_token(user_id)
    return jsonify({'token': new_token})

if __name__ == '__main__':
    app.run(debug=True) 

def check_session(token):
    user_id = verify_jwt_token(token)
    if user_id is not None:
        return True
    return False

def get_user_id_from_session(token):
    user_id = verify_jwt_token(token)
    return user_id

@app.route('/check-session', methods=['POST'])
def check_session_route():
    token = request.json.get('token')
    is_session_active = check_session(token)
    return jsonify({'is_session_active': is_session_active})

@app.route('/get-user-id', methods=['POST'])
def get_user_id_route():
    token = request.json.get('token')
    user_id = get_user_id_from_session(token)
    return jsonify({'user_id': user_id})