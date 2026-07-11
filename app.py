import os
from flask import Flask, request, jsonify, render_template
from flask_cors import CORS
from pymongo import MongoClient
from werkzeug.security import generate_password_hash, check_password_hash
from itsdangerous import URLSafeSerializer, BadSignature
from dotenv import load_dotenv
from bson.objectid import ObjectId
from datetime import datetime

# Load configuration from .env file
load_dotenv()

app = Flask(__name__)
# Enable CORS for all routes (to support running front-end via file://)
CORS(app, resources={r"/api/*": {"origins": "*"}})

SECRET_KEY = os.environ.get("SECRET_KEY", "super_secret_session_and_token_key_change_me")
MONGO_URI = os.environ.get("MONGO_URI")

# Secret key signed serializer for user tokens
serializer = URLSafeSerializer(SECRET_KEY, salt="aiml-user-auth-salt")

# Initialize database
db = None
if MONGO_URI:
    try:
        # Check if placeholder is still present
        if "<username>" in MONGO_URI or "your-cluster" in MONGO_URI:
            print("WARNING: Default/placeholder MONGO_URI detected. DB functionalities will remain inactive until actual URI is configured in .env.")
        else:
            client = MongoClient(MONGO_URI)
            # Attempt to get default database, fallback to 'aiml_roadmap' if not specified in URI
            try:
                db = client.get_default_database()
            except Exception:
                db = client['aiml_roadmap']
            # Test connection
            client.admin.command('ping')
            print("Successfully connected to MongoDB.")
    except Exception as e:
        print(f"Error connecting to MongoDB: {e}")
else:
    print("WARNING: MONGO_URI environment variable not found. Database functionality disabled.")

def get_db():
    if db is None:
        raise Exception("MongoDB not configured or connection failed. Please ensure MONGO_URI is set correctly in your .env file.")
    return db

def get_current_user_id():
    auth_header = request.headers.get("Authorization")
    if not auth_header or not auth_header.startswith("Bearer "):
        return None
    token = auth_header.split(" ")[1]
    try:
        user_id = serializer.loads(token)
        return user_id
    except BadSignature:
        return None

@app.route('/', methods=['GET'])
def index():
    """Serve the main roadmap page (templates/index.html)."""
    try:
        return render_template('index.html')
    except Exception as e:
        return jsonify({"error": f"Failed to render index template: {e}"}), 500

@app.route('/login', methods=['GET'])
def login_view():
    """Serve the login/register portal (templates/login.html)."""
    try:
        return render_template('login.html')
    except Exception as e:
        return jsonify({"error": f"Failed to render login template: {e}"}), 500

@app.route('/api/health', methods=['GET'])
def health():
    """Health check endpoint to test connection status."""
    db_connected = False
    if db is not None:
        try:
            db.client.admin.command('ping')
            db_connected = True
        except Exception:
            pass

    return jsonify({
        "status": "online" if db_connected else "degraded",
        "database": "connected" if db_connected else "disconnected/unconfigured",
        "timestamp": datetime.utcnow().isoformat(),
        "message": "Flask server is running." if db_connected else "Flask server running, but MongoDB connection is missing or failing. Check your .env file."
    }), 200

@app.route('/api/auth/register', methods=['POST'])
def register():
    """Register a new user in MongoDB."""
    try:
        data = request.json or {}
        username = data.get('username', '').strip()
        password = data.get('password', '').strip()

        if not username or not password:
            return jsonify({"error": "Username and password are required"}), 400

        if len(username) < 3 or len(password) < 5:
            return jsonify({"error": "Username must be >= 3 chars, password >= 5 chars"}), 400

        database = get_db()
        users_col = database['users']

        # Check if username is already taken
        if users_col.find_one({"username": username}):
            return jsonify({"error": "Username is already taken"}), 400

        # Create new user record
        password_hash = generate_password_hash(password)
        res = users_col.insert_one({
            "username": username,
            "password_hash": password_hash,
            "created_at": datetime.utcnow()
        })

        user_id = str(res.inserted_id)
        token = serializer.dumps(user_id)

        return jsonify({
            "message": "Registration successful",
            "token": token,
            "username": username
        }), 201
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route('/api/auth/login', methods=['POST'])
def login():
    """Authenticate existing user and issue token."""
    try:
        data = request.json or {}
        username = data.get('username', '').strip()
        password = data.get('password', '').strip()

        if not username or not password:
            return jsonify({"error": "Username and password are required"}), 400

        database = get_db()
        users_col = database['users']

        user = users_col.find_one({"username": username})
        if not user or not check_password_hash(user['password_hash'], password):
            return jsonify({"error": "Invalid username or password"}), 401

        user_id = str(user['_id'])
        token = serializer.dumps(user_id)

        return jsonify({
            "message": "Login successful",
            "token": token,
            "username": username
        }), 200
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route('/api/progress', methods=['GET'])
def get_progress():
    """Retrieve database progress dictionary for logged in user."""
    try:
        user_id = get_current_user_id()
        if not user_id:
            return jsonify({"error": "Unauthorized / Session Expired"}), 401

        database = get_db()
        progress_col = database['progress']

        progress = progress_col.find_one({"user_id": ObjectId(user_id)})
        if not progress:
            return jsonify({"state": {}}), 200

        state = progress.get('state', {})
        return jsonify({"state": state}), 200
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route('/api/progress', methods=['POST'])
def save_progress():
    """Save progress dictionary for logged in user."""
    try:
        user_id = get_current_user_id()
        if not user_id:
            return jsonify({"error": "Unauthorized / Session Expired"}), 401

        data = request.json or {}
        state = data.get('state', {})

        database = get_db()
        progress_col = database['progress']

        # Upsert user's progress
        progress_col.update_one(
            {"user_id": ObjectId(user_id)},
            {
                "$set": {
                    "state": state,
                    "updated_at": datetime.utcnow()
                }
            },
            upsert=True
        )

        return jsonify({"message": "Progress synchronized successfully"}), 200
    except Exception as e:
        return jsonify({"error": str(e)}), 500

if __name__ == '__main__':
    port = int(os.environ.get("PORT", 5000))
    print(f"Starting roadmap backend server on port {port}...")
    app.run(host="0.0.0.0", port=port, debug=True)
