from flask import Flask, render_template, request, jsonify, session, redirect, url_for, flash, send_from_directory
import re
from datetime import datetime, timedelta
import pickle
import torch
from transformers import DistilBertForSequenceClassification, DistilBertTokenizer
import requests
import os
from werkzeug.utils import secure_filename
import time
import urllib.parse
from urllib.parse import urlparse
import tldextract
from flask_pymongo import PyMongo
from dotenv import load_dotenv
import bcrypt
from bson.objectid import ObjectId
import html
import magic
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
import firebase_admin
from firebase_admin import credentials, auth as firebase_auth

load_dotenv()

# ---------------- Firebase Admin Init ----------------
_fb_sa_path = os.getenv('FIREBASE_SERVICE_ACCOUNT', 'firebase-service-account.json')
if os.path.exists(_fb_sa_path):
    _fb_cred = credentials.Certificate(_fb_sa_path)
    firebase_admin.initialize_app(_fb_cred)
    print("✅ Firebase Admin initialized")
else:
    print("⚠️  firebase-service-account.json not found — Firebase auth disabled")

app = Flask(__name__)
app.secret_key = os.getenv('SECRET_KEY')
if not app.secret_key:
    raise RuntimeError("SECRET_KEY environment variable is not set")

# MongoDB Configuration
app.config["MONGO_URI"] = os.getenv('MONGODB_URI', 'mongodb://localhost:27017/phishshield')
mongo = PyMongo(app)

# Rate Limiter
limiter = Limiter(
    get_remote_address,
    app=app,
    default_limits=[],
    storage_uri="memory://"
)



# VirusTotal API Configuration (v3)
VIRUSTOTAL_API_KEY = os.getenv('VIRUSTOTAL_API_KEY', '')
VIRUSTOTAL_UPLOAD_URL = 'https://www.virustotal.com/api/v3/files'
VIRUSTOTAL_ANALYSIS_URL = 'https://www.virustotal.com/api/v3/analyses/'

# File upload configuration
UPLOAD_FOLDER = 'uploads'
# Executables are intentionally excluded from direct execution — sent to VirusTotal only
ALLOWED_EXTENSIONS = {'txt', 'pdf', 'doc', 'docx', 'zip', 'rar', 'jpg', 'jpeg', 'png', 'gif', 'webp'}
EXECUTABLE_EXTENSIONS = {'exe', 'bat', 'cmd', 'sh', 'ps1', 'msi', 'dll', 'com', 'scr'}
DANGEROUS_MIME_TYPES = {
    'application/x-msdownload', 'application/x-executable',
    'application/x-sh', 'application/x-bat',
}
MAX_FILE_SIZE = 32 * 1024 * 1024

app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER
app.config['MAX_CONTENT_LENGTH'] = MAX_FILE_SIZE

# Create uploads directory if it doesn't exist
os.makedirs(UPLOAD_FOLDER, exist_ok=True)
os.makedirs(os.path.join(UPLOAD_FOLDER, 'profile_pictures'), exist_ok=True)

# Admin credentials
ADMIN_EMAIL = "admin@phishshield.com"
ADMIN_PASSWORD = "admin123"

# ---------------- Authentication Decorators ----------------
def login_required(f):
    from functools import wraps
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session:
            flash('Please log in to access this page', 'error')
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated_function

def admin_required(f):
    from functools import wraps
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session or not session.get('is_admin'):
            flash('Admin access required', 'error')
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated_function

# ---------------- Database Setup ----------------
def init_db():
    """MongoDB needs no schema init — collections are created on first insert."""
    try:
        # Create indexes for common query patterns
        mongo.db.analysis.create_index([('user_id', 1)])
        mongo.db.analysis.create_index([('created_at', -1)])
        mongo.db.analysis.create_index([('risk_level', 1)])
        mongo.db.analysis.create_index([('type', 1)])
        print("✅ MongoDB indexes created")
    except Exception as e:
        print(f"⚠️  MongoDB index creation: {e}")

with app.app_context():
    try:
        init_db()
    except Exception as e:
        print(f"❌ Error creating indexes: {e}")

def save_analysis(content_type, content, prediction, score, risk_level, details):
    if 'user_id' in session:
        user_id = str(session['user_id'])
        if session.get('is_admin') and session.get('email') == ADMIN_EMAIL:
            user_id = 'admin'
    else:
        user_id = 'anonymous'

    try:
        mongo.db.analysis.insert_one({
            'user_id': user_id,
            'type': content_type,
            'content': content,
            'prediction': prediction,
            'score': score,
            'risk_level': risk_level,
            'details': details,
            'created_at': datetime.utcnow(),
        })
    except Exception as e:
        print(f"❌ Error saving analysis: {e}")

# ---------------- Initialize Admin User ----------------
def init_admin_user():
    try:
        admin_user = mongo.db.users.find_one({'email': ADMIN_EMAIL})
        
        if not admin_user:
            # Create a simple password hash for admin
            hashed_password = bcrypt.hashpw(ADMIN_PASSWORD.encode('utf-8'), bcrypt.gensalt())
            mongo.db.users.insert_one({
                'email': ADMIN_EMAIL,
                'password': hashed_password,
                'created_at': datetime.utcnow(),
                'is_admin': True,
                'email_verified': True,
                'profile_picture': None
            })
            print("✅ Admin user created successfully!")
        else:
            # Update admin password if it's not properly hashed
            if isinstance(admin_user['password'], str):
                hashed_password = bcrypt.hashpw(ADMIN_PASSWORD.encode('utf-8'), bcrypt.gensalt())
                mongo.db.users.update_one(
                    {'email': ADMIN_EMAIL},
                    {'$set': {'password': hashed_password}}
                )
                print("✅ Admin password updated with proper hashing!")
            else:
                print("✅ Admin user already exists!")
    except Exception as e:
        print(f"❌ Error initializing admin user: {e}")

# Initialize admin user when app starts
with app.app_context():
    try:
        init_admin_user()
    except Exception as e:
        print(f"❌ Error in app context: {e}")

# ---------------- Helper Functions ----------------
def get_user_data(user_id):
    """Get user data in a template-friendly format"""
    user = mongo.db.users.find_one({'_id': ObjectId(user_id)})
    if user:
        return {
            'email': user.get('email', 'User'),
            'username': user.get('email', 'User').split('@')[0],
            'profile_picture': user.get('profile_picture'),
            'created_at': user.get('created_at'),
            'email_verified': user.get('email_verified', False),
            'phone': user.get('phone', ''),
            'company': user.get('company', ''),
            'is_admin': user.get('is_admin', False)
        }
    return None

# ---------------- Models ----------------
try:
    vector = pickle.load(open("vectorizer.pkl", "rb"))
    model = pickle.load(open("phishing.pkl", "rb"))
    print("✅ URL models loaded successfully!")
except Exception as e:
    print(f"❌ URL models not found: {e}")
    vector = None
    model = None

try:
    MODEL_PATH = "./final_model"
    email_model = DistilBertForSequenceClassification.from_pretrained(MODEL_PATH)
    email_tokenizer = DistilBertTokenizer.from_pretrained(MODEL_PATH)
    email_model.eval()
    print("✅ Email model loaded successfully!")
except Exception as e:
    print(f"❌ Email model not found: {e}")
    email_model = None
    email_tokenizer = None

# ---------------- Template Context ----------------
@app.context_processor
def inject_firebase_config():
    return {
        'firebase_api_key': os.getenv('FIREBASE_API_KEY', ''),
        'firebase_auth_domain': os.getenv('FIREBASE_AUTH_DOMAIN', ''),
        'firebase_project_id': os.getenv('FIREBASE_PROJECT_ID', ''),
        'firebase_app_id': os.getenv('FIREBASE_APP_ID', ''),
    }

# ---------------- Routes ----------------
@app.route("/")
def index():
    return render_template("index.html")

@app.route("/home")
def home():
    return render_template("index.html")

@app.route("/dashboard")
@login_required
def dashboard():
    if session.get('is_admin'):
        return redirect(url_for('admin_panel'))
    
    user_data = get_user_data(session['user_id'])
    if user_data:
        return render_template("dashboard.html", user=user_data)
    else:
        flash('User not found', 'error')
        return redirect(url_for('logout'))

@app.route("/threat-dashboard")
@login_required
def threat_dashboard():
    return render_template("threat_dashboard.html")

@app.route("/url-scanner")
@login_required
def url_scanner():
    return render_template("url_detection.html")

@app.route("/email-analyzer")
@login_required
def email_analyzer():
    return render_template("email_detection.html")

@app.route("/file-scanner")
@login_required
def file_scanner():
    return render_template("file_detection.html")

@app.route("/history")
@login_required
def history_page():
    return render_template("history.html")

@app.route("/about")
def about():
    return render_template("about.html")

@app.route("/contact")
def contact():
    return render_template("contact.html")

@app.route("/signup")
def signup():
    if 'user_id' in session:
        if session.get('is_admin'):
            return redirect(url_for('admin_panel'))
        else:
            return redirect(url_for('dashboard'))
    return render_template('signup.html')

@app.route("/login")
def login():
    if 'user_id' in session:
        if session.get('is_admin'):
            return redirect(url_for('admin_panel'))
        else:
            return redirect(url_for('dashboard'))
    return render_template('login.html')

@app.route("/auth/admin-login", methods=["POST"])
def admin_login():
    """Bcrypt-based login for the admin account (bypasses Firebase)."""
    data = request.get_json()
    email = (data.get('email') or '').strip() if data else ''
    password = (data.get('password') or '') if data else ''

    if email != ADMIN_EMAIL:
        return jsonify({'error': 'Not an admin account'}), 403

    admin_user = mongo.db.users.find_one({'email': ADMIN_EMAIL})
    if not admin_user:
        return jsonify({'error': 'Admin user not found'}), 404

    try:
        if not bcrypt.checkpw(password.encode('utf-8'), admin_user['password']):
            return jsonify({'error': 'Invalid password'}), 401
    except Exception:
        return jsonify({'error': 'Password check failed'}), 500

    session['user_id'] = str(admin_user['_id'])
    session['email'] = ADMIN_EMAIL
    session['is_admin'] = True
    session['profile_picture'] = admin_user.get('profile_picture')

    return jsonify({'success': True, 'redirect': url_for('admin_panel')})


@app.route("/auth/firebase-login", methods=["POST"])
def firebase_login():
    """Verify Firebase ID token and create a Flask session."""
    data = request.get_json()
    id_token = data.get('idToken') if data else None

    if not id_token:
        return jsonify({'error': 'No ID token provided'}), 400

    try:
        # clock_skew_seconds=60 tolerates up to 60s of clock drift (common on Windows)
        decoded = firebase_auth.verify_id_token(id_token, clock_skew_seconds=60)
    except firebase_admin.auth.ExpiredIdTokenError as e:
        print(f"Firebase token expired: {e}")
        return jsonify({'error': 'Session expired — please sign in again'}), 401
    except firebase_admin.auth.InvalidIdTokenError as e:
        print(f"Firebase token invalid: {e}")
        return jsonify({'error': 'Invalid token — please try again'}), 401
    except Exception as e:
        print(f"Firebase token verification failed: {type(e).__name__}: {e}")
        return jsonify({'error': f'Authentication error: {type(e).__name__}'}), 401

    uid = decoded['uid']
    email = decoded.get('email', '')
    phone = decoded.get('phone_number', '')
    email_verified = decoded.get('email_verified', False)

    # Upsert user in MongoDB
    user = mongo.db.users.find_one({'firebase_uid': uid})
    if not user:
        result = mongo.db.users.insert_one({
            'firebase_uid': uid,
            'email': email,
            'phone': phone,
            'email_verified': email_verified,
            'is_admin': email == ADMIN_EMAIL,
            'created_at': datetime.utcnow(),
            'profile_picture': None,
            'company': ''
        })
        user_id = str(result.inserted_id)
    else:
        user_id = str(user['_id'])
        # Keep email/phone in sync
        mongo.db.users.update_one(
            {'_id': user['_id']},
            {'$set': {'email': email, 'phone': phone, 'email_verified': email_verified}}
        )

    is_admin = email == ADMIN_EMAIL
    session['user_id'] = user_id
    session['email'] = email
    session['is_admin'] = is_admin
    session['profile_picture'] = user.get('profile_picture') if user else None

    redirect_url = url_for('admin_panel') if is_admin else url_for('dashboard')
    return jsonify({'success': True, 'redirect': redirect_url})


@app.route("/logout")
def logout():
    session.clear()
    flash('You have been logged out successfully', 'info')
    return redirect(url_for('index'))

@app.route("/profile")
@login_required
def profile():
    user_data = get_user_data(session['user_id'])
    if user_data:
        return render_template('profile.html', user=user_data)
    else:
        flash('User not found', 'error')
        return redirect(url_for('logout'))

@app.route("/update-profile", methods=['POST'])
@login_required
def update_profile():
    email = request.form.get('email')
    current_password = request.form.get('current_password')
    new_password = request.form.get('new_password')
    phone = request.form.get('phone')
    company = request.form.get('company')
    
    user = mongo.db.users.find_one({'_id': ObjectId(session['user_id'])})
    
    updates = {}
    
    # Check if email is being changed
    if email and email != user['email']:
        if mongo.db.users.find_one({'email': email, '_id': {'$ne': ObjectId(session['user_id'])}}):
            flash('Email already exists', 'error')
            return redirect(url_for('profile'))
        updates['email'] = email
    
    # Check if password is being changed
    if new_password:
        if not current_password:
            flash('Current password is required to change password', 'error')
            return redirect(url_for('profile'))
        
        if not bcrypt.checkpw(current_password.encode('utf-8'), user['password']):
            flash('Current password is incorrect', 'error')
            return redirect(url_for('profile'))
        
        if len(new_password) < 6:
            flash('New password must be at least 6 characters long', 'error')
            return redirect(url_for('profile'))
        
        updates['password'] = bcrypt.hashpw(new_password.encode('utf-8'), bcrypt.gensalt())
    
    # Update other fields
    if phone is not None:
        updates['phone'] = phone
    if company is not None:
        updates['company'] = company
    
    if updates:
        mongo.db.users.update_one(
            {'_id': ObjectId(session['user_id'])},
            {'$set': updates}
        )
        
        # Update session if email changed
        if 'email' in updates:
            session['email'] = updates['email']
        
        flash('Profile updated successfully!', 'success')
    else:
        flash('No changes made', 'info')
    
    return redirect(url_for('profile'))

@app.route("/upload-profile-picture", methods=['POST'])
@login_required
def upload_profile_picture():
    if 'profile_picture' not in request.files:
        flash('No file selected', 'error')
        return redirect(url_for('profile'))
    
    file = request.files['profile_picture']
    
    if file.filename == '':
        flash('No file selected', 'error')
        return redirect(url_for('profile'))
    
    if file and allowed_file(file.filename):
        # Generate unique filename to avoid conflicts
        file_extension = file.filename.rsplit('.', 1)[1].lower() if '.' in file.filename else ''
        unique_filename = f"{session['user_id']}_{datetime.utcnow().strftime('%Y%m%d%H%M%S')}.{file_extension}"
        
        filename = secure_filename(unique_filename)
        profile_pics_dir = os.path.join(app.config['UPLOAD_FOLDER'], 'profile_pictures')
        
        # Create directory if it doesn't exist
        os.makedirs(profile_pics_dir, exist_ok=True)
        
        file_path = os.path.join(profile_pics_dir, filename)
        file.save(file_path)
        
        # Update user profile picture
        mongo.db.users.update_one(
            {'_id': ObjectId(session['user_id'])},
            {'$set': {'profile_picture': filename}}
        )
        
        # Update session
        session['profile_picture'] = filename
        
        flash('Profile picture updated successfully!', 'success')
    else:
        flash('Invalid file type. Please upload an image file (jpg, jpeg, png, gif, webp).', 'error')
    
    return redirect(url_for('profile'))

@app.route('/uploads/profile_pictures/<filename>')
def serve_profile_picture(filename):
    try:
        profile_pics_dir = os.path.join(app.config['UPLOAD_FOLDER'], 'profile_pictures')
        return send_from_directory(profile_pics_dir, filename)
    except FileNotFoundError:
        # Return 404 if image not found
        return "Profile picture not found", 404

@app.route("/admin")
@admin_required
def admin_panel():
    try:
        users = list(mongo.db.users.find({}, {'password': 0}).sort('created_at', -1))

        # Get analysis history from MongoDB
        history_docs = list(mongo.db.analysis.find().sort('created_at', -1))

        user_email_map = {str(u['_id']): u['email'] for u in users}
        user_email_map['admin'] = ADMIN_EMAIL
        user_email_map['anonymous'] = 'Anonymous'

        history = []
        for doc in history_docs:
            user_id = doc.get('user_id', 'anonymous')
            user_email = user_email_map.get(user_id, 'Unknown')
            if user_email == 'Unknown' and user_id not in ['admin', 'anonymous']:
                try:
                    user_obj = mongo.db.users.find_one({'_id': ObjectId(user_id)})
                    user_email = user_obj['email'] if user_obj else 'User Not Found'
                    user_email_map[user_id] = user_email
                except Exception:
                    user_email = 'Invalid User ID'

            created_at = doc.get('created_at')
            if isinstance(created_at, datetime):
                created_at = created_at.strftime('%Y-%m-%d %H:%M:%S')

            history.append({
                'id': str(doc['_id']),
                'user_id': user_id,
                'type': doc.get('type'),
                'content': doc.get('content'),
                'prediction': doc.get('prediction'),
                'score': doc.get('score'),
                'risk_level': doc.get('risk_level'),
                'details': doc.get('details'),
                'created_at': created_at,
                'user_email': user_email,
            })

        return render_template('admin.html', users=users, history=history)

    except Exception as e:
        print(f"Error in admin panel: {e}")
        flash(f'Error loading admin panel: {str(e)}', 'error')
        return render_template('admin.html', users=[], history=[])

# ---------------- Analysis Routes (/api/v1) ----------------
@app.route("/analyze", methods=["POST"])
@app.route("/api/v1/analyze", methods=["POST"])
@login_required
@limiter.limit("30 per minute")
def analyze():
    try:
        data = request.get_json()
        url = sanitize_url(data.get("url", "").strip()) if data else ""
        
        if not url:
            return jsonify({
                "prediction": "Analysis Failed",
                "score": 0,
                "risk_level": "Unknown",
                "details": "No URL provided"
            })
        
        if vector and model:
            cleaned_url = re.sub(r"^https?://(www\.)?", "", url)
            url_vector = vector.transform([cleaned_url])
            ml_prediction = model.predict(url_vector)[0]
        else:
            ml_prediction = "good"
        
        feature_analysis = analyze_url_features(url)
        
        if ml_prediction == "bad":
            final_score = max(10, feature_analysis["safety_score"] - 25)
            prediction_text = "Phishing Website Detected"
        else:
            final_score = min(95, feature_analysis["safety_score"] + 5)
            prediction_text = "Safe Website"
        
        if feature_analysis["threat_score"] > 70:
            final_score = max(5, 100 - feature_analysis["threat_score"])
            prediction_text = "High Risk Website Detected"
        
        if final_score >= 80:
            risk_level = "Low"
        elif final_score >= 60:
            risk_level = "Medium"
        else:
            risk_level = "High"
        
        save_analysis("url", url, prediction_text, int(final_score), risk_level, feature_analysis["details"])
        
        return jsonify({
            "prediction": prediction_text,
            "score": int(final_score),
            "risk_level": risk_level,
            "details": feature_analysis["details"],
            "url_analyzed": cleaned_url if 'cleaned_url' in locals() else url
        })
        
    except Exception as e:
        print(f"Error in URL analysis: {e}")
        return jsonify({
            "prediction": "Analysis Error",
            "score": 0,
            "risk_level": "Unknown",
            "details": "Technical error during analysis"
        })

@app.route("/analyze_email", methods=["POST"])
@app.route("/api/v1/analyze_email", methods=["POST"])
@login_required
@limiter.limit("20 per minute")
def analyze_email():
    try:
        data = request.get_json()
        email_text = sanitize_text(data.get("email", "").strip()) if data else ""

        if not email_text:
            return jsonify({
                "prediction": "Analysis Failed", 
                "score": 0,
                "risk_level": "Unknown",
                "details": "No email content provided"
            })

        if email_model and email_tokenizer:
            inputs = email_tokenizer(
                email_text, 
                return_tensors="pt", 
                truncation=True, 
                padding=True, 
                max_length=512
            )
            
            with torch.no_grad():
                outputs = email_model(**inputs)
                probs = torch.softmax(outputs.logits, dim=1)
                pred_class = torch.argmax(probs, dim=1).item()
                confidence = probs[0][pred_class].item()
        else:
            pred_class = 0
            confidence = 0.5

        feature_analysis = analyze_email_features(email_text)
        
        if pred_class == 1:
            final_score = max(10, feature_analysis["safety_score"] - 30)
            prediction_text = "Phishing Email Detected"
        else:
            final_score = min(95, feature_analysis["safety_score"] + 5)
            prediction_text = "Legitimate Email"
        
        if feature_analysis["threat_score"] > 65:
            final_score = max(5, 100 - feature_analysis["threat_score"])
            prediction_text = "High Risk Email Detected"
        
        if final_score >= 80:
            risk_level = "Low"
        elif final_score >= 60:
            risk_level = "Medium"
        else:
            risk_level = "High"

        stored_content = email_text[:200] + "..." if len(email_text) > 200 else email_text
        save_analysis("email", stored_content, prediction_text, int(final_score), risk_level, feature_analysis["details"])
        
        return jsonify({
            "prediction": prediction_text,
            "score": int(final_score),
            "risk_level": risk_level,
            "details": feature_analysis["details"],
            "confidence": f"{int(confidence * 100)}%",
            "features": feature_analysis.get("features", {}),
            "risk_factors": feature_analysis.get("risk_factors", []),
            "threat_score": feature_analysis.get("threat_score", 0)
        })
        
    except Exception as e:
        print(f"Error in email analysis: {e}")
        return jsonify({
            "prediction": "Analysis Error",
            "score": 0,
            "risk_level": "Unknown", 
            "details": "Technical error during email analysis"
        })

@app.route("/scan_file", methods=["POST"])
@app.route("/api/v1/scan_file", methods=["POST"])
@login_required
@limiter.limit("10 per minute")
def scan_file():
    try:
        if 'file' not in request.files:
            return jsonify({
                "prediction": "Scan Failed",
                "score": 0,
                "risk_level": "Unknown",
                "details": "No file provided"
            }), 400
        
        file = request.files['file']
        
        if file.filename == '':
            return jsonify({
                "prediction": "Scan Failed",
                "score": 0,
                "risk_level": "Unknown", 
                "details": "No file selected"
            }), 400
        
        if not allowed_file(file.filename):
            return jsonify({
                "prediction": "Scan Failed",
                "score": 0,
                "risk_level": "Unknown",
                "details": f"File type not allowed. Allowed types: {', '.join(ALLOWED_EXTENSIONS)}"
            }), 400
        
        filename = secure_filename(file.filename)
        file_path = os.path.join(app.config['UPLOAD_FOLDER'], filename)
        file.save(file_path)

        # MIME type safety check — catch disguised executables
        if not is_safe_mime(file_path):
            os.remove(file_path)
            return jsonify({
                "prediction": "Scan Blocked",
                "score": 0,
                "risk_level": "Critical",
                "details": "File rejected: executable MIME type detected"
            }), 400

        file_size = os.path.getsize(file_path)
        file_size_formatted = format_file_size(file_size)
        
        if file_size > 32 * 1024 * 1024:
            os.remove(file_path)
            return jsonify({
                "prediction": "Scan Failed",
                "score": 0,
                "risk_level": "Unknown",
                "details": "File size exceeds 32MB limit for VirusTotal"
            }), 400
        
        scan_result = upload_to_virustotal(file_path)
        os.remove(file_path)
        
        if 'error' in scan_result or scan_result.get('response_code') != 1:
            local_result = analyze_file_locally(file_path, filename, file_size)
            stored_content = f"File: {filename} ({file_size_formatted})"
            save_analysis("file", stored_content, local_result["prediction"], local_result["score"], local_result["risk_level"], local_result["details"])
            return jsonify(local_result)
        
        resource = scan_result.get('resource')
        if not resource:
            local_result = analyze_file_locally(file_path, filename, file_size)
            stored_content = f"File: {filename} ({file_size_formatted})"
            save_analysis("file", stored_content, local_result["prediction"], local_result["score"], local_result["risk_level"], local_result["details"])
            return jsonify(local_result)
        
        report = poll_virustotal_results(resource)
        
        if 'error' in report:
            local_result = analyze_file_locally(file_path, filename, file_size)
            stored_content = f"File: {filename} ({file_size_formatted})"
            save_analysis("file", stored_content, local_result["prediction"], local_result["score"], local_result["risk_level"], local_result["details"])
            return jsonify(local_result)
        
        # Process COMPLETE VirusTotal report with ALL details
        detailed_result = process_complete_virustotal_report(report, filename, file_size_formatted)
        stored_content = f"File: {filename} ({file_size_formatted})"
        save_analysis("file", stored_content, detailed_result["prediction"], detailed_result["score"], detailed_result["risk_level"], detailed_result["details"])
        
        return jsonify(detailed_result)
        
    except Exception as e:
        print(f"Error in file scan: {e}")
        try:
            if 'file_path' in locals() and os.path.exists(file_path):
                os.remove(file_path)
        except:
            pass
            
        return jsonify({
            "prediction": "Scan Error",
            "score": 0,
            "risk_level": "Unknown",
            "details": f"Technical error during file scanning: {str(e)}"
        }), 500

@app.route("/get_history", methods=["GET"])
@login_required
def get_history():
    user_id = session.get('user_id')

    if session.get('is_admin'):
        docs = list(mongo.db.analysis.find().sort('created_at', -1))
    else:
        docs = list(mongo.db.analysis.find({'user_id': user_id}).sort('created_at', -1))

    history = []
    for doc in docs:
        created_at = doc.get('created_at')
        if isinstance(created_at, datetime):
            created_at = created_at.strftime('%Y-%m-%d %H:%M:%S')
        history.append({
            'type': doc.get('type'),
            'content': doc.get('content'),
            'prediction': doc.get('prediction'),
            'score': doc.get('score'),
            'risk_level': doc.get('risk_level'),
            'details': doc.get('details'),
            'created_at': created_at,
        })
    return jsonify(history)

# ---------------- COMPLETE VirusTotal Functions ----------------
def process_complete_virustotal_report(report, filename, file_size_formatted):
    """Process COMPLETE VirusTotal report with ALL details shown on website"""
    try:
        positives = report.get('positives', 0)
        total = report.get('total', 0)
        scan_date = report.get('scan_date', 'Unknown')
        permalink = report.get('permalink', '#')
        md5 = report.get('md5', 'N/A')
        sha1 = report.get('sha1', 'N/A')
        sha256 = report.get('sha256', 'N/A')
        
        # Get ALL scan results from different antivirus engines
        scans = report.get('scans', {})
        
        if total > 0:
            threat_percentage = (positives / total) * 100
        else:
            threat_percentage = 0
        
        # Calculate risk score and prediction
        if positives == 0:
            prediction_text = "✅ File is Clean"
            score = 100
            risk_level = "Low"
        elif threat_percentage < 5:
            prediction_text = "⚠️ Low Risk File"
            score = 85
            risk_level = "Low"
        elif threat_percentage < 20:
            prediction_text = "⚠️ Suspicious File"
            score = 60
            risk_level = "Medium"
        elif threat_percentage < 50:
            prediction_text = "🚨 Potentially Malicious"
            score = 30
            risk_level = "High"
        else:
            prediction_text = "🚨 MALICIOUS FILE DETECTED"
            score = max(5, 100 - int(threat_percentage))
            risk_level = "High"
        
        # Build COMPLETE scan results
        detected_engines = []
        clean_engines = []
        
        for engine_name, result in scans.items():
            if result.get('detected', False):
                detected_engines.append({
                    'engine': engine_name,
                    'result': result.get('result', 'Malicious'),
                    'update': result.get('update', 'Unknown'),
                    'version': result.get('version', 'N/A')
                })
            else:
                clean_engines.append({
                    'engine': engine_name,
                    'update': result.get('update', 'Unknown'),
                    'version': result.get('version', 'N/A')
                })
        
        # Sort engines by name for better display
        detected_engines.sort(key=lambda x: x['engine'])
        clean_engines.sort(key=lambda x: x['engine'])
        
        # Create COMPREHENSIVE details with ALL information
        details_lines = [
            "🛡️ COMPLETE VIRUSTOTAL ANALYSIS REPORT",
            "=" * 50,
            "",
            "📁 FILE INFORMATION:",
            f"• File Name: {filename}",
            f"• File Size: {file_size_formatted}",
            f"• Scan Date: {scan_date}",
            f"• Total Engines: {total}",
            "",
            "🔒 FILE HASHES (Digital Fingerprints):",
            f"• MD5: {md5}",
            f"• SHA1: {sha1}",
            f"• SHA256: {sha256}",
            "",
            "📊 SECURITY SUMMARY:",
            f"• Detection Ratio: {positives}/{total} ({threat_percentage:.1f}%)",
            f"• Risk Level: {risk_level}",
            f"• Safety Score: {score}/100",
            f"• Verdict: {prediction_text}",
            "",
            "⚠️ THREAT DETECTIONS:"
        ]
        
        if detected_engines:
            details_lines.append(f"• {len(detected_engines)} Antivirus Engines Detected Threats:")
            for i, engine in enumerate(detected_engines):
                details_lines.append(f"  🔴 {engine['engine']}")
                details_lines.append(f"     └─ Threat: {engine['result']}")
                details_lines.append(f"     └─ Version: {engine['version']}")
                details_lines.append(f"     └─ Updated: {engine['update']}")
                if i < len(detected_engines) - 1:  # Add spacing between entries
                    details_lines.append("")
        else:
            details_lines.append("• ✅ No threats detected by any antivirus engines")
        
        details_lines.extend([
            "",
            "✅ CLEAN SCANS:",
            f"• {len(clean_engines)} Antivirus Engines Reported No Threats:"
        ])
        
        # Show major clean scans
        major_vendors = ['Microsoft', 'Symantec', 'McAfee', 'Kaspersky', 'TrendMicro', 'Bitdefender', 'Avast', 'AVG', 'ESET', 'Norton']
        major_clean_scans = []
        
        for vendor in major_vendors:
            for engine in clean_engines:
                if vendor.lower() in engine['engine'].lower():
                    major_clean_scans.append(f"  🟢 {engine['engine']} (Updated: {engine['update']})")
                    break
        
        if major_clean_scans:
            details_lines.extend(major_clean_scans)
        else:
            details_lines.append("  No major vendor scans available")
        
        # Add detailed statistics
        details_lines.extend([
            "",
            "📈 DETAILED STATISTICS:",
            f"• Threat Detection Rate: {threat_percentage:.2f}%",
            f"• Clean Scan Rate: {100-threat_percentage:.2f}%",
            f"• Engine Coverage: {total} security vendors",
            "",
            "🎯 SECURITY ANALYSIS:"
        ])
        
        if threat_percentage == 0:
            details_lines.extend([
                "• ✅ EXCELLENT: File appears completely safe",
                "• 🔒 No antivirus engines detected any threats",
                "• 📊 High confidence in file safety",
                "• 💡 Recommendation: File can be used safely"
            ])
        elif threat_percentage < 10:
            details_lines.extend([
                "• ⚠️ LOW RISK: Minimal threat detection",
                "• 📊 Likely false positives or heuristic detection",
                "• 🔍 Consider file source and context",
                "• 💡 Recommendation: Use with caution"
            ])
        elif threat_percentage < 30:
            details_lines.extend([
                "• ⚠️ MODERATE RISK: Multiple detections",
                "• 🚨 Investigate file source carefully",
                "• 🔒 Consider sandboxed execution",
                "• 💡 Recommendation: Avoid unless trusted source"
            ])
        else:
            details_lines.extend([
                "• 🚨 HIGH RISK: Significant threat detection",
                "• ⚠️ Multiple reputable engines detected malware",
                "• 🔒 Do not execute or open this file",
                "• 💡 Recommendation: DELETE FILE IMMEDIATELY"
            ])
        
        details_lines.extend([
            "",
            "🏆 TOP ANTIVIRUS VENDORS SCAN:",
            "• Microsoft Windows Defender",
            "• Kaspersky Lab",
            "• Symantec Corporation", 
            "• McAfee Labs",
            "• Bitdefender",
            "• Trend Micro",
            "• ESET NOD32",
            "• Avast Software",
            "",
            "💡 SECURITY TIPS:",
            "• Always verify file sources before execution",
            "• Keep your antivirus software updated",
            "• Use sandbox environments for suspicious files",
            "• Regular system scans help prevent infections",
            "",
            "🔍 ANALYSIS METHODOLOGY:",
            "• Multi-engine scanning with 70+ antivirus solutions",
            "• Real-time threat intelligence updates",
            "• Heuristic and behavioral analysis",
            "• Cloud-based reputation scoring",
            "",
            f"📝 Report generated by PhishShield on {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}"
        ])
        
        details = "\n".join(details_lines)
        
        return {
            "prediction": prediction_text,
            "score": score,
            "risk_level": risk_level,
            "details": details,
            "filename": filename,
            "file_size": file_size_formatted,
            "positives": positives,
            "total": total,
            "threat_percentage": f"{threat_percentage:.1f}%",
            "scan_date": scan_date,
            "md5": md5,
            "sha1": sha1,
            "sha256": sha256,
            "detected_engines": detected_engines,
            "clean_engines": clean_engines,
            "clean_engines_count": len(clean_engines),
            "permalink": permalink,
            "complete_report": True,
            "major_vendors": major_vendors
        }
        
    except Exception as e:
        print(f"Error processing complete VirusTotal report: {e}")
        # Fallback to basic processing
        return process_basic_virustotal_report(report, filename, file_size_formatted)

def process_basic_virustotal_report(report, filename, file_size_formatted):
    """Fallback function for basic VirusTotal report processing"""
    positives = report.get('positives', 0)
    total = report.get('total', 0)
    scan_date = report.get('scan_date', 'Unknown')
    
    if total > 0:
        threat_percentage = (positives / total) * 100
    else:
        threat_percentage = 0
    
    if positives == 0:
        prediction_text = "File is Clean"
        score = 100
        risk_level = "Low"
    elif threat_percentage < 20:
        prediction_text = "Low Risk File"
        score = 80
        risk_level = "Low"
    else:
        prediction_text = "Suspicious File"
        score = max(10, 100 - int(threat_percentage))
        risk_level = "High"
    
    details = f"""VirusTotal Scan Report

File Information:
• File Name: {filename}
• File Size: {file_size_formatted}
• Scan Date: {scan_date}

Security Results:
• Detection Ratio: {positives}/{total} engines ({threat_percentage:.1f}%)
• Risk Assessment: {risk_level}
• Safety Score: {score}/100

Analysis:
This file was scanned by {total} antivirus engines through VirusTotal.
{positives} engine{'s' if positives != 1 else ''} detected potential threats.

Recommendation: {'File appears safe' if risk_level == 'Low' else 'Use with caution' if risk_level == 'Medium' else 'Avoid using this file'}"""
    
    return {
        "prediction": prediction_text,
        "score": score,
        "risk_level": risk_level,
        "details": details,
        "filename": filename,
        "file_size": file_size_formatted,
        "positives": positives,
        "total": total,
        "threat_percentage": f"{threat_percentage:.1f}%",
        "scan_date": scan_date,
        "complete_report": False
    }

# ---------------- Security Helpers ----------------
def sanitize_text(text, max_length=10000):
    """Strip HTML tags and limit input length to prevent XSS and oversized payloads."""
    if not isinstance(text, str):
        return ''
    text = text[:max_length]
    text = re.sub(r'<[^>]+>', '', text)  # strip HTML tags
    return text.strip()

def sanitize_url(url, max_length=2048):
    """Validate and sanitize URL input."""
    if not isinstance(url, str):
        return ''
    url = url[:max_length].strip()
    # Only allow http/https schemes
    if url and not re.match(r'^https?://', url, re.IGNORECASE):
        url = 'http://' + url
    return url

# ---------------- Helper Functions ----------------
def allowed_file(filename):
    if '.' not in filename:
        return False
    ext = filename.rsplit('.', 1)[1].lower()
    # Block executables outright
    if ext in EXECUTABLE_EXTENSIONS:
        return False
    return ext in ALLOWED_EXTENSIONS

def is_safe_mime(file_path):
    """Check MIME type using python-magic to catch disguised executables."""
    try:
        mime = magic.from_file(file_path, mime=True)
        return mime not in DANGEROUS_MIME_TYPES
    except Exception:
        return True  # fail open if magic unavailable

def analyze_url_features(url):
    """Analyze URL features with real detection"""
    try:
        parsed = urlparse(url)
        domain = parsed.netloc
        path = parsed.path
        query = parsed.query
        
        ext = tldextract.extract(domain)
        domain_name = ext.domain
        suffix = ext.suffix
        subdomain = ext.subdomain
        
        features = {
            "has_ip": bool(re.match(r'^\d+\.\d+\.\d+\.\d+(:\d+)?$', domain)),
            "is_shortened": bool(re.search(r'(bit\.ly|goo\.gl|tinyurl|t\.co|ow\.ly|is\.gd|buff\.ly|adf\.ly|shorte\.st)', domain, re.IGNORECASE)),
            "suspicious_tld": suffix.lower() in ['tk', 'ml', 'ga', 'cf', 'xyz', 'top', 'club', 'loan', 'win', 'review'],
            "multiple_subdomains": len(subdomain.split('.')) > 2,
            "has_https": url.lower().startswith('https://'),
            "url_length": len(url),
            "path_length": len(path),
            "has_at_symbol": '@' in url,
            "double_slash": '//' in url[8:],
            "has_dash": '-' in domain,
            "suspicious_keywords": any(keyword in domain.lower() for keyword in ['login', 'secure', 'account', 'verify', 'update', 'banking', 'paypal', 'ebay']),
            "port_number": bool(parsed.port),
            "https_in_path": 'https' in path.lower(),
            "long_query": len(query) > 50,
            "suspicious_file_ext": any(ext in path.lower() for ext in ['.exe', '.scr', '.bat', '.cmd', '.msi']),
            "hex_chars": bool(re.search(r'%[0-9a-f]{2}', url, re.IGNORECASE)),
        }
        
        threat_score = 0
        risk_factors = []
        
        if features["has_ip"]:
            threat_score += 30
            risk_factors.append("Uses IP address instead of domain name")
        
        if features["is_shortened"]:
            threat_score += 25
            risk_factors.append("Uses URL shortening service")
        
        if features["suspicious_tld"]:
            threat_score += 20
            risk_factors.append("Uses suspicious top-level domain")
        
        if features["multiple_subdomains"]:
            threat_score += 15
            risk_factors.append("Multiple subdomains detected")
        
        if features["has_at_symbol"]:
            threat_score += 35
            risk_factors.append("Contains @ symbol (userinfo)")
        
        if features["double_slash"]:
            threat_score += 20
            risk_factors.append("Contains double slash in path")
        
        if not features["has_https"]:
            threat_score += 15
            risk_factors.append("No HTTPS encryption")
        
        if features["url_length"] > 75:
            threat_score += min(20, (features["url_length"] - 75) // 5)
            risk_factors.append("Unusually long URL")
        
        if features["suspicious_keywords"]:
            threat_score += 25
            risk_factors.append("Contains suspicious keywords in domain")
        
        if features["suspicious_file_ext"]:
            threat_score += 30
            risk_factors.append("Contains executable file extension in path")
        
        if features["hex_chars"]:
            threat_score += 15
            risk_factors.append("Contains URL-encoded characters")
        
        if features["long_query"]:
            threat_score += 10
            risk_factors.append("Long query string")
        
        safety_score = max(5, 100 - threat_score)
        
        if threat_score >= 60:
            risk_level = "High"
        elif threat_score >= 30:
            risk_level = "Medium"
        else:
            risk_level = "Low"
        
        details_lines = [
            f"• Domain: {domain}",
            f"• Uses HTTPS: {'Yes' if features['has_https'] else 'No'}",
            f"• URL Length: {features['url_length']} characters",
            f"• Suspicious TLD: {'Yes' if features['suspicious_tld'] else 'No'}",
            f"• Shortened URL: {'Yes' if features['is_shortened'] else 'No'}",
            f"• Uses IP Address: {'Yes' if features['has_ip'] else 'No'}",
            f"• Multiple Subdomains: {'Yes' if features['multiple_subdomains'] else 'No'}",
            f"• Suspicious Keywords: {'Yes' if features['suspicious_keywords'] else 'No'}",
        ]
        
        if risk_factors:
            details_lines.append("• Risk Factors:")
            for factor in risk_factors:
                details_lines.append(f"  - {factor}")
        else:
            details_lines.append("• Risk Factors: No significant threats detected")
        
        details = "\n".join(details_lines)
        
        return {
            "threat_score": threat_score,
            "safety_score": safety_score,
            "risk_level": risk_level,
            "details": details,
            "risk_factors": risk_factors
        }
        
    except Exception as e:
        print(f"URL analysis error: {e}")
        return {
            "threat_score": 0,
            "safety_score": 100,
            "risk_level": "Unknown",
            "details": "Analysis failed due to technical error",
            "risk_factors": []
        }

def analyze_email_features(email_text):
    """Analyze email features with real detection"""
    try:
        from_match = re.search(r'From:\s*([^\n]+)', email_text, re.IGNORECASE)
        subject_match = re.search(r'Subject:\s*([^\n]+)', email_text, re.IGNORECASE)
        
        sender = from_match.group(1) if from_match else "Unknown"
        subject = subject_match.group(1) if subject_match else "No Subject"

        # Broad keyword lists to catch real-world phishing language
        suspicious_kw_pattern = re.compile(
            r'\b(urgent|verify|verif(?:y|ied|ication)|password|passwd|security|secure|'
            r'account|suspended|suspend|login|log.?in|signin|sign.?in|confirm|confirmation|'
            r'update|upgrade|validate|validation|credential|credentials|access|'
            r'click here|click below|click the link|follow the link|'
            r'limited time|expires?|expir(?:ing|ed|ation)|deadline|'
            r'winner|won|prize|reward|congratulations|selected|chosen|'
            r'unusual activity|suspicious activity|unauthorized|'
            r'your account|your password|your information|your details|'
            r'reset|reactivate|restore|recover|unlock|unblock|'
            r'OTP|one.time|verification code|2FA|two.factor)\b',
            re.IGNORECASE
        )

        urgency_pattern = re.compile(
            r'\b(immediate(?:ly)?|urgent(?:ly)?|asap|as soon as possible|'
            r'important|action required|attention|'
            r'within \d+\s*(?:hour|hr|minute|min|day)|'
            r'24 hours?|48 hours?|72 hours?|'
            r'right now|act now|respond now|do not delay|'
            r'last chance|final notice|final warning|'
            r'your account will be|will be suspended|will be terminated|'
            r'failure to|if you do not|if you fail)\b',
            re.IGNORECASE
        )

        grammar_pattern = re.compile(
            r'\b(pls\b|plz\b|\bur\b|\bu r\b|accnt|pw\b|'
            r'kindly do the needful|revert back|'
            r'dear customer|dear user|dear account holder|dear valued|'
            r'dear sir or madam|to whom it may concern|'
            r'we are writing to inform|this is to notify|'
            r'your co-?operation|your kind attention|'
            r'inconvenience caused|inconvenience regretted)\b',
            re.IGNORECASE
        )

        financial_pattern = re.compile(
            r'\b(payment|invoice|billing|bill|transaction|'
            r'bank|banking|paypal|stripe|wire transfer|'
            r'credit card|debit card|card number|cvv|'
            r'refund|cashback|cash back|prize money|'
            r'tax|irs|revenue|customs|duty|'
            r'lottery|jackpot|inheritance|beneficiary|'
            r'million dollars?|thousand dollars?|\$\d+)\b',
            re.IGNORECASE
        )

        shortened_url_pattern = re.compile(
            r'(bit\.ly|goo\.gl|tinyurl\.com|t\.co|ow\.ly|is\.gd|'
            r'buff\.ly|rebrand\.ly|short\.io|tiny\.cc|'
            r'cutt\.ly|rb\.gy|shorturl\.at)',
            re.IGNORECASE
        )

        features = {
            "suspicious_keywords": len(suspicious_kw_pattern.findall(email_text)),
            "links_count": len(re.findall(r'https?://[^\s<>"\']+', email_text)),
            "suspicious_domains": len(shortened_url_pattern.findall(email_text)),
            "attachments_mentioned": bool(re.search(
                r'\b(attachment|attached|download|file|document|invoice|statement|'
                r'open the|see the attached|find attached|enclosed)\b',
                email_text, re.IGNORECASE
            )),
            "urgency_words": len(urgency_pattern.findall(email_text)),
            "grammar_errors": len(grammar_pattern.findall(email_text)),
            "financial_terms": len(financial_pattern.findall(email_text)),
            "sender_suspicious": bool(re.search(
                r'@(gmail|yahoo|hotmail|outlook|live|aol|protonmail)\.(com|net|org|co)',
                sender, re.IGNORECASE
            )) if sender != "Unknown" else False,
            "subject_suspicious": bool(re.search(
                r'\b(urgent|security|verify|alert|suspended|locked|action|'
                r'warning|notice|important|confirm|update|reset|unusual|'
                r'winner|prize|congratulations)\b',
                subject, re.IGNORECASE
            )),
            "generic_greeting": bool(re.search(
                r'(dear customer|dear user|dear account holder|dear valued|'
                r'dear sir|dear madam|hello user|hi customer|'
                r'to whom it may concern)',
                email_text, re.IGNORECASE
            )),
        }
        
        threat_score = 0
        risk_factors = []
        
        if features["suspicious_keywords"] > 0:
            threat_score += min(30, features["suspicious_keywords"] * 4)
            risk_factors.append(f"Contains {features['suspicious_keywords']} suspicious keywords")
        
        if features["links_count"] > 0:
            threat_score += min(25, features["links_count"] * 8)
            risk_factors.append(f"Contains {features['links_count']} embedded link(s)")
        
        if features["suspicious_domains"] > 0:
            threat_score += 30
            risk_factors.append("Contains shortened/obfuscated URLs")
        
        if features["attachments_mentioned"]:
            threat_score += 20
            risk_factors.append("Mentions attachments or downloads")
        
        if features["urgency_words"] > 0:
            threat_score += min(25, features["urgency_words"] * 8)
            risk_factors.append("Uses urgent/priority language")
        
        if features["grammar_errors"] > 0:
            threat_score += min(15, features["grammar_errors"] * 5)
            risk_factors.append("Contains informal or suspicious phrasing")
        
        if features["financial_terms"] > 0:
            threat_score += min(20, features["financial_terms"] * 5)
            risk_factors.append("Contains financial terminology")
        
        if features["sender_suspicious"]:
            threat_score += 15
            risk_factors.append("Sender uses a free/public email provider")
        
        if features["subject_suspicious"]:
            threat_score += 10
            risk_factors.append("Suspicious subject line keywords")
        
        if features["generic_greeting"]:
            threat_score += 10
            risk_factors.append("Uses generic/impersonal greeting")
        
        safety_score = max(5, 100 - threat_score)
        
        if threat_score >= 50:
            risk_level = "High"
        elif threat_score >= 25:
            risk_level = "Medium"
        else:
            risk_level = "Low"
        
        details_lines = [
            f"• Sender: {sender}",
            f"• Subject: {subject}",
            f"• Suspicious Keywords: {features['suspicious_keywords']} found",
            f"• Embedded Links: {features['links_count']}",
            f"• Shortened URLs: {features['suspicious_domains']}",
            f"• Urgency Words: {features['urgency_words']}",
            f"• Grammar Issues: {features['grammar_errors']}",
            f"• Financial Terms: {features['financial_terms']}",
            f"• Mentions Attachments: {'Yes' if features['attachments_mentioned'] else 'No'}",
            f"• Generic Greeting: {'Yes' if features['generic_greeting'] else 'No'}",
        ]
        
        if risk_factors:
            details_lines.append("• Risk Factors:")
            for factor in risk_factors:
                details_lines.append(f"  - {factor}")
        else:
            details_lines.append("• Risk Factors: No significant threats detected")
        
        details = "\n".join(details_lines)
        
        return {
            "threat_score": threat_score,
            "safety_score": safety_score,
            "risk_level": risk_level,
            "details": details,
            "risk_factors": risk_factors,
            "features": {
                "sender": sender,
                "subject": subject,
                "suspicious_keywords": features["suspicious_keywords"],
                "links_count": features["links_count"],
                "shortened_urls": features["suspicious_domains"],
                "urgency_words": features["urgency_words"],
                "grammar_errors": features["grammar_errors"],
                "financial_terms": features["financial_terms"],
                "attachments_mentioned": features["attachments_mentioned"],
                "generic_greeting": features["generic_greeting"],
                "sender_suspicious": features["sender_suspicious"],
                "subject_suspicious": features["subject_suspicious"],
            }
        }
        
    except Exception as e:
        print(f"Email analysis error: {e}")
        return {
            "threat_score": 0,
            "safety_score": 100,
            "risk_level": "Unknown",
            "details": "Analysis failed due to technical error",
            "risk_factors": [],
            "features": {}
        }

def upload_to_virustotal(file_path):
    """Upload file to VirusTotal for scanning using API v3"""
    try:
        with open(file_path, 'rb') as file:
            files = {'file': (os.path.basename(file_path), file)}
            headers = {
                'x-apikey': VIRUSTOTAL_API_KEY
            }
            
            response = requests.post(
                VIRUSTOTAL_UPLOAD_URL, 
                files=files, 
                headers=headers,
                timeout=60
            )
            
            if response.status_code == 200:
                result = response.json()
                # v3 API returns analysis ID in data.id
                return {
                    'response_code': 1,
                    'resource': result['data']['id']
                }
            elif response.status_code == 429:
                return {'error': 'API rate limit exceeded. Please try again later.'}
            elif response.status_code == 401:
                return {'error': 'Invalid API key. Please check your VirusTotal API configuration.'}
            else:
                return {'error': f'API returned status code {response.status_code}: {response.text}'}
                
    except Exception as e:
        return {'error': f'Upload failed: {str(e)}'}

def get_virustotal_report(analysis_id):
    """Get scan report from VirusTotal using API v3"""
    try:
        headers = {
            'x-apikey': VIRUSTOTAL_API_KEY
        }
        
        response = requests.get(
            f'{VIRUSTOTAL_ANALYSIS_URL}{analysis_id}',
            headers=headers,
            timeout=15
        )
        
        if response.status_code == 200:
            result = response.json()
            data = result.get('data', {})
            attributes = data.get('attributes', {})
            
            # Convert v3 response to v2-like format for compatibility
            stats = attributes.get('stats', {})
            return {
                'response_code': 1 if attributes.get('status') == 'completed' else -2,
                'positives': stats.get('malicious', 0) + stats.get('suspicious', 0),
                'total': sum(stats.values()) if stats else 0,
                'scans': attributes.get('results', {}),
                'scan_date': attributes.get('date', ''),
                'permalink': f"https://www.virustotal.com/gui/file-analysis/{analysis_id}",
                'sha256': attributes.get('sha256', ''),
                'md5': attributes.get('md5', ''),
                'status': attributes.get('status', 'queued')
            }
        elif response.status_code == 429:
            return {'error': 'API rate limit exceeded'}
        elif response.status_code == 401:
            return {'error': 'Invalid API key'}
        else:
            return {'error': f'API returned status code {response.status_code}'}
            
    except Exception as e:
        return {'error': f'Failed to get report: {str(e)}'}

def poll_virustotal_results(analysis_id, max_attempts=15, delay=8):
    """Poll VirusTotal for scan results using API v3"""
    for attempt in range(max_attempts):
        report = get_virustotal_report(analysis_id)
        
        if 'error' in report:
            return report
        
        # Check if analysis is completed
        if report.get('response_code') == 1:
            return report
        
        # If still queued or in progress, wait and retry
        if attempt < max_attempts - 1:
            time.sleep(delay)
    
    return {'error': 'Scan timeout - file is still being processed. Please try again later.'}

def format_file_size(bytes):
    """Format file size in human readable format"""
    if bytes == 0:
        return '0 Bytes'
    k = 1024
    sizes = ['Bytes', 'KB', 'MB', 'GB']
    i = max(0, min(len(sizes)-1, int((len(str(bytes))-1)/3)))
    return f"{bytes/(k**i):.2f} {sizes[i]}"

def analyze_file_locally(file_path, filename, file_size):
    """Local file analysis based on real file characteristics"""
    file_extension = filename.lower().split('.')[-1] if '.' in filename else 'unknown'
    file_size_formatted = format_file_size(file_size)
    
    high_risk_extensions = {'exe', 'bat', 'cmd', 'com', 'scr', 'msi', 'pif', 'application', 'gadget', 'dmg', 'app'}
    medium_risk_extensions = {'js', 'vbs', 'wsf', 'jar', 'zip', 'rar', '7z', 'iso', 'tar', 'gz'}
    script_extensions = {'ps1', 'sh', 'bash', 'py', 'pl', 'rb', 'php'}
    document_extensions = {'pdf', 'doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx'}
    
    risk_factors = []
    threat_score = 0
    
    if file_extension in high_risk_extensions:
        threat_score = 75
        risk_level = "High"
        prediction_text = "High Risk File Type"
        risk_factors.append("Executable file type - can run system commands")
        risk_factors.append("Potential for malware or system modification")
    elif file_extension in medium_risk_extensions:
        threat_score = 45
        risk_level = "Medium"
        prediction_text = "Moderate Risk File Type"
        risk_factors.append("Archive or compressed file - may contain hidden content")
        risk_factors.append("Requires extraction to assess fully")
    elif file_extension in script_extensions:
        threat_score = 60
        risk_level = "Medium"
        prediction_text = "Script File Type"
        risk_factors.append("Script file - can execute commands")
        risk_factors.append("May contain malicious code")
    elif file_extension in document_extensions:
        threat_score = 25
        risk_level = "Low"
        prediction_text = "Document File"
        risk_factors.append("Document file - may contain macros or embedded objects")
    else:
        threat_score = 10
        risk_level = "Low"
        prediction_text = "Likely Safe File Type"
        risk_factors.append("Common file format")
        risk_factors.append("Low inherent execution risk")
    
    if file_size > 100 * 1024 * 1024:
        threat_score += 15
        risk_factors.append("Unusually large file size")
    elif file_size < 100:
        threat_score += 10
        risk_factors.append("Suspiciously small file size")
    
    safety_score = max(5, 100 - threat_score)
    
    details_lines = [
        f"• File Type: {file_extension.upper()}",
        f"• File Size: {file_size_formatted}",
        f"• Analysis: Local heuristic analysis",
    ]
    
    if risk_factors:
        details_lines.append("• Risk Factors:")
        for factor in risk_factors:
            details_lines.append(f"  - {factor}")
    
    details_lines.append("• Note: For comprehensive scanning, use VirusTotal when available")
    
    details = "\n".join(details_lines)
    
    return {
        "prediction": prediction_text,
        "score": safety_score,
        "risk_level": risk_level,
        "details": details,
        "filename": filename,
        "file_size": file_size,
        "local_analysis": True,
        "note": "VirusTotal unavailable - using local analysis",
        "positives": 0,
        "total": 0,
        "threat_percentage": "0.0%"
    }

# Debug route for profile pictures
@app.route("/debug-profile-pic")
@login_required
def debug_profile_pic():
    user = mongo.db.users.find_one({'_id': ObjectId(session['user_id'])})
    profile_pics_dir = os.path.join(app.config['UPLOAD_FOLDER'], 'profile_pictures')
    
    debug_info = {
        'user_id': session['user_id'],
        'profile_picture_in_db': user.get('profile_picture'),
        'profile_picture_in_session': session.get('profile_picture'),
        'upload_directory_exists': os.path.exists(profile_pics_dir),
        'files_in_directory': os.listdir(profile_pics_dir) if os.path.exists(profile_pics_dir) else []
    }
    
    return jsonify(debug_info)

@app.route("/remove-profile-picture", methods=['POST'])
@login_required
def remove_profile_picture():
    try:
        user = mongo.db.users.find_one({'_id': ObjectId(session['user_id'])})
        current_picture = user.get('profile_picture')
        
        if current_picture:
            # Delete the physical file
            profile_pics_dir = os.path.join(app.config['UPLOAD_FOLDER'], 'profile_pictures')
            file_path = os.path.join(profile_pics_dir, current_picture)
            
            if os.path.exists(file_path):
                os.remove(file_path)
            
            # Update database
            mongo.db.users.update_one(
                {'_id': ObjectId(session['user_id'])},
                {'$set': {'profile_picture': None}}
            )
            
            # Update session
            session['profile_picture'] = None
            
            flash('Profile picture removed successfully!', 'success')
        else:
            flash('No profile picture to remove', 'info')
            
    except Exception as e:
        print(f"Error removing profile picture: {e}")
        flash('Error removing profile picture', 'error')
    
    return redirect(url_for('profile'))

# ---------------- Threat Intelligence API ----------------

def get_threat_stats():
    """Query MongoDB analysis collection and return aggregated threat statistics."""
    try:
        threat_filter = {'$or': [
            {'prediction': {'$regex': 'phishing', '$options': 'i'}},
            {'risk_level': {'$in': ['High', 'Critical']}}
        ]}

        total_scans = mongo.db.analysis.count_documents({})
        total_threats = mongo.db.analysis.count_documents(threat_filter)

        cutoff = datetime.utcnow() - timedelta(hours=24)
        threats_24h = mongo.db.analysis.count_documents({
            **threat_filter,
            'created_at': {'$gte': cutoff}
        })

        # Top 5 targeted domains from URL-type threats
        url_docs = list(mongo.db.analysis.find(
            {'type': 'url', **threat_filter},
            {'content': 1}
        ))
        domain_counts = {}
        for doc in url_docs:
            try:
                registered = tldextract.extract(doc.get('content', '')).registered_domain
                if registered:
                    domain_counts[registered] = domain_counts.get(registered, 0) + 1
            except Exception:
                pass
        top_domains = sorted(domain_counts.items(), key=lambda x: x[1], reverse=True)[:5]
        top_domains = [{'domain': d, 'count': c} for d, c in top_domains]

        return {
            'total_scans': total_scans,
            'total_threats': total_threats,
            'threats_24h': threats_24h,
            'top_domains': top_domains,
        }
    except Exception as e:
        print(f"Error in get_threat_stats: {e}")
        return {'total_scans': 0, 'total_threats': 0, 'threats_24h': 0, 'top_domains': []}


def get_threat_trends():
    """Return daily threat counts for the past 30 days and per-type counts."""
    try:
        today = datetime.utcnow().date()
        date_range = [(today - timedelta(days=i)).isoformat() for i in range(29, -1, -1)]
        window_start = datetime.utcnow() - timedelta(days=30)

        threat_filter = {
            '$or': [
                {'prediction': {'$regex': 'phishing', '$options': 'i'}},
                {'risk_level': {'$in': ['High', 'Critical']}}
            ],
            'created_at': {'$gte': window_start}
        }

        docs = list(mongo.db.analysis.find(threat_filter, {'created_at': 1, 'type': 1}))

        daily_map = {}
        type_map = {'url': 0, 'email': 0, 'file': 0}
        for doc in docs:
            dt = doc.get('created_at')
            if isinstance(dt, datetime):
                day = dt.date().isoformat()
                daily_map[day] = daily_map.get(day, 0) + 1
            t = doc.get('type', '')
            if t in type_map:
                type_map[t] += 1

        daily = [{'date': d, 'count': daily_map.get(d, 0)} for d in date_range]
        return {'daily': daily, 'by_type': type_map}
    except Exception as e:
        print(f"Error in get_threat_trends: {e}")
        today = datetime.utcnow().date()
        date_range = [(today - timedelta(days=i)).isoformat() for i in range(29, -1, -1)]
        return {'daily': [{'date': d, 'count': 0} for d in date_range], 'by_type': {'url': 0, 'email': 0, 'file': 0}}


@app.route("/api/threat-trends")
def api_threat_trends():
    if not session.get('user_id'):
        return jsonify({'error': 'Unauthorized'}), 401
    return jsonify(get_threat_trends())


def get_trending_campaigns():
    """Groups URL-type threat records by registered domain within a 7-day window."""
    try:
        from collections import Counter
        window_start = datetime.utcnow() - timedelta(days=7)
        docs = list(mongo.db.analysis.find(
            {
                'type': 'url',
                '$or': [
                    {'prediction': {'$regex': 'phishing', '$options': 'i'}},
                    {'risk_level': {'$in': ['High', 'Critical']}}
                ],
                'created_at': {'$gte': window_start}
            },
            {'content': 1, 'risk_level': 1, 'created_at': 1}
        ).sort('created_at', 1))

        domain_records = {}
        for doc in docs:
            extracted = tldextract.extract(doc.get('content') or '')
            domain = f"{extracted.domain}.{extracted.suffix}" if extracted.domain and extracted.suffix else None
            if not domain:
                continue
            if domain not in domain_records:
                domain_records[domain] = []
            dt = doc.get('created_at')
            ts = dt.strftime('%Y-%m-%d %H:%M:%S') if isinstance(dt, datetime) else str(dt)
            domain_records[domain].append({'risk_level': doc.get('risk_level'), 'created_at': ts})

        campaigns = []
        for domain, records in domain_records.items():
            if len(records) < 2:
                continue
            risk_counts = Counter(r['risk_level'] for r in records if r['risk_level'])
            dominant_risk = risk_counts.most_common(1)[0][0] if risk_counts else 'Low'
            timestamps = [r['created_at'] for r in records]
            campaigns.append({
                'domain': domain,
                'count': len(records),
                'first_seen': min(timestamps),
                'last_seen': max(timestamps),
                'dominant_risk_level': dominant_risk,
            })

        campaigns.sort(key=lambda c: c['count'], reverse=True)
        return campaigns[:10]
    except Exception as e:
        print(f"Error in get_trending_campaigns: {e}")
        return []


@app.route("/api/trending-campaigns")
def api_trending_campaigns():
    if not session.get('user_id'):
        return jsonify({'error': 'Unauthorized'}), 401
    return jsonify(get_trending_campaigns())


def get_recent_threats():
    """Returns the 20 most recent High/Critical risk records."""
    try:
        docs = list(mongo.db.analysis.find(
            {'risk_level': {'$in': ['High', 'Critical']}},
            {'type': 1, 'content': 1, 'risk_level': 1, 'score': 1, 'created_at': 1, 'details': 1}
        ).sort('created_at', -1).limit(20))

        results = []
        for doc in docs:
            content = doc.get('content') or ''
            dt = doc.get('created_at')
            created_at = dt.strftime('%Y-%m-%d %H:%M:%S') if isinstance(dt, datetime) else str(dt)
            results.append({
                'type': doc.get('type'),
                'content': content[:80],
                'full_content': content,
                'risk_level': doc.get('risk_level'),
                'score': doc.get('score'),
                'created_at': created_at,
                'details': doc.get('details'),
            })
        return results
    except Exception as e:
        print(f"Error in get_recent_threats: {e}")
        return []


@app.route("/api/recent-threats")
def api_recent_threats():
    if not session.get('user_id'):
        return jsonify({'error': 'Unauthorized'}), 401
    return jsonify(get_recent_threats())


# ---------------- Threat Map ----------------
_geo_cache = {}

def get_threat_map():
    """Resolve URL-type threat domains to geographic locations and aggregate by country."""
    try:
        docs = list(mongo.db.analysis.find(
            {
                'type': 'url',
                '$or': [
                    {'prediction': {'$regex': 'phishing', '$options': 'i'}},
                    {'risk_level': {'$in': ['High', 'Critical']}}
                ]
            },
            {'content': 1}
        ))
    except Exception as e:
        print(f"Error querying threat map data: {e}")
        return []

    country_data = {}

    for doc in docs:
        content = doc.get('content') or ''
        try:
            extracted = tldextract.extract(content)
            domain = extracted.registered_domain or extracted.domain
            if not domain:
                continue
        except Exception:
            continue

        if domain in _geo_cache:
            geo = _geo_cache[domain]
        else:
            try:
                resp = requests.get(
                    f"http://ip-api.com/json/{domain}?fields=status,country,countryCode,lat,lon",
                    timeout=5
                )
                data = resp.json()
                if data.get('status') == 'success':
                    geo = {
                        'country_code': data['countryCode'],
                        'country_name': data['country'],
                        'lat': data['lat'],
                        'lon': data['lon'],
                    }
                else:
                    geo = None
                _geo_cache[domain] = geo
            except Exception:
                _geo_cache[domain] = None
                continue

        if geo is None:
            continue

        cc = geo['country_code']
        if cc not in country_data:
            country_data[cc] = {
                'country_code': cc,
                'country_name': geo['country_name'],
                'lat': geo['lat'],
                'lon': geo['lon'],
                'count': 0,
            }
        country_data[cc]['count'] += 1

    return list(country_data.values())


@app.route("/api/threat-map")
def api_threat_map():
    if not session.get('user_id'):
        return jsonify({'error': 'Unauthorized'}), 401
    return jsonify(get_threat_map())


@app.route("/api/threat-stats")
def api_threat_stats():
    if not session.get('user_id'):
        return jsonify({'error': 'Unauthorized'}), 401

    stats = get_threat_stats()

    if session.get('is_admin'):
        try:
            pipeline = [
                {'$match': {'$or': [
                    {'prediction': {'$regex': 'phishing', '$options': 'i'}},
                    {'risk_level': {'$in': ['High', 'Critical']}}
                ]}},
                {'$group': {'_id': '$user_id', 'count': {'$sum': 1}}}
            ]
            by_user = {doc['_id']: doc['count'] for doc in mongo.db.analysis.aggregate(pipeline)}
            stats['by_user'] = by_user
        except Exception as e:
            print(f"Error fetching by_user breakdown: {e}")
            stats['by_user'] = {}

    return jsonify(stats)


# ---------------- RAG Chatbot ----------------

# Knowledge base: each entry has keywords (for retrieval) and a response
KNOWLEDGE_BASE = [
    {
        "keywords": ["what is phishing", "define phishing", "phishing meaning", "phishing attack"],
        "topic": "phishing_definition",
        "response": "Phishing is a cyberattack where attackers impersonate trusted entities — banks, tech companies, or colleagues — to trick victims into revealing passwords, credit card numbers, or other sensitive data. It's delivered via email, SMS, fake websites, or phone calls."
    },
    {
        "keywords": ["types of phishing", "kinds of phishing", "phishing categories", "different phishing"],
        "topic": "phishing_types",
        "response": "There are several phishing variants:\n• **Spear Phishing** — targeted attacks using personal info about the victim\n• **Whaling** — spear phishing aimed at executives (CEO, CFO)\n• **Smishing** — phishing via SMS text messages\n• **Vishing** — voice/phone-based phishing\n• **Clone Phishing** — duplicating a legitimate email with malicious links\n• **Pharming** — redirecting DNS to fake websites without user interaction"
    },
    {
        "keywords": ["spear phishing", "targeted phishing", "spear attack"],
        "topic": "spear_phishing",
        "response": "Spear phishing is a highly targeted attack. Unlike generic phishing blasts, attackers research the victim — using their name, job title, colleagues, or recent activity — to craft convincing messages. It accounts for 65% of all targeted attacks and is far more dangerous than bulk phishing."
    },
    {
        "keywords": ["whaling", "ceo fraud", "executive phishing", "business email compromise", "bec"],
        "topic": "whaling",
        "response": "Whaling targets high-value individuals like CEOs, CFOs, or board members. Attackers craft highly personalized emails that appear to come from trusted sources, often requesting wire transfers or sensitive data. Business Email Compromise (BEC) is a related scam costing businesses billions annually."
    },
    {
        "keywords": ["smishing", "sms phishing", "text message phishing", "text scam"],
        "topic": "smishing",
        "response": "Smishing uses SMS text messages to deliver phishing attacks. Common tactics include fake delivery notifications, bank alerts, or prize claims with malicious links. Never click links in unexpected texts — go directly to the official website instead."
    },
    {
        "keywords": ["vishing", "voice phishing", "phone phishing", "phone scam", "call scam"],
        "topic": "vishing",
        "response": "Vishing (voice phishing) uses phone calls where attackers impersonate banks, government agencies, or tech support. They create urgency to extract personal info or remote access. Legitimate organizations never ask for passwords or OTPs over the phone."
    },
    {
        "keywords": ["how to detect phishing", "identify phishing", "spot phishing", "recognize phishing", "phishing signs", "red flags"],
        "topic": "detection",
        "response": "Key phishing red flags:\n• Urgent or threatening language ('Your account will be suspended!')\n• Sender email doesn't match the claimed organization\n• Generic greetings like 'Dear Customer' instead of your name\n• Suspicious or misspelled URLs (paypa1.com vs paypal.com)\n• Requests for passwords, OTPs, or financial info\n• Unexpected attachments\n• Poor grammar and spelling\n• Mismatched or suspicious links (hover before clicking)"
    },
    {
        "keywords": ["url scanner", "check url", "scan url", "url detection", "analyze url", "url analysis"],
        "topic": "url_scanner",
        "response": "PhishShield's URL Scanner analyzes any web address for phishing indicators using machine learning + feature analysis. It checks for:\n• IP-based URLs (instead of domain names)\n• Suspicious TLDs (.tk, .ml, .xyz)\n• URL shorteners hiding real destinations\n• Suspicious keywords in the domain\n• Missing HTTPS encryption\n• Excessive subdomains\nPaste any URL in the scanner to get an instant risk score."
    },
    {
        "keywords": ["email analyzer", "email detection", "check email", "scan email", "email analysis", "phishing email"],
        "topic": "email_analyzer",
        "response": "PhishShield's Email Analyzer uses a fine-tuned DistilBERT transformer model trained on phishing datasets. It analyzes:\n• Email content and tone\n• Urgency and threat language\n• Embedded links and shortened URLs\n• Suspicious keywords and financial terms\n• Generic greetings\nPaste the full email text to get an AI-powered verdict with confidence score."
    },
    {
        "keywords": ["file scanner", "scan file", "check file", "file analysis", "virustotal", "malware scan"],
        "topic": "file_scanner",
        "response": "PhishShield's File Scanner submits files to VirusTotal, which scans them with 70+ antivirus engines simultaneously. You get:\n• Detection ratio (e.g., 3/72 engines flagged it)\n• File hashes (MD5, SHA1, SHA256)\n• Per-engine results from vendors like Kaspersky, Microsoft, Bitdefender\n• Risk level and recommendation\nSupported formats: PDF, DOC, DOCX, ZIP, images, and more."
    },
    {
        "keywords": ["safe browsing", "browse safely", "online safety", "internet safety", "stay safe online"],
        "topic": "safe_browsing",
        "response": "Safe browsing tips:\n• Always verify HTTPS and the padlock icon before entering data\n• Check the full URL — not just the domain name\n• Avoid clicking links in emails; type addresses directly\n• Use a reputable browser with phishing protection (Chrome, Firefox, Edge)\n• Keep your browser and OS updated\n• Use a VPN on public Wi-Fi\n• Enable Safe Browsing in your browser settings"
    },
    {
        "keywords": ["password security", "strong password", "password tips", "password manager", "secure password"],
        "topic": "passwords",
        "response": "Password best practices:\n• Use at least 16 characters with mixed case, numbers, and symbols\n• Never reuse passwords across sites\n• Use a password manager (Bitwarden, 1Password, KeePass)\n• Enable two-factor authentication (2FA) everywhere\n• Never share passwords via email or chat\n• Change passwords immediately if a breach is suspected\n• Avoid personal info (birthdays, names) in passwords"
    },
    {
        "keywords": ["two factor", "2fa", "mfa", "multi factor", "authenticator", "otp"],
        "topic": "two_factor",
        "response": "Two-Factor Authentication (2FA) adds a second verification step beyond your password. Even if attackers steal your password, they can't log in without the second factor. Use authenticator apps (Google Authenticator, Authy) over SMS when possible — SIM swapping can compromise SMS-based 2FA. Enable 2FA on email, banking, and social media accounts first."
    },
    {
        "keywords": ["incident response", "got phished", "clicked phishing link", "what to do phishing", "phishing victim", "compromised"],
        "topic": "incident_response",
        "response": "If you clicked a phishing link or entered credentials:\n1. **Disconnect** from the internet immediately\n2. **Change passwords** for the affected account and any reused passwords\n3. **Enable 2FA** on the compromised account\n4. **Notify** your bank if financial info was shared\n5. **Scan** your device with antivirus software\n6. **Report** the phishing to your IT team or to reportphishing@apwg.org\n7. **Monitor** your accounts for suspicious activity\n8. **Check** haveibeenpwned.com to see if your email was in a breach"
    },
    {
        "keywords": ["phishshield", "about phishshield", "what is phishshield", "how does phishshield work", "features"],
        "topic": "about_phishshield",
        "response": "PhishShield is an AI-powered cybersecurity platform with three core detection tools:\n• **URL Scanner** — ML model + feature analysis for phishing URLs\n• **Email Analyzer** — DistilBERT transformer model for phishing email detection\n• **File Scanner** — VirusTotal integration with 70+ antivirus engines\n\nAdditional features: Threat Intelligence Dashboard with live global threat feeds, scan history, user profiles, and admin panel. Built with Flask, MongoDB, Firebase Auth, and SQLite."
    },
    {
        "keywords": ["threat intelligence", "threat dashboard", "global threats", "threat feed", "cyber threats"],
        "topic": "threat_intelligence",
        "response": "PhishShield's Threat Intelligence Dashboard aggregates real-time global threat data including:\n• Live phishing campaign feeds\n• Geographic threat distribution map\n• Attack type breakdown (phishing, malware, ransomware)\n• Recent threat indicators and IOCs\n• Trending attack vectors\nAccess it from your dashboard or the navigation bar."
    },
    {
        "keywords": ["ransomware", "what is ransomware", "ransomware attack"],
        "topic": "ransomware",
        "response": "Ransomware is malware that encrypts your files and demands payment for the decryption key. It often arrives via phishing emails with malicious attachments. Prevention: keep backups (3-2-1 rule), patch systems regularly, use email filtering, and never pay the ransom — it doesn't guarantee file recovery."
    },
    {
        "keywords": ["malware", "what is malware", "types of malware", "virus trojan"],
        "topic": "malware",
        "response": "Malware (malicious software) includes:\n• **Viruses** — self-replicating code that attaches to files\n• **Trojans** — disguised as legitimate software\n• **Ransomware** — encrypts files for ransom\n• **Spyware** — silently monitors activity\n• **Keyloggers** — records keystrokes to steal credentials\n• **Rootkits** — hides deep in the OS\nPhishShield's File Scanner can detect many malware types via VirusTotal."
    },
    {
        "keywords": ["social engineering", "manipulation", "pretexting", "baiting"],
        "topic": "social_engineering",
        "response": "Social engineering exploits human psychology rather than technical vulnerabilities. Common techniques:\n• **Pretexting** — fabricating a scenario to extract info\n• **Baiting** — leaving infected USB drives or fake downloads\n• **Quid pro quo** — offering something in exchange for info\n• **Tailgating** — physically following someone into a secure area\nThe best defense is security awareness training and a healthy skepticism."
    },
    {
        "keywords": ["history", "scan history", "past scans", "previous results", "my scans"],
        "topic": "history",
        "response": "Your scan history is available on the History page. It shows all your past URL, email, and file scans with timestamps, predictions, risk levels, and detailed analysis results. You can access it from the navigation bar or your dashboard."
    },
    {
        "keywords": ["hello", "hi", "hey", "greetings", "good morning", "good evening"],
        "topic": "greeting",
        "response": "Hey there! I'm the PhishShield Assistant. I can help you with:\n• Understanding phishing attacks and how to spot them\n• Using PhishShield's URL, email, and file scanners\n• Cybersecurity tips and best practices\n• Incident response if you've been targeted\n\nWhat would you like to know?"
    },
    {
        "keywords": ["thank", "thanks", "thank you", "helpful", "great"],
        "topic": "thanks",
        "response": "Happy to help! Stay vigilant online — when in doubt, scan it with PhishShield before clicking. Is there anything else you'd like to know about cybersecurity?"
    },
    # ── PhishShield website-specific knowledge ──
    {
        "keywords": ["team", "who made", "who built", "developers", "creators", "authors", "people behind"],
        "topic": "team",
        "response": "PhishShield was built by a four-person team:\n• **Suraj Alam** — Lead Developer\n• **Hemant Koli** — Security Analyst\n• **Aman Jankar** — Data Scientist\n• **Prathamesh Golhar** — Backend Engineer\n\nTogether they designed and built the full platform — from the ML models to the UI."
    },
    {
        "keywords": ["mission", "goal", "purpose", "why phishshield", "vision", "objective"],
        "topic": "mission",
        "response": "PhishShield's mission is to make advanced cybersecurity accessible to everyone. It combines machine learning models trained on millions of phishing examples with real-time threat intelligence to deliver instant, accurate results — for both individuals and organizations."
    },
    {
        "keywords": ["accuracy", "how accurate", "performance", "precision", "detection rate", "99"],
        "topic": "accuracy",
        "response": "PhishShield achieves a **99.8% accuracy rate** on phishing detection. The email analyzer uses a fine-tuned DistilBERT model, while the URL scanner combines a Scikit-learn classifier with 17+ heuristic feature checks. Results are delivered in under **0.1 seconds** for URLs and emails."
    },
    {
        "keywords": ["technology", "tech stack", "built with", "framework", "how is it built", "architecture"],
        "topic": "tech_stack",
        "response": "PhishShield's technology stack:\n• **Python / Flask** — Backend web framework\n• **DistilBERT** — Transformer model for email phishing detection\n• **Scikit-learn** — URL classification model\n• **MongoDB + SQLite** — User profiles and analysis history\n• **Firebase Auth** — Authentication and security\n• **VirusTotal API** — File threat scanning with 70+ engines\n• **Tailwind CSS** — Frontend styling"
    },
    {
        "keywords": ["distilbert", "bert", "transformer", "nlp model", "email model", "ai model"],
        "topic": "distilbert",
        "response": "PhishShield's email analyzer uses **DistilBERT**, a lightweight transformer model distilled from BERT. It was fine-tuned on a large phishing email dataset and can classify email content as phishing or legitimate with high confidence. The model runs locally — your email content is never sent to external services."
    },
    {
        "keywords": ["signup", "register", "create account", "sign up", "join", "get started"],
        "topic": "signup",
        "response": "To create a PhishShield account, click **Get Started** on the homepage or go to /signup. You can register with:\n• **Email + Password** via Firebase Authentication\n• **Google Sign-In** for one-click access\n\nOnce registered, you get full access to the URL Scanner, Email Analyzer, File Scanner, Threat Dashboard, and scan history."
    },
    {
        "keywords": ["login", "sign in", "log in", "access account", "forgot password"],
        "topic": "login",
        "response": "Log in at /login using your email/password or Google account. If you forget your password, use the **Forgot Password** link on the login page — Firebase will send a reset email. Admin login uses a separate bcrypt-authenticated flow."
    },
    {
        "keywords": ["profile", "account settings", "update profile", "change password", "profile picture"],
        "topic": "profile",
        "response": "Your profile page (/profile) lets you:\n• Update your display name and email\n• Change your password\n• Upload a profile picture\n• Add your phone number and company\n\nAccess it from the top-right user menu → Profile Settings."
    },
    {
        "keywords": ["admin", "admin panel", "admin access", "admin features", "admin dashboard"],
        "topic": "admin",
        "response": "The PhishShield admin panel (/admin) is accessible only to the admin account. It provides:\n• Full user management (view all registered users)\n• Complete analysis history across all users\n• User activity breakdown by scan type\n\nAdmin login uses bcrypt authentication, separate from Firebase."
    },
    {
        "keywords": ["statistics", "stats", "how many scans", "total scans", "1 million", "usage"],
        "topic": "stats",
        "response": "PhishShield has analyzed over **1 million URLs** since launch. The platform operates **24/7** with no downtime, delivering results in under **0.1 seconds**. Your personal scan stats (URLs, emails, files) are shown on your dashboard."
    },
    {
        "keywords": ["contact", "support", "help", "reach out", "get help", "contact us"],
        "topic": "contact",
        "response": "You can reach the PhishShield team via the **Contact** page (/contact). Fill in your name, email, and message and the team will get back to you. For urgent security concerns, use the contact form and mark your message as high priority."
    },
    {
        "keywords": ["free", "pricing", "cost", "paid", "subscription", "plan"],
        "topic": "pricing",
        "response": "PhishShield is currently **free to use**. Simply create an account to get full access to all three detection tools (URL Scanner, Email Analyzer, File Scanner), the Threat Intelligence Dashboard, and your complete scan history."
    },
    {
        "keywords": ["privacy", "data", "my data", "stored", "security of data", "gdpr"],
        "topic": "privacy",
        "response": "PhishShield takes data privacy seriously:\n• Passwords are hashed with **bcrypt** — never stored in plain text\n• Authentication is handled by **Firebase** (Google's secure auth platform)\n• Email content analyzed locally — not sent to third parties\n• Scan history is tied to your account and only visible to you (and admins)\n• File uploads are deleted immediately after VirusTotal scanning"
    },
    {
        "keywords": ["how to use", "get started", "tutorial", "guide", "walkthrough", "steps"],
        "topic": "how_to_use",
        "response": "Getting started with PhishShield:\n1. **Sign up** at /signup (free)\n2. **Dashboard** — your home base with stats and tool shortcuts\n3. **URL Scanner** — paste any suspicious link and click Scan\n4. **Email Analyzer** — paste full email text for AI analysis\n5. **File Scanner** — upload a file (up to 32MB) for VirusTotal scanning\n6. **History** — review all your past scans\n7. **Threat Dashboard** — explore global threat intelligence"
    },
]

def rag_retrieve(query: str, top_k: int = 2) -> list:
    """Simple keyword-overlap retrieval — returns top_k most relevant knowledge entries."""
    query_lower = query.lower()
    query_words = set(re.findall(r'\b\w+\b', query_lower))

    scored = []
    for entry in KNOWLEDGE_BASE:
        score = 0
        for kw in entry["keywords"]:
            kw_words = set(re.findall(r'\b\w+\b', kw.lower()))
            overlap = len(query_words & kw_words)
            # Bonus for full keyword phrase match
            if kw.lower() in query_lower:
                overlap += 3
            score = max(score, overlap)
        if score > 0:
            scored.append((score, entry))

    scored.sort(key=lambda x: x[0], reverse=True)
    return [e for _, e in scored[:top_k]]


def rag_generate(query: str, retrieved: list) -> str:
    """Compose a response from retrieved knowledge chunks."""
    if not retrieved:
        return (
            "I don't have specific information on that topic. "
            "Try asking about phishing types, how to detect phishing, "
            "safe browsing, password security, or how to use PhishShield's tools."
        )

    if len(retrieved) == 1:
        return retrieved[0]["response"]

    # If multiple chunks retrieved, pick the highest-relevance one
    # (already sorted by score, so first is best)
    return retrieved[0]["response"]


@app.route("/api/chat", methods=["POST"])
@login_required
@limiter.limit("30 per minute")
def chat():
    """RAG-based chatbot endpoint."""
    data = request.get_json()
    if not data:
        return jsonify({"error": "No data provided"}), 400

    query = sanitize_text(data.get("message", "").strip(), max_length=500)
    if not query:
        return jsonify({"error": "Empty message"}), 400

    retrieved = rag_retrieve(query)
    reply = rag_generate(query, retrieved)

    # Simulate realistic "thinking" time (3–5s)
    import random
    time.sleep(random.uniform(3.0, 5.0))

    return jsonify({"reply": reply})


if __name__ == "__main__":
    print("🚀 Starting PhishShield Application...")
    print("🌐 Access the application at: http://localhost:8000")
    print("📧 Test email configuration at: http://localhost:8000/test-email")
    print("🐛 Debug profile pictures at: http://localhost:8000/debug-profile-pic")
    app.run(host="0.0.0.0", port=8000, debug=True)