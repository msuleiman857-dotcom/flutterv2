import os
import re
import struct
import time
import math
import eventlet.tpool
os.environ['EVENTLET_NO_GREENDNS'] = 'yes'
import eventlet
eventlet.monkey_patch()

import hmac
import hashlib
import logging
import json
from datetime import datetime, timedelta, timezone
import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed
import base64
import secrets
from urllib.parse import urlencode

import boto3
from flask import Flask, request, jsonify, render_template
from flask_limiter import Limiter
from flask_socketio import SocketIO
from flask_limiter.util import get_remote_address
import requests
from dotenv import load_dotenv
from flask_cors import CORS
import firebase_admin
from firebase_admin import credentials, messaging, storage
from firebase_admin import auth as firebase_auth
from flask_jwt_extended import JWTManager, create_access_token, jwt_required, get_jwt_identity, get_jwt, verify_jwt_in_request
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.exceptions import InvalidSignature
from flask import redirect, session, abort, Response
from werkzeug.middleware.proxy_fix import ProxyFix
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

from database_connector import generate_reset_code
from email_security import send_reset_email, send_verify_email
from security import (
    hash_password, is_valid_email_format, is_valid_username,
    verify_bot_token, generate_pow_challenge, verify_pow, is_suspicious_request,
    dummy_verify, verify_password
)

load_dotenv(os.path.expanduser("~/flas/.env"))

WEBHOOK_PUBLIC_KEY = os.getenv("WEBHOOK_PUBLIC_KEY")
SUPPORT_EMAIL = os.getenv('SUPPORT_EMAIL')
FLASK_SECRET_KEY = os.getenv("FLASK_SECRET_KEY")
BRIDGE_KEY = os.getenv("BRIDGE_KEY")
ENCRYPTION_KEY = os.getenv("ENCRYPTION_KEY")
KORA_API = (os.getenv('KORA_API'))
PREMIUM_PRICE = int(os.getenv('PREMIUM_PRICE_NAIRA'))
PREMIUM_DAYS = int(os.getenv('PREMIUM_DAYS'))
PUBLIC_URL = (os.getenv('PUBLIC_BASE_URL'))
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
FIREBASE_KEY_PATH = os.path.join(BASE_DIR, "firebase")
_SB_TIMEOUT = 8
_PIC_TTL = 600
_FREE_MAX_VIDEO_BYTES = 60 * 1024 * 1024
_MAX_THUMB_BYTES = 1024 * 1024
_DURATION_GRACE_SECS = 5
_MAX_BYTES_PER_SEC = 10 * 1024 * 1024
_UPLOAD_MIME = {'mp4': 'video/mp4', 'mov': 'video/quicktime', 'jpg': 'image/jpeg'}
_CIRCLE_MAX_PENDING = 30
_ALERT_MAX_VIDEO_BYTES = 150 * 1024 * 1024
MIN_CHARGE_NAIRA = 100
_pic_cache = {}
active_users = {}
premium_cache = {}

SUPPORT_EMAIL = "sapahost@gmail.com"


DELETE_PAGE = r"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Delete your account</title>
<style>
  *{box-sizing:border-box}
  body{margin:0;min-height:100vh;display:grid;place-items:center;padding:20px;
       background:radial-gradient(circle at 50% -10%,#311A00,#0A0E17 55%);
       color:#F4EFE6;font:16px/1.55 system-ui,sans-serif}
  main{width:100%;max-width:420px;background:#151B29;border:1px solid #263044;
       border-radius:24px;padding:32px 24px}
  h1{font-size:28px;line-height:1.15;margin:0 0 20px;letter-spacing:-.02em}
  ol{list-style:none;margin:0 0 28px;padding:0 0 0 18px;border-left:2px solid #263044;color:#9AA6BD}
  li{position:relative;margin-bottom:14px}
  li::before{content:"";position:absolute;left:-24px;top:7px;width:10px;height:10px;
             border-radius:50%;background:#FFB020}
  li:last-child::before{background:#FF5A4F}
  label{display:block;margin-bottom:8px}
  input,button{width:100%;font:inherit;border-radius:14px;padding:15px 16px}
  input{background:#0A0E17;color:#F4EFE6;border:1px solid #263044;margin-bottom:14px}
  button{background:#FF5A4F;color:#0A0E17;border:0;font-weight:700;cursor:pointer}
  button:disabled{opacity:.5}
  input:focus-visible,button:focus-visible{outline:3px solid #FFB020;outline-offset:2px}
  #msg{margin:18px 0 0;min-height:1.5em}
  a{color:#FFB020}
  [hidden]{display:none}
</style></head><body><main>
  <h1>Delete your account</h1>
  <ol>
    <li>Confirm your email with a code.</li>
    <li>You have 30 days to cancel by emailing <a href="mailto:sapahost@gmail.com">sapahost@gmail.com</a>.</li>
    <li>Your account is then permanently deleted.</li>
  </ol>
  <form id="f">
    <label for="email">Account email</label>
    <input id="email" type="email" required autocomplete="email">
    <div id="codebox" hidden>
      <label for="code">Code from your email</label>
      <input id="code" autocomplete="one-time-code">
    </div>
    <button id="btn">Email me a code</button>
  </form>
  <p id="msg" role="status"></p>
</main><script>
  const $ = id => document.getElementById(id);
  $('f').addEventListener('submit', async (e) => {
    e.preventDefault();
    $('btn').disabled = true;
    $('msg').textContent = 'Sending...';
    try {
      const r = await fetch('/delete', {
        method: 'POST', headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({email: $('email').value, code: $('code').value})
      });
      const data = await r.json();
      $('msg').textContent = data.message;
      if (data.next === 'code') {
        $('codebox').hidden = false;
        $('code').required = true;
        $('email').readOnly = true;
        $('btn').textContent = 'Delete my account';
      }
      if (data.next === 'done') $('f').hidden = true;
    } catch (err) {
      $('msg').textContent = 'Not sent. Check your connection and try again.';
    }
    $('btn').disabled = false;
  });
</script></body></html>
"""

_UPLOAD_NAME_RE = re.compile(
    r'alert-([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\.(mp4|mov|jpg)')

PLAN_LIMITS = {
    'free':    {'circle_max': 2,  'alerts_per_day': 3,  'max_video_secs': 30,
                'can_download': False, 'can_use_map': False},
    'premium': {'circle_max': 10, 'alerts_per_day': 30, 'max_video_secs': 120,
                'can_download': True,  'can_use_map': True},
}

_PREMIUM_PAGES = {
    'paid':      ('#8fd9b6', 'Payment received', 'Premium is active. You can close this tab and go back to SafeLens.'),
    'pending':   ('#f5b942', 'Payment is processing', 'This can take a minute. Go back to SafeLens and tap Check again.'),
    'error':     ('#f5b942', 'We could not confirm it yet', 'Go back to SafeLens and tap Check again in a minute.'),
    'failed':    ('#f2735b', 'Payment did not go through', 'Go back to SafeLens to try again.'),
    'underpaid': ('#f2735b', 'Amount was too low', 'The amount received was less than the price. Please contact support.'),
    'unknown':   ('#f2735b', 'Link not recognised', 'Go back to SafeLens and start again.'),
}


def _read_discount():
    """Whole-number percent off, clamped to 0..99. Bad or missing -> 0."""
    try:
        d = int(str(os.getenv('PREMIUM_DISCOUNT_PERCENT', '0')).strip() or 0)
    except (TypeError, ValueError):
        logging.warning('PREMIUM_DISCOUNT_PERCENT is not a whole number, using 0')
        return 0
    return max(0, min(99, d))


PREMIUM_DISCOUNT_PERCENT = _read_discount()

logging.basicConfig(level=logging.INFO, format='%(asctime)s - SECURITY - %(levelname)s - %(message)s')

if not firebase_admin._apps:
    try:
        firebase_env_creds = os.getenv("FIREBASE_CREDENTIALS")

        if firebase_env_creds:
            cred_dict = json.loads(firebase_env_creds)
            cred = credentials.Certificate(cred_dict)
            firebase_admin.initialize_app(cred, {'storageBucket': 'flutterv2-98784.firebasestorage.app'})
            print("🔥 Firebase initialized successfully via Environment Variable!")

        else:
            print("⚠️ Firebase init failed: No credentials found in ENV or File.")

    except Exception as e:
        print(f"⚠️ Firebase init failed: {e}")

if not firebase_admin._apps:
    try:
        if FIREBASE_KEY_PATH and os.path.exists(FIREBASE_KEY_PATH):
            cred = credentials.Certificate(FIREBASE_KEY_PATH)
            firebase_admin.initialize_app(cred)
            print("🔥 Firebase initialized successfully!")
        else:
            print("⚠️ Firebase init failed: Path not found or not set in .env")
    except Exception as e:
        print(f"⚠️ Firebase init failed (Check your JSON file): {e}")

r2 = boto3.client(
    's3',
    endpoint_url=f"https://{os.getenv('R2_ACCOUNT_ID')}.r2.cloudflarestorage.com",
    aws_access_key_id=os.getenv('R2_ACCESS_KEY_ID'),
    aws_secret_access_key=os.getenv('R2_SECRET_ACCESS_KEY'),
    region_name='auto',
)
_sb = requests.Session()
_sb.mount("https://", HTTPAdapter(
    pool_connections=10,
    pool_maxsize=50,
    max_retries=Retry(connect=2, read=0, status=0, redirect=0, backoff_factor=0.2),
))
fernet = Fernet(ENCRYPTION_KEY)
app = Flask(__name__)
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=3, x_proto=1)
socketio = SocketIO(app, cors_allowed_origins="*", async_mode='eventlet')
app.config['SECRET_KEY'] = FLASK_SECRET_KEY
app.config["JWT_SECRET_KEY"] = os.getenv("JWT_SECRET_KEY")
app.config["JWT_ACCESS_TOKEN_EXPIRES"] = timedelta(days=7)
jwt = JWTManager(app)
limiter = Limiter(
    get_remote_address,
    app=app,
    default_limits=[]
)


def verify_webhook_signature(payload, signature_header, public_key_pem):
    try:
        parts = signature_header.split(',')
        timestamp = next((p.split('=', 1)[1] for p in parts if p.startswith('t=')), None)
        signature = next((p.split('=', 1)[1] for p in parts if p.startswith('v0=')), None)
        if not timestamp or not signature:
            return False
        if int(time.time() * 1000) - int(timestamp) > 600000:
            return False
        signed_payload = f"{timestamp}.{payload.decode()}"
        digest = hashlib.sha256(signed_payload.encode()).digest()
        public_key = serialization.load_pem_public_key(public_key_pem.encode())
        public_key.verify(base64.b64decode(signature), digest, padding.PKCS1v15(), hashes.SHA256())
        return True
    except InvalidSignature:
        return False


def _supabase_headers():
    return {
        "apikey": os.getenv('SUPABASE_SERVICE_KEY'),
        "Authorization": f"Bearer {os.getenv('SUPABASE_SERVICE_KEY')}",
        "Content-Type": "application/json",
    }


def _get_profile_pic(user_id):
    uid = str(user_id)
    hit = _pic_cache.get(uid)
    if hit and hit[1] > time.time():
        return hit[0]
    try:
        res = _sb.get(
            f"{os.getenv('SUPABASE_URL')}/rest/v1/users",
            headers=_supabase_headers(),
            params={"id": f"eq.{uid}", "select": "profile_pic_url"},
            timeout=_SB_TIMEOUT,
        )
        if res.status_code == 200:
            rows = res.json()
            pic = rows[0].get('profile_pic_url') if rows else None
            _pic_cache[uid] = (pic, time.time() + _PIC_TTL)
            return pic
    except Exception as e:
        logging.warning(f"Could not fetch profile pic for {uid}: {e}")
    return None

CORS(app)


def _user_key():
    """Rate-limit per logged-in user (falls back to IP), so users behind one
    proxy address don't share a single bucket."""
    try:
        verify_jwt_in_request(optional=True)
        return get_jwt_identity() or get_remote_address()
    except Exception:
        return get_remote_address()


def _email_key():
    """Rate-limit by the email in the request body (falls back to IP), so a reset
    code can't be brute-forced by spreading guesses across many IP addresses."""
    try:
        email = str((request.get_json(silent=True) or {}).get('email', '')).strip().lower()
    except Exception:
        email = ''
    return f"email:{email}" if email else get_remote_address()


def _r2_range(key, start, end):
    """Read a few bytes of an R2 object (never the whole file)."""
    def _go():
        obj = r2.get_object(Bucket=os.getenv('R2_BUCKET_NAME'), Key=key,
                            Range=f'bytes={start}-{end}')
        return obj['Body'].read()
    return eventlet.tpool.execute(_go)


def _mvhd_secs(buf):
    """Duration in seconds from the children of a 'moov' box, or None."""
    i = 0
    while i + 8 <= len(buf):
        size, typ = struct.unpack('>I4s', buf[i:i + 8])
        hl = 8
        if size == 1:
            size = struct.unpack('>Q', buf[i + 8:i + 16])[0]
            hl = 16
        elif size == 0:
            size = len(buf) - i
        if size < hl:
            return None
        if typ == b'mvhd':
            d = buf[i + hl:i + size]
            if d[0] == 1:
                timescale, dur = struct.unpack('>IQ', d[20:32])
            else:
                timescale, dur = struct.unpack('>II', d[12:20])
            return dur / timescale if timescale else None
        i += size
    return None


def _mp4_duration_secs(key, size):
    """Length of an mp4/mov in seconds, read from its header with a few tiny
    range requests. None = could not be read (caller then relies on size caps)."""
    try:
        pos = 0
        for _ in range(64):
            if pos + 8 > size:
                return None
            head = _r2_range(key, pos, pos + 15)
            if len(head) < 8:
                return None
            box_size, box_type = struct.unpack('>I4s', head[:8])
            hl = 8
            if box_size == 1:
                if len(head) < 16:
                    return None
                box_size = struct.unpack('>Q', head[8:16])[0]
                hl = 16
            elif box_size == 0:
                box_size = size - pos
            if box_size < hl:
                return None
            if box_type == b'moov':
                if box_size - hl > 8 * 1024 * 1024:
                    return None
                return _mvhd_secs(_r2_range(key, pos + hl, pos + box_size - 1))
            pos += box_size
        return None
    except Exception as e:
        logging.warning(f"mp4 duration read failed for {key}: {e}")
        return None


@socketio.on('connect')
def handle_connect():
    user_id = request.args.get('user_id')
    if user_id:
        active_users[user_id] = request.sid
        print(f"User {user_id} connected! Active users: {len(active_users)}")
        socketio.start_background_task(_get_profile_pic, user_id)


@socketio.on('disconnect')
def handle_disconnect():
    for uid, sid in list(active_users.items()):
        if sid == request.sid:
            del active_users[uid]
            print(f"User {uid} disconnected.")
            break


@app.route('/')
def base():
    return jsonify({"status": "haha"}), 200


@app.get('/health')
def health():
    return {'status': 'ok'}


@jwt.token_in_blocklist_loader
def check_if_token_revoked(jwt_header, jwt_payload):
    jti = jwt_payload["jti"]
    try:
        res = requests.get(
            f"{os.getenv('SUPABASE_URL')}/rest/v1/revoked_tokens",
            headers=_supabase_headers(),
            params={"jti": f"eq.{jti}", "select": "jti"},
            timeout=5,
        )
        return res.status_code == 200 and len(res.json()) > 0
    except requests.exceptions.RequestException:
        return False


@app.route('/api/logout', methods=['POST'])
@jwt_required()
def logout():
    user_id = get_jwt_identity()
    jwt_data = get_jwt()
    jti = jwt_data["jti"]
    expires_at = datetime.fromtimestamp(jwt_data["exp"], tz=timezone.utc).isoformat()

    try:
        res = requests.post(
            f"{os.getenv('SUPABASE_URL')}/rest/v1/revoked_tokens",
            headers=_supabase_headers(),
            json={"jti": jti, "expires_at": expires_at},
            timeout=10,
        )
        if res.status_code not in (200, 201):
            logging.error(f"Failed to revoke token for {user_id}: {res.text}")
            return jsonify({"status": "error", "message": "Logout failed. Please try again."}), 500

        return jsonify({"status": "success", "message": "Logged out."}), 200
    except requests.exceptions.RequestException as e:
        logging.error(f"logout request error for {user_id}: {e}")
        return jsonify({"status": "error", "message": "Logout failed. Please try again."}), 500


@app.route('/api/firebase-token', methods=['GET'])
@jwt_required()
def get_firebase_token():
    user_id = get_jwt_identity()
    try:
        custom_token = firebase_auth.create_custom_token(user_id)
        return jsonify({'success': True, 'token': custom_token.decode('utf-8')}), 200
    except Exception as e:
        logging.error(f"firebase token error: {e}")
        return jsonify({'success': False, 'message': 'Internal server error'}), 500


@app.route('/api/upload-profile-pic', methods=['POST'])
@jwt_required()
def upload_profile_pic():
    user_id = get_jwt_identity()

    try:
        file = request.files.get('file')
        mime_type = request.form.get('mime_type', 'image/jpeg')
        if not file:
            return jsonify({'success': False, 'message': 'No file provided'}), 400

        storage_path = f"profile/{user_id}/profile.jpg"
        url = f"{os.getenv('SUPABASE_URL')}/storage/v1/object/meetup/{storage_path}"
        headers = {
            "apikey": os.getenv('SUPABASE_SERVICE_KEY'),
            "Authorization": f"Bearer {os.getenv('SUPABASE_SERVICE_KEY')}",
            "Content-Type": mime_type,
            "x-upsert": "true",
        }

        file_bytes = file.read()
        response = requests.post(url, headers=headers, data=file_bytes)

        if response.status_code in (200, 201):
            public_url = (
                f"{os.getenv('SUPABASE_URL')}/storage/v1/object/public/meetup/{storage_path}"
                f"?t={int(time.time())}"
            )
            return jsonify({'success': True, 'public_url': public_url}), 200
        else:
            logging.error(f"Supabase profile pic upload error: {response.text}")
            return jsonify({'success': False, 'message': 'Upload to storage failed'}), 500
    except Exception as e:
        logging.error(f"upload_profile_pic error: {e}")
        return jsonify({'success': False, 'message': 'Internal server error'}), 500


def get_payout_status(reference, kora_headers, kora_api_base, timeout=15):
    """
    Source-of-truth check: does Kora already have a record of this payout reference?
    Returns:
      {"found": True,  "status": "success"|"processing"|"pending"|"failed", "raw": {...}}
      {"found": False, "status": None, "raw": None}                # Kora has never seen this reference
      {"found": None,  "status": None, "raw": {"error": "..."}}    # unknown — Kora unreachable/errored
    "found": None must ALWAYS be treated as "do not disburse" by the caller — never assume
    absence of confirmation means it's safe to pay.
    """
    url = f"{kora_api_base}/transactions/{reference}"
    try:
        response = requests.get(url, headers=kora_headers, timeout=timeout)
        if response.status_code == 404:
            return {"found": False, "status": None, "raw": None}
        if response.status_code != 200:
            logging.error(f"get_payout_status non-200 for {reference}: {response.status_code} {response.text}")
            return {"found": None, "status": None, "raw": {"error": response.text}}
        payload = response.json()
        record = payload.get("data", {}) or {}
        return {"found": True, "status": record.get("status"), "raw": payload}
    except requests.exceptions.RequestException as e:
        logging.error(f"get_payout_status request error for {reference}: {e}")
        return {"found": None, "status": None, "raw": {"error": str(e)}}


@app.route('/api/public_profile/<string:user_id>', methods=['GET'])
@jwt_required()
def get_public_profile(user_id):
    """Public-safe profile lookup — any logged-in user can view this, unlike
    /api/user_profile/<id> which is locked to the owner and exposes bank info."""
    try:
        supabase_url = os.getenv('SUPABASE_URL')
        supabase_key = os.getenv('SUPABASE_SERVICE_KEY')
        headers = {
            "apikey": supabase_key,
            "Authorization": f"Bearer {supabase_key}"
        }

        res = requests.get(
            f"{supabase_url}/rest/v1/users",
            headers=headers,
            params={"id": f"eq.{user_id}", "select": "username,profile_pic_url,kyc,price_naira,latitude,longitude"}
        )

        if res.status_code != 200 or not res.json():
            return jsonify({"status": "error", "success": False, "message": "User not found"}), 404

        return jsonify({"status": "success", "success": True, "data": res.json()[0]}), 200

    except Exception as e:
        logging.error(f"get_public_profile error: {e}")
        return jsonify({"status": "error", "success": False, "message": "Internal server error"}), 500


@app.route('/api/user_profile/<string:user_id>', methods=['GET'])
@jwt_required()
def get_user_profile(user_id):
    if str(user_id) != get_jwt_identity():
        return jsonify({"status": "error", "message": "Unauthorized action"}), 403

    try:
        supabase_url = os.getenv('SUPABASE_URL')
        supabase_key = os.getenv('SUPABASE_SERVICE_KEY')
        headers = {
            "apikey": supabase_key,
            "Authorization": f"Bearer {supabase_key}"
        }

        user_res = requests.get(
            f"{supabase_url}/rest/v1/users",
            headers=headers,
            params={"id": f"eq.{user_id}", "select": "username,kyc,profile_pic_url,price_naira"}
        )
        if user_res.status_code != 200 or not user_res.json():
            return jsonify({"status": "error", "message": "User not found"}), 404

        data = user_res.json()[0]

        bank_res = requests.get(
            f"{supabase_url}/rest/v1/linked_bank",
            headers=headers,
            params={"owner_id": f"eq.{user_id}", "select": "account_number,bank_name"}
        )
        if bank_res.status_code == 200 and bank_res.json():
            bank = bank_res.json()[0]
            data['bank_no'] = bank.get('account_number')
            data['bank_institution'] = bank.get('bank_name')
        else:
            data['bank_no'] = None
            data['bank_institution'] = None

        return jsonify({"status": "success", "success": True, "data": data}), 200

    except Exception as e:
        logging.error(f"get_user_profile error: {e}")
        return jsonify({"status": "error", "message": "Internal server error"}), 500


@app.route('/api/update_location', methods=['POST'])
@jwt_required()
def update_location():
    try:
        user_id = get_jwt_identity()
        data = request.get_json(silent=True) or {}
        lat = data.get('latitude')
        lng = data.get('longitude')

        if lat is None or lng is None:
            return jsonify({"success": False, "message": "Missing coordinates"}), 400

        supabase_url = os.getenv('SUPABASE_URL')
        supabase_key = os.getenv('SUPABASE_SERVICE_KEY')
        headers = {
            "apikey": supabase_key,
            "Authorization": f"Bearer {supabase_key}",
            "Content-Type": "application/json"
        }

        res = requests.patch(
            f"{supabase_url}/rest/v1/users?id=eq.{user_id}",
            headers=headers,
            json={"latitude": lat, "longitude": lng}
        )

        if res.status_code in (200, 204):
            return jsonify({"success": True}), 200
        else:
            return jsonify({"success": False}), 500

    except Exception as e:
        logging.error(f"update_location error: {e}")
        return jsonify({"success": False}), 500


@app.route('/api/user_location/<string:user_id>', methods=['GET'])
@jwt_required()
def get_user_location(user_id):
    me = get_jwt_identity()

    if not re.fullmatch(r'[0-9a-fA-F-]{36}', user_id):
        return jsonify({"success": False, "message": "Invalid user id"}), 400

    if me != user_id:
        chk = requests.get(
            f"{os.getenv('SUPABASE_URL')}/rest/v1/mutual_contacts",
            headers=_supabase_headers(),
            params={
                "status": "eq.true",
                "select": "id",
                "or": f"(and(sender.eq.{me},accepter.eq.{user_id}),"
                      f"and(sender.eq.{user_id},accepter.eq.{me}))",
                "limit": "1",
            },
            timeout=_SB_TIMEOUT,
        )
        if chk.status_code != 200 or not chk.json():
            return jsonify({"success": False, "message": "Not in your circle"}), 403
    try:
        supabase_url = os.getenv('SUPABASE_URL')
        supabase_key = os.getenv('SUPABASE_SERVICE_KEY')
        headers = {
            "apikey": supabase_key,
            "Authorization": f"Bearer {supabase_key}"
        }

        res = requests.get(
            f"{supabase_url}/rest/v1/users",
            headers=headers,
            params={"id": f"eq.{user_id}", "select": "latitude,longitude"}
        )

        if res.status_code == 200 and res.json():
            row = res.json()[0]
            return jsonify({
                "success": True,
                "latitude": row.get("latitude"),
                "longitude": row.get("longitude")
            }), 200

        return jsonify({"success": False, "message": "User not found"}), 404

    except Exception as e:
        logging.error(f"get_user_location error: {e}")
        return jsonify({"success": False}), 500


def _haversine_km(lat1, lon1, lat2, lon2):
    """Straight-line distance in km between two lat/lng points."""
    R = 6371.0
    phi1, phi2 = math.radians(lat1), math.radians(lat2)
    d_phi = math.radians(lat2 - lat1)
    d_lambda = math.radians(lon2 - lon1)
    a = math.sin(d_phi / 2) ** 2 + math.cos(phi1) * math.cos(phi2) * math.sin(d_lambda / 2) ** 2
    return R * (2 * math.atan2(math.sqrt(a), math.sqrt(1 - a)))


@app.route('/api/update-token', methods=['POST'])
@jwt_required()
def api_update_token():
    data = request.get_json(silent=True)
    if not data:
        return jsonify({"status": "error", "message": "Invalid request"}), 400

    user_id = data.get('user_id')
    fcm_token = data.get('fcm_token')

    if str(user_id) != get_jwt_identity():
        return jsonify({"status": "error", "message": "Unauthorized user action"}), 403

    if not user_id or not fcm_token:
        return jsonify({"status": "error", "message": "Missing user_id or fcm_token"}), 400

    try:
        url = f"{os.getenv('SUPABASE_URL')}/rest/v1/users"
        headers = {
            "apikey": os.getenv('SUPABASE_SERVICE_KEY'),
            "Authorization": f"Bearer {os.getenv('SUPABASE_SERVICE_KEY')}",
            "Content-Type": "application/json",
            "Prefer": "return=minimal"
        }

        params = {"id": f"eq.{user_id}"}

        payload = {"fcm_token": fcm_token}

        response = requests.patch(url, headers=headers, params=params, json=payload)

        if response.status_code in [200, 204]:
            return jsonify({"status": "success", "message": "FCM Token updated!"}), 200
        else:
            logging.error(f"Supabase update token error: {response.text}")
            return jsonify({"status": "error", "message": "Database error"}), 500

    except Exception as e:
        logging.error(f"Failed to update token: {e}")
        return jsonify({"status": "error", "message": "An internal server error occurred"}), 500


@app.route('/api/login', methods=['POST'])
@limiter.limit("70 per minute")
def api_login():
    client_ip = request.remote_addr

    '''if is_suspicious_request(request):
        logging.warning(f"Suspicious login dropped from IP: {client_ip}")
        return jsonify({"status": "error", "message": "Not found"}), 404'''

    try:
        data = request.get_json(silent=True)
    except Exception:
        return jsonify({"status": "error", "message": "Invalid JSON"}), 400

    if not data or 'username' not in data or 'password' not in data:
       return jsonify({'status': 'error', 'message': 'Username/Email and password required'}), 400

    identifier = str(data['username']).strip()
    password = str(data['password'])
    bot_token = str(data.get("captcha_token", ""))
    pow_challenge_id = str(data.get("pow_challenge_id", ""))
    pow_answer = str(data.get("pow_answer", ""))

    user_latitude = data.get("latitude")
    user_longitude = data.get("longitude")

    if len(identifier) < 3 or not (1 <= len(password) <= 128):
        return jsonify({'status': 'error', 'message': 'Invalid credentials'}), 401

    try:
        url = f"{os.getenv('SUPABASE_URL')}/rest/v1/users"
        headers = {
            "apikey": os.getenv('SUPABASE_SERVICE_KEY'),
            "Authorization": f"Bearer {os.getenv('SUPABASE_SERVICE_KEY')}",
            "Content-Type": "application/json"
        }

        params = {"select": "*"}
        if '@' in identifier:
            params["email"] = f"eq.{identifier}"
        else:
            params["username"] = f"eq.{identifier}"

        response = requests.get(url, headers=headers, params=params)

        if response.status_code != 200:
            logging.error(f"Supabase login fetch error: {response.text}")
            return jsonify({'status': 'error', 'message': 'Database error'}), 500

        data = response.json()
        user = data[0] if len(data) > 0 else None

        is_valid_login = False

        if user:
            is_valid_login = verify_password(user['password'], password)
        else:
            dummy_verify(password)

        if is_valid_login:
            access_token = create_access_token(identity=str(user['id']))

            bank_no = None
            bank_institution = None
            try:
                bank_res = requests.get(
                    f"{os.getenv('SUPABASE_URL')}/rest/v1/linked_bank",
                    headers=headers,
                    params={"owner_id": f"eq.{user['id']}", "select": "account_number,bank_name"}
                )
                if bank_res.status_code == 200 and bank_res.json():
                    bank = bank_res.json()[0]
                    bank_no = bank.get('account_number')
                    bank_institution = bank.get('bank_name')
            except Exception as bank_err:
                logging.error(f"Bank fetch at login failed: {bank_err}")

            return jsonify({
                'status': 'success',
                'username': user['username'],
                'id': user['id'],
                'access_token': access_token,
                'kyc': user.get('kyc', False),
                'bank_kyc': user.get('bank_kyc', False),
                'customer_id': user.get('customer_id'),
                'bank_no': bank_no,
                'bank_institution': bank_institution
            }), 200
        else:
            logging.warning(f"Failed login attempt for identifier: {identifier} from IP: {client_ip}")
            return jsonify({'status': 'error', 'message': 'Invalid credentials'}), 401

    except Exception as e:
        logging.error(f"Login error: {e}")
        import traceback
        logging.error(f"Full traceback: {traceback.format_exc()}")
        return jsonify({'status': 'error', 'message': 'An internal server error occurred'}), 500


@app.errorhandler(429)
def ratelimit_handler(e):
    return jsonify({"status": "error","message": "Too many requests. Please try again later."}), 429


@app.route('/api/register/challenge', methods=['GET'])
def get_challenge():
    """Client must call this first to get a CPU puzzle to solve."""
    challenge = generate_pow_challenge()
    return jsonify(challenge), 200


@app.route('/api/register', methods=['POST'])
@limiter.limit("5 per minute")
def api_register():
    client_ip = request.remote_addr

    try:
        data = request.get_json(silent=True)
    except Exception:
        return jsonify({"status": "error", "message": "Invalid JSON"}), 400

    if not data or not isinstance(data, dict):
        return jsonify({"status": "error", "message": "Invalid body"}), 400

    username = str(data.get("username", "")).strip()
    email = str(data.get("email", "")).strip().lower()
    password = str(data.get("password", ""))

    if not is_valid_username(username) or not is_valid_email_format(email):
        return jsonify({"status": "error", "message": "Invalid registration data."}), 400

    if len(password) < 8 or len(password) > 128:
        return jsonify({"status": "error", "message": "Password must be 8-128 characters."}), 400

    try:
        url_users = f"{os.getenv('SUPABASE_URL')}/rest/v1/users"
        headers = {
            "apikey": os.getenv('SUPABASE_SERVICE_KEY'),
            "Authorization": f"Bearer {os.getenv('SUPABASE_SERVICE_KEY')}",
            "Content-Type": "application/json"
        }

        params = {
            "or": f"(email.eq.{email},username.eq.{username})",
            "select": "email,username"
        }

        check_user = requests.get(url_users, headers=headers, params=params)

        if check_user.status_code == 200:
            existing_users = check_user.json()
            if len(existing_users) > 0:
                conflict = existing_users[0]
                if conflict.get('email') == email:
                    return jsonify({"status": "error", "message": "An account with this email already exists."}), 409
                else:
                    return jsonify({"status": "error", "message": "This username is already taken."}), 409

        otp_code = generate_reset_code()

        url_verify = f"{os.getenv('SUPABASE_URL')}/rest/v1/verify_email"
        headers["Prefer"] = "resolution=merge-duplicates"

        payload = {
            "email": email,
            "verification_code": otp_code,
            "created_at": datetime.now(timezone.utc).isoformat()
        }

        params_upsert = {"on_conflict": "email"}
        response = requests.post(url_verify, headers=headers, json=payload, params=params_upsert)

        if response.status_code in (200, 201):
            send_verify_email(email, otp_code)

            return jsonify({
                "status": "success",
                "message": "OTP sent! Please check your email."
            }), 200
        else:
            logging.error(f"Supabase DB error saving OTP: {response.text}")
            return jsonify({"status": "error", "message": "Failed to generate OTP."}), 500

    except Exception as e:
        logging.error(f"Registration exception: {e}")
        return jsonify({"status": "error", "message": "An internal server error occurred"}), 500


@app.route("/api/verify_reg_otp", methods=["POST"])
@limiter.limit("10 per minute")
def verify_reg_otp():
    data = request.get_json(silent=True) or {}
    email = data.get("email", "").strip().lower()
    otp_code = data.get("otp_code", "").strip()
    username = data.get("username", "").strip()
    password = data.get("password", "")

    if not email or not otp_code or not username or not password:
        return jsonify({"status": "error", "message": "All fields and OTP are required"}), 400

    try:
        url_verify = f"{os.getenv('SUPABASE_URL')}/rest/v1/verify_email"
        url_users = f"{os.getenv('SUPABASE_URL')}/rest/v1/users"

        headers = {
            "apikey": os.getenv('SUPABASE_SERVICE_KEY'),
            "Authorization": f"Bearer {os.getenv('SUPABASE_SERVICE_KEY')}",
            "Content-Type": "application/json"
        }

        params = {"email": f"eq.{email}", "select": "*"}
        res = requests.get(url_verify, headers=headers, params=params)

        if res.status_code != 200:
            return jsonify({"status": "error", "message": "Database error"}), 500

        verify_data = res.json()
        if not verify_data or len(verify_data) == 0:
            return jsonify({"status": "error", "message": "Invalid email or OTP expired."}), 400

        row = verify_data[0]
        db_code = row.get("verification_code")
        created_at_str = row.get("created_at")

        if not db_code or db_code != otp_code:
            return jsonify({"status": "error", "message": "Invalid code."}), 400

        if created_at_str:
            clean_time_str = created_at_str[:19]
            created_time = datetime.fromisoformat(clean_time_str).replace(tzinfo=timezone.utc)

            if datetime.now(timezone.utc) > created_time + timedelta(minutes=5):
                requests.delete(url_verify, headers=headers, params={"email": f"eq.{email}"})
                return jsonify({"status": "error", "message": "OTP expired. Please register again."}), 400

        hashed_password = hash_password(password)
        user_uuid = str(uuid.uuid4())

        user_payload = {
            "id": user_uuid,
            "email": email,
            "username": username,
            "password": hashed_password
        }

        headers["Prefer"] = "return=minimal"
        insert_res = requests.post(url_users, headers=headers, json=user_payload)

        if insert_res.status_code in (200, 201):
            requests.delete(url_verify, headers=headers, params={"email": f"eq.{email}"})

            logging.info(f"Account verified and created. UUID: {user_uuid}")
            return jsonify({"status": "success", "message": "Account verified! You can now log in."}), 201

        elif insert_res.status_code == 409 or "duplicate key" in insert_res.text.lower():
            return jsonify({"status": "error", "message": "Username already taken."}), 409
        else:
            return jsonify({"status": "error", "message": "Failed to create account."}), 500

    except Exception as e:
        logging.error(f"Verify Reg OTP error: {e}")
        return jsonify({"status": "error", "message": "An internal server error occurred"}), 500


def parse_supabase_ts(ts_str):
    """Permanently fixes the 'Invalid isoformat string' error by padding microseconds."""
    if not ts_str: return None
    try:
        clean_ts = ts_str.replace('Z', '+00:00')

        if '.' in clean_ts:
            base, offset = clean_ts.split('+') if '+' in clean_ts else (clean_ts, "")
            time_part, micro_part = base.split('.')
            micro_part = micro_part.ljust(6, '0')[:6]
            clean_ts = f"{time_part}.{micro_part}+{offset}" if offset else f"{time_part}.{micro_part}"

        return datetime.fromisoformat(clean_ts)
    except Exception as e:
        logging.error(f"Timestamp parsing failed for {ts_str}: {e}")
        return datetime.now(timezone.utc)


@app.route('/api/conversations/<string:user_id>', methods=['GET'])
@jwt_required()
def get_conversations(user_id):
    if str(user_id) != get_jwt_identity():
        return jsonify({"status": "error", "message": "Unauthorized action"}), 403

    try:
        supabase_url = os.getenv('SUPABASE_URL')
        supabase_key = os.getenv('SUPABASE_SERVICE_KEY')

        headers = {
            "apikey": supabase_key,
            "Authorization": f"Bearer {supabase_key}",
            "Content-Type": "application/json"
        }

        rpc_url = f"{supabase_url}/rest/v1/rpc/get_user_conversations"
        response = requests.post(rpc_url, headers=headers, json={"p_user_id": user_id})

        if response.status_code != 200:
            logging.error(f"Supabase RPC error: {response.text}")
            return jsonify({"status": "error", "message": "Database error"}), 500

        conversations = response.json()
        current_user_premium = bool(is_premium_user(None, user_id))

        try:
            existing_ids = {str(c.get('id')) for c in conversations if c.get('id')}

            all_pay_res = requests.get(
                f"{supabase_url}/rest/v1/payments",
                headers={
                    "apikey": supabase_key,
                    "Authorization": f"Bearer {supabase_key}",
                },
                params={
                    "or": f"(payer_id.eq.{user_id},recipient_id.eq.{user_id})",
                    "status": "eq.success",
                    "select": "payer_id,recipient_id",
                }
            )

            if all_pay_res.status_code == 200:
                payment_partner_ids = set()
                for p in all_pay_res.json():
                    payer = str(p.get('payer_id'))
                    recipient = str(p.get('recipient_id'))
                    other = recipient if payer == str(user_id) else payer
                    if other and other != str(user_id):
                        payment_partner_ids.add(other)

                missing_ids = payment_partner_ids - existing_ids

                if missing_ids:
                    users_res = requests.get(
                        f"{supabase_url}/rest/v1/users",
                        headers={
                            "apikey": supabase_key,
                            "Authorization": f"Bearer {supabase_key}",
                        },
                        params={
                            "id": f"in.({','.join(missing_ids)})",
                            "select": "id,username,email,profile_pic_url,is_premium",
                        }
                    )

                    if users_res.status_code == 200:
                        for u in users_res.json():
                            conversations.append({
                                "id": str(u.get('id')),
                                "username": u.get('username'),
                                "email": u.get('email'),
                                "profile_pic_url": u.get('profile_pic_url'),
                                "is_premium": bool(u.get('is_premium', False)),
                                "message_content": None,
                                "media_content": None,
                                "last_msg_time": None,
                                "sender_id": None,
                                "is_read": True,
                                "unread_count": 0,
                                "is_other_typing": False,
                                "other_typing_text": None,
                            })
                    else:
                        logging.warning(f"Fetching payment-only users failed: {users_res.text}")
            else:
                logging.warning(f"Fetching all payments failed: {all_pay_res.text}")

        except Exception as missing_conv_err:
            logging.warning(f"Payment-only conversation lookup failed: {missing_conv_err}")

        for conv in conversations:
            conv['is_other_typing'] = bool(conv.get('is_other_typing', False))
            conv['is_read'] = bool(conv.get('is_read', False))
            conv['is_premium'] = bool(conv.get('is_premium', False))

            if not current_user_premium:
                conv['other_typing_text'] = None

            if conv.get('message_content') and fernet:
                try:
                    conv['message_content'] = fernet.decrypt(
                        conv['message_content'].encode()
                    ).decode()
                except Exception:
                    pass

        try:
            pay_headers = {
                "apikey": supabase_key,
                "Authorization": f"Bearer {supabase_key}",
            }

            for conv in conversations:
                other_id = conv.get('id')
                if not other_id:
                    continue

                try:
                    pay_res = requests.get(
                        f"{supabase_url}/rest/v1/payments",
                        headers=pay_headers,
                        params={
                            "or": f"(and(payer_id.eq.{user_id},recipient_id.eq.{other_id}),and(payer_id.eq.{other_id},recipient_id.eq.{user_id}))",
                            "status": "eq.success",
                            "select": "amount,payer_id,created_at",
                            "order": "created_at.desc",
                            "limit": "1",
                        }
                    )

                    if pay_res.status_code == 200 and pay_res.json():
                        payment = pay_res.json()[0]
                        pay_time = parse_supabase_ts(payment['created_at'])

                        last_msg_time = conv.get('last_msg_time')
                        msg_time = parse_supabase_ts(last_msg_time) if last_msg_time else None

                        if msg_time is None or pay_time >= msg_time:
                            is_me = str(payment['payer_id']) == str(user_id)
                            amount = payment['amount']

                            conv['message_content'] = (
                                f"You Sent ₦{amount}" if is_me
                                else f"You Received • ₦{amount}"
                            )
                            conv['last_msg_time'] = pay_time.strftime('%H:%M')
                            conv['_sort_ts'] = pay_time
                        else:
                            conv['_sort_ts'] = msg_time

                except Exception as conv_pay_err:
                    logging.warning(f"Payment patch failed for conv {other_id}: {conv_pay_err}")

        except Exception as pay_err:
            logging.warning(f"Payment preview block failed: {pay_err}")

        for conv in conversations:
            raw_time = conv.get('last_msg_time')
            if raw_time:
                if isinstance(raw_time, str) and len(raw_time) <= 5 and ':' in raw_time:
                    continue

                try:
                    dt = parse_supabase_ts(raw_time)
                    conv.setdefault('_sort_ts', dt)
                    conv['last_msg_time'] = dt.strftime('%H:%M')
                except Exception as parse_err:
                    logging.warning(f"Failed to parse time {raw_time}: {parse_err}")
                    pass
            else:
                conv.setdefault('_sort_ts', None)
        conversations.sort(
            key=lambda c: c.get('_sort_ts') or datetime.min.replace(tzinfo=timezone.utc),
            reverse=True,
        )
        for conv in conversations:
            conv.pop('_sort_ts', None)

        return jsonify({
            "status": "success",
            "conversations": conversations,
            "current_user_is_premium": current_user_premium
        }), 200

    except Exception as e:
        logging.error(f"Get conversations error: {e}")
        return jsonify({"status": "error", "message": "An internal server error occurred"}), 500


@app.route('/api/get-upload-url', methods=['POST'])
@limiter.limit("60 per hour", key_func=_user_key)
@jwt_required()
def get_upload_url():
    data = request.get_json(silent=True) or {}
    filename  = str(data.get('filename') or '')
    mime_type = str(data.get('mime_type') or '')
    me        = get_jwt_identity()

    m = _UPLOAD_NAME_RE.fullmatch(filename)
    if not m or _UPLOAD_MIME.get(m.group(2)) != mime_type:
        return jsonify({'success': False, 'message': 'Invalid file'}), 400
    alert_key = m.group(1)

    try:
        res = _sb.get(_alert_sb('messages'), headers=_supabase_headers(), timeout=_SB_TIMEOUT,
                      params={'sender_id': f'eq.{me}', 'alert_key': f'eq.{alert_key}',
                              'select': 'media_content', 'limit': '50'})
        res.raise_for_status()
        rows = res.json()
    except Exception as e:
        logging.error(f"get_upload_url lookup error: {e}")
        return jsonify({'success': False, 'message': 'Try again shortly'}), 503
    if not rows:
        return jsonify({'success': False, 'message': 'Alert not found yet'}), 404
    if any(r.get('media_content') for r in rows):
        return jsonify({'success': False, 'message': 'Already attached'}), 409

    storage_path = f"posts/{me}/{filename}"
    try:
        signed_url = eventlet.tpool.execute(
            r2.generate_presigned_url,
            'put_object',
            Params={
                'Bucket': os.getenv('R2_BUCKET_NAME'),
                'Key': storage_path,
                'ContentType': mime_type,
            },
            ExpiresIn=300,
        )
        public_url = f"{os.getenv('R2_PUBLIC_URL_BASE')}/{storage_path}"
        return jsonify({
            'success':    True,
            'signed_url': signed_url,
            'public_url': public_url,
            'path':       storage_path,
        }), 200
    except Exception as e:
        logging.error(f"get_upload_url error: {e}")
        return jsonify({'success': False, 'message': 'Internal server error'}), 500


@app.route('/api/messages/<string:user_id>/<string:other_id>', methods=['GET'])
@jwt_required()
def get_private_messages(user_id, other_id):
    if str(user_id) != get_jwt_identity():
        return jsonify({"status": "error", "message": "Unauthorized action"}), 403

    mark_read = request.args.get('mark_read', 'true').lower() == 'true'

    try:
        url = f"{os.getenv('SUPABASE_URL')}/rest/v1/rpc/get_private_chat_data"
        headers = {
            "apikey": os.getenv('SUPABASE_SERVICE_KEY'),
            "Authorization": f"Bearer {os.getenv('SUPABASE_SERVICE_KEY')}",
            "Content-Type": "application/json"
        }

        payload = {
            "p_user_id": user_id,
            "p_other_id": other_id,
            "p_mark_read": mark_read
        }

        response = _sb.post(url, headers=headers, json=payload, timeout=_SB_TIMEOUT)

        if response.status_code != 200:
            logging.error(f"Supabase RPC error: {response.text}")
            return jsonify({"status": "error", "message": "Database error"}), 500

        data = response.json()
        messages = data.get('messages', [])

        for msg in messages:
            if msg.get('sent_at'):
                try:
                    dt = parse_supabase_ts(msg['sent_at'])
                    msg['sent_at'] = dt.strftime('%Y-%m-%d %H:%M:%S')
                except Exception:
                    pass

            if msg.get('message_content') and fernet:
                try:
                    msg['message_content'] = fernet.decrypt(msg['message_content'].encode()).decode()
                except:
                    pass

            if msg.get('replied_to_text') and fernet:
                try:
                    msg['replied_to_text'] = fernet.decrypt(msg['replied_to_text'].encode()).decode()
                except:
                    pass

        try:
            pay_headers = {
                "apikey": os.getenv('SUPABASE_SERVICE_KEY'),
                "Authorization": f"Bearer {os.getenv('SUPABASE_SERVICE_KEY')}"
            }
            pay_res = _sb.get(
                f"{os.getenv('SUPABASE_URL')}/rest/v1/payments",
                headers=pay_headers,
                timeout=_SB_TIMEOUT,
                params={
                    "or": f"(and(payer_id.eq.{user_id},recipient_id.eq.{other_id}),and(payer_id.eq.{other_id},recipient_id.eq.{user_id}))",
                    "select": "id,reference,payer_id,recipient_id,amount,status,concluded,is_accepted,created_at",
                    "order": "created_at.asc"
                }
            )
            if pay_res.status_code == 200:
                for p in pay_res.json():
                    sent_at = p.get('created_at')
                    if sent_at:
                        try:
                            sent_at = parse_supabase_ts(sent_at).strftime('%Y-%m-%d %H:%M:%S')
                        except Exception:
                            pass
                    messages.append({
                        "id": f"payment_{p['reference']}",
                        "type": "payment",
                        "sender_id": str(p['payer_id']),
                        "reference": p['reference'],
                        "amount": p['amount'],
                        "status": p['status'],
                        "is_accepted": p.get('is_accepted', False),
                        "concluded": p.get('concluded', False),
                        "sent_at": sent_at,
                        "is_read": True,
                    })
            else:
                logging.error(f"Failed to fetch payments for chat: {pay_res.text}")
        except Exception as pay_err:
            logging.error(f"Payment history merge error: {pay_err}")

        messages.sort(key=lambda m: m.get('sent_at') or '')

        return jsonify({
            "status": "success",
            "messages": messages,
            "is_other_user_typing": data.get('is_other_user_typing', False),
            "other_typing_text": data.get('other_typing_text'),
            "is_stealth_enabled": data.get('is_stealth_enabled', False)
        }), 200

    except Exception as e:
        logging.error(f"Get messages error: {e}")
        return jsonify({"status": "error", "message": "An internal server error occurred"}), 500


@app.route("/api/send_message", methods=["POST"])
@jwt_required()
def api_send_message():
    data = request.get_json(silent=True) or {}

    sender_id = data.get("sender_id")
    receiver_id = data.get("receiver_id")
    message_content = str(data.get("message") or data.get("message_content", "")).strip()
    reply_to_msg_id = data.get("reply_to_msg_id") or data.get("replied_to_id")
    media_content = data.get("media_content") or data.get("media_url")

    if str(sender_id) != str(get_jwt_identity()):
        return jsonify({"status": "error", "message": "Unauthorized action"}), 403

    if not reply_to_msg_id or str(reply_to_msg_id).lower() == 'null':
        reply_to_msg_id = None
    else:
        try:
            reply_to_msg_id = int(reply_to_msg_id)
        except:
            reply_to_msg_id = None

    if not sender_id or not receiver_id:
        return jsonify({"status": "error", "message": "Missing IDs"}), 400

    encrypted_content = None
    if message_content and fernet:
        encrypted_content = fernet.encrypt(message_content.encode()).decode()

    try:
        url = f"{os.getenv('SUPABASE_URL')}/rest/v1/rpc/send_message_and_get_meta"
        headers = {
            "apikey": os.getenv('SUPABASE_SERVICE_KEY'),
            "Authorization": f"Bearer {os.getenv('SUPABASE_SERVICE_KEY')}",
            "Content-Type": "application/json"
        }
        payload = {
            "p_sender_id": sender_id,
            "p_receiver_id": receiver_id,
            "p_message_content": encrypted_content,
            "p_media_content": media_content,
            "p_reply_to_msg_id": reply_to_msg_id
        }
        response = _sb.post(url, headers=headers, json=payload, timeout=_SB_TIMEOUT)

        if response.status_code != 200:
            logging.error(f"Supabase Send RPC error: {response.text}")
            return jsonify({"status": "error", "message": "Failed to save message"}), 500

        db_data = response.json()
        is_stealth = db_data.get('is_stealth', False)
        sender_name = db_data.get('sender_name', 'Someone')
        target_token = db_data.get('fcm_token')
        message_id = db_data.get('message_id')

        sender_pic_url = _get_profile_pic(sender_id)

        receiver_id_str = str(receiver_id)
        if receiver_id_str in active_users:
            try:
                socketio.emit('receive_message', {
                    "id": message_id,
                    "sender_id": str(sender_id),
                    "sender_name": sender_name,
                    "sender_pic_url": sender_pic_url or "",
                    "message": message_content,
                    "media_content": media_content,
                    "reply_to_msg_id": reply_to_msg_id,
                    "is_stealth": is_stealth
                }, to=active_users[receiver_id_str])

                sender_sid = active_users.get(str(sender_id))
                if sender_sid:
                    socketio.emit('message_sent_success', {
                        "id": message_id
                    }, to=sender_sid)

                print(f"Message delivered via WebSocket to {receiver_id}")
            except Exception as e:
                logging.error(f"WebSocket delivery failed: {e}")

        if target_token:
            def _send_push():
                try:
                    if is_stealth:
                        display_body = "🕶️ Ultra Stealth Message received"
                    else:
                        display_body = message_content if message_content else "📎 Sent an attachment"
                        if reply_to_msg_id:
                            display_body = f"↩️ Replying: {display_body}"

                    messaging.send(messaging.Message(
                        notification=messaging.Notification(
                            title=f"New message from {sender_name}",
                            body=display_body,
                            image=sender_pic_url or None,
                        ),
                        android=messaging.AndroidConfig(
                            priority='high',
                            notification=messaging.AndroidNotification(
                                image=sender_pic_url or None,
                                priority='high',
                                channel_id='chat_messages',
                            ),
                        ),
                        data={
                            "type": "chat_message",
                            "sender_id": str(sender_id),
                            "sender_name": sender_name,
                            "sender_pic_url": sender_pic_url or "",
                            "is_stealth": "true" if is_stealth else "false"
                        },
                        token=target_token,
                    ))
                except Exception as e:
                    logging.error(f"Firebase push error: {e}")

            socketio.start_background_task(_send_push)

        return jsonify({
            "status": "success",
            "message": "Message sent",
            "is_stealth": is_stealth,
            "message_id": message_id
        }), 201

    except Exception as e:
        logging.error(f"Send message error: {e}")
        return jsonify({"status": "error", "message": "An internal server error occurred"}), 500


@app.route("/api/request-password-reset", methods=["POST"])
@limiter.limit("4 per hour")
def request_password_reset():
    data = request.get_json(silent=True) or {}
    email = data.get("email", "").strip().lower()

    if not email:
        return jsonify({"status": "error", "message": "Email is required"}), 400

    try:
        url_users = f"{os.getenv('SUPABASE_URL')}/rest/v1/users"

        headers = {
            "apikey": os.getenv('SUPABASE_SERVICE_KEY'),
            "Authorization": f"Bearer {os.getenv('SUPABASE_SERVICE_KEY')}",
            "Content-Type": "application/json"
        }

        user_res = requests.get(url_users, headers=headers, params={
            "email": f"eq.{email}",
            "select": "id, reset_count, reset_window_start"
        })

        if user_res.status_code != 200:
            logging.error(f"Supabase GET user error: {user_res.text}")
            return jsonify({"status": "error", "message": "Database error"}), 500

        user_data_list = user_res.json()
        if not user_data_list or len(user_data_list) == 0:
            return jsonify({"status": "error", "message": "Email not found"}), 404

        user_data = user_data_list[0]

        now = datetime.now(timezone.utc)
        window_start_str = user_data.get("reset_window_start")
        reset_count = user_data.get("reset_count") or 0

        if window_start_str:
            clean_window_str = str(window_start_str).split('.')[0].replace("Z", "")
            window_time = datetime.fromisoformat(clean_window_str)

            if window_time.tzinfo is None:
                window_time = window_time.replace(tzinfo=timezone.utc)

            if (now - window_time) < timedelta(hours=1):
                if reset_count >= 3:
                    return jsonify({"status": "error", "message": "Too many requests. Try again later."}), 429
                new_count = reset_count + 1
                new_window = window_start_str
            else:
                new_count = 1
                new_window = now.isoformat()
        else:
            new_count = 1
            new_window = now.isoformat()

        reset_code = generate_reset_code()
        expiry_time = (now + timedelta(minutes=10)).isoformat()

        patch_payload = {
            "reset_code": reset_code,
            "reset_code_expires": expiry_time,
            "reset_count": new_count,
            "reset_window_start": new_window
        }
        update_res = requests.patch(url_users, headers=headers, params={"email": f"eq.{email}"}, json=patch_payload)

        if update_res.status_code not in (200, 204):
            logging.error(f"Supabase PATCH user error: {update_res.text}")
            return jsonify({"status": "error", "message": "Failed to update reset code"}), 500

        send_reset_email(email, reset_code)

        return jsonify({"status": "success", "message": f"A reset code has been sent to {email}"}), 200

    except Exception as e:
        logging.error(f"Request password reset error: {e}")
        return jsonify({"status": "error", "message": "An internal server error occurred"}), 500


@app.route("/api/verify-reset-otp", methods=["POST"])
@limiter.limit("30 per hour")
@limiter.limit("5 per 10 minutes;15 per hour", key_func=_email_key)
def verify_reset_otp():
    data = request.get_json(silent=True) or {}
    email = data.get("email", "").strip().lower()
    otp_code = data.get("otp_code", "").strip()

    if not email or not otp_code:
        return jsonify({"error": "Email and OTP are required"}), 400

    try:
        url_users = f"{os.getenv('SUPABASE_URL')}/rest/v1/users"
        headers = {
            "apikey": os.getenv('SUPABASE_SERVICE_KEY'),
            "Authorization": f"Bearer {os.getenv('SUPABASE_SERVICE_KEY')}",
            "Content-Type": "application/json"
        }

        params = {
            "email": f"eq.{email}",
            "select": "reset_code,reset_code_expires"
        }
        res = requests.get(url_users, headers=headers, params=params)

        if res.status_code != 200:
            logging.error(f"Supabase GET user error: {res.text}")
            return jsonify({"status": "error", "message": "Database error"}), 500

        user_data = res.json()
        if not user_data or len(user_data) == 0:
            return jsonify({"error": "Invalid email"}), 400

        row = user_data[0]
        db_reset_code = row.get("reset_code")
        db_reset_code_expires = row.get("reset_code_expires")

        if not db_reset_code or db_reset_code != otp_code:
            return jsonify({"error": "Invalid code"}), 400

        if db_reset_code_expires:
            base_time_str = db_reset_code_expires[:19]
            expiry_time = datetime.fromisoformat(base_time_str)

            if expiry_time.tzinfo is None:
                expiry_time = expiry_time.replace(tzinfo=timezone.utc)

            if datetime.now(timezone.utc) > expiry_time:
                patch_payload = {
                    "reset_code": None,
                    "reset_code_expires": None
                }
                requests.patch(url_users, headers=headers, params=params, json=patch_payload)
                return jsonify({"error": "Code expired"}), 400
        else:
             return jsonify({"error": "Invalid code"}), 400

        return jsonify({"message": "OTP verified successfully"}), 200

    except Exception as e:
        logging.error(f"Verify OTP error: {e}")
        return jsonify({"status": "error", "message": "An internal server error occurred"}), 500


@app.route("/api/reset-password", methods=["POST"])
@limiter.limit("30 per hour")
@limiter.limit("5 per 10 minutes;15 per hour", key_func=_email_key)
def reset_password():
    data = request.get_json(silent=True) or {}
    email = data.get("email", "").strip().lower()
    otp_code = data.get("otp_code", "").strip()
    new_password = data.get("new_password", "").strip()

    if len(new_password) < 8 or len(new_password) > 128:
        return jsonify({"error": "Password must be 8-128 characters"}), 400

    try:
        url_users = f"{os.getenv('SUPABASE_URL')}/rest/v1/users"
        headers = {
            "apikey": os.getenv('SUPABASE_SERVICE_KEY'),
            "Authorization": f"Bearer {os.getenv('SUPABASE_SERVICE_KEY')}",
            "Content-Type": "application/json"
        }

        params = {
            "email": f"eq.{email}",
            "select": "reset_code,reset_code_expires"
        }
        res = requests.get(url_users, headers=headers, params=params)

        if res.status_code != 200:
            logging.error(f"Supabase GET user error: {res.text}")
            return jsonify({"status": "error", "message": "Database error"}), 500

        user_data = res.json()
        if not user_data or len(user_data) == 0:
            return jsonify({"error": "Invalid email or OTP"}), 400

        row = user_data[0]
        db_reset_code = row.get("reset_code")
        db_reset_code_expires = row.get("reset_code_expires")

        if not db_reset_code or db_reset_code != otp_code:
            return jsonify({"error": "Invalid email or OTP"}), 400

        if db_reset_code_expires:
            base_time_str = db_reset_code_expires[:19]
            expiry_time = datetime.fromisoformat(base_time_str)

            if expiry_time.tzinfo is None:
                expiry_time = expiry_time.replace(tzinfo=timezone.utc)

            if datetime.now(timezone.utc) > expiry_time:
                return jsonify({"error": "OTP expired"}), 400
        else:
            return jsonify({"error": "No OTP request found"}), 400

        hashed_password = hash_password(new_password)

        patch_payload = {
            "password": hashed_password,
            "reset_code": None,
            "reset_code_expires": None
        }
        update_res = requests.patch(url_users, headers=headers, params=params, json=patch_payload)

        if update_res.status_code not in (200, 204):
            logging.error(f"Supabase PATCH user error: {update_res.text}")
            return jsonify({"status": "error", "message": "Failed to update password"}), 500

        logging.info(f"Password reset successful for email: {email}")
        return jsonify({"message": "Password has been reset successfully"}), 200

    except Exception as e:
        logging.error(f"Reset password error: {e}")
        return jsonify({"status": "error", "message": "An internal server error occurred"}), 500


@app.route('/api/verify-user', methods=['POST'])
@limiter.limit("30 per minute")
def verify_user():
    data = request.get_json(silent=True)
    if not data:
        return jsonify({"status": "error", "message": "Invalid request"}), 400

    user_id = data.get('user_id')
    username = data.get('username')

    if not user_id or not username:
        return jsonify({"status": "error", "message": "Missing user_id or username"}), 400

    try:
        url = f"{os.getenv('SUPABASE_URL')}/rest/v1/users"
        headers = {
            "apikey": os.getenv('SUPABASE_SERVICE_KEY'),
            "Authorization": f"Bearer {os.getenv('SUPABASE_SERVICE_KEY')}"
        }

        params = {
            "id": f"eq.{user_id}",
            "username": f"eq.{username}",
            "select": "id"
        }

        response = requests.get(url, headers=headers, params=params)

        if response.status_code == 200:
            user_data = response.json()
            if user_data and len(user_data) > 0:
                return jsonify({"status": "valid"}), 200
            else:
                return jsonify({"status": "invalid", "message": "User data mismatch"}), 401
        else:
            logging.error(f"Supabase verify user error: {response.text}")
            return jsonify({"status": "error", "message": "Database error"}), 500

    except Exception as e:
        logging.error(f"Verify user error: {e}")
        return jsonify({"status": "error", "message": "An internal server error occurred"}), 500


@app.route("/api/search_user", methods=["POST"])
@jwt_required()
def search_user():
    data = request.get_json(silent=True) or {}
    username_query = str(data.get("username", "")).strip()

    if not username_query:
        return jsonify({"status": "success", "users": []}), 200

    try:
        url = f"{os.getenv('SUPABASE_URL')}/rest/v1/users"
        headers = {
            "apikey": os.getenv('SUPABASE_SERVICE_KEY'),
            "Authorization": f"Bearer {os.getenv('SUPABASE_SERVICE_KEY')}"
        }

        params = {
            "username": f"ilike.{username_query}*",
            "select": "id,username,email,is_premium",
            "order": "username.asc",
            "limit": "10"
        }

        response = requests.get(url, headers=headers, params=params)

        if response.status_code != 200:
            logging.error(f"Supabase search error: {response.text}")
            return jsonify({"status": "error", "message": "Database error"}), 500

        rows = response.json()

        results = [
            {
                "id": r.get("id"),
                "username": r.get("username"),
                "email": r.get("email"),
                "is_premium": bool(r.get("is_premium"))
            } for r in rows
        ]

        return jsonify({"status": "success", "users": results}), 200

    except Exception as e:
        logging.error(f"Search user error: {e}")
        return jsonify({"status": "error", "message": "An internal server error occurred"}), 500


@app.route("/api/update_profile_pic", methods=["POST", "OPTIONS"])
@jwt_required()
def api_update_profile_pic():
    if request.method == "OPTIONS":
        return jsonify({"status": "ok"}), 200

    data = request.get_json(silent=True) or {}

    user_id = str(data.get("user_id", ""))
    profile_pic_url = data.get("profile_pic_url")

    jwt_id = str(get_jwt_identity())

    if user_id != jwt_id:
        logging.warning(f"Unauthorized update attempt: {user_id} tried to update as {jwt_id}")
        return jsonify({"status": "error", "message": "Unauthorized action"}), 403

    if not user_id or user_id == "None":
        return jsonify({"status": "error", "message": "Missing valid user ID"}), 400

    if profile_pic_url is None:
        profile_pic_url = ""

    try:
        url = f"{os.getenv('SUPABASE_URL')}/rest/v1/users"
        headers = {
            "apikey": os.getenv('SUPABASE_SERVICE_KEY'),
            "Authorization": f"Bearer {os.getenv('SUPABASE_SERVICE_KEY')}",
            "Content-Type": "application/json",
            "Prefer": "return=representation"
        }

        params = {
            "id": f"eq.{user_id}"
        }

        payload = {
            "profile_pic_url": profile_pic_url
        }

        response = requests.patch(url, headers=headers, params=params, json=payload)

        if response.status_code not in (200, 204):
            logging.error(f"Supabase update profile pic error: {response.text}")
            return jsonify({"status": "error", "message": "Internal server error"}), 500

        if response.status_code == 200 and len(response.json()) == 0:
            return jsonify({"status": "error", "message": "User not found in database"}), 404

        return jsonify({
            "status": "success",
            "message": "Profile picture updated successfully",
            "profile_pic_url": profile_pic_url
        }), 200

    except Exception as e:
        logging.error(f"Update profile pic error: {e}")
        return jsonify({"status": "error", "message": "Internal server error"}), 500


def _alert_sb(path):
    return f"{os.getenv('SUPABASE_URL')}/rest/v1/{path}"


def _alert_valid_uuid(value):
    """True only for a canonical lowercase uuid string (safe to use in filters)."""
    try:
        s = str(value).lower()
        return str(uuid.UUID(s)) == s
    except (ValueError, AttributeError, TypeError):
        return False


def _alert_contact_ids(user_id):
    """Everyone with an ACCEPTED mutual_contacts row to this user, either direction."""
    res = requests.get(
        _alert_sb('mutual_contacts'),
        headers=_supabase_headers(),
        params={
            'status': 'eq.true',
            'or': f'(sender.eq.{user_id},accepter.eq.{user_id})',
            'select': 'sender,accepter',
        },
        timeout=_SB_TIMEOUT,
    )
    if res.status_code != 200:
        raise RuntimeError(f"contacts lookup failed: {res.text}")
    ids = set()
    for row in res.json():
        ids.add(row['accepter'] if row['sender'] == user_id else row['sender'])
    return list(ids)


def _circle_bad(msg, code=400, **extra):
    body = {"success": False, "status": "error", "message": msg}
    body.update(extra)
    return jsonify(body), code


def _circle_ok(**data):
    body = {"success": True, "status": "success"}
    body.update(data)
    return jsonify(body), 200


def _circle_now():
    return datetime.now(timezone.utc).isoformat()


def _alert_parse_ts(s):
    """Parse a Supabase timestamp, whatever fractional-second length it has."""
    s = str(s).replace('Z', '+00:00')
    if '.' in s:
        head, tail = s.split('.', 1)
        digits = ''
        for ch in tail:
            if ch.isdigit():
                digits += ch
            else:
                break
        s = f"{head}.{digits[:6].ljust(6, '0')}{tail[len(digits):]}"
    dt = datetime.fromisoformat(s)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def _circle_pair_row(a, b):
    res = requests.get(
        _alert_sb('mutual_contacts'),
        headers=_supabase_headers(),
        params={
            'or': f'(and(sender.eq.{a},accepter.eq.{b}),and(sender.eq.{b},accepter.eq.{a}))',
            'select': 'id,sender,accepter,status',
            'limit': '1',
        },
        timeout=_SB_TIMEOUT,
    )
    if res.status_code != 200:
        raise RuntimeError(f"pair lookup failed: {res.text}")
    rows = res.json()
    return rows[0] if rows else None


def _circle_link_by_id(link_id):
    res = requests.get(
        _alert_sb('mutual_contacts'),
        headers=_supabase_headers(),
        params={'id': f'eq.{link_id}', 'select': 'id,sender,accepter,status', 'limit': '1'},
        timeout=_SB_TIMEOUT,
    )
    if res.status_code != 200:
        raise RuntimeError(f"link lookup failed: {res.text}")
    rows = res.json()
    return rows[0] if rows else None


def _circle_usernames(ids):
    ids = [i for i in set(ids) if _alert_valid_uuid(i)]
    if not ids:
        return {}
    quoted = ','.join(f'"{i}"' for i in ids)
    res = requests.get(
        _alert_sb('users'),
        headers=_supabase_headers(),
        params={'id': f'in.({quoted})', 'select': 'id,username'},
        timeout=_SB_TIMEOUT,
    )
    if res.status_code != 200:
        return {}
    return {r['id']: (r.get('username') or 'Someone') for r in res.json()}


def _circle_push(user_id, title, body, data):
    """Fire-and-forget push to one user. Never raises."""
    def run():
        try:
            u = requests.get(
                _alert_sb('users'),
                headers=_supabase_headers(),
                params={'id': f'eq.{user_id}', 'select': 'fcm_token'},
                timeout=_SB_TIMEOUT,
            )
            rows = u.json() if u.status_code == 200 else []
            token = rows[0].get('fcm_token') if rows else None
            if not token:
                return
            messaging.send(messaging.Message(
                notification=messaging.Notification(title=title, body=body),
                android=messaging.AndroidConfig(priority='high'),
                data={k: str(v) for k, v in data.items()},
                token=token,
            ))
        except Exception as e:
            logging.error(f"circle push failed: {e}")
    socketio.start_background_task(run)


@app.route('/api/circle/search', methods=['GET'])
@limiter.limit("40 per minute")
@jwt_required()
def circle_search():
    me = get_jwt_identity()
    raw = (request.args.get('q') or '').strip()
    q = ''.join(ch for ch in raw if ch.isalnum() or ch in '._-')[:30]
    if len(q) < 3:
        return _circle_bad("Type at least 3 characters.")
    try:
        res = requests.get(
            _alert_sb('users'),
            headers=_supabase_headers(),
            params={'username': f'ilike.{q}*', 'id': f'neq.{me}',
                    'select': 'id,username', 'order': 'username.asc', 'limit': '10'},
            timeout=_SB_TIMEOUT,
        )
        if res.status_code != 200:
            return _circle_bad("Search failed.", 500)
        users = res.json()
        if not users:
            return _circle_ok(results=[])

        rel = requests.get(
            _alert_sb('mutual_contacts'),
            headers=_supabase_headers(),
            params={'or': f'(sender.eq.{me},accepter.eq.{me})',
                    'select': 'id,sender,accepter,status'},
            timeout=_SB_TIMEOUT,
        )
        by_other = {}
        if rel.status_code == 200:
            for r in rel.json():
                by_other[r['accepter'] if r['sender'] == me else r['sender']] = r

        out = []
        for u in users:
            r = by_other.get(u['id'])
            if not r:
                relation = 'none'
            elif r['status']:
                relation = 'accepted'
            elif r['sender'] == me:
                relation = 'pending_sent'
            else:
                relation = 'pending_received'
            out.append({'user_id': u['id'], 'username': u['username'],
                        'relation': relation, 'link_id': r['id'] if r else None})
        return _circle_ok(results=out)
    except Exception as e:
        logging.error(f"circle_search error: {e}")
        return _circle_bad("Server error.", 500)


@app.route('/api/circle/request', methods=['POST'])
@limiter.limit("20 per hour")
@jwt_required()
def circle_request():
    me = get_jwt_identity()
    target = str((request.get_json(silent=True) or {}).get('user_id', '')).lower()
    if not _alert_valid_uuid(target):
        return _circle_bad("Invalid user.")
    if target == me:
        return _circle_bad("You can't add yourself.")
    try:
        t = requests.get(
            _alert_sb('users'), headers=_supabase_headers(),
            params={'id': f'eq.{target}', 'select': 'id', 'limit': '1'},
            timeout=_SB_TIMEOUT,
        )
        if t.status_code != 200 or not t.json():
            return _circle_bad("User not found.", 404)

        my_name = _circle_usernames([me]).get(me, 'Someone')
        existing = _circle_pair_row(me, target)
        if existing:
            if existing['status']:
                return _circle_ok(relation='accepted', link_id=existing['id'],
                                  message="Already in your circle.")
            if existing['sender'] == me:
                return _circle_ok(relation='pending_sent', link_id=existing['id'],
                                  message="Request already sent.")
            full = circle_full_error(me)
            if full:
                return full
            requests.patch(
                _alert_sb('mutual_contacts'), headers=_supabase_headers(),
                params={'id': f"eq.{existing['id']}", 'status': 'eq.false'},
                json={'status': True, 'responded_at': _circle_now()},
                timeout=_SB_TIMEOUT,
            )
            _circle_push(target, f"{my_name} accepted your request",
                         "You can now see each other's safety alerts.",
                         {'type': 'circle_accepted', 'user_id': me})
            return _circle_ok(relation='accepted', link_id=existing['id'])

        full = circle_full_error(me)
        if full:
            return full
        cnt = requests.get(
            _alert_sb('mutual_contacts'),
            headers={**_supabase_headers(), 'Prefer': 'count=exact'},
            params={'sender': f'eq.{me}', 'status': 'eq.false', 'select': 'id', 'limit': '1'},
            timeout=_SB_TIMEOUT,
        )
        try:
            pending = int(cnt.headers.get('Content-Range', '0/0').split('/')[-1])
        except ValueError:
            pending = 0
        if pending >= _CIRCLE_MAX_PENDING:
            return _circle_bad("You have too many pending requests. Wait for some to be answered.", 429)

        ins = requests.post(
            _alert_sb('mutual_contacts'),
            headers={**_supabase_headers(), 'Prefer': 'return=representation'},
            json={'sender': me, 'accepter': target, 'status': False},
            timeout=_SB_TIMEOUT,
        )
        if ins.status_code == 409:
            again = _circle_pair_row(me, target)
            if again:
                return _circle_ok(relation='pending_sent', link_id=again['id'])
        if ins.status_code not in (200, 201):
            logging.error(f"circle insert failed: {ins.text}")
            return _circle_bad("Could not send request.", 500)

        row = ins.json()[0]
        _circle_push(target, f"{my_name} wants to add you",
                     "Accept to see each other's safety alerts.",
                     {'type': 'circle_request', 'user_id': me, 'link_id': row['id']})
        return _circle_ok(relation='pending_sent', link_id=row['id'])
    except Exception as e:
        logging.error(f"circle_request error: {e}")
        return _circle_bad("Server error.", 500)


@app.route('/api/circle', methods=['GET'])
@jwt_required()
def circle_list():
    me = get_jwt_identity()
    try:
        res = requests.get(
            _alert_sb('mutual_contacts'),
            headers=_supabase_headers(),
            params={'or': f'(sender.eq.{me},accepter.eq.{me})',
                    'select': 'id,sender,accepter,status,created_at,responded_at',
                    'order': 'created_at.desc'},
            timeout=_SB_TIMEOUT,
        )
        if res.status_code != 200:
            return _circle_bad("Could not load your circle.", 500)
        rows = res.json()
        others = [r['accepter'] if r['sender'] == me else r['sender'] for r in rows]
        names = _circle_usernames(others)

        circle, incoming, outgoing = [], [], []
        for r in rows:
            other = r['accepter'] if r['sender'] == me else r['sender']
            item = {'link_id': r['id'], 'user_id': other,
                    'username': names.get(other, 'Someone'),
                    'since': r.get('responded_at') or r.get('created_at')}
            if r['status']:
                circle.append(item)
            elif r['sender'] == me:
                outgoing.append(item)
            else:
                incoming.append(item)
        return _circle_ok(circle=circle, incoming=incoming, outgoing=outgoing)
    except Exception as e:
        logging.error(f"circle_list error: {e}")
        return _circle_bad("Server error.", 500)


@app.route('/api/circle/respond', methods=['POST'])
@limiter.limit("60 per hour")
@jwt_required()
def circle_respond():
    me = get_jwt_identity()
    data = request.get_json(silent=True) or {}
    link_id = str(data.get('link_id', '')).lower()
    accept = data.get('accept') is True
    if not _alert_valid_uuid(link_id):
        return _circle_bad("Invalid request.")
    try:
        row = _circle_link_by_id(link_id)
        if not row:
            return _circle_bad("Request not found.", 404)
        if row['accepter'] != me or row['status']:
            return _circle_bad("Nothing to respond to.", 403)

        if accept:
            full = circle_full_error(me)
            if full:
                return full
            requests.patch(
                _alert_sb('mutual_contacts'), headers=_supabase_headers(),
                params={'id': f'eq.{link_id}', 'status': 'eq.false'},
                json={'status': True, 'responded_at': _circle_now()},
                timeout=_SB_TIMEOUT,
            )
            my_name = _circle_usernames([me]).get(me, 'Someone')
            _circle_push(row['sender'], f"{my_name} accepted your request",
                         "You can now see each other's safety alerts.",
                         {'type': 'circle_accepted', 'user_id': me})
            return _circle_ok(relation='accepted', link_id=link_id)

        requests.delete(
            _alert_sb('mutual_contacts'), headers=_supabase_headers(),
            params={'id': f'eq.{link_id}', 'status': 'eq.false'},
            timeout=_SB_TIMEOUT,
        )
        return _circle_ok(relation='none')
    except Exception as e:
        logging.error(f"circle_respond error: {e}")
        return _circle_bad("Server error.", 500)


@app.route('/api/circle/remove', methods=['POST'])
@limiter.limit("60 per hour")
@jwt_required()
def circle_remove():
    me = get_jwt_identity()
    link_id = str((request.get_json(silent=True) or {}).get('link_id', '')).lower()
    if not _alert_valid_uuid(link_id):
        return _circle_bad("Invalid request.")
    try:
        row = _circle_link_by_id(link_id)
        if not row or me not in (row['sender'], row['accepter']):
            return _circle_bad("Not found.", 404)
        requests.delete(
            _alert_sb('mutual_contacts'), headers=_supabase_headers(),
            params={'id': f'eq.{link_id}'}, timeout=_SB_TIMEOUT,
        )
        return _circle_ok()
    except Exception as e:
        logging.error(f"circle_remove error: {e}")
        return _circle_bad("Server error.", 500)


def _alert_encode(body):
    text = json.dumps(body, separators=(',', ':'))
    return fernet.encrypt(text.encode()).decode() if fernet else text


def _alert_decode(content):
    """The alert details stored in message_content, or None if this row is not an alert."""
    if not content:
        return None
    text = content
    if fernet:
        try:
            text = fernet.decrypt(content.encode()).decode()
        except Exception:
            text = content
    try:
        data = json.loads(text)
    except (ValueError, TypeError):
        return None
    return data if isinstance(data, dict) and data.get('v') == 1 else None


def _alert_view(row, info, seen):
    """One alert as the app expects it."""
    return {
        'key': row['alert_key'],
        'user_id': row['sender_id'],
        'sent_at': row['sent_at'],
        'latitude': row.get('latitude'),
        'longitude': row.get('longitude'),
        'accuracy': info.get('accuracy'),
        'address': info.get('address'),
        'fix_at': info.get('fix_at'),
        'trigger': info.get('trigger', 'screen'),
        'source': info.get('source', 'phone'),
        'spoof': bool(info.get('spoof', False)),
        'expects_video': bool(info.get('expects_video', False)),
        'media_url': row.get('media_content') or None,
        'seen': seen,
    }


def _alert_push_all(sender_id, rows, lat, lng):
    """Background: push one notification to each contact. Never raises."""
    try:
        recipients = [r['receiver_id'] for r in rows]
        if not recipients:
            return
        name = _circle_usernames([sender_id]).get(sender_id, 'Someone')
        quoted = ','.join(f'"{c}"' for c in recipients)
        t = requests.get(
            _alert_sb('users'), headers=_supabase_headers(),
            params={'id': f'in.({quoted})', 'select': 'id,fcm_token'},
            timeout=_SB_TIMEOUT,
        )
        tokens = {r['id']: r.get('fcm_token') for r in t.json()} if t.status_code == 200 else {}
        has_loc = lat is not None and lng is not None
        body = ("Their last known location was shared with you. Tap to open the map."
                if has_loc else
                "They lifted their finger, but no location was available.")
        alert_key = rows[0].get('alert_key')

        for cid in recipients:
            token = tokens.get(cid)
            if not token:
                continue
            try:
                messaging.send(messaging.Message(
                    android=messaging.AndroidConfig(
                        priority='high',
                        ttl=3600,
                    ),
                    apns=messaging.APNSConfig(
                        headers={'apns-priority': '10'},
                        payload=messaging.APNSPayload(aps=messaging.Aps(
                            alert=messaging.ApsAlert(
                                title=f"🚨 {name} may need help", body=body),
                            sound='default',
                        )),
                    ),
                    data={
                        'type': 'safety_alert',
                        'alert_key': str(alert_key),
                        'sender_id': sender_id,
                        'sender_name': name,
                        'latitude': '' if lat is None else str(lat),
                        'longitude': '' if lng is None else str(lng),
                    },
                    token=token,
                ))
            except messaging.UnregisteredError:
                try:
                    requests.patch(
                        _alert_sb('users'), headers=_supabase_headers(),
                        params={'id': f'eq.{cid}'}, json={'fcm_token': None},
                        timeout=_SB_TIMEOUT,
                    )
                except Exception:
                    pass
            except Exception as e:
                logging.error(f"alert push to {cid} failed: {e}")
    except Exception as e:
        logging.error(f"alert push crashed: {e}")


@app.route('/api/alert', methods=['POST'])
@limiter.limit("30 per hour")
@jwt_required()
def fire_alert():
    me = get_jwt_identity()
    data = request.get_json(silent=True) or {}

    def bad(msg, code=400):
        return _circle_bad(msg, code)

    alert_key = str(data.get('alert_key', '')).lower()
    if not _alert_valid_uuid(alert_key):
        return bad("Invalid alert id")

    lat, lng = data.get('latitude'), data.get('longitude')
    if (lat is None) != (lng is None):
        return bad("Send both coordinates or neither")
    if lat is not None:
        try:
            lat, lng = float(lat), float(lng)
        except (TypeError, ValueError):
            return bad("Invalid coordinates")
        if not (-90 <= lat <= 90 and -180 <= lng <= 180):
            return bad("Coordinates out of range")

    trigger = data.get('trigger_type', 'screen')
    if trigger not in ('screen', 'volume'):
        return bad("Invalid trigger")

    try:
        accuracy = float(data['accuracy']) if data.get('accuracy') is not None else None
    except (TypeError, ValueError):
        accuracy = None

    fix_at = None
    if data.get('fix_at'):
        try:
            fix_at = _alert_parse_ts(data['fix_at']).isoformat()
        except Exception:
            fix_at = None

    address = str(data.get('address') or '').strip()[:200] or None
    source = 'phone'

    try:
        limit = alert_limit_error(me, alert_key)
        if limit:
            return limit

        contacts = _alert_contact_ids(me)
        if not contacts:
            return _circle_ok(alert_key=alert_key, contacts=0)

        if lat is None:
            u = requests.get(
                _alert_sb('users'), headers=_supabase_headers(),
                params={'id': f'eq.{me}', 'select': 'latitude,longitude', 'limit': '1'},
                timeout=_SB_TIMEOUT,
            )
            rows = u.json() if u.status_code == 200 else []
            if rows and rows[0].get('latitude') is not None and rows[0].get('longitude') is not None:
                lat, lng = float(rows[0]['latitude']), float(rows[0]['longitude'])
                source = 'last_known'
            else:
                source = 'none'

        content = _alert_encode({
            'v': 1,
            'address': address,
            'accuracy': accuracy,
            'fix_at': fix_at,
            'trigger': trigger,
            'source': source,
            'spoof': bool(data.get('suspected_spoof', False)),
            'expects_video': bool(data.get('expects_video', False)),
        })

        new_rows = [{
            'sender_id': me,
            'receiver_id': cid,
            'message_content': content,
            'latitude': lat,
            'longitude': lng,
            'alert_key': alert_key,
            'is_read': False,
        } for cid in contacts]

        res = _sb.post(
            _alert_sb('messages'),
            headers={**_supabase_headers(),
                     'Prefer': 'resolution=ignore-duplicates,return=representation'},
            params={'on_conflict': 'alert_key,receiver_id'},
            json=new_rows,
            timeout=_SB_TIMEOUT,
        )
        if res.status_code not in (200, 201):
            logging.error(f"alert insert failed: {res.status_code} {res.text}")
            return bad("Could not save alert", 500)

        inserted = res.json()
        if inserted:
            socketio.start_background_task(_alert_push_all, me, inserted, lat, lng)
        return _circle_ok(alert_key=alert_key, contacts=len(contacts), source=source)
    except Exception as e:
        logging.error(f"fire_alert error: {e}")
        return bad("Server error", 500)


@app.route('/api/alert/attach-media', methods=['POST'])
@limiter.limit("30 per hour", key_func=_user_key)
@jwt_required()
def alert_attach_media():
    me = get_jwt_identity()
    data = request.get_json(silent=True) or {}
    alert_key = str(data.get('alert_key', '')).lower()
    media_url = str(data.get('media_url', '')).strip()
    if not _alert_valid_uuid(alert_key):
        return _circle_bad("Invalid alert id")

    base = (os.getenv('R2_PUBLIC_URL_BASE') or '').rstrip('/')
    prefix = f"{base}/posts/{me}/alert-{alert_key}."
    if not base or not media_url.startswith(prefix) or media_url[len(prefix):] not in ('mp4', 'mov'):
        return _circle_bad("Invalid video link")

    key = media_url[len(base) + 1:]
    thumb_key = key.rsplit('.', 1)[0] + '.jpg'
    bucket = os.getenv('R2_BUCKET_NAME')

    def drop(k):
        try:
            eventlet.tpool.execute(r2.delete_object, Bucket=bucket, Key=k)
        except Exception as e:
            logging.warning(f"could not delete {k}: {e}")

    def reject(reason):
        drop(key)
        drop(thumb_key)
        logging.warning(f"attach-media rejected for {me}: {reason}")
        return _circle_ok(attached=False, reason=reason)

    try:
        try:
            head = eventlet.tpool.execute(r2.head_object, Bucket=bucket, Key=key)
        except Exception:
            return _circle_bad("Upload not found. Please try again.")
        size = int(head.get('ContentLength', 0))

        st = premium_status(me)
        if st is None:
            return _circle_bad("Please try again shortly.", 503)

        cap = _ALERT_MAX_VIDEO_BYTES if st['is_premium'] else _FREE_MAX_VIDEO_BYTES
        if size <= 0 or size > cap:
            return reject('size')

        secs = _mp4_duration_secs(key, size)
        if secs and secs > 0:
            if secs > st['plan']['max_video_secs'] + _DURATION_GRACE_SECS:
                return reject('duration')
            if size / secs > _MAX_BYTES_PER_SEC:
                return reject('bitrate')

        try:
            t = eventlet.tpool.execute(r2.head_object, Bucket=bucket, Key=thumb_key)
            if int(t.get('ContentLength', 0)) > _MAX_THUMB_BYTES:
                drop(thumb_key)
        except Exception:
            pass

        res = requests.patch(
            _alert_sb('messages'),
            headers={**_supabase_headers(), 'Prefer': 'return=representation'},
            params={'sender_id': f'eq.{me}', 'alert_key': f'eq.{alert_key}'},
            json={'media_content': media_url},
            timeout=_SB_TIMEOUT,
        )
        if res.status_code != 200 or not res.json():
            return _circle_bad("Alert not found.", 404)
        return _circle_ok()
    except Exception as e:
        logging.error(f"alert_attach_media error: {e}")
        return _circle_bad("Server error", 500)


@app.route('/api/alerts/sent', methods=['GET'])
@jwt_required()
def alerts_sent():
    me = get_jwt_identity()
    try:
        res = requests.get(
            _alert_sb('messages'), headers=_supabase_headers(),
            params={
                'sender_id': f'eq.{me}',
                'alert_key': 'not.is.null',
                'select': 'receiver_id,message_content,media_content,latitude,longitude,'
                          'alert_key,sent_at,is_read,read_at',
                'order': 'sent_at.desc',
                'limit': '300',
            },
            timeout=_SB_TIMEOUT,
        )
        if res.status_code != 200:
            logging.error(f"alerts_sent query failed: {res.text}")
            return _circle_bad("Could not load alerts.", 500)

        groups, order = {}, []
        for r in res.json():
            info = _alert_decode(r.get('message_content'))
            if info is None:
                continue
            k = r['alert_key']
            if k not in groups:
                groups[k] = {'row': dict(r, sender_id=me), 'info': info, 'deliveries': []}
                order.append(k)
            groups[k]['deliveries'].append({
                'receiver_id': r['receiver_id'],
                'is_read': bool(r.get('is_read')),
                'read_at': r.get('read_at'),
            })
            if r.get('media_content') and not groups[k]['row'].get('media_content'):
                groups[k]['row']['media_content'] = r['media_content']

        names = _circle_usernames([d['receiver_id'] for g in groups.values() for d in g['deliveries']])
        alerts = []
        for k in order:
            g = groups[k]
            item = _alert_view(g['row'], g['info'], True)
            for d in g['deliveries']:
                d['username'] = names.get(d['receiver_id'], 'Someone')
            item['deliveries'] = g['deliveries']
            alerts.append(item)
        return _circle_ok(alerts=alerts)
    except Exception as e:
        logging.error(f"alerts_sent error: {e}")
        return _circle_bad("Server error", 500)


@app.route('/api/alerts/received', methods=['GET'])
@jwt_required()
def alerts_received():
    me = get_jwt_identity()
    try:
        contacts = set(_alert_contact_ids(me))
        if not contacts:
            return _circle_ok(clusters=[], unseen=0)

        res = requests.get(
            _alert_sb('messages'), headers=_supabase_headers(),
            params={
                'receiver_id': f'eq.{me}',
                'alert_key': 'not.is.null',
                'select': 'sender_id,message_content,media_content,latitude,longitude,'
                          'alert_key,sent_at,is_read',
                'order': 'sent_at.desc',
                'limit': '300',
            },
            timeout=_SB_TIMEOUT,
        )
        if res.status_code != 200:
            logging.error(f"alerts_received query failed: {res.text}")
            return _circle_bad("Could not load alerts.", 500)

        items = []
        for r in res.json():
            if r['sender_id'] not in contacts:
                continue
            info = _alert_decode(r.get('message_content'))
            if info is None:
                continue
            item = _alert_view(r, info, bool(r.get('is_read')))
            item['_t'] = _alert_parse_ts(r['sent_at'])
            items.append(item)

        now = datetime.now(timezone.utc)
        by_user = {}
        for it in items:
            by_user.setdefault(it['user_id'], []).append(it)
        names = _circle_usernames(list(by_user.keys()))

        clusters = []
        for uid, lst in by_user.items():
            lst.sort(key=lambda x: x['_t'])
            groups, cur = [], [lst[0]]
            for it in lst[1:]:
                if it['_t'] - cur[-1]['_t'] > timedelta(minutes=30):
                    groups.append(cur)
                    cur = [it]
                else:
                    cur.append(it)
            groups.append(cur)

            for g in groups:
                latest = g[-1]['_t']
                age = now - latest
                status = ('active' if age < timedelta(minutes=15)
                          else 'earlier' if age < timedelta(hours=24) else 'older')
                escalating = (age < timedelta(minutes=30) and any(
                    g[i + 2]['_t'] - g[i]['_t'] <= timedelta(minutes=10)
                    for i in range(len(g) - 2)))
                clusters.append({
                    'user_id': uid,
                    'username': names.get(uid, 'Someone'),
                    'status': status,
                    'escalating': escalating,
                    'count': len(g),
                    'unseen': sum(1 for x in g if not x['seen']),
                    'alerts': [{k: v for k, v in x.items() if k != '_t'} for x in reversed(g)],
                    '_sort': latest,
                })

        clusters.sort(key=lambda c: c['_sort'], reverse=True)
        for c in clusters:
            c.pop('_sort')
        return _circle_ok(clusters=clusters, unseen=sum(c['unseen'] for c in clusters))
    except Exception as e:
        logging.error(f"alerts_received error: {e}")
        return _circle_bad("Server error", 500)


@app.route('/api/alerts/read', methods=['POST'])
@jwt_required()
def alerts_mark_read():
    me = get_jwt_identity()
    raw = (request.get_json(silent=True) or {}).get('alert_keys') or []
    keys = [str(k).lower() for k in raw][:50]
    keys = [k for k in keys if _alert_valid_uuid(k)]
    if not keys:
        return _circle_ok()
    try:
        requests.patch(
            _alert_sb('messages'), headers=_supabase_headers(),
            params={'receiver_id': f'eq.{me}', 'alert_key': f"in.({','.join(keys)})",
                    'is_read': 'eq.false'},
            json={'is_read': True, 'read_at': datetime.now(timezone.utc).isoformat()},
            timeout=_SB_TIMEOUT,
        )
        return _circle_ok()
    except Exception as e:
        logging.error(f"alerts_mark_read error: {e}")
        return _circle_bad("Server error", 500)


def premium_status(user_id):
    """Premium = premium_until is in the future. is_premium=true with NO date is a
    manual grant that never expires. Returns None if Supabase failed."""
    try:
        r = requests.get(_alert_sb('users'), headers=_supabase_headers(), timeout=_SB_TIMEOUT,
                         params={'id': f'eq.{user_id}', 'select': 'is_premium,premium_until'})
        r.raise_for_status()
        row = (r.json() or [{}])[0]
        until = _alert_parse_ts(row['premium_until']) if row.get('premium_until') else None
        active = until > datetime.now(timezone.utc) if until else bool(row.get('is_premium'))
        if until and row.get('is_premium') and not active:
            requests.patch(_alert_sb('users'), headers=_supabase_headers(), timeout=_SB_TIMEOUT,
                           params={'id': f'eq.{user_id}'}, json={'is_premium': False})
        return {'is_premium': active,
                'premium_until': until.isoformat() if until else None,
                'plan': PLAN_LIMITS['premium' if active else 'free']}
    except Exception as e:
        logging.error(f"premium_status error: {e}")
        return None


def _premium_push(ref):
    """Tell the phone its payment landed, so the app can refresh and celebrate.
    Best effort: a failed push must never affect the payment itself."""
    try:
        o = requests.get(_alert_sb('premium_orders'), headers=_supabase_headers(), timeout=_SB_TIMEOUT,
                         params={'reference': f'eq.{ref}', 'select': 'user_id'})
        o.raise_for_status()
        rows = o.json()
        if rows and rows[0].get('user_id'):
            _circle_push(rows[0]['user_id'], "You're Premium",
                         'Your payment was received. Premium is now active.',
                         {'type': 'premium_activated'})
    except Exception as e:
        logging.error(f"premium push failed for {ref}: {e}")


def premium_settle(ref):
    """Confirm ONE payment with Korapay, then apply it exactly once.
    The webhook, the callback page and the offer poll all call this, in any order
    or all at once. -> paid | already | pending | failed | underpaid | unknown | error"""
    try:
        o = requests.get(_alert_sb('premium_orders'), headers=_supabase_headers(), timeout=_SB_TIMEOUT,
                         params={'reference': f'eq.{ref}', 'select': 'status'})
        o.raise_for_status()
        rows = o.json()
        if not rows:
            return 'unknown'
        if rows[0]['status'] == 'paid':
            return 'already'

        k = requests.get(f'{KORA_API}/charges/{ref}', timeout=12,
                         headers={'Authorization': f"Bearer {os.getenv('KORAPAY_SECRET_KEY')}"})
        if k.status_code == 404:
            return 'pending'
        k.raise_for_status()
        charge = k.json().get('data') or {}
        if charge.get('reference') not in (None, ref):
            return 'error'
        state = str(charge.get('status', '')).lower()

        if state == 'success':
            a = requests.post(_alert_sb('rpc/apply_premium_order'), headers=_supabase_headers(),
                              timeout=_SB_TIMEOUT,
                              json={'p_reference': ref, 'p_amount': float(charge.get('amount') or 0)})
            a.raise_for_status()
            result = a.json().get('result', 'error')
            logging.info(f"premium order {ref}: {result}")
            if result == 'paid':
                _premium_push(ref)
            return result
        if state == 'failed':
            requests.patch(_alert_sb('premium_orders'), headers=_supabase_headers(), timeout=_SB_TIMEOUT,
                           params={'reference': f'eq.{ref}', 'status': 'eq.pending'},
                           json={'status': 'failed'})
            return 'failed'
        return 'pending'
    except Exception as e:
        logging.error(f"premium_settle error: {e}")
        return 'error'


def get_discount_percent():
    """Single place the discount is read from."""
    return PREMIUM_DISCOUNT_PERCENT


def price_breakdown(original, discount=None):
    """
    original (int naira) -> what to show and what to charge.
    Integer maths only, rounded to the nearest naira, so the number the app
    shows is always exactly the number Korapay is asked for.
    """
    d = get_discount_percent() if discount is None else max(0, min(99, int(discount)))
    original = int(original)
    final = (original * (100 - d) + 50) // 100
    final = max(final, min(original, MIN_CHARGE_NAIRA))
    if final >= original:
        return {'original': original, 'final': original, 'percent': 0, 'saved': 0}
    saved = original - final
    if final == MIN_CHARGE_NAIRA and d > 0:
        d = min(d, max(1, round(saved * 100 / original)))
    return {'original': original, 'final': final, 'percent': d, 'saved': saved}


def register_premium_discount(app, limiter, *, sb, headers, timeout, ok, bad,
                              premium_status, premium_settle, plan_limits,
                              price, days, kora_api, public_url):

    @app.route('/api/premium/offer', methods=['GET'])
    @jwt_required()
    def premium_offer():
        me = get_jwt_identity()
        try:
            since = (datetime.now(timezone.utc) - timedelta(hours=2)).isoformat()
            for o in requests.get(sb('premium_orders'), headers=headers(), timeout=timeout,
                                  params={'user_id': f'eq.{me}', 'status': 'eq.pending',
                                          'created_at': f'gte.{since}', 'select': 'reference',
                                          'order': 'created_at.desc', 'limit': '2'}).json():
                premium_settle(o['reference'])
        except Exception as e:
            logging.error(f"premium_offer reconcile error: {e}")

        st = premium_status(me)
        if st is None:
            return bad('Could not load premium right now.', 500)

        p = price_breakdown(price)
        free, paid = plan_limits['free'], plan_limits['premium']
        dur = lambda s: f"{s // 60} minute{'s' if s > 60 else ''}" if s % 60 == 0 else f"{s} seconds"
        return ok(
            is_premium=st['is_premium'], premium_until=st['premium_until'],
            price_naira=p['final'],
            original_price_naira=p['original'],
            discount_percent=p['percent'],
            saved_naira=p['saved'],
            days=days,
            period='month' if days == 30 else f'{days} days',
            features=[
                {'icon': 'circle', 'title': f"Up to {paid['circle_max']} trusted contacts",
                 'detail': f"Free accounts can add {free['circle_max']}."},
                {'icon': 'alerts', 'title': f"{paid['alerts_per_day']} alerts a day",
                 'detail': f"Free accounts get {free['alerts_per_day']}."},
                {'icon': 'video', 'title': f"Record up to {dur(paid['max_video_secs'])}",
                 'detail': f"Free recordings stop at {dur(free['max_video_secs'])}."},
                {'icon': 'map', 'title': 'Live map on every alert',
                 'detail': 'Free accounts see a pin and coordinates.'},
                {'icon': 'download', 'title': 'Save videos to your phone',
                 'detail': 'Download any video alert you receive.'},
            ])

    @app.route('/api/premium/checkout', methods=['POST'])
    @limiter.limit('10 per hour', key_func=_user_key)
    @jwt_required()
    def premium_checkout():
        me = get_jwt_identity()
        key = os.getenv('KORAPAY_SECRET_KEY')
        if not key:
            return bad('Payments are not available right now.', 503)
        try:
            u = requests.get(sb('users'), headers=headers(), timeout=timeout,
                             params={'id': f'eq.{me}', 'select': 'username,email'}).json()
            if not u or not u[0].get('email'):
                return bad('Your account has no email. Add one first.')

            amount = price_breakdown(price)['final']
            ref = str(uuid.uuid4())
            requests.post(sb('premium_orders'), headers={**headers(), 'Prefer': 'return=minimal'},
                          timeout=timeout,
                          json={'reference': ref, 'user_id': me, 'amount': amount,
                                'days': days}).raise_for_status()

            k = requests.post(f'{kora_api}/charges/initialize', timeout=20,
                              headers={'Authorization': f'Bearer {key}'},
                              json={'reference': ref, 'amount': amount, 'currency': 'NGN',
                                    'narration': 'SafeLens Premium', 'merchant_bears_cost': False,
                                    'redirect_url': f'{public_url}/premium/callback',
                                    'notification_url': f'{public_url}/api/premium/webhook',
                                    'customer': {'name': u[0].get('username') or 'Customer',
                                                 'email': u[0]['email']}})
            url = (k.json().get('data') or {}).get('checkout_url')
            if not k.ok or not url:
                logging.error(f"korapay initialize failed: {k.status_code} {k.text[:300]}")
                requests.patch(sb('premium_orders'), headers=headers(), timeout=timeout,
                               params={'reference': f'eq.{ref}'}, json={'status': 'failed'})
                return bad('Could not reach the payment provider. Try again.', 502)
            return ok(checkout_url=url, reference=ref, amount_naira=amount)
        except Exception as e:
            logging.error(f"premium_checkout error: {e}")
            return bad('Could not start the payment. Try again.', 500)

register_premium_discount(
    app, limiter,
    sb=_alert_sb, headers=_supabase_headers, timeout=_SB_TIMEOUT,
    ok=_circle_ok, bad=_circle_bad,
    premium_status=premium_status, premium_settle=premium_settle,
    plan_limits=PLAN_LIMITS,
    price=PREMIUM_PRICE, days=PREMIUM_DAYS,
    kora_api=KORA_API, public_url=PUBLIC_URL,
)


@app.route('/api/premium/webhook', methods=['POST'])
def premium_webhook():
    secret = os.getenv('KORAPAY_SECRET_KEY')
    if not secret:
        return '', 503
    try:
        body = json.loads(request.get_data(),
                          parse_float=lambda s: int(float(s)) if float(s).is_integer() else float(s))
        ref = body['data']['reference']
        signed = json.dumps(body['data'], separators=(',', ':'), ensure_ascii=False)
    except (ValueError, KeyError, TypeError):
        return '', 200

    expected = hmac.new(secret.encode(), signed.encode(), hashlib.sha256).hexdigest()
    sent = request.headers.get('x-korapay-signature', '').strip().lower()
    if not hmac.compare_digest(expected.encode(), sent.encode()):
        logging.warning('premium webhook: signature did not match, ignored')
        return '', 200

    if str(body.get('event', '')).startswith('charge.') and _alert_valid_uuid(ref):
        if premium_settle(ref) == 'error':
            return '', 500
    return '', 200


@app.route('/premium/callback', methods=['GET'])
@limiter.limit('60 per minute')
def premium_callback():
    ref = request.args.get('reference', '')
    result = premium_settle(ref) if _alert_valid_uuid(ref) else 'unknown'
    color, title, text = _PREMIUM_PAGES.get('paid' if result == 'already' else result,
                                            _PREMIUM_PAGES['unknown'])
    return Response(
        '<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
        '<title>SafeLens</title>'
        '<body style="margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;'
        'background:#0f0f10;color:#f4efe6;font-family:system-ui,sans-serif">'
        '<div style="max-width:420px;margin:24px;padding:34px 28px;border-radius:28px;background:#1b1b1d;text-align:center">'
        f'<div style="width:16px;height:16px;border-radius:50%;background:{color};margin:0 auto 20px"></div>'
        f'<h1 style="font-size:24px;margin:0 0 10px">{title}</h1>'
        f'<p style="margin:0;color:#b9b3a8;line-height:1.55">{text}</p></div></body>',
        mimetype='text/html')


@app.route('/api/user/<string:user_id>/premium', methods=['GET'])
@jwt_required()
def check_premium_status(user_id):
    """Is this user premium? (the camera drawer asks this)"""
    if str(user_id) != get_jwt_identity():
        return _circle_bad('Unauthorized action', 403)
    st = premium_status(user_id)
    if st is None:
        return _circle_bad('Database error', 500)
    return _circle_ok(is_premium=st['is_premium'], premium_until=st['premium_until'])


def is_premium_user(conn, user_id):
    st = premium_status(user_id)
    return bool(st and st['is_premium'])


def circle_slots(user_id):
    """Slots in use = accepted contacts (either direction) + requests I sent that
    are still waiting. Requests I RECEIVED don't use a slot until I accept."""
    res = _sb.get(_alert_sb('mutual_contacts'), headers=_supabase_headers(), timeout=_SB_TIMEOUT,
                  params={'or': f'(sender.eq.{user_id},accepter.eq.{user_id})', 'select': 'sender,status'})
    res.raise_for_status()
    return sum(1 for r in res.json() if r['status'] or r['sender'] == user_id)


def circle_full_error(user_id):
    """None if this user has a free circle slot, else the 403 to return as-is."""
    st = premium_status(user_id)
    if st is None:
        raise RuntimeError('premium lookup failed')
    cap, used = st['plan']['circle_max'], circle_slots(user_id)
    if used < cap:
        return None
    return _circle_bad(f'Your circle is full ({used}/{cap}).', 403, error_code='circle_full',
                       limit=cap, used=used, is_premium=st['is_premium'])


def alerts_today(user_id):
    """The alert_keys this user fired since midnight Nigerian time (WAT, UTC+1)."""
    midnight = datetime.now(timezone(timedelta(hours=1))).replace(hour=0, minute=0, second=0, microsecond=0)
    res = _sb.get(_alert_sb('messages'), headers=_supabase_headers(), timeout=_SB_TIMEOUT,
                  params={'sender_id': f'eq.{user_id}', 'alert_key': 'not.is.null',
                          'sent_at': f'gte.{midnight.isoformat()}', 'select': 'alert_key', 'limit': '1000'})
    res.raise_for_status()
    return {r['alert_key'] for r in res.json()}


def alert_limit_error(user_id, alert_key):
    """None if this alert may go out, else the 403 to return as-is. Re-sending an
    alert that already went out (an app retry) is never blocked or counted twice."""
    st = premium_status(user_id)
    if st is None:
        raise RuntimeError('premium lookup failed')
    sent, cap = alerts_today(user_id), st['plan']['alerts_per_day']
    if alert_key in sent or len(sent) < cap:
        return None
    return _circle_bad(f"You've used all {cap} alerts for today.", 403, error_code='alert_limit',
                       limit=cap, used=len(sent), is_premium=st['is_premium'])


@app.route('/api/entitlements', methods=['GET'])
@jwt_required()
def premium_entitlements():
    me = get_jwt_identity()
    try:
        st = premium_status(me)
        if st is None:
            return _circle_bad('Could not load your plan right now.', 500)
        return _circle_ok(is_premium=st['is_premium'], premium_until=st['premium_until'],
                          circle_used=circle_slots(me), alerts_used_today=len(alerts_today(me)),
                          **st['plan'])
    except Exception as e:
        logging.error(f"premium_entitlements error: {e}")
        return _circle_bad('Server error.', 500)



def _deletion_db(method, table, **kw):
    headers = {**_supabase_headers(), **kw.pop("extra", {})}
    r = _sb.request(method, _alert_sb(table), headers=headers, timeout=_SB_TIMEOUT, **kw)
    r.raise_for_status()
    return r


@app.route('/delete', methods=['GET', 'POST'])
@limiter.limit("10 per hour", methods=['POST'])
def delete_account_page():
    if request.method == 'GET':
        return DELETE_PAGE

    data = request.get_json(silent=True) or {}
    email = str(data.get('email', '')).strip().lower()
    code = str(data.get('code', '')).strip()
    if '@' not in email:
        return jsonify({"message": "Enter a valid email address."}), 400

    try:
        if not code:  # step 1: email a code to the owner
            rows = _deletion_db("GET", "users",
                                params={"select": "id", "email": f"eq.{email}"}).json()
            if rows:
                new_code = str(generate_reset_code())
                expires = datetime.now(timezone.utc) + timedelta(minutes=10)
                _deletion_db("POST", "deletion_requests",
                             extra={"Prefer": "resolution=merge-duplicates"},
                             params={"on_conflict": "user_id"},
                             json={"user_id": rows[0]["id"], "email": email,
                                   "code": new_code, "attempts": 0,
                                   "code_expires": expires.isoformat()})
                send_verify_email(email, new_code)
            return jsonify({"next": "code",
                            "message": "If an account uses that email, we sent it a code."})

        # step 2: the code proves they own the email
        rows = _deletion_db("GET", "deletion_requests", params={
            "select": "user_id,code,attempts,confirmed_at", "email": f"eq.{email}",
            "code_expires": f"gt.{datetime.now(timezone.utc).isoformat()}"}).json()
        row = rows[0] if rows else None
        if not row or row["attempts"] >= 5:
            return jsonify({"message": "That code is wrong or expired. Refresh and try again."}), 400
        match = {"user_id": f"eq.{row['user_id']}"}
        if not hmac.compare_digest(row["code"].encode(), code.encode()):
            _deletion_db("PATCH", "deletion_requests", params=match,
                         json={"attempts": row["attempts"] + 1})
            return jsonify({"message": "That code is wrong. Check it and try again."}), 400
        if not row["confirmed_at"]:  # repeat requests keep the first date
            _deletion_db("PATCH", "deletion_requests", params=match,
                         json={"confirmed_at": datetime.now(timezone.utc).isoformat()})
        return jsonify({"next": "done",
                        "message": "Your account is scheduled for deletion, 30 days "
                                   "from your first confirmed request. To cancel, "
                                   f"email {SUPPORT_EMAIL}."})
    except Exception as e:
        logging.error(f"deletion request failed: {e}")
        return jsonify({"message": "Something went wrong. Please try again."}), 500
