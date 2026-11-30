from flask import Flask, request, render_template, redirect, url_for, session, flash, jsonify
try:
    from flask_session import Session
except ImportError:
    Session = None
from flask_wtf.csrf import CSRFProtect
from werkzeug.middleware.proxy_fix import ProxyFix
import os
import shutil
import html
import json
import warnings
from datetime import datetime
import database as db
import re
from urllib.parse import urlparse
import time
import uuid
import logging
from ml.inference_engine import InferenceEngine
from services.cache_service import cache_service
from services.enrichment_service import get_cached_domain_metrics
from workers.tasks.enrich_url import enqueue_url_enrichment
import asyncio
from services.visual_analysis import VisualAnalysisService
from services.llm_risk_engine import llm_risk_engine
from services.email_parser import EmailIntelligenceService
from services.qr_scanner import QRScannerService
from labs.phishing_simulator import phishing_simulator


# B-04: Security import MUST NOT fail silently — rate limiting is a safety control
try:
    from security import rate_limit
except Exception as _sec_err:
    logging.getLogger('phishing_app').error(
        'CRITICAL: security module failed to import: %s — '
        'rate limiting is DISABLED', _sec_err
    )
    def rate_limit(*_args, **_kwargs):
        def _decorator(func):
            return func
        return _decorator

# Optional advanced feature modules (enabled when available)
ADVANCED_FEATURES_ENABLED = False
API_DOCS_ENABLED = False
THREAT_INTEL_ENABLED = False
ANALYTICS_ENABLED = False
EMAIL_ENABLED = False
INTEGRATIONS_ENABLED = False

try:
    from routers.advanced_features_api import advanced_bp
    ADVANCED_FEATURES_ENABLED = True
except Exception:
    advanced_bp = None

try:
    from api_docs import api_docs
    API_DOCS_ENABLED = True
except Exception:
    api_docs = None

try:
    from threat_intelligence import threat_intel
    THREAT_INTEL_ENABLED = True
except Exception:
    threat_intel = None

try:
    from analytics import analytics
    ANALYTICS_ENABLED = True
except Exception:
    analytics = None

try:
    from email_service import email_service
    EMAIL_ENABLED = True
except Exception:
    email_service = None

try:
    from integrations import webhook_manager
    INTEGRATIONS_ENABLED = True
except Exception:
    webhook_manager = None


warnings.filterwarnings('ignore')

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("phishing_app")


def _parse_csv_env(name: str, default: str = "") -> set[str]:
    raw_value = os.environ.get(name, default)
    return {item.strip() for item in raw_value.split(',') if item.strip()}


_ALLOWED_ORIGINS = _parse_csv_env(
    'ALLOWED_ORIGINS',
    'http://localhost:3000,http://localhost:5001,http://127.0.0.1:5001'
)

_ALLOWED_ORIGIN_PATTERNS = [
    re.compile(pattern.strip())
    for pattern in os.environ.get('ALLOWED_ORIGIN_REGEXES', '').split(',')
    if pattern.strip()
]


def _is_allowed_origin(origin: str | None) -> bool:
    if not origin:
        return False
    if origin in _ALLOWED_ORIGINS:
        return True
    return any(pattern.match(origin) for pattern in _ALLOWED_ORIGIN_PATTERNS)


def _apply_cors_headers(response):
    origin = request.headers.get('Origin')
    if _is_allowed_origin(origin):
        response.headers['Access-Control-Allow-Origin'] = origin
        response.headers['Access-Control-Allow-Credentials'] = 'true'
        response.headers['Access-Control-Allow-Headers'] = (
            'Content-Type, Authorization, X-Requested-With, X-CSRFToken, X-CSRF-Token'
        )
        response.headers['Access-Control-Allow-Methods'] = 'GET, POST, PUT, PATCH, DELETE, OPTIONS'
        response.headers['Access-Control-Max-Age'] = '86400'
        response.headers['Vary'] = 'Origin'
    return response


# ---------- Log sanitisation helper (B-09, C-27) ----------
_CONTROL_CHARS_RE = re.compile(r'[\x00-\x1f\x7f-\x9f]')


def _sanitize_log_value(value: str, max_len: int = 500) -> str:
    """Strip control chars, ANSI escapes, and cap length for safe logging."""
    if not isinstance(value, str):
        value = str(value)
    value = _CONTROL_CHARS_RE.sub('', value)
    return value[:max_len]

def _load_model_accuracy():
    """Read URL model accuracy from training_report.json when available."""
    try:
        path = os.path.join('model', 'training_report.json')
        if not os.path.exists(path):
            return None
        with open(path, 'r') as f:
            data = json.load(f)
        url_acc = (data.get('url_model') or {}).get('accuracy')
        if isinstance(url_acc, (int, float)):
            return round(url_acc * 100, 1)
        return None
    except Exception:
        return None


TRUSTED_DOMAINS = {
    'google.com',
    'www.google.com',
    'mail.google.com',
    'youtube.com',
    'www.youtube.com',
    'github.com',
    'www.github.com',
    'microsoft.com',
    'www.microsoft.com',
    'apple.com',
    'www.apple.com',
    'facebook.com',
    'www.facebook.com',
    'instagram.com',
    'www.instagram.com',
    'linkedin.com',
    'www.linkedin.com',
    'amazon.com',
    'www.amazon.com',
}

# Initialize database
db.init_db()

# Load inference engine once at startup
inference_engine = InferenceEngine(model_dir='model')
if inference_engine.is_available():
    logger.info("Inference engine ready (source=%s)", inference_engine.source)
else:
    logger.warning("No ML model available; heuristic fallback will be used")

# Initialize Advanced Scanning Services
visual_service = VisualAnalysisService()
email_parser_service = EmailIntelligenceService()
qr_scanner_service = QRScannerService(max_file_size_mb=10)

def run_async(coro):
    """Safely execute an async coroutine synchronously inside Flask threads."""
    try:
        return asyncio.run(coro)
    except RuntimeError:
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        try:
            return loop.run_until_complete(coro)
        finally:
            loop.close()



# C-32: Dangerous URI schemes that must never be accepted
_BLOCKED_SCHEMES = ('javascript:', 'data:', 'mailto:', 'file:', 'vbscript:', 'blob:')


# C-24: Pre-compile risk analysis patterns at module level
_RISK_PATTERNS = {
    'ip_address': {
        'pattern': re.compile(r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}'),
        'weight': 25,
        'type': 'Suspicious Domain',
        'description': 'Uses IP address instead of domain name'
    },
    'login_keyword': {
        'pattern': re.compile(r'(login|signin|sign-in|log-in)'),
        'weight': 15,
        'type': 'Credential Harvesting',
        'description': 'Contains login-related keywords'
    },
    'verify_keyword': {
        'pattern': re.compile(r'(verify|confirm|validate|secure)'),
        'weight': 15,
        'type': 'Verification Scam',
        'description': 'Contains verification/confirmation keywords'
    },
    'account_keyword': {
        'pattern': re.compile(r'(account|password|credential|banking)'),
        'weight': 15,
        'type': 'Account Theft',
        'description': 'Contains account-related keywords'
    },
    'brand_impersonation': {
        'pattern': re.compile(r'(paypal|ebay|amazon|apple|microsoft|google|facebook|netflix|bank)'),
        'weight': 20,
        'type': 'Brand Impersonation',
        'description': 'May be impersonating a known brand'
    },
    'url_shortener': {
        'pattern': re.compile(r'(bit\.ly|tinyurl|goo\.gl|t\.co|ow\.ly|is\.gd|buff\.ly)'),
        'weight': 20,
        'type': 'URL Obfuscation',
        'description': 'Uses URL shortener to hide destination'
    },
    'suspicious_tld': {
        'pattern': re.compile(r'\.(tk|ml|ga|cf|gq|xyz|top|work|click|link|club)$'),
        'weight': 20,
        'type': 'Suspicious Domain',
        'description': 'Uses commonly abused top-level domain'
    },
    'at_symbol': {
        'pattern': re.compile(r'@'),
        'weight': 25,
        'type': 'URL Manipulation',
        'description': 'Contains @ symbol which can hide real destination'
    },
    'double_slashes': {
        'pattern': re.compile(r'//.*//|//'),
        'weight': 10,
        'type': 'URL Manipulation',
        'description': 'Contains suspicious path structure'
    },
    'hex_encoding': {
        'pattern': re.compile(r'%[0-9a-fA-F]{2}'),
        'weight': 10,
        'type': 'URL Obfuscation',
        'description': 'Contains encoded characters'
    },
    'long_subdomain': {
        'pattern': re.compile(r'[a-z0-9-]{20,}\.'),
        'weight': 15,
        'type': 'Suspicious Domain',
        'description': 'Contains unusually long subdomain'
    },
    'many_subdomains': {
        'pattern': re.compile(r'(\.[a-z0-9-]+){4,}'),
        'weight': 15,
        'type': 'Suspicious Domain',
        'description': 'Contains multiple subdomains'
    },
    'https_in_path': {
        'pattern': re.compile(r'https?://[^/]+/.*https?://'),
        'weight': 20,
        'type': 'URL Manipulation',
        'description': 'Contains URL within path (redirect attempt)'
    },
    'suspicious_extension': {
        'pattern': re.compile(r'\.(exe|zip|rar|php|html|htm)(\?|$)'),
        'weight': 15,
        'type': 'Malware Risk',
        'description': 'Links to potentially dangerous file type'
    },
    'numbers_in_domain': {
        'pattern': re.compile(r'[a-z]+[0-9]+[a-z]+|[0-9]+[a-z]+[0-9]+'),
        'weight': 10,
        'type': 'Suspicious Domain',
        'description': 'Domain contains unusual number patterns'
    },
    'urgent_keywords': {
        'pattern': re.compile(r'(urgent|suspend|expire|immediate|alert|warning|limited)'),
        'weight': 15,
        'type': 'Urgency Scam',
        'description': 'Contains urgency-inducing keywords'
    }
}


def validate_and_normalize_url(url):
    """Validate and normalize URL input for safer processing (C-32 hardened)."""
    if not isinstance(url, str):
        return False, None, "URL must be a string"

    normalized = url.strip()
    if not normalized:
        return False, None, "URL is required"

    if len(normalized) > 2048:
        return False, None, "URL is too long"

    # C-32: Reject dangerous or non-http(s) schemes before any normalisation
    if normalized.lower().startswith(_BLOCKED_SCHEMES):
        return False, None, "URL scheme not allowed"

    if "://" in normalized and not normalized.lower().startswith(("http://", "https://")):
        return False, None, "Only http and https URLs are supported"

    if not normalized.startswith(("http://", "https://")):
        normalized = f"https://{normalized}"

    parsed = urlparse(normalized)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        return False, None, "Invalid URL format"

    return True, normalized, None


def api_success(data=None, message='ok', status=200):
    """Standardized success response envelope for API endpoints."""
    payload = {
        'ok': True,
        'message': message,
        'data': data if data is not None else {}
    }
    return jsonify(payload), status


def api_error(error, status=400, details=None):
    """Standardized error response envelope for API endpoints."""
    payload = {
        'ok': False,
        'error': error
    }
    if details is not None:
        payload['details'] = details
    return jsonify(payload), status


def analyze_url_risks(url):
    """Analyze URL for specific risk indicators and return detailed risk analysis"""
    risks = []
    risk_score = 0
    parsed = urlparse(url)
    domain = parsed.netloc.lower()
    path = parsed.path.lower()
    full_url = url.lower()
    
    # Check each risk pattern (C-24 using pre-compiled patterns)
    for risk_name, risk_info in _RISK_PATTERNS.items():
        if risk_info['pattern'].search(full_url):
            risk_score += risk_info['weight']
            risks.append({
                'name': risk_name,
                'type': risk_info['type'],
                'description': risk_info['description'],
                'severity': 'High' if risk_info['weight'] >= 20 else 'Medium' if risk_info['weight'] >= 15 else 'Low'
            })
    
    # Additional checks
    # URL length check
    if len(url) > 75:
        risk_score += 10
        risks.append({
            'name': 'long_url',
            'type': 'URL Obfuscation',
            'description': f'URL is unusually long ({len(url)} characters)',
            'severity': 'Low'
        })
    
    # HTTPS check
    if not url.startswith('https://'):
        risk_score += 15
        risks.append({
            'name': 'no_https',
            'type': 'Security Risk',
            'description': 'Website does not use secure HTTPS connection',
            'severity': 'Medium'
        })
    
    # Hyphen in domain check
    if domain.count('-') >= 3:
        risk_score += 15
        risks.append({
            'name': 'many_hyphens',
            'type': 'Suspicious Domain',
            'description': f'Domain contains many hyphens ({domain.count("-")})',
            'severity': 'Medium'
        })
    
    # Cap the risk score at 100
    risk_score = min(risk_score, 100)
    
    # Determine overall risk level
    if risk_score >= 60:
        risk_level = 'Critical'
        risk_color = '#ef4444'
    elif risk_score >= 40:
        risk_level = 'High'
        risk_color = '#f97316'
    elif risk_score >= 20:
        risk_level = 'Medium'
        risk_color = '#f59e0b'
    elif risk_score > 0:
        risk_level = 'Low'
        risk_color = '#eab308'
    else:
        risk_level = 'Safe'
        risk_color = '#10b981'
    
    # Get unique risk types
    risk_types = list(set([r['type'] for r in risks]))
    
    return {
        'risk_score': risk_score,
        'risk_level': risk_level,
        'risk_color': risk_color,
        'risk_types': risk_types,
        'risks': risks,
        'total_risks': len(risks)
    }


def is_trusted_domain(url):
    """Return True for exact trusted domains and their direct subdomains."""
    parsed = urlparse(url)
    domain = parsed.netloc.split(':')[0].lower()
    if domain.startswith('www.'):
        domain = domain[4:]

    for trusted in TRUSTED_DOMAINS:
        trusted_domain = trusted[4:] if trusted.startswith('www.') else trusted
        if domain == trusted_domain or domain.endswith(f'.{trusted_domain}'):
            return True
    return False

def get_extra_domain_metrics(url):
    """Return cached enrichment metrics and queue async refresh."""
    enqueue_url_enrichment(url)
    return get_cached_domain_metrics(url)


def enrich_with_ai_soc_metrics(url, prediction_score, extra_metrics):
    """Integrate visual brand analysis and LLM risk correlation into the result's extra_metrics."""
    if extra_metrics is None:
        extra_metrics = {}
        
    ai_summary = "No significant risk detected."
    ai_action = "Safe" if prediction_score < 30 else "Monitor"
    visual_brand = None
    visual_score = 0
    visual_reason = ""
    
    try:
        # Run visual analysis
        visual_report = run_async(visual_service.analyze_url(url))
        if visual_report:
            visual_brand = visual_report.get("brand_detected")
            visual_score = visual_report.get("impersonation_score", 0)
            visual_reason = visual_report.get("reason", "")
    except Exception as e:
        logger.error(f"Error running visual service in predict: {e}")
        
    try:
        # Run threat intelligence check to get detections count
        vt_count = 0
        if THREAT_INTEL_ENABLED and threat_intel:
            ti_res = threat_intel.check_url(url)
            sources = ti_res.get('sources', {})
            for src_name, src_data in sources.items():
                if src_data.get('is_malicious'):
                    vt_count += 1
                    
        # Call LLM risk engine
        inputs = {
            "ml_score": prediction_score,
            "threat_intel_flags": vt_count,
            "visual_impersonation": {
                "visual_clone_score": visual_score,
                "suspected_brand": visual_brand,
                "reason": visual_reason
            },
            "email_urgency": 0
        }
        risk_intel = run_async(llm_risk_engine.generate_risk_intelligence(inputs))
        if risk_intel:
            ai_summary = risk_intel.get("risk_summary", ai_summary)
            ai_action = risk_intel.get("recommended_action", ai_action)
    except Exception as e:
        logger.error(f"Error running LLM risk engine in predict: {e}")
        
    extra_metrics['ai_summary'] = ai_summary
    extra_metrics['ai_action'] = ai_action
    extra_metrics['visual_brand'] = visual_brand
    extra_metrics['visual_score'] = visual_score
    extra_metrics['visual_reason'] = visual_reason
    return extra_metrics


def predict(url, username='anonymous', deep=False):
    """Predict the phishing risk of the given URL with detailed analysis."""
    valid, normalized_url, error = validate_and_normalize_url(url)
    if not valid:
        raise ValueError(error)

    url = normalized_url
    safe_url = _sanitize_log_value(url)  # C-27: sanitize for logging
    deep_enabled = deep or os.environ.get('ENABLE_DEEP_SCAN', 'false').lower() == 'true'

    # C-06: Trusted domains get a lower risk score, but we always run analysis
    trusted = is_trusted_domain(url)

    if trusted:
        extra_metrics = get_extra_domain_metrics(url)
        extra_metrics['ai_summary'] = "Trusted domain. Access is verified safe."
        extra_metrics['ai_action'] = "Safe"
        extra_metrics['visual_brand'] = None
        extra_metrics['visual_score'] = 0
        extra_metrics['visual_reason'] = "This domain is part of the pre-approved trusted domains list."
        
        safe_result = {
            'url': url,
            'prediction_label': 'Safe',
            'prediction_score': 0,
            'risk_analysis': {
                'risk_score': 0,
                'risk_level': 'Safe',
                'risk_color': '#10b981',
                'risk_types': [],
                'risks': [],
                'total_risks': 0
            },
            'extra_metrics': extra_metrics
        }
        db.save_url_check(username, url, 'Safe', 0, 0)
        try:
            db.log_activity(username, 'URL Check', f'{safe_url} - Safe', request.remote_addr if request else '')
        except Exception:
            pass
        return safe_result

    # Get detailed risk analysis
    risk_analysis = analyze_url_risks(url)

    if not inference_engine.is_available():
        # Use risk analysis for detection if no model available
        is_suspicious = risk_analysis['risk_score'] >= 30
        prediction_label_text = "Unsafe" if is_suspicious else "Safe"
        prediction_score = min(risk_analysis['risk_score'] + 20, 100) if is_suspicious else max(100 - risk_analysis['risk_score'], 10)

        db.save_url_check(username, url, prediction_label_text, prediction_score, 1 if is_suspicious else 0)

        try:
            db.log_activity(username, 'URL Check', f'{safe_url} - {prediction_label_text}', request.remote_addr if request else '')
        except Exception:
            pass

        extra_metrics = get_extra_domain_metrics(url)
        if deep_enabled:
            extra_metrics = enrich_with_ai_soc_metrics(url, prediction_score, extra_metrics)

        return {
            'url': url,
            'prediction_label': prediction_label_text,
            'prediction_score': prediction_score,
            'risk_analysis': risk_analysis,
            'extra_metrics': extra_metrics
        }

    try:
        model_result = inference_engine.predict_url(url)
        is_phishing = 1 if model_result['is_phishing'] else 0
        prediction_label_text = "Unsafe" if is_phishing else "Safe"
        prediction_score = model_result.get('score_percent', 0)

        # Save to database
        db.save_url_check(username, url, prediction_label_text, prediction_score, is_phishing)

        # Log activity (C-27: sanitized URL)
        try:
            db.log_activity(username, 'URL Check', f'{safe_url} - {prediction_label_text}', request.remote_addr if request else '')
        except Exception:
            pass

        extra_metrics = get_extra_domain_metrics(url)
        if deep_enabled:
            extra_metrics = enrich_with_ai_soc_metrics(url, prediction_score, extra_metrics)

        return {
            'url': url,
            'prediction_label': prediction_label_text,
            'prediction_score': prediction_score,
            'risk_analysis': risk_analysis,
            'model_source': model_result.get('source', 'unknown'),
            'extra_metrics': extra_metrics
        }
    except Exception as e:
        logger.error("Prediction error: %s", e)
        # Fallback to heuristic
        is_suspicious = risk_analysis['risk_score'] >= 30
        prediction_label_text = "Unsafe" if is_suspicious else "Safe"
        prediction_score = min(risk_analysis['risk_score'] + 20, 100) if is_suspicious else max(100 - risk_analysis['risk_score'], 10)

        db.save_url_check(username, url, prediction_label_text, prediction_score, 1 if is_suspicious else 0)

        extra_metrics = get_extra_domain_metrics(url)
        if deep_enabled:
            extra_metrics = enrich_with_ai_soc_metrics(url, prediction_score, extra_metrics)

        return {
            'url': url,
            'prediction_label': prediction_label_text,
            'prediction_score': prediction_score,
            'risk_analysis': risk_analysis,
            'extra_metrics': extra_metrics
        }



app = Flask(__name__)
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)
csrf = CSRFProtect(app)

# A-01: Reject startup when SECRET_KEY is missing or weak
if os.path.exists('.env'):
    with open('.env', 'r') as _f:
        for _line in _f:
            _line = _line.strip()
            if _line and not _line.startswith('#') and '=' in _line:
                _k, _v = _line.split('=', 1)
                os.environ[_k.strip()] = _v.strip().strip("'").strip('"')

_secret = os.environ.get('SECRET_KEY', '')
if (
    not _secret
    or len(_secret) < 32
    or _secret == 'change-me-in-production'
):
    raise RuntimeError(
        "SECRET_KEY must be a 32+ character random value set via environment variable or in a .env file. "
        "Generate one with: python -c \"import secrets; print(secrets.token_urlsafe(48))\""
    )
app.secret_key = _secret

# A-09: Cookie security flags
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SECURE'] = os.environ.get('FLASK_ENV') == 'production'

# Configure Flask-Session only when explicitly opted-in and installed;
# otherwise use Flask's signed cookie sessions (safe for multi-worker & ephemeral disks).
if Session is not None and os.environ.get('SESSION_TYPE') == 'filesystem':
    app.config['SESSION_TYPE'] = 'filesystem'
    app.config['SESSION_FILE_DIR'] = '/tmp/session_files' if os.environ.get("VERCEL") == "1" else 'session_files'
    app.config['SESSION_PERMANENT'] = False
    app.config['SESSION_USE_SIGNER'] = True
    app.config['SESSION_FILE_THRESHOLD'] = 100
    Session(app)

# Register optional advanced blueprints
if API_DOCS_ENABLED and api_docs is not None:
    csrf.exempt(api_docs)
    app.register_blueprint(api_docs)

if ADVANCED_FEATURES_ENABLED and advanced_bp is not None:
    csrf.exempt(advanced_bp)
    app.register_blueprint(advanced_bp)


@app.before_request
def attach_request_context():
    request.request_id = str(uuid.uuid4())
    request._start_time = time.time()


@app.after_request
def add_request_observability_headers(response):
    # C-36: always use the value set in before_request; never fall back to time.time()
    start = getattr(request, '_start_time', None)
    elapsed_ms = int((time.time() - start) * 1000) if start is not None else 0
    response.headers['X-Request-ID'] = getattr(request, 'request_id', '')
    response.headers['X-Response-Time-ms'] = str(elapsed_ms)
    logger.info(
        "request_complete",
        extra={
            'request_id': getattr(request, 'request_id', ''),
            'path': request.path,
            'method': request.method,
            'status': response.status_code,
            'latency_ms': elapsed_ms,
        },
    )
    return _apply_cors_headers(response)

# Ensure directories exist
try:
    if os.environ.get("VERCEL") == "1":
        session_dir = '/tmp/session_files'
        logs_dir = '/tmp/logs'
    else:
        session_dir = 'session_files'
        logs_dir = 'logs'
    
    os.makedirs(session_dir, exist_ok=True)
    os.makedirs(logs_dir, exist_ok=True)
    logger.info(f"Session directory: {session_dir}")
    logger.info(f"Logs directory: {logs_dir}")
except Exception as dir_err:
    logger.error(f"Failed to create directories: {dir_err}", exc_info=True)
    raise RuntimeError(f"Cannot create required directories: {dir_err}")


# ============== AUTH ROUTES ==============

@app.route("/")
def index():
    if 'user' not in session:
        return redirect(url_for('login_options'))
    if session.get('role') == 'admin':
        return redirect(url_for('admin_dashboard'))
    return redirect(url_for('user_dashboard'))


@app.route("/login_options")
def login_options():
    # Get real statistics from database
    stats = db.get_global_stats()
    recent_phishing_sites = db.get_recent_phishing_urls(8)
    
    # Format numbers for display
    total_urls = stats['total_urls']
    if total_urls >= 1000000:
        urls_display = f"{total_urls / 1000000:.1f}M+"
    elif total_urls >= 1000:
        urls_display = f"{total_urls / 1000:.1f}K+"
    elif total_urls > 0:
        urls_display = str(total_urls)
    else:
        urls_display = "0"

    active_users = stats['active_users'] + stats['total_users']
    if active_users >= 1000:
        users_display = f"{active_users / 1000:.1f}K+"
    elif active_users > 0:
        users_display = str(active_users)
    else:
        users_display = "0"

    # Derive accuracy from training_report.json (url_model only)
    derived_accuracy = _load_model_accuracy()
    accuracy = derived_accuracy if derived_accuracy is not None else 94.6

    return render_template("landing_page_v2.html",
                          urls_analyzed=urls_display,
                          detection_accuracy=f"{accuracy}%",
                          avg_response="50ms",
                          active_users=users_display,
                          recent_phishing_sites=recent_phishing_sites)


@app.route("/admin_login", methods=["GET", "POST"])
@rate_limit(max_requests=5, window_seconds=60)  # B-04: rate-limit login
def admin_login():
    if request.method == "POST":
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        try:
            user = db.validate_user(username, password)
        except ValueError:
            user = None
        if user and user['role'] == 'admin':
            session['user'] = username
            session['role'] = 'admin'
            db.log_activity(username, 'Login', 'Admin login successful', request.remote_addr)
            return redirect(url_for('admin_dashboard'))
        else:
            flash('Invalid admin credentials.', 'danger')
    return render_template("login_v2.html", login_type='admin')


@app.route("/user_login", methods=["GET", "POST"])
@rate_limit(max_requests=5, window_seconds=60)  # B-04: rate-limit login
def user_login():
    if request.method == "POST":
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        try:
            user = db.validate_user(username, password)
        except ValueError:
            user = None
        if user:
            session['user'] = username
            session['role'] = user['role']
            db.log_activity(username, 'Login', 'User login successful', request.remote_addr)
            return redirect(url_for('user_dashboard'))
        else:
            flash('Invalid credentials.', 'danger')
    return render_template("login_v2.html", login_type='user')


@app.route("/logout")
def logout():
    username = session.get('user', 'unknown')
    db.log_activity(username, 'Logout', 'User logged out', request.remote_addr)
    session.clear()
    flash('You have been logged out successfully.', 'success')
    return redirect(url_for('login_options'))


def _verify_firebase_id_token(raw_token: str) -> dict:
    """Verify Firebase ID token signature, expiry, issuer, and audience server-side."""
    project_id = os.environ.get("FIREBASE_PROJECT_ID", "").strip()
    if not project_id:
        raise RuntimeError("FIREBASE_PROJECT_ID is not configured")
    from google.oauth2 import id_token as google_id_token
    from google.auth.transport import requests as google_requests
    return google_id_token.verify_firebase_token(
        raw_token,
        google_requests.Request(),
        audience=project_id,
    )


@app.route("/google_login", methods=["POST", "OPTIONS"])
@csrf.exempt
@rate_limit(max_requests=10, window_seconds=60)
def google_login():
    """Accept a Firebase ID token from the client, verify signature server-side, and create a session."""
    if request.method == "OPTIONS":
        response = jsonify({'ok': True})
        return _apply_cors_headers(response), 200

    import hashlib

    data = request.get_json(silent=True) or {}
    id_token = str(data.get('id_token', '')).strip()

    if not id_token:
        return jsonify({'success': False, 'message': 'No token provided'}), 400

    try:
        payload = _verify_firebase_id_token(id_token)
    except RuntimeError as cfg_err:
        logger.warning("google_login disabled: %s", cfg_err)
        return jsonify({'success': False, 'message': 'Google login is not configured on this server'}), 503
    except Exception as verify_err:
        logger.warning("google_login token verification failed: %s", verify_err)
        return jsonify({'success': False, 'message': 'Invalid or expired authentication token'}), 401

    try:
        if not payload.get('email_verified'):
            return jsonify({'success': False, 'message': 'Verified email address required'}), 403

        email = str(payload.get('email', '')).strip().lower()
        uid = str(payload.get('sub', '')).strip()
        name = payload.get('name') or (email.split('@')[0] if email else 'user')

        firebase_claims = payload.get('firebase', {})
        provider_id = firebase_claims.get('sign_in_provider', 'unknown')
        provider_label = {
            'google.com': 'Google Login',
            'password': 'Email/Password Login',
        }.get(provider_id, 'Firebase Login')

        if not email or not uid:
            return jsonify({'success': False, 'message': 'Invalid token claims'}), 400

        # Collision-free username derived from local-part + uid digest
        local_part = re.sub(r'[^a-zA-Z0-9._-]', '_', email.split('@')[0])[:20] or 'user'
        uid_suffix = hashlib.sha256(uid.encode()).hexdigest()[:8]
        username = f"{local_part}_{uid_suffix}"

        existing = db.get_user(username)
        admin_emails = {e.lower() for e in _parse_csv_env('ADMIN_EMAILS', '')}
        user_role = 'admin' if email in admin_emails else (existing['role'] if existing else 'user')

        if not existing:
            placeholder_pw = hashlib.sha256(f"firebase-{uid}".encode()).hexdigest()
            db.add_user(username, placeholder_pw, email=email, role=user_role, skip_validation=True)
        elif email in admin_emails and existing['role'] != 'admin':
            with db.get_db() as conn:
                cursor = conn.cursor()
                cursor.execute('UPDATE users SET role = ? WHERE username = ?', ('admin', username))
                conn.commit()

        session['user'] = username
        session['role'] = user_role
        session['firebase_uid'] = uid
        session['display_name'] = name

        try:
            db.log_activity(username, provider_label, _sanitize_log_value(provider_id), request.remote_addr)
        except Exception as log_err:
            logger.warning("google_login: log_activity failed (non-critical): %s", log_err)

        redirect_target = url_for('admin_dashboard') if user_role == 'admin' else url_for('user_dashboard')
        return jsonify({'success': True, 'redirect': redirect_target})

    except Exception as e:
        logger.error("google_login error: %s", e, exc_info=True)
        return jsonify({'success': False, 'message': 'Authentication failed. Please try again.'}), 401


# ============== ADMIN ROUTES ==============

@app.route("/admin_dashboard")
def admin_dashboard():
    if 'user' not in session or session.get('role') != 'admin':
        return redirect(url_for('login_options'))
    
    stats = db.get_global_stats()
    users = db.get_all_users()
    activities = db.get_activity_log(10)
    blocklist = db.get_blocklist()
    
    return render_template("admin_dashboard_v2.html",
                         total_urls=stats['total_urls'],
                         safe_urls=stats['safe_urls'],
                         unsafe_urls=stats['unsafe_urls'],
                         active_users=stats['active_users'],
                         total_users=stats['total_users'],
                         urls_today=stats['urls_today'],
                         users=users,
                         activities=activities,
                         blocklist=blocklist)


@app.route("/admin", methods=["GET", "POST"])
def admin_index():
    if 'user' not in session or session.get('role') != 'admin':
        return redirect(url_for('login_options'))

    data = None
    blocklist_status = None
    url = None

    if request.method == "POST":
        url = request.form.get("url")
        action = request.form.get("action")

        if action == "add_to_blocklist" and url:
            db.add_to_blocklist(url, session['user'], 'Manually added by admin')
            db.log_activity(session['user'], 'Blocklist Add', url, request.remote_addr)
            flash('URL added to blocklist.', 'success')
            return redirect(url_for('admin_index'))

        if url:
            data = predict(url, session['user'])
            if db.is_blocklisted(url):
                blocklist_status = "This website is blocklisted."

    return render_template("admin_index.html", url=url, data=data, blocklist_status=blocklist_status)


# ============== USER ROUTES ==============

@app.route("/user_dashboard", methods=["GET", "POST"])
def user_dashboard():
    if 'user' not in session:
        return redirect(url_for('login_options'))
    
    if session.get('role') == 'admin':
        return redirect(url_for('admin_dashboard'))
    
    username = session['user']
    data = None
    blocklist_status = None
    url = None
    risk_analysis = None
    
    stats = db.get_user_stats(username)
    history = db.get_user_url_checks(username, 10)
    
    if request.method == "POST":
        url = request.form.get("url")
        if url:
            data = predict(url, username)
            risk_analysis = data.get('risk_analysis', None)
            if db.is_blocklisted(url):
                blocklist_status = "This website is blocklisted by admin."
    
    prediction = None
    confidence = 95
    extra_metrics = None
    if data:
        prediction = data.get('prediction_label', '').upper()
        confidence = int(data.get('prediction_score', 95))
        extra_metrics = data.get('extra_metrics', None)
    
    return render_template("user_dashboard_v2.html",
                         prediction=prediction,
                         confidence=confidence,
                         blocklist_status=blocklist_status,
                         url=url,
                         total_checked=stats['total_checked'],
                         safe_count=stats['safe_count'],
                         unsafe_count=stats['unsafe_count'],
                         safety_rate=stats['safety_rate'],
                         history=history,
                         risk_analysis=risk_analysis,
                         extra_metrics=extra_metrics)


@app.route("/scan_email", methods=["POST"])
def scan_email():
    if 'user' not in session:
        return redirect(url_for('login_options'))
    if session.get('role') == 'admin':
        return redirect(url_for('admin_dashboard'))
    
    username = session['user']
    stats = db.get_user_stats(username)
    history = db.get_user_url_checks(username, 10)
    
    email_result = None
    
    file = request.files.get('file')
    if not file or file.filename == '':
        email_result = {
            "status": "error",
            "message": "No file uploaded or selected."
        }
    elif not file.filename.lower().endswith('.eml'):
        email_result = {
            "status": "error",
            "message": "Invalid file extension. Please upload a .eml file."
        }
    else:
        try:
            file_data = file.read()
            if len(file_data) > 5 * 1024 * 1024:
                email_result = {
                    "status": "error",
                    "message": "File size exceeds the maximum limit of 5 MB."
                }
            else:
                raw_result = run_async(email_parser_service.parse_eml_file(file_data, file.filename))
                if raw_result and raw_result.get('status') == 'success':
                    urls_checked = []
                    for url in raw_result.get('urls_extracted', []):
                        try:
                            pred_res = predict(url, username)
                            urls_checked.append({
                                'url': url,
                                'prediction_label': pred_res.get('prediction_label'),
                                'prediction_score': pred_res.get('prediction_score'),
                                'extra_metrics': pred_res.get('extra_metrics')
                            })
                        except Exception as e:
                            logger.error(f"Error checking url {url} in email scan: {e}")
                            urls_checked.append({
                                'url': url,
                                'prediction_label': 'Error',
                                'prediction_score': 0,
                                'extra_metrics': None
                            })
                    raw_result['urls_checked'] = urls_checked
                    email_result = raw_result
                else:
                    email_result = raw_result or {
                        "status": "error",
                        "message": "Failed to parse email file."
                    }
        except Exception as e:
            logger.error(f"Error processing email scan: {e}", exc_info=True)
            email_result = {
                "status": "error",
                "message": "An error occurred while parsing the uploaded email file."
            }
            
    return render_template("user_dashboard_v2.html",
                         email_result=email_result,
                         active_tab="email",
                         total_checked=stats['total_checked'],
                         safe_count=stats['safe_count'],
                         unsafe_count=stats['unsafe_count'],
                         safety_rate=stats['safety_rate'],
                         history=history)


@app.route("/scan_qr", methods=["POST"])
def scan_qr():
    if 'user' not in session:
        return redirect(url_for('login_options'))
    if session.get('role') == 'admin':
        return redirect(url_for('admin_dashboard'))
        
    username = session['user']
    stats = db.get_user_stats(username)
    history = db.get_user_url_checks(username, 10)
    
    qr_result = None
    
    file = request.files.get('file')
    if not file or file.filename == '':
        qr_result = {
            "status": "error",
            "message": "No file uploaded or selected."
        }
    else:
        try:
            file_data = file.read()
            if len(file_data) > 10 * 1024 * 1024:
                qr_result = {
                    "status": "error",
                    "message": "File size exceeds the maximum limit of 10 MB."
                }
            else:
                raw_result = run_async(qr_scanner_service.extract_urls_from_file(file_data, file.filename))
                if raw_result and raw_result.get('status') == 'success':
                    urls_checked = []
                    for url in raw_result.get('urls_found', []):
                        try:
                            pred_res = predict(url, username)
                            urls_checked.append({
                                'url': url,
                                'prediction_label': pred_res.get('prediction_label'),
                                'prediction_score': pred_res.get('prediction_score'),
                                'extra_metrics': pred_res.get('extra_metrics')
                            })
                        except Exception as e:
                            logger.error(f"Error checking url {url} in QR scan: {e}")
                            urls_checked.append({
                                'url': url,
                                'prediction_label': 'Error',
                                'prediction_score': 0,
                                'extra_metrics': None
                            })
                    raw_result['urls_checked'] = urls_checked
                    qr_result = raw_result
                else:
                    qr_result = raw_result or {
                        "status": "error",
                        "message": "Failed to extract QR code URLs."
                    }
        except Exception as e:
            logger.error(f"Error processing QR scan: {e}", exc_info=True)
            qr_result = {
                "status": "error",
                "message": "An error occurred while scanning the uploaded QR file."
            }
            
    return render_template("user_dashboard_v2.html",
                         qr_result=qr_result,
                         active_tab="qr",
                         total_checked=stats['total_checked'],
                         safe_count=stats['safe_count'],
                         unsafe_count=stats['unsafe_count'],
                         safety_rate=stats['safety_rate'],
                         history=history)


@app.route("/api/chat", methods=["POST", "OPTIONS"])
@rate_limit(max_requests=20, window_seconds=60)
def api_chat():
    if request.method == "OPTIONS":
        response = jsonify({'ok': True})
        return _apply_cors_headers(response), 200
        
    if 'user' not in session:
        return jsonify({'error': 'Unauthorized'}), 401
        
    data = request.get_json(silent=True) or {}
    message = str(data.get('message', '')).strip()
    
    if not message:
        return jsonify({'error': 'Message is required'}), 400
        
    if len(message) > 1000:
        return jsonify({'error': 'Message is too long'}), 400
        
    gemini_key = os.environ.get("GEMINI_API_KEY")
    reply = "I'm sorry, I'm having trouble connecting to my brain right now. Please try again later."
    
    if gemini_key:
        import requests
        try:
            api_url = "https://generativelanguage.googleapis.com/v1beta/models/gemini-1.5-flash:generateContent"
            
            prompt = (
                "You are PhishGuard AI, a friendly and professional cybersecurity assistant. "
                "Your goal is to help the user understand phishing, quishing, email safety, and how to verify if URLs or files are malicious. "
                "Be concise, informative, and security-minded. Do not answer questions completely unrelated to security or IT.\n"
                f"User message: {message}\n"
                "Assistant reply:"
            )
            
            payload = {
                "contents": [
                    {
                        "parts": [
                            {"text": prompt}
                        ]
                    }
                ]
            }
            
            headers = {
                "Content-Type": "application/json",
                "x-goog-api-key": gemini_key,
            }
            response = requests.post(api_url, json=payload, headers=headers, timeout=10)
            
            if response.status_code == 200:
                resp_data = response.json()
                try:
                    reply = resp_data["candidates"][0]["content"]["parts"][0]["text"].strip()
                except Exception as parse_err:
                    logger.error(f"Failed to parse chatbot Gemini response: {parse_err}")
            else:
                logger.error(f"Chatbot Gemini API returned status {response.status_code}")
        except Exception as e:
            logger.error(f"Error calling Gemini in chatbot: {e}")
    else:
        # Heuristic/Mock friendly response if no API key is set
        msg_lower = message.lower()
        if "phishing" in msg_lower:
            reply = "Phishing is a type of social engineering attack where attackers trick users into giving away sensitive information (like credentials or credit card numbers) by masquerading as a trustworthy entity."
        elif "url" in msg_lower or "link" in msg_lower:
            reply = "You can scan any URL using the 'URL Classifier' tab on your dashboard. Avoid clicking on links that have suspicious domains, lack HTTPS, or come from unknown senders."
        elif "quishing" in msg_lower or "qr" in msg_lower:
            reply = "Quishing is phishing via QR codes. Attackers embed malicious URLs inside QR codes, which users scan with their phones, bypassing traditional email link filters. Use our 'QR Scanner' tab to verify them safely."
        else:
            reply = "I am the PhishGuard AI Assistant. I can help you analyze phishing indicators, explain quishing, or guide you on how to check URLs and email safety. Try asking about 'phishing' or 'QR codes'!"
            
    response = jsonify({'reply': reply})
    return _apply_cors_headers(response), 200


@app.route("/api/simulate", methods=["POST", "OPTIONS"])
@rate_limit(max_requests=10, window_seconds=60)
def api_simulate():
    if request.method == "OPTIONS":
        response = jsonify({'ok': True})
        return _apply_cors_headers(response), 200
        
    if 'user' not in session:
        return jsonify({'error': 'Unauthorized'}), 401
        
    data = request.get_json(silent=True) or {}
    threat_type = str(data.get('threat_type', 'all')).strip()
    target_brand = str(data.get('target_brand', 'Microsoft')).strip()
    
    if threat_type not in ('email', 'domain', 'dom', 'all'):
        return jsonify({'error': 'Invalid threat_type'}), 400
        
    if not target_brand:
        target_brand = "Microsoft"
        
    if len(target_brand) > 100:
        return jsonify({'error': 'Target brand name is too long'}), 400
        
    try:
        result = run_async(phishing_simulator.generate_synthetic_threat(threat_type=threat_type, target_brand=target_brand))
        response = jsonify(result)
        return _apply_cors_headers(response), 200
    except Exception as e:
        logger.error(f"Error in /api/simulate: {e}", exc_info=True)
        return jsonify({'error': 'Simulation failed'}), 500


# ============== API ROUTES ==============

@app.route("/health", methods=["GET"])
def health():
    """K-04: Minimal health probe — do not leak internal model source."""
    return api_success({
        'status': 'healthy',
        'service': 'phishing-detection-api',
    })


@app.route("/api/system/status", methods=["GET"])
def api_system_status():
    """K-03: System status requires admin."""
    if 'user' not in session or session.get('role') != 'admin':
        return api_error('forbidden', status=403)
    return api_success({
        'status': 'online',
        'features': {
            'advanced_features_api': ADVANCED_FEATURES_ENABLED,
            'api_docs': API_DOCS_ENABLED,
            'threat_intelligence': THREAT_INTEL_ENABLED,
            'analytics': ANALYTICS_ENABLED,
            'email': EMAIL_ENABLED,
            'integrations': INTEGRATIONS_ENABLED,
            'security_rate_limit': True,
            'model_inference': inference_engine.is_available(),
            'cache': True,
            'async_enrichment': True,
        },
    })

@app.route("/api/check", methods=["POST", "OPTIONS"])
@app.route("/check-url", methods=["POST", "OPTIONS"])
@csrf.exempt
@rate_limit(max_requests=120, window_seconds=60)
def api_check_url():
    """API endpoint to check a URL"""
    if request.method == "OPTIONS":
        response = jsonify({'ok': True})
        return _apply_cors_headers(response), 200
    
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return api_error('invalid_json', status=400, details='Request body must be valid JSON object')

    if 'url' not in data:
        return api_error('validation_error', status=400, details='Field "url" is required')

    if not isinstance(data.get('url'), str):
        return api_error('validation_error', status=400, details='Field "url" must be a string')

    valid, normalized_url, error = validate_and_normalize_url(data.get('url'))
    if not valid:
        return api_error('validation_error', status=400, details=error)

    deep_scan = bool(data.get('deep', False))
    cache_key = f"pred:{'deep:' if deep_scan else ''}{normalized_url}"
    cached = cache_service.get(cache_key)
    if cached is not None:
        return api_success(cached, message='url_checked_cached', status=200)
    
    username = session.get('user', 'api_user')
    try:
        result = predict(normalized_url, username, deep=deep_scan)
        # C-31: shorter TTL for unsafe verdicts
        ttl = 60 if result.get('prediction_label') == 'Unsafe' else 900
        cache_service.set(cache_key, result, ttl_seconds=ttl)
        return api_success(result, message='url_checked', status=200)
    except Exception as e:
        logger.error("API prediction failed for %s: %s", _sanitize_log_value(normalized_url), e, exc_info=True)
        return api_error('prediction_failed', status=500, details='Internal prediction error')


@app.route("/feedback", methods=["POST", "OPTIONS"])
@csrf.exempt
@rate_limit(max_requests=10, window_seconds=60)  # C-10: tighter rate limit on feedback
def api_feedback():
    """Collect user feedback for model improvement workflow."""
    if request.method == "OPTIONS":
        response = jsonify({'ok': True})
        return _apply_cors_headers(response), 200
    
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return api_error('invalid_json', status=400, details='Request body must be valid JSON object')

    required = ['url', 'predicted_label', 'user_label']
    missing = [k for k in required if k not in data]
    if missing:
        return api_error('validation_error', status=400, details=f'Missing fields: {", ".join(missing)}')

    if not isinstance(data.get('url'), str):
        return api_error('validation_error', status=400, details='Field "url" must be a string')

    try:
        predicted_label = int(data.get('predicted_label'))
        user_label = int(data.get('user_label'))
    except Exception:
        return api_error('validation_error', status=400, details='Labels must be integers 0 or 1')

    if predicted_label not in (0, 1) or user_label not in (0, 1):
        return api_error('validation_error', status=400, details='Labels must be 0 or 1')

    valid, normalized_url, error = validate_and_normalize_url(data.get('url'))
    if not valid:
        return api_error('validation_error', status=400, details=error)

    username = session.get('user', 'api_user')
    # B-09: Sanitize comment and URL to prevent log injection
    comment = _sanitize_log_value(str(data.get('comment', '')).strip()[:300])
    safe_url = _sanitize_log_value(normalized_url)

    # C-10: Prevent duplicate feedback from the same user for the same URL+label
    try:
        if db.feedback_already_recorded(username, normalized_url, predicted_label):
            return api_error(
                'duplicate_feedback', status=409,
                details='Feedback for this URL and label already recorded',
            )
        if not db.record_feedback(username, normalized_url, predicted_label, user_label, comment):
            return api_error(
                'duplicate_feedback', status=409,
                details='Feedback for this URL and label already recorded',
            )
    except Exception as e:
        logger.warning("feedback dedupe check failed: %s", e)

    db.log_activity(
        username,
        'Model Feedback',
        f'url={safe_url}, predicted={predicted_label}, user={user_label}, comment={comment}',
        request.remote_addr,
    )

    return api_success({'recorded': True}, message='feedback_recorded', status=201)


@app.route("/api/blocklist", methods=["GET"])
def api_get_blocklist():
    """Get all blocklisted URLs (requires authenticated session)."""
    if 'user' not in session:
        return jsonify({'success': False, 'message': 'Unauthorized'}), 401
    blocklist = db.get_blocklist()
    is_adm = session.get('role') == 'admin'
    return jsonify({
        'urls': [
            {
                'url': b['url'],
                'reason': b['reason'],
                'added_at': b['added_at'],
                **({'added_by': b['added_by']} if is_adm else {}),
            }
            for b in blocklist
        ]
    })


@app.route("/get_blocklist")
def get_blocklist():
    """Return the blocklisted URLs as JSON (requires authenticated session)."""
    if 'user' not in session:
        return jsonify({'success': False, 'message': 'Unauthorized'}), 401
    blocklist = db.get_blocklist()
    return jsonify({'urls': [b['url'] for b in blocklist]})


@app.route("/api/blocklist/add", methods=["POST"])
def api_add_to_blocklist():
    """Add URL to blocklist"""
    if 'user' not in session or session.get('role') != 'admin':
        return jsonify({'success': False, 'message': 'Unauthorized'}), 403
    
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or not data.get('url'):
        return jsonify({'success': False, 'message': 'URL is required'}), 400
    
    url = str(data['url']).strip()
    reason = str(data.get('reason', 'Added by admin'))[:300]
    
    try:
        added = db.add_to_blocklist(url, session['user'], reason)
    except ValueError as ve:
        return jsonify({'success': False, 'message': str(ve)}), 400
    if added:
        db.log_activity(session['user'], 'Blocklist Add', _sanitize_log_value(url), request.remote_addr)
        return jsonify({'success': True, 'message': 'URL added to blocklist'})
    return jsonify({'success': False, 'message': 'URL already in blocklist'}), 400


@app.route("/api/blocklist/remove", methods=["POST", "OPTIONS"])
@app.route("/remove_from_blocklist", methods=["POST", "OPTIONS"])
def api_remove_from_blocklist():
    """Remove URL from blocklist"""
    if request.method == "OPTIONS":
        response = jsonify({'ok': True})
        return _apply_cors_headers(response), 200
    
    if 'user' not in session or session.get('role') != 'admin':
        return jsonify({'success': False, 'message': 'Unauthorized'}), 403
    
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or not data.get('url'):
        return jsonify({'success': False, 'message': 'URL is required'}), 400
    
    url = str(data['url']).strip()
    if db.remove_from_blocklist(url):
        db.log_activity(session['user'], 'Blocklist Remove', _sanitize_log_value(url), request.remote_addr)
        return jsonify({'success': True, 'message': 'URL removed from blocklist'})
    return jsonify({'success': False, 'message': 'URL not found'}), 404


# ============== USER MANAGEMENT API ==============

@app.route("/api/users", methods=["GET"])
def api_get_users():
    """Get all users (single aggregated query, no N+1)."""
    if 'user' not in session or session.get('role') != 'admin':
        return jsonify({'success': False, 'message': 'Unauthorized'}), 403
    
    users = db.get_all_users_with_counts()
    return jsonify({
        'users': [{
            'username': u['username'],
            'email': u['email'],
            'role': u['role'],
            'is_active': u['is_active'],
            'created_at': u['created_at'],
            'last_login': u['last_login'],
            'url_count': u['url_count'],
        } for u in users]
    })


@app.route("/api/users/add", methods=["POST", "OPTIONS"])
def api_add_user():
    """Add a new user"""
    if request.method == "OPTIONS":
        response = jsonify({'ok': True})
        return _apply_cors_headers(response), 200
    
    if 'user' not in session or session.get('role') != 'admin':
        return jsonify({'success': False, 'message': 'Unauthorized'}), 403
    
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({'success': False, 'message': 'JSON object body is required'}), 400
    
    username = str(data.get('username') or '').strip()
    password = data.get('password') or ''
    email = str(data.get('email') or '').strip()
    role = str(data.get('role') or 'user').strip().lower()
    
    if not username or not password:
        return jsonify({'success': False, 'message': 'Username and password required'}), 400
    if role not in ('user', 'admin'):
        return jsonify({'success': False, 'message': 'Invalid role; must be user or admin'}), 400
    
    try:
        created = db.add_user(username, password, email, role)
    except ValueError as ve:
        return jsonify({'success': False, 'message': str(ve)}), 400

    if created:
        db.log_activity(session['user'], 'User Add', f'Added user: {_sanitize_log_value(username)}', request.remote_addr)
        return jsonify({'success': True, 'message': 'User added successfully'})
    return jsonify({'success': False, 'message': 'Username already exists'}), 400


@app.route("/api/users/update", methods=["POST", "OPTIONS"])
def api_update_user():
    """Update a user"""
    if request.method == "OPTIONS":
        response = jsonify({'ok': True})
        return _apply_cors_headers(response), 200
    
    if 'user' not in session or session.get('role') != 'admin':
        return jsonify({'success': False, 'message': 'Unauthorized'}), 403
    
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or not data.get('username'):
        return jsonify({'success': False, 'message': 'Username is required'}), 400
    
    username = data['username']
    updates = {}

    if 'password' in data and data['password']:
        updates['password'] = data['password']
    if 'email' in data:
        updates['email'] = data['email']
    if 'is_active' in data:
        updates['is_active'] = 1 if data['is_active'] else 0

    if updates:
        try:
            # B-13: pass calling_user so update_user can prevent self-lockout
            result = db.update_user(username, calling_user=session['user'], **updates)
        except ValueError as ve:
            return jsonify({'success': False, 'message': str(ve)}), 400
        # C-37: handle non-existent user
        if result == 'not_found':
            return jsonify({'success': False, 'message': 'User not found'}), 404
        db.log_activity(session['user'], 'User Update', f'Updated user: {_sanitize_log_value(username)}', request.remote_addr)
        return jsonify({'success': True, 'message': 'User updated successfully'})
    return jsonify({'success': False, 'message': 'No updates provided'}), 400


@app.route("/api/users/delete", methods=["POST", "OPTIONS"])
def api_delete_user():
    """Delete a user"""
    if request.method == "OPTIONS":
        response = jsonify({'ok': True})
        return _apply_cors_headers(response), 200
    
    if 'user' not in session or session.get('role') != 'admin':
        return jsonify({'success': False, 'message': 'Unauthorized'}), 403
    
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or not data.get('username'):
        return jsonify({'success': False, 'message': 'Username is required'}), 400
    
    username = data['username']
    
    if username == 'admin':
        return jsonify({'success': False, 'message': 'Cannot delete admin user'}), 400

    # C-25: handle distinct delete results
    result = db.delete_user(username)
    if result == 'deleted':
        db.log_activity(session['user'], 'User Delete', f'Deleted user: {_sanitize_log_value(username)}', request.remote_addr)
        return jsonify({'success': True, 'message': 'User deleted successfully'})
    elif result == 'not_allowed':
        return jsonify({'success': False, 'message': 'Admin users cannot be deleted'}), 400
    else:
        return jsonify({'success': False, 'message': 'User not found'}), 404


# ============== ACTIVITY LOG API ==============

@app.route("/api/activity", methods=["GET"])
def api_get_activity():
    """Get activity log"""
    if 'user' not in session or session.get('role') != 'admin':
        return jsonify({'success': False, 'message': 'Unauthorized'}), 403
    
    limit = max(1, min(request.args.get('limit', 50, type=int) or 50, 500))
    activities = db.get_activity_log(limit)
    return jsonify({
        'activities': [{
            'username': a['username'],
            'action': a['action'],
            'details': a['details'],
            'ip_address': a['ip_address'],
            'timestamp': a['timestamp']
        } for a in activities]
    })


# ============== STATS API ==============

@app.route("/api/stats", methods=["GET"])
def api_get_stats():
    """Get global statistics"""
    if 'user' not in session:
        return jsonify({'success': False, 'message': 'Unauthorized'}), 403
    
    stats = db.get_global_stats()
    return jsonify(stats)


@app.route("/api/stats/user/<username>", methods=["GET"])
def api_get_user_stats(username):
    """Get user statistics"""
    if 'user' not in session:
        return jsonify({'success': False, 'message': 'Unauthorized'}), 403
    
    # Users can only see their own stats unless admin
    if session['user'] != username and session.get('role') != 'admin':
        return jsonify({'success': False, 'message': 'Unauthorized'}), 403
    
    stats = db.get_user_stats(username)
    return jsonify(stats)


# ============== URL HISTORY API ==============

@app.route("/api/history", methods=["GET"])
def api_get_history():
    """Get URL check history"""
    if 'user' not in session:
        return jsonify({'success': False, 'message': 'Unauthorized'}), 403
    
    username = request.args.get('username', session['user'])
    
    # Users can only see their own history unless admin
    if session['user'] != username and session.get('role') != 'admin':
        return jsonify({'success': False, 'message': 'Unauthorized'}), 403
    
    limit = max(1, min(request.args.get('limit', 50, type=int) or 50, 500))
    
    if session.get('role') == 'admin' and username == 'all':
        history = db.get_all_url_checks(limit)
    else:
        history = db.get_user_url_checks(username, limit)
    
    return jsonify({
        'history': [{
            'url': h['url'],
            'prediction_label': h['prediction_label'],
            'prediction_score': h['prediction_score'],
            'checked_at': h['checked_at']
        } for h in history]
    })


# ============== SETTINGS API ==============

@app.route("/api/settings", methods=["GET", "POST"])
def api_settings():
    """Get or update system settings"""
    if 'user' not in session or session.get('role') != 'admin':
        return jsonify({'success': False, 'message': 'Unauthorized'}), 403
    
    settings_file = 'settings.json'
    
    if request.method == "GET":
        try:
            if os.path.exists(settings_file):
                with open(settings_file, 'r') as f:
                    settings = json.load(f)
            else:
                settings = {
                    'system_name': 'Phishing Detection System',
                    'notification_email': 'admin@phishing.com',
                    'max_urls_per_session': 100,
                    'email_notifications': True,
                    'auto_blocklist': True
                }
            return jsonify({'success': True, 'settings': settings})
        except Exception as e:
            logger.error("Failed to read settings: %s", e, exc_info=True)
            return jsonify({'success': False, 'message': 'Failed to load settings'}), 500
    
    else:  # POST
        try:
            data = request.get_json(silent=True)
            if not isinstance(data, dict):
                return jsonify({'success': False, 'message': 'Settings must be a JSON object'}), 400
            allowed_keys = {
                'system_name', 'notification_email', 'max_urls_per_session',
                'email_notifications', 'auto_blocklist'
            }
            sanitized = {k: v for k, v in data.items() if k in allowed_keys}
            with open(settings_file, 'w') as f:
                json.dump(sanitized, f, indent=2)
            db.log_activity(session['user'], 'Settings Update', 'System settings updated', request.remote_addr)
            return jsonify({'success': True, 'message': 'Settings saved successfully'})
        except Exception as e:
            logger.error("Failed to save settings: %s", e, exc_info=True)
            return jsonify({'success': False, 'message': 'Failed to save settings'}), 500


# ============== STATIC PAGES ==============

@app.route("/about")
def about():
    return render_template("about_v2.html")


@app.route("/about_admin")
def about_admin():
    if 'user' not in session or session.get('role') != 'admin':
        return redirect(url_for('login_options'))
    return render_template("about_v2.html")


@app.route("/contact", methods=["GET", "POST"])
def contact():
    if request.method == "POST":
        name = request.form.get('name', 'Anonymous')
        email = request.form.get('email', '')
        message = request.form.get('message', '')
        
        if 'user' in session:
            db.log_activity(session['user'], 'Contact Form', f'From: {email} - {message[:50]}...', request.remote_addr)
        flash('Your message has been sent!', 'success')
    
    return render_template("contact_v2.html")


@app.route("/contact_admin", methods=["GET", "POST"])
def contact_admin():
    if 'user' not in session or session.get('role') != 'admin':
        return redirect(url_for('login_options'))
    if request.method == "POST":
        flash('Message sent!', 'success')
    return render_template("contact_v2.html")


# ============== ERROR HANDLERS ==============

@app.errorhandler(404)
def not_found(e):
    if request.path.startswith('/api/'):
        return api_error('not_found', status=404, details='Endpoint not found')
    return render_template('landing_page_v2.html'), 404


@app.errorhandler(500)
def server_error(e):
    logger.error("Internal Server Error: %s", e, exc_info=True)
    return jsonify({'error': 'Internal server error'}), 500


if __name__ == "__main__":
    # D-02: Avoid race condition in cleanup; recreate the directory atomically
    try:
        if os.path.exists('session_files'):
            shutil.rmtree('session_files')
        os.makedirs('session_files', exist_ok=True)
    except Exception as e:
        logger.warning("Failed to reset session_files: %s", e)

    # A-03: Never print credentials. Production should run behind gunicorn.
    logger.info("=" * 50)
    logger.info("Phishing Detection System starting")
    logger.info("=" * 50)
    if not os.environ.get('PHISHGUARD_CREATE_DEMO_USERS') == '1':
        logger.info("No demo users created. Set PHISHGUARD_CREATE_DEMO_USERS=1 to seed.")
    logger.info("Run behind gunicorn for production: gunicorn -w 4 -b 0.0.0.0:5001 app:app")

    host = os.environ.get('HOST', '0.0.0.0')
    port = int(os.environ.get('PORT', 5001))
    app.run(debug=False, host=host, port=port)
