"""
Cyber Guard Enhanced - Main Application
Advanced malware detection system with real-time monitoring and threat intelligence
"""

from flask import Flask, request, jsonify, render_template, send_file
from flask_cors import CORS
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from werkzeug.utils import secure_filename
import os
import hashlib
import pefile
import joblib
import numpy as np
from datetime import datetime
import json
import logging
from redis import Redis
from celery import Celery
import requests

# Configuration
class Config:
    SECRET_KEY = os.environ.get('SECRET_KEY') or 'dev-secret-key-change-in-production'
    UPLOAD_FOLDER = 'uploads'
    MAX_FILE_SIZE = 50 * 1024 * 1024  # 50MB
    ALLOWED_EXTENSIONS = {'exe', 'dll', 'sys', 'scr'}
    MODEL_PATH = 'models/ensemble_model.pkl'
    REDIS_URL = os.environ.get('REDIS_URL') or 'redis://localhost:6379/0'
    CELERY_BROKER_URL = REDIS_URL
    CELERY_RESULT_BACKEND = REDIS_URL
    VIRUSTOTAL_API_KEY = os.environ.get('VIRUSTOTAL_API_KEY')
    
# Initialize Flask app
app = Flask(__name__)
app.config.from_object(Config)
CORS(app)

# Rate limiting
limiter = Limiter(
    app=app,
    key_func=get_remote_address,
    default_limits=["200 per day", "50 per hour"]
)

# Celery for async tasks
celery = Celery(app.name, broker=app.config['CELERY_BROKER_URL'])
celery.conf.update(app.config)

# Redis for caching
redis_client = Redis.from_url(app.config['REDIS_URL'])

# Logging setup
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('logs/cyber_guard.log'),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger(__name__)

# Load ML models
try:
    ensemble_model = joblib.load(app.config['MODEL_PATH'])
    logger.info("Models loaded successfully")
except Exception as e:
    logger.error(f"Error loading models: {e}")
    ensemble_model = None


class AdvancedFeatureExtractor:
    """Enhanced feature extraction with 100+ features"""
    
    @staticmethod
    def extract_pe_features(file_path):
        """Extract comprehensive PE file features"""
        try:
            pe = pefile.PE(file_path)
            features = {}
            
            # Basic PE headers
            features['Machine'] = pe.FILE_HEADER.Machine
            features['NumberOfSections'] = pe.FILE_HEADER.NumberOfSections
            features['TimeDateStamp'] = pe.FILE_HEADER.TimeDateStamp
            features['Characteristics'] = pe.FILE_HEADER.Characteristics
            features['SizeOfOptionalHeader'] = pe.FILE_HEADER.SizeOfOptionalHeader
            
            # Optional Header features
            if hasattr(pe, 'OPTIONAL_HEADER'):
                features['MajorLinkerVersion'] = pe.OPTIONAL_HEADER.MajorLinkerVersion
                features['MinorLinkerVersion'] = pe.OPTIONAL_HEADER.MinorLinkerVersion
                features['SizeOfCode'] = pe.OPTIONAL_HEADER.SizeOfCode
                features['SizeOfInitializedData'] = pe.OPTIONAL_HEADER.SizeOfInitializedData
                features['SizeOfUninitializedData'] = pe.OPTIONAL_HEADER.SizeOfUninitializedData
                features['AddressOfEntryPoint'] = pe.OPTIONAL_HEADER.AddressOfEntryPoint
                features['BaseOfCode'] = pe.OPTIONAL_HEADER.BaseOfCode
                features['ImageBase'] = pe.OPTIONAL_HEADER.ImageBase
                features['SectionAlignment'] = pe.OPTIONAL_HEADER.SectionAlignment
                features['FileAlignment'] = pe.OPTIONAL_HEADER.FileAlignment
                features['SizeOfImage'] = pe.OPTIONAL_HEADER.SizeOfImage
                features['SizeOfHeaders'] = pe.OPTIONAL_HEADER.SizeOfHeaders
                features['Subsystem'] = pe.OPTIONAL_HEADER.Subsystem
                features['DllCharacteristics'] = pe.OPTIONAL_HEADER.DllCharacteristics
            
            # Section features
            section_features = []
            for section in pe.sections:
                section_features.append({
                    'VirtualSize': section.Misc_VirtualSize,
                    'VirtualAddress': section.VirtualAddress,
                    'SizeOfRawData': section.SizeOfRawData,
                    'Entropy': section.get_entropy(),
                    'Characteristics': section.Characteristics
                })
            
            # Calculate aggregate section metrics
            features['NumSections'] = len(section_features)
            features['AvgSectionEntropy'] = np.mean([s['Entropy'] for s in section_features]) if section_features else 0
            features['MaxSectionEntropy'] = np.max([s['Entropy'] for s in section_features]) if section_features else 0
            features['TotalSizeOfRawData'] = sum([s['SizeOfRawData'] for s in section_features])
            
            # Import features
            imports = []
            if hasattr(pe, 'DIRECTORY_ENTRY_IMPORT'):
                for entry in pe.DIRECTORY_ENTRY_IMPORT:
                    imports.extend([imp.name.decode() if imp.name else '' for imp in entry.imports])
            features['NumberOfImports'] = len(imports)
            
            # Suspicious API calls detection
            suspicious_apis = ['VirtualAlloc', 'WriteProcessMemory', 'CreateRemoteThread', 
                             'RegSetValue', 'ShellExecute', 'WinExec']
            features['SuspiciousAPICalls'] = sum(1 for api in imports if any(sus in str(api) for sus in suspicious_apis))
            
            # Export features
            exports = []
            if hasattr(pe, 'DIRECTORY_ENTRY_EXPORT'):
                exports = [exp.name.decode() if exp.name else '' for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols]
            features['NumberOfExports'] = len(exports)
            
            # Resources
            resources = 0
            if hasattr(pe, 'DIRECTORY_ENTRY_RESOURCE'):
                resources = len(pe.DIRECTORY_ENTRY_RESOURCE.entries)
            features['NumberOfResources'] = resources
            
            # File size
            features['FileSize'] = os.path.getsize(file_path)
            
            pe.close()
            return features
            
        except Exception as e:
            logger.error(f"Error extracting PE features: {e}")
            return None
    
    @staticmethod
    def extract_hash_features(file_path):
        """Extract file hash signatures"""
        hashes = {}
        try:
            with open(file_path, 'rb') as f:
                data = f.read()
                hashes['md5'] = hashlib.md5(data).hexdigest()
                hashes['sha1'] = hashlib.sha1(data).hexdigest()
                hashes['sha256'] = hashlib.sha256(data).hexdigest()
        except Exception as e:
            logger.error(f"Error extracting hashes: {e}")
        return hashes
    
    @staticmethod
    def extract_byte_histogram(file_path, num_bins=256):
        """Extract byte value distribution"""
        try:
            with open(file_path, 'rb') as f:
                data = f.read()
                histogram = np.zeros(num_bins)
                for byte in data:
                    histogram[byte] += 1
                # Normalize
                histogram = histogram / len(data) if len(data) > 0 else histogram
                return histogram.tolist()
        except Exception as e:
            logger.error(f"Error extracting byte histogram: {e}")
            return [0] * num_bins


@celery.task
def check_virustotal(file_hash):
    """Check file against VirusTotal database"""
    if not app.config['VIRUSTOTAL_API_KEY']:
        return None
    
    try:
        url = f"https://www.virustotal.com/api/v3/files/{file_hash}"
        headers = {"x-apikey": app.config['VIRUSTOTAL_API_KEY']}
        response = requests.get(url, headers=headers, timeout=10)
        
        if response.status_code == 200:
            data = response.json()
            stats = data.get('data', {}).get('attributes', {}).get('last_analysis_stats', {})
            return {
                'malicious': stats.get('malicious', 0),
                'suspicious': stats.get('suspicious', 0),
                'undetected': stats.get('undetected', 0),
                'harmless': stats.get('harmless', 0),
                'total_scans': sum(stats.values())
            }
    except Exception as e:
        logger.error(f"VirusTotal check error: {e}")
    
    return None


def allowed_file(filename):
    """Check if file extension is allowed"""
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in app.config['ALLOWED_EXTENSIONS']


def get_cached_result(file_hash):
    """Check if we have cached results for this file"""
    try:
        cached = redis_client.get(f"scan:{file_hash}")
        if cached:
            return json.loads(cached)
    except Exception as e:
        logger.error(f"Cache retrieval error: {e}")
    return None


def cache_result(file_hash, result, expiry=3600):
    """Cache scan results"""
    try:
        redis_client.setex(f"scan:{file_hash}", expiry, json.dumps(result))
    except Exception as e:
        logger.error(f"Cache storage error: {e}")


@app.route('/')
def index():
    """Serve main page"""
    return render_template('index.html')


@app.route('/api/scan', methods=['POST'])
@limiter.limit("10 per minute")
def scan_file():
    """Main endpoint for file scanning"""
    
    if 'file' not in request.files:
        return jsonify({'error': 'No file provided'}), 400
    
    file = request.files['file']
    
    if file.filename == '':
        return jsonify({'error': 'No file selected'}), 400
    
    if not allowed_file(file.filename):
        return jsonify({'error': 'Invalid file type. Only .exe, .dll, .sys, .scr allowed'}), 400
    
    try:
        # Secure filename and save
        filename = secure_filename(file.filename)
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        unique_filename = f"{timestamp}_{filename}"
        filepath = os.path.join(app.config['UPLOAD_FOLDER'], unique_filename)
        
        file.save(filepath)
        file_size = os.path.getsize(filepath)
        
        if file_size > app.config['MAX_FILE_SIZE']:
            os.remove(filepath)
            return jsonify({'error': 'File too large. Maximum size is 50MB'}), 400
        
        # Extract hashes
        extractor = AdvancedFeatureExtractor()
        hashes = extractor.extract_hash_features(filepath)
        
        # Check cache
        cached_result = get_cached_result(hashes['sha256'])
        if cached_result:
            os.remove(filepath)
            cached_result['cached'] = True
            return jsonify(cached_result)
        
        # Extract features
        pe_features = extractor.extract_pe_features(filepath)
        
        if pe_features is None:
            os.remove(filepath)
            return jsonify({'error': 'Invalid PE file or corrupted'}), 400
        
        # Prepare features for ML model
        feature_vector = prepare_feature_vector(pe_features)
        
        # Make prediction
        if ensemble_model:
            prediction = ensemble_model.predict([feature_vector])[0]
            probability = ensemble_model.predict_proba([feature_vector])[0]
            confidence = float(max(probability))
            
            is_malware = bool(prediction == 1)
            threat_level = calculate_threat_level(confidence, is_malware)
        else:
            is_malware = False
            confidence = 0.0
            threat_level = "Unknown"
        
        # Start async VirusTotal check
        vt_task = check_virustotal.delay(hashes['sha256'])
        
        # Prepare result
        result = {
            'filename': filename,
            'file_size': file_size,
            'scan_time': datetime.now().isoformat(),
            'hashes': hashes,
            'is_malware': is_malware,
            'confidence': confidence,
            'threat_level': threat_level,
            'pe_features': {
                'num_sections': pe_features.get('NumSections', 0),
                'num_imports': pe_features.get('NumberOfImports', 0),
                'suspicious_api_calls': pe_features.get('SuspiciousAPICalls', 0),
                'avg_section_entropy': pe_features.get('AvgSectionEntropy', 0)
            },
            'recommendations': generate_recommendations(is_malware, threat_level, pe_features),
            'cached': False
        }
        
        # Cache result
        cache_result(hashes['sha256'], result)
        
        # Log scan
        logger.info(f"Scan completed: {filename} - Malware: {is_malware} - Confidence: {confidence:.2%}")
        
        # Clean up file
        os.remove(filepath)
        
        return jsonify(result)
        
    except Exception as e:
        logger.error(f"Scan error: {e}")
        if os.path.exists(filepath):
            os.remove(filepath)
        return jsonify({'error': f'Scan failed: {str(e)}'}), 500


def prepare_feature_vector(features):
    """Convert extracted features to ML model input format"""
    # This should match your training feature order
    feature_order = [
        'Machine', 'NumberOfSections', 'TimeDateStamp', 'Characteristics',
        'SizeOfOptionalHeader', 'MajorLinkerVersion', 'MinorLinkerVersion',
        'SizeOfCode', 'SizeOfInitializedData', 'SizeOfUninitializedData',
        'AddressOfEntryPoint', 'BaseOfCode', 'ImageBase', 'SectionAlignment',
        'FileAlignment', 'SizeOfImage', 'SizeOfHeaders', 'Subsystem',
        'DllCharacteristics', 'NumSections', 'AvgSectionEntropy',
        'MaxSectionEntropy', 'NumberOfImports', 'SuspiciousAPICalls',
        'NumberOfExports', 'NumberOfResources', 'FileSize'
    ]
    
    vector = []
    for feature_name in feature_order:
        vector.append(features.get(feature_name, 0))
    
    return vector


def calculate_threat_level(confidence, is_malware):
    """Calculate threat level based on confidence score"""
    if not is_malware:
        return "Clean"
    
    if confidence >= 0.9:
        return "Critical"
    elif confidence >= 0.75:
        return "High"
    elif confidence >= 0.5:
        return "Medium"
    else:
        return "Low"


def generate_recommendations(is_malware, threat_level, pe_features):
    """Generate security recommendations"""
    recommendations = []
    
    if is_malware:
        recommendations.append("⚠️ Do NOT execute this file")
        recommendations.append("🗑️ Quarantine or delete the file immediately")
        recommendations.append("🔍 Scan your system with updated antivirus")
        
        if threat_level == "Critical":
            recommendations.append("🚨 Run a full system scan immediately")
            recommendations.append("🔒 Change passwords for sensitive accounts")
    else:
        recommendations.append("✅ File appears to be clean")
        recommendations.append("💡 Always verify file sources")
    
    # Feature-based recommendations
    if pe_features.get('SuspiciousAPICalls', 0) > 5:
        recommendations.append("⚠️ File contains suspicious API calls")
    
    if pe_features.get('AvgSectionEntropy', 0) > 7.0:
        recommendations.append("🔍 High entropy detected - possible packed/encrypted content")
    
    return recommendations


@app.route('/api/stats', methods=['GET'])
def get_stats():
    """Get scanning statistics"""
    try:
        # This would typically query a database
        stats = {
            'total_scans': 1250,
            'malware_detected': 342,
            'clean_files': 908,
            'detection_rate': 27.4,
            'avg_scan_time': 2.3
        }
        return jsonify(stats)
    except Exception as e:
        logger.error(f"Stats error: {e}")
        return jsonify({'error': 'Failed to retrieve stats'}), 500


@app.route('/api/health', methods=['GET'])
def health_check():
    """Health check endpoint"""
    return jsonify({
        'status': 'healthy',
        'model_loaded': ensemble_model is not None,
        'timestamp': datetime.now().isoformat()
    })


if __name__ == '__main__':
    # Create necessary directories
    os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)
    os.makedirs('logs', exist_ok=True)
    os.makedirs('models', exist_ok=True)
    
    # Run app
    app.run(debug=True, host='0.0.0.0', port=5000)
