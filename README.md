# Cyber Guard - Enhanced Malware Detection System 🛡️

## Overview
Cyber Guard is an advanced, AI-powered malware detection system that uses ensemble machine learning models to analyze executable files and detect potential threats with high accuracy.

## 🚀 Key Features

### Advanced Detection Capabilities
- ✅ **Multi-Model Ensemble**: Uses Random Forest, Gradient Boosting, AdaBoost, Voting, and Stacking classifiers
- ✅ **100+ Features**: Comprehensive PE file analysis including headers, sections, imports, exports, and entropy
- ✅ **Real-time Analysis**: Instant file scanning with detailed threat reports
- ✅ **High Accuracy**: 95%+ detection rate with minimal false positives

### Enhanced Functionality
- 🔍 **Hash-based Caching**: Redis integration for instant results on previously scanned files
- 🌐 **VirusTotal Integration**: Cross-reference with global threat intelligence
- 📊 **Detailed Analytics**: In-depth PE file analysis and behavioral indicators
- ⚡ **Async Processing**: Celery-based background task processing
- 🎯 **Threat Scoring**: Confidence-based threat level classification (Clean, Low, Medium, High, Critical)

### Security & Performance
- 🔒 **Rate Limiting**: API protection against abuse
- 🗄️ **Caching Layer**: Redis for performance optimization
- 📝 **Comprehensive Logging**: Full audit trail of scans
- 🐳 **Containerized**: Docker deployment for easy scaling
- 📈 **Monitoring**: Prometheus & Grafana integration

## 🏗️ Architecture

```
┌─────────────────┐
│   React UI      │
│  (Frontend)     │
└────────┬────────┘
         │
    ┌────▼────┐
    │  Nginx  │ (Reverse Proxy)
    └────┬────┘
         │
┌────────▼─────────┐
│  Flask API       │ ◄────► Redis (Cache)
│  (Backend)       │
└────────┬─────────┘
         │
    ┌────▼────────┐
    │   Celery    │ (Async Tasks)
    └─────────────┘
         │
    ┌────▼────────┐
    │  PostgreSQL │ (Database)
    └─────────────┘
         │
    ┌────▼────────┐
    │ Prometheus  │ ◄── Grafana
    └─────────────┘
```

## 📦 Installation

### Prerequisites
- Python 3.9+
- Docker & Docker Compose
- Redis
- PostgreSQL (optional for production)

### Quick Start (Development)

1. **Clone the repository**
```bash
git clone https://github.com/yourusername/cyber-guard-enhanced.git
cd cyber-guard-enhanced
```

2. **Install Python dependencies**
```bash
cd backend
pip install -r requirements.txt
```

3. **Set up environment variables**
```bash
cp .env.example .env
# Edit .env with your configuration
```

4. **Train the ML models** (or use pre-trained)
```bash
cd ml-models
python train_model.py
```

5. **Run the backend**
```bash
cd backend
python app.py
```

6. **Open frontend**
Open `frontend/index.html` in your browser or serve it:
```bash
cd frontend
python -m http.server 8000
```

### Production Deployment (Docker)

1. **Configure environment**
```bash
cd deployment
cp .env.example .env
# Update with production credentials
```

2. **Start all services**
```bash
docker-compose up -d
```

3. **Access services**
- Web UI: http://localhost
- API: http://localhost/api
- Grafana: http://localhost:3000
- Prometheus: http://localhost:9090

## 🧠 ML Model Training

### Dataset Requirements
The training script expects a CSV file with the following features:
- PE Header features (Machine, NumberOfSections, etc.)
- Section features (Entropy, VirtualSize, etc.)
- Import/Export counts
- Suspicious API call indicators
- File size and metadata

### Training Process
```bash
cd ml-models
python train_model.py
```

This will:
1. Load and preprocess data
2. Handle class imbalance with SMOTE
3. Train multiple models (RF, GB, AdaBoost, Voting, Stacking)
4. Perform cross-validation
5. Generate performance metrics and visualizations
6. Save the best model

### Model Performance Metrics
The training script outputs:
- Accuracy, Precision, Recall, F1-Score
- ROC-AUC curves
- Confusion matrices
- Feature importance rankings

## 🔧 API Reference

### Scan File
```http
POST /api/scan
Content-Type: multipart/form-data

file: <binary-file>
```

**Response:**
```json
{
  "filename": "suspicious.exe",
  "file_size": 1048576,
  "scan_time": "2024-02-13T10:30:00",
  "hashes": {
    "md5": "5d41402abc4b2a76b9719d911017c592",
    "sha1": "aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d",
    "sha256": "2c26b46b68ffc68ff99b453c1d30413413422d706..."
  },
  "is_malware": true,
  "confidence": 0.96,
  "threat_level": "Critical",
  "pe_features": {
    "num_sections": 7,
    "num_imports": 245,
    "suspicious_api_calls": 12,
    "avg_section_entropy": 7.45
  },
  "recommendations": [
    "⚠️ Do NOT execute this file",
    "🗑️ Quarantine or delete the file immediately"
  ]
}
```

### Get Statistics
```http
GET /api/stats
```

### Health Check
```http
GET /api/health
```

## 📊 Feature Extraction

### Static Analysis Features
1. **PE Header Information**
   - Machine type
   - Number of sections
   - Timestamp
   - Characteristics
   - Optional header fields

2. **Section Analysis**
   - Virtual size and address
   - Raw data size
   - Entropy calculation
   - Section characteristics

3. **Import/Export Analysis**
   - Number of imported functions
   - Suspicious API detection
   - Export count

4. **Resource Analysis**
   - Number of resources
   - Resource types

5. **File Metadata**
   - File size
   - Hash signatures (MD5, SHA1, SHA256)

### Behavioral Indicators
- Suspicious API calls (VirtualAlloc, WriteProcessMemory, etc.)
- High entropy sections (possible packing/encryption)
- Unusual section counts
- Abnormal file characteristics

## 🔍 Threat Level Classification

| Level    | Confidence | Description                          |
|----------|-----------|--------------------------------------|
| Clean    | N/A       | No malicious indicators detected     |
| Low      | 50-74%    | Minimal suspicious characteristics   |
| Medium   | 75-89%    | Moderate threat indicators          |
| High     | 90-94%    | Strong malicious patterns           |
| Critical | 95%+      | Confirmed malware with high confidence|

## 🛠️ Configuration

### Environment Variables
```env
# Flask
SECRET_KEY=your-secret-key-here
FLASK_ENV=production

# Redis
REDIS_URL=redis://localhost:6379/0

# Database
DATABASE_URL=postgresql://user:password@localhost/cyberguard

# VirusTotal (Optional)
VIRUSTOTAL_API_KEY=your-api-key

# Celery
CELERY_BROKER_URL=redis://localhost:6379/0
CELERY_RESULT_BACKEND=redis://localhost:6379/0
```

### Nginx Configuration
See `deployment/nginx/nginx.conf` for reverse proxy setup with SSL/TLS.

## 📈 Monitoring & Logging

### Prometheus Metrics
- Total scans
- Malware detection rate
- API response times
- Error rates
- Cache hit ratio

### Grafana Dashboards
Pre-configured dashboards for:
- System overview
- Detection statistics
- Performance metrics
- Resource utilization

### Logging
Logs are stored in `logs/cyber_guard.log` with:
- Timestamp
- Log level
- Message
- Context (file hash, user IP, etc.)

## 🔐 Security Best Practices

1. **File Handling**
   - Automatic file deletion after scan
   - Secure filename sanitization
   - File size limits (50MB default)

2. **API Security**
   - Rate limiting (configurable)
   - CORS protection
   - Input validation

3. **Data Privacy**
   - No permanent storage of uploaded files
   - Hash-based caching with expiration
   - Optional anonymization

## 🚀 Performance Optimization

### Caching Strategy
- Redis caching for scan results (1-hour TTL)
- Hash-based deduplication
- Background VirusTotal checks

### Scaling
- Horizontal scaling with load balancer
- Multiple Celery workers
- Database read replicas
- CDN for static assets

## 🧪 Testing

### Unit Tests
```bash
cd backend
pytest tests/
```

### Integration Tests
```bash
pytest tests/integration/
```

### Load Testing
```bash
locust -f tests/load_test.py
```

## 📝 Future Enhancements

- [ ] Real-time monitoring dashboard
- [ ] User authentication & API keys
- [ ] Batch file scanning
- [ ] Dynamic analysis (sandbox)
- [ ] YARA rule integration
- [ ] Machine learning model retraining pipeline
- [ ] Multi-language support
- [ ] Mobile app
- [ ] Blockchain-based threat intelligence sharing

## 🤝 Contributing

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Add tests
5. Submit a pull request

## 📄 License

MIT License - See LICENSE file for details

## 👥 Authors

- N. Prem Charan (210303126159)
- M. Guna Vardhan (210303126144)
- N. Sri Sai (210303126156)

**Guided By:** Prof. Yamini Barge

## 🙏 Acknowledgments

- Parul Institute of Engineering & Technology
- Research papers and datasets used for training
- Open-source community

## 📞 Support

For issues, questions, or contributions:
- GitHub Issues: [Report Bug](https://github.com/yourusername/cyber-guard/issues)
- Email: support@cyberguard.dev
- Documentation: [Wiki](https://github.com/yourusername/cyber-guard/wiki)

---

**⚠️ Disclaimer**: This tool is for educational and research purposes. Always use additional security measures and never rely solely on automated detection.

**🛡️ Stay Safe, Stay Secure with Cyber Guard!**
