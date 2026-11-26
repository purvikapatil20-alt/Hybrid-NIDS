# Hybrid Network Intrusion Detection System (Hybrid NIDS)

## Project Objectives

1. **Analyse network traffic** - Parse and inspect network packet data for security monitoring
2. **Detect known suspicious patterns** - Rule-based detection using signature matching and known attack patterns
3. **Identify unusual network behaviour** - Anomaly detection using statistical methods and machine learning
4. **Correlate related suspicious events** - Multi-stage attack correlation and kill-chain analysis
5. **Generate explainable security alerts** - Produce human-readable alerts with supporting evidence and reasoning

## Planned Architecture

The system will be structured into the following modules:

### 1. Traffic Analysis
- Packet capture and flow extraction
- Protocol parsing (IP, TCP, UDP, HTTP, DNS)
- Feature engineering for network flows

### 2. Rule-Based Detection
- Signature-based detection
- Regex pattern matching
- Known attack pattern matching

### 3. Anomaly Detection
- Statistical baseline establishment
- Unsupervised learning (Isolation Forest, DBSCAN)
- Supervised learning (Random Forest, SVM)
- Behavioral profiling

### 4. Event Correlation
- Time-based correlation of events
- Attack chain reconstruction
- Source/destination relationship mapping
- Kill-chain analysis

### 5. Alert Generation
- Human-readable alert formatting
- Evidence collection and presentation
- Severity scoring

### 6. Utilities
- Configuration management
- Logging utilities
- Helper functions

## Development Roadmap

### Phase 1: Project Setup
- [ ] Project structure and modular organization
- [ ] Essential dependencies setup
- [ ] Basic configuration system

### Phase 2: Traffic Fundamentals
- [ ] Network flow extraction from PCAP files
- [ ] Protocol header parsing
- [ ] Basic traffic visualization

### Phase 3: Rule-Based Detection
- [ ] Signature matching implementation
- [ ] Known vulnerability pattern detection
- [ ] Alert generation for matched rules

### Phase 4: Anomaly Detection
- [ ] Baseline establishment from normal traffic
- [ ] Unsupervised anomaly detection models
- [ ] Feature selection and normalization

### Phase 5: Event Correlation
- [ ] Event tracking and state management
- [ ] Temporal correlation logic
- [ ] Multi-stage attack detection

### Phase 6: Explainable Alerts
- [ ] Alert reasoning and evidence collection
- [ ] Human-readable report generation
- [ ] Confidence scoring

### Phase 7: Integration & Hardening
- [ ] Configuration system
- [ ] Logging and audit trail
- [ ] SIEM integration patterns
- [ ] Testing and validation framework

## Quick Start

```bash
# Activate virtual environment
python -m venv venv
source venv/bin/activate  # Windows: venv\Scripts\activate

# Install dependencies
pip install -r requirements.txt

# Run the system
python src/main.py
```