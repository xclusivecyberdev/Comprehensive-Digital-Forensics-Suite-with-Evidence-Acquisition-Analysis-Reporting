# Comprehensive Digital Forensics Suite

A professional-grade digital forensics toolkit for evidence acquisition, analysis, and reporting.

## Features

### 🔍 Evidence Acquisition
- **Disk Imaging**: DD-style bit-level copying with forensic integrity
- **Hash Verification**: MD5, SHA-1, SHA-256 cryptographic hashing
- **Multiple Formats**: Support for RAW (DD), E01 (EnCase), and AFF formats
- **Write-Blocker**: Software write-blocker simulation to prevent evidence contamination

### 📁 File System Analysis
- **Multi-FS Support**: NTFS, FAT32, EXT4, and APFS (read-level)
- **Deleted File Recovery**: Recover deleted files from file systems
- **MFT Analysis**: Master File Table entry extraction and parsing
- **Artifact Extraction**:
  - Windows Registry hive parsing
  - Browser history (Chrome, Firefox, Edge, Safari)
  - USB event history
  - Shellbags
  - Jump Lists
  - LNK files
  - Recent files

### 🧠 Memory Forensics
- **RAM Dump Analysis**: Parse memory dumps from various sources
- **Process Extraction**: Running processes, threads, and handles
- **Network Analysis**: Open sockets and connections
- **DLL Analysis**: Loaded dynamic libraries
- **String Extraction**: Extract strings from memory
- **Malware Detection**: YARA rule scanning for known threats
- **Injection Detection**: Identify code injection techniques

### ⏱️ Timeline Analysis
- **Multi-Source Timeline**: Merge artifacts from multiple sources
- **Event Correlation**: File timestamps, logs, browser events, user actions
- **Visualization**: Interactive timeline viewing
- **Export**: Timeline export in multiple formats

### 📊 Reporting
- **Professional Reports**: Law enforcement and corporate investigation templates
- **Multiple Formats**: PDF and HTML export
- **Chain of Custody**: Complete evidence tracking
- **Customizable**: Template-based report generation

### 🖥️ User Interface
- **Web Dashboard**: Modern web-based interface
- **Authentication**: Secure access control
- **Case Management**: Organize multiple investigations
- **Real-time Progress**: Live updates during analysis

## Installation

### Prerequisites
- Python 3.8+
- pip package manager
- Linux or macOS (Windows partially supported)

### Quick Install

```bash
# Clone the repository
git clone <repository-url>
cd Comprehensive-Digital-Forensics-Suite-with-Evidence-Acquisition-Analysis-Reporting

# Install dependencies
pip install -r requirements.txt

# Run setup
python setup.py install
```

### Docker Installation

```bash
docker build -t forensics-suite .
docker run -p 5000:5000 -v /path/to/evidence:/data forensics-suite
```

## Quick Start

### 1. Create Forensic Image

```python
from forensics_suite.imaging import DiskImager

imager = DiskImager()
imager.create_image(
    source="/dev/sdb",
    output="evidence.dd",
    format="raw",
    verify=True
)
```

### 2. Analyze File System

```python
from forensics_suite.filesystem import FileSystemAnalyzer

analyzer = FileSystemAnalyzer("evidence.dd")
deleted_files = analyzer.recover_deleted_files()
mft_entries = analyzer.extract_mft()
```

### 3. Memory Forensics

```python
from forensics_suite.memory import MemoryAnalyzer

mem_analyzer = MemoryAnalyzer("memory.dmp")
processes = mem_analyzer.extract_processes()
malware = mem_analyzer.yara_scan("rules/malware.yar")
```

### 4. Build Timeline

```python
from forensics_suite.timeline import TimelineBuilder

timeline = TimelineBuilder()
timeline.add_filesystem_events("evidence.dd")
timeline.add_registry_events("NTUSER.DAT")
timeline.add_browser_history("History")
timeline.export("timeline.html")
```

### 5. Generate Report

```python
from forensics_suite.reports import ReportGenerator

report = ReportGenerator(case_id="CASE-2025-001")
report.add_evidence("evidence.dd")
report.add_findings(processes, deleted_files, timeline)
report.generate("report.pdf", template="law_enforcement")
```

## Web Interface

Start the web dashboard:

```bash
python -m forensics_suite.web.app
```

Access at: `http://localhost:5000`

Default credentials:
- Username: `admin`
- Password: `forensics123` (change immediately!)

## Architecture

```
forensics_suite/
├── imaging/          # Disk imaging and acquisition
├── filesystem/       # File system analysis
├── memory/          # Memory forensics
├── timeline/        # Timeline reconstruction
├── artifacts/       # Artifact parsers
├── reports/         # Report generation
├── web/            # Web interface
├── utils/          # Utility functions
└── data/           # Data storage
    ├── evidence/   # Evidence storage
    ├── cases/      # Case files
    ├── templates/  # Report templates
    ├── yara_rules/ # YARA signatures
    └── samples/    # Sample datasets
```

## Forensic Standards

This suite follows industry-standard forensic practices:

- **Chain of Custody**: Complete evidence tracking
- **Hash Verification**: Cryptographic integrity verification
- **Write Protection**: Prevention of evidence modification
- **Audit Logging**: All actions logged with timestamps
- **Documentation**: Detailed process documentation

## Sample Datasets

Training datasets are included in `data/samples/`:

- `sample_disk.dd`: Sample disk image with various artifacts
- `sample_memory.dmp`: Sample memory dump
- `sample_registry/`: Windows registry hives
- `sample_browser/`: Browser history databases

## Training Exercises

See `docs/training/` for hands-on exercises:

1. Basic Disk Imaging
2. File System Analysis
3. Memory Forensics
4. Timeline Analysis
5. Report Generation

## Documentation

- [User Guide](docs/user_guide.md)
- [API Reference](docs/api_reference.md)
- [Developer Guide](docs/developer_guide.md)
- [Forensic Procedures](docs/forensic_procedures.md)
- [Troubleshooting](docs/troubleshooting.md)

## Legal Notice

This software is intended for:
- Authorized forensic investigations
- Security research
- Educational purposes
- Incident response

**WARNING**: Unauthorized access to computer systems is illegal. Always obtain proper authorization before conducting forensic analysis.

## Contributing

Contributions welcome! See [CONTRIBUTING.md](CONTRIBUTING.md)

## License

MIT License - See [LICENSE](LICENSE)

## Support

- Issues: GitHub Issues
- Documentation: [docs/](docs/)
- Email: support@forensics-suite.example

## Acknowledgments

Built with:
- pytsk3 (The Sleuth Kit Python bindings)
- libewf (E01 format support)
- pyafflib (AFF format support)
- Volatility3 (Memory forensics)
- YARA (Malware scanning)
- Flask (Web interface)
- ReportLab (PDF generation)

## Version

Current Version: 1.0.0

---

**Developed for professional forensic investigators, incident responders, and security researchers.**
