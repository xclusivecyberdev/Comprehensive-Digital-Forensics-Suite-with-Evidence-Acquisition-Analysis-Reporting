# Quick Start Guide

## Installation

### Method 1: pip install

```bash
# Clone the repository
git clone <repository-url>
cd Comprehensive-Digital-Forensics-Suite-with-Evidence-Acquisition-Analysis-Reporting

# Install dependencies
pip install -r requirements.txt

# Install the package
pip install -e .
```

### Method 2: Docker

```bash
# Build and run with Docker Compose
docker-compose up -d

# Access web interface at http://localhost:5000
```

## Basic Usage

### 1. Create a Disk Image

```bash
# Create a raw disk image
forensics-suite image \
    --source /dev/sdb \
    --output /evidence/disk01.dd \
    --format raw \
    --case-id CASE-2025-001

# Create an E01 image
forensics-suite image \
    --source /dev/sdb \
    --output /evidence/disk01.E01 \
    --format e01
```

### 2. Analyze a Disk Image

```bash
# Analyze filesystem
forensics-suite analyze \
    --image /evidence/disk01.dd \
    --output /results/analysis
```

### 3. Analyze Memory Dump

```bash
# Extract processes and network connections
forensics-suite memory \
    --memory /evidence/memory.dmp \
    --output /results/memory \
    --yara-rules data/yara_rules/malware_detection.yar
```

### 4. Build Timeline

```bash
# Create forensic timeline
forensics-suite timeline \
    --output /results/timeline.html \
    --format html \
    --fs-image /evidence/disk01.dd \
    --registry /evidence/NTUSER.DAT \
    --browser /evidence/History
```

### 5. Generate Report

```bash
# Generate investigation report
forensics-suite report \
    --case-id CASE-2025-001 \
    --output /results/report.html \
    --template law_enforcement \
    --format html
```

### 6. Start Web Interface

```bash
# Launch web dashboard
forensics-suite web --host 0.0.0.0 --port 5000

# Access at http://localhost:5000
# Default login: admin / forensics123
```

## Python API Usage

```python
from forensics_suite import DiskImager, FileSystemAnalyzer, MemoryAnalyzer, TimelineBuilder, ReportGenerator

# Create disk image
imager = DiskImager(case_id="CASE-2025-001")
metadata = imager.create_image(
    source="/dev/sdb",
    output="/evidence/disk01.dd",
    format="raw",
    verify=True
)

# Analyze filesystem
analyzer = FileSystemAnalyzer("/evidence/disk01.dd")
deleted_files = analyzer.recover_deleted_files()
mft_entries = analyzer.extract_mft()

# Memory analysis
mem_analyzer = MemoryAnalyzer("/evidence/memory.dmp")
processes = mem_analyzer.extract_processes()
connections = mem_analyzer.extract_network_connections()

# Build timeline
timeline = TimelineBuilder()
timeline.add_filesystem_events("/evidence/disk01.dd")
timeline.add_registry_events("/evidence/NTUSER.DAT")
timeline.export_html("/results/timeline.html")

# Generate report
report = ReportGenerator(case_id="CASE-2025-001")
report.add_evidence(
    evidence_id="DISK-001",
    evidence_type="Hard Drive Image",
    description="Suspect's laptop hard drive",
    acquisition_date="2025-01-15T10:00:00Z",
    hash_values=metadata['hashes'],
    location="/evidence/disk01.dd"
)
report.generate("/results/report.pdf", template="law_enforcement", format="pdf")
```

## Next Steps

- Read the [User Guide](user_guide.md) for detailed features
- Check [Training Exercises](training/) for hands-on practice
- Review [Forensic Procedures](forensic_procedures.md) for best practices
- See [API Reference](api_reference.md) for complete API documentation
