# Deployment Guide

## Production Deployment

### System Requirements

#### Hardware Requirements
- **CPU**: Multi-core processor (4+ cores recommended)
- **RAM**: Minimum 8GB (16GB+ recommended for memory analysis)
- **Storage**: SSD with sufficient space for evidence (500GB+ recommended)
- **Network**: Gigabit Ethernet for network evidence acquisition

#### Software Requirements
- **OS**: Linux (Ubuntu 20.04+, CentOS 8+, Debian 11+) or macOS
- **Python**: 3.8 or higher
- **Docker**: Optional but recommended
- **Root Access**: Required for disk imaging operations

### Installation

#### Option 1: Standard Installation

```bash
# Update system
sudo apt-get update && sudo apt-get upgrade -y

# Install system dependencies
sudo apt-get install -y \
    python3-pip \
    python3-dev \
    gcc \
    g++ \
    make \
    libssl-dev \
    libffi-dev \
    git

# Clone repository
git clone <repository-url>
cd Comprehensive-Digital-Forensics-Suite-with-Evidence-Acquisition-Analysis-Reporting

# Create virtual environment
python3 -m venv venv
source venv/bin/activate

# Install dependencies
pip install -r requirements.txt
pip install -e .
```

#### Option 2: Docker Deployment

```bash
# Build Docker image
docker build -t forensics-suite:latest .

# Run container
docker run -d \
    -p 5000:5000 \
    -v /evidence:/data/evidence:ro \
    -v /reports:/data/reports \
    --name forensics-suite \
    forensics-suite:latest

# Or use Docker Compose
docker-compose up -d
```

### Web Interface Deployment

#### Development Server

```bash
# Not recommended for production
forensics-suite web --host 0.0.0.0 --port 5000
```

#### Production Server with Gunicorn

```bash
# Install Gunicorn
pip install gunicorn

# Run with Gunicorn
gunicorn \
    --bind 0.0.0.0:5000 \
    --workers 4 \
    --timeout 300 \
    --access-logfile /var/log/forensics/access.log \
    --error-logfile /var/log/forensics/error.log \
    'forensics_suite.web.app:create_app()'
```

#### Nginx Reverse Proxy

```nginx
server {
    listen 80;
    server_name forensics.example.com;

    location / {
        proxy_pass http://127.0.0.1:5000;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;

        # Increase timeouts for long-running operations
        proxy_read_timeout 300;
        proxy_connect_timeout 300;
        proxy_send_timeout 300;
    }

    # SSL configuration (recommended)
    # listen 443 ssl;
    # ssl_certificate /path/to/cert.pem;
    # ssl_certificate_key /path/to/key.pem;
}
```

### Security Hardening

#### 1. Change Default Credentials

Edit `forensics_suite/web/app.py` and change:
```python
USERS = {
    'admin': {
        'password': 'CHANGE_THIS_PASSWORD',  # Use strong password
        'role': 'administrator'
    }
}
```

#### 2. Set Secure Secret Key

```bash
export SECRET_KEY=$(python -c 'import secrets; print(secrets.token_hex(32))')
```

#### 3. Enable HTTPS

Use SSL certificates from Let's Encrypt or your organization's CA.

#### 4. Restrict Access

Configure firewall rules:
```bash
# Allow only specific IPs
sudo ufw allow from 192.168.1.0/24 to any port 5000
sudo ufw enable
```

#### 5. Run as Non-Root User

```bash
# Create dedicated user
sudo useradd -r -s /bin/false forensics

# Change ownership
sudo chown -R forensics:forensics /opt/forensics-suite

# Run as forensics user
sudo -u forensics forensics-suite web
```

### Data Storage

#### Evidence Storage

```bash
# Create evidence directory with proper permissions
sudo mkdir -p /evidence
sudo chmod 700 /evidence
sudo chown forensics:forensics /evidence

# Mount encrypted volume (recommended)
sudo cryptsetup luksFormat /dev/sdb
sudo cryptsetup luksOpen /dev/sdb evidence_crypt
sudo mkfs.ext4 /dev/mapper/evidence_crypt
sudo mount /dev/mapper/evidence_crypt /evidence
```

#### Database Setup (Optional)

For production deployments with multiple users:

```bash
# Install PostgreSQL
sudo apt-get install postgresql

# Create database
sudo -u postgres createdb forensics
sudo -u postgres createuser forensics_user
sudo -u postgres psql -c "GRANT ALL PRIVILEGES ON DATABASE forensics TO forensics_user;"
```

### Monitoring and Logging

#### Log Configuration

```python
# Configure logging in production
import logging

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('/var/log/forensics/app.log'),
        logging.StreamHandler()
    ]
)
```

#### Log Rotation

```bash
# /etc/logrotate.d/forensics
/var/log/forensics/*.log {
    daily
    rotate 30
    compress
    delaycompress
    notifempty
    create 0640 forensics forensics
    sharedscripts
    postrotate
        systemctl reload forensics-suite
    endscript
}
```

### Systemd Service

Create `/etc/systemd/system/forensics-suite.service`:

```ini
[Unit]
Description=Digital Forensics Suite
After=network.target

[Service]
Type=simple
User=forensics
Group=forensics
WorkingDirectory=/opt/forensics-suite
Environment="PATH=/opt/forensics-suite/venv/bin"
ExecStart=/opt/forensics-suite/venv/bin/gunicorn \
    --bind 0.0.0.0:5000 \
    --workers 4 \
    --timeout 300 \
    'forensics_suite.web.app:create_app()'
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
```

Enable and start:
```bash
sudo systemctl daemon-reload
sudo systemctl enable forensics-suite
sudo systemctl start forensics-suite
```

### Backup and Recovery

```bash
# Backup evidence and cases
rsync -avz /evidence/ /backup/evidence/
rsync -avz /data/cases/ /backup/cases/

# Backup database
pg_dump forensics > /backup/forensics_$(date +%Y%m%d).sql
```

### Performance Tuning

#### For Large Evidence Files

```python
# Increase buffer sizes
BUFFER_SIZE = 1024 * 1024  # 1MB

# Use parallel processing
import multiprocessing
workers = multiprocessing.cpu_count()
```

#### For Memory Analysis

```bash
# Increase system limits
echo "* soft nofile 65536" >> /etc/security/limits.conf
echo "* hard nofile 65536" >> /etc/security/limits.conf
```

## Troubleshooting

### Common Issues

1. **Permission Denied on Disk Imaging**
   - Solution: Run with sudo or add user to disk group

2. **Out of Memory Errors**
   - Solution: Increase swap space or RAM

3. **Web Interface Not Accessible**
   - Check firewall rules
   - Verify service is running
   - Check logs

### Support

For issues and support:
- GitHub Issues: <repository-url>/issues
- Documentation: docs/
- Email: support@forensics-suite.example
