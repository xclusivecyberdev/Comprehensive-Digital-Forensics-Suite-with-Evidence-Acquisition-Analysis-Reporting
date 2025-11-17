"""
Forensic logging system with tamper-evident audit trails.
"""

import logging
import os
import json
from datetime import datetime
from pathlib import Path
from typing import Optional, Dict, Any
import hashlib


class ForensicLogger:
    """
    Forensic-grade logger with tamper-evident audit trails.
    All actions are logged with timestamps and chain-of-custody information.
    """

    def __init__(self, case_id: str, log_dir: str = "logs", investigator: str = "Unknown"):
        """
        Initialize forensic logger.

        Args:
            case_id: Unique case identifier
            log_dir: Directory for log files
            investigator: Name of the investigator
        """
        self.case_id = case_id
        self.investigator = investigator
        self.log_dir = Path(log_dir)
        self.log_dir.mkdir(parents=True, exist_ok=True)

        # Create case-specific log file
        self.log_file = self.log_dir / f"{case_id}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.log"
        self.audit_file = self.log_dir / f"{case_id}_audit.jsonl"

        # Setup standard logger
        self.logger = self._setup_logger()

        # Track log entry hashes for tamper detection
        self.entry_hashes = []

        self._log_session_start()

    def _setup_logger(self) -> logging.Logger:
        """Setup the standard Python logger."""
        logger = logging.getLogger(f"forensics_{self.case_id}")
        logger.setLevel(logging.DEBUG)

        # File handler
        fh = logging.FileHandler(self.log_file)
        fh.setLevel(logging.DEBUG)

        # Console handler
        ch = logging.StreamHandler()
        ch.setLevel(logging.INFO)

        # Formatter
        formatter = logging.Formatter(
            '%(asctime)s - %(name)s - %(levelname)s - %(message)s',
            datefmt='%Y-%m-%d %H:%M:%S'
        )
        fh.setFormatter(formatter)
        ch.setFormatter(formatter)

        logger.addHandler(fh)
        logger.addHandler(ch)

        return logger

    def _log_session_start(self):
        """Log the start of a forensic session."""
        self.log_action(
            "SESSION_START",
            f"Forensic session started by {self.investigator}",
            {"case_id": self.case_id}
        )

    def log_action(self, action: str, description: str, metadata: Optional[Dict[str, Any]] = None):
        """
        Log a forensic action with full audit trail.

        Args:
            action: Type of action (e.g., "IMAGE_CREATED", "FILE_ANALYZED")
            description: Human-readable description
            metadata: Additional metadata dictionary
        """
        timestamp = datetime.utcnow().isoformat() + "Z"

        audit_entry = {
            "timestamp": timestamp,
            "case_id": self.case_id,
            "investigator": self.investigator,
            "action": action,
            "description": description,
            "metadata": metadata or {}
        }

        # Calculate hash of entry for tamper detection
        entry_json = json.dumps(audit_entry, sort_keys=True)
        entry_hash = hashlib.sha256(entry_json.encode()).hexdigest()
        audit_entry["entry_hash"] = entry_hash

        # Chain to previous hash
        if self.entry_hashes:
            audit_entry["previous_hash"] = self.entry_hashes[-1]
        else:
            audit_entry["previous_hash"] = "GENESIS"

        self.entry_hashes.append(entry_hash)

        # Write to audit log
        with open(self.audit_file, 'a') as f:
            f.write(json.dumps(audit_entry) + '\n')

        # Also log to standard logger
        self.logger.info(f"[{action}] {description}")

    def log_evidence(self, evidence_id: str, evidence_type: str,
                    location: str, hashes: Dict[str, str]):
        """
        Log evidence acquisition.

        Args:
            evidence_id: Unique evidence identifier
            evidence_type: Type of evidence (e.g., "disk_image", "memory_dump")
            location: Storage location
            hashes: Dictionary of hash values
        """
        self.log_action(
            "EVIDENCE_ACQUIRED",
            f"Evidence {evidence_id} acquired",
            {
                "evidence_id": evidence_id,
                "evidence_type": evidence_type,
                "location": location,
                "hashes": hashes
            }
        )

    def log_chain_of_custody(self, evidence_id: str, action: str,
                            from_party: Optional[str] = None,
                            to_party: Optional[str] = None):
        """
        Log chain of custody transfer.

        Args:
            evidence_id: Unique evidence identifier
            action: Action performed (e.g., "TRANSFERRED", "ACCESSED", "ANALYZED")
            from_party: Party transferring custody
            to_party: Party receiving custody
        """
        self.log_action(
            f"CUSTODY_{action}",
            f"Chain of custody event for {evidence_id}",
            {
                "evidence_id": evidence_id,
                "from": from_party or self.investigator,
                "to": to_party or self.investigator
            }
        )

    def verify_log_integrity(self) -> bool:
        """
        Verify the integrity of the audit log chain.

        Returns:
            True if log chain is intact, False if tampered
        """
        if not self.audit_file.exists():
            return True

        previous_hash = "GENESIS"
        with open(self.audit_file, 'r') as f:
            for line in f:
                entry = json.loads(line.strip())

                # Verify chain
                if entry["previous_hash"] != previous_hash:
                    self.logger.error(f"Log chain broken at {entry['timestamp']}")
                    return False

                # Verify entry hash
                entry_copy = entry.copy()
                stored_hash = entry_copy.pop("entry_hash")
                entry_json = json.dumps(entry_copy, sort_keys=True)
                calculated_hash = hashlib.sha256(entry_json.encode()).hexdigest()

                if calculated_hash != stored_hash:
                    self.logger.error(f"Entry hash mismatch at {entry['timestamp']}")
                    return False

                previous_hash = stored_hash

        return True

    def info(self, message: str):
        """Log info message."""
        self.logger.info(message)

    def warning(self, message: str):
        """Log warning message."""
        self.logger.warning(message)

    def error(self, message: str):
        """Log error message."""
        self.logger.error(message)

    def debug(self, message: str):
        """Log debug message."""
        self.logger.debug(message)
