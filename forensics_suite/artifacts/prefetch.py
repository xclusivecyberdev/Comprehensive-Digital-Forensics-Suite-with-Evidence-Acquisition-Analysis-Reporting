"""
Windows Prefetch file parser - program execution tracking.
"""

import struct
import os
from typing import List, Dict
from datetime import datetime, timedelta


class PrefetchParser:
    """
    Parse Windows Prefetch files (.pf).
    Tracks program execution history and file access.
    """

    PREFETCH_SIGNATURES = {
        'SCCA': b'SCCA',  # Windows XP - Windows 10
        'MAM': b'MAM'     # Windows 8.1+
    }

    def __init__(self, prefetch_path: str):
        """
        Initialize Prefetch parser.

        Args:
            prefetch_path: Path to .pf file or Prefetch directory
        """
        self.prefetch_path = prefetch_path

    def parse_file(self, pf_file: str) -> Dict:
        """
        Parse single prefetch file.

        Args:
            pf_file: Path to .pf file

        Returns:
            Prefetch metadata
        """
        if not os.path.exists(pf_file):
            return {}

        try:
            with open(pf_file, 'rb') as f:
                data = f.read()

                # Check signature
                if len(data) < 84:
                    return {}

                signature = data[0:4]
                if signature not in self.PREFETCH_SIGNATURES.values():
                    return {}

                # Parse header (simplified)
                version = struct.unpack('<I', data[4:8])[0]
                file_size = struct.unpack('<I', data[12:16])[0]

                # Executable name
                exec_name_offset = 16
                exec_name = data[exec_name_offset:exec_name_offset + 60]
                exec_name = exec_name.decode('utf-16le', errors='ignore').rstrip('\\x00')

                # Run count (location varies by version)
                run_count = struct.unpack('<I', data[208:212])[0] if len(data) > 212 else 0

                # Last run time
                last_run = self._parse_filetime(data[128:136]) if len(data) > 136 else ''

                return {
                    'filename': os.path.basename(pf_file),
                    'executable': exec_name,
                    'run_count': run_count,
                    'last_run': last_run,
                    'version': version,
                    'size': file_size
                }

        except Exception:
            return {}

    def parse_directory(self) -> List[Dict]:
        """
        Parse all prefetch files in directory.

        Returns:
            List of prefetch entries
        """
        entries = []

        if os.path.isfile(self.prefetch_path):
            return [self.parse_file(self.prefetch_path)]

        if not os.path.isdir(self.prefetch_path):
            return []

        for filename in os.listdir(self.prefetch_path):
            if filename.lower().endswith('.pf'):
                pf_path = os.path.join(self.prefetch_path, filename)
                entry = self.parse_file(pf_path)
                if entry:
                    entries.append(entry)

        return entries

    @staticmethod
    def _parse_filetime(data: bytes) -> str:
        """Convert Windows FILETIME to ISO format."""
        try:
            filetime = struct.unpack('<Q', data)[0]
            if filetime == 0:
                return ""

            unix_timestamp = (filetime / 10000000.0) - 11644473600
            dt = datetime.utcfromtimestamp(unix_timestamp)
            return dt.isoformat() + 'Z'
        except Exception:
            return ""

    def get_execution_timeline(self) -> List[Dict]:
        """
        Create execution timeline from prefetch files.

        Returns:
            Chronological list of program executions
        """
        entries = self.parse_directory()
        timeline = []

        for entry in entries:
            if entry.get('last_run'):
                timeline.append({
                    'timestamp': entry['last_run'],
                    'event': 'PROGRAM_EXECUTED',
                    'program': entry['executable'],
                    'run_count': entry['run_count']
                })

        timeline.sort(key=lambda x: x['timestamp'])
        return timeline
