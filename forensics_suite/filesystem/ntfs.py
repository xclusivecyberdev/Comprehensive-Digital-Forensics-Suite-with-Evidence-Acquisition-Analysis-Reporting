"""
NTFS file system analyzer with MFT parsing and deleted file recovery.
"""

import struct
import os
from typing import List, Dict, Optional
from datetime import datetime, timedelta


class NTFSAnalyzer:
    """
    NTFS file system analyzer.
    Supports MFT parsing, deleted file recovery, and artifact extraction.
    """

    # NTFS constants
    MFT_RECORD_SIZE = 1024
    SECTOR_SIZE = 512

    # Attribute types
    ATTR_STANDARD_INFO = 0x10
    ATTR_FILE_NAME = 0x30
    ATTR_DATA = 0x80
    ATTR_INDEX_ROOT = 0x90
    ATTR_INDEX_ALLOCATION = 0xA0

    def __init__(self, image_path: str):
        """
        Initialize NTFS analyzer.

        Args:
            image_path: Path to NTFS image
        """
        self.image_path = image_path
        self.boot_sector = None
        self.mft_offset = 0
        self.cluster_size = 0
        self.mft_record_size = self.MFT_RECORD_SIZE

        self._parse_boot_sector()

    def _parse_boot_sector(self):
        """Parse NTFS boot sector to get file system parameters."""
        with open(self.image_path, 'rb') as f:
            boot = f.read(512)

            # Verify NTFS signature
            if boot[3:11] != b'NTFS    ':
                raise ValueError("Not a valid NTFS file system")

            # Parse BPB (BIOS Parameter Block)
            bytes_per_sector = struct.unpack('<H', boot[11:13])[0]
            sectors_per_cluster = boot[13]
            self.cluster_size = bytes_per_sector * sectors_per_cluster

            # MFT cluster number
            mft_cluster = struct.unpack('<Q', boot[48:56])[0]
            self.mft_offset = mft_cluster * self.cluster_size

            # MFT record size
            clusters_per_mft = struct.unpack('b', boot[64:65])[0]
            if clusters_per_mft > 0:
                self.mft_record_size = clusters_per_mft * self.cluster_size
            else:
                self.mft_record_size = 1 << (-clusters_per_mft)

            self.boot_sector = {
                'bytes_per_sector': bytes_per_sector,
                'sectors_per_cluster': sectors_per_cluster,
                'cluster_size': self.cluster_size,
                'mft_offset': self.mft_offset,
                'mft_record_size': self.mft_record_size
            }

    def get_info(self) -> Dict:
        """Get NTFS file system information."""
        return {
            'filesystem': 'NTFS',
            'cluster_size': self.cluster_size,
            'mft_offset': self.mft_offset,
            'mft_record_size': self.mft_record_size
        }

    def extract_mft(self, max_records: int = 10000) -> List[Dict]:
        """
        Extract Master File Table entries.

        Args:
            max_records: Maximum number of records to extract

        Returns:
            List of MFT entries
        """
        entries = []

        with open(self.image_path, 'rb') as f:
            f.seek(self.mft_offset)

            for record_num in range(max_records):
                # Read MFT record
                record_data = f.read(self.mft_record_size)

                if len(record_data) < self.mft_record_size:
                    break

                # Check FILE signature
                if record_data[0:4] != b'FILE':
                    continue

                # Parse record
                entry = self._parse_mft_record(record_data, record_num)
                if entry:
                    entries.append(entry)

        return entries

    def _parse_mft_record(self, data: bytes, record_num: int) -> Optional[Dict]:
        """
        Parse a single MFT record.

        Args:
            data: MFT record data
            record_num: Record number

        Returns:
            Parsed MFT entry or None
        """
        # Check if record is in use
        flags = struct.unpack('<H', data[22:24])[0]
        in_use = bool(flags & 0x01)
        is_directory = bool(flags & 0x02)

        # Get first attribute offset
        attr_offset = struct.unpack('<H', data[20:22])[0]

        entry = {
            'record_number': record_num,
            'in_use': in_use,
            'is_directory': is_directory,
            'attributes': []
        }

        # Parse attributes
        offset = attr_offset
        while offset < len(data) - 4:
            attr_type = struct.unpack('<I', data[offset:offset + 4])[0]

            # End of attributes
            if attr_type == 0xFFFFFFFF:
                break

            attr_length = struct.unpack('<I', data[offset + 4:offset + 8])[0]

            if attr_length == 0 or offset + attr_length > len(data):
                break

            attr_data = data[offset:offset + attr_length]

            # Parse specific attributes
            if attr_type == self.ATTR_FILE_NAME:
                file_name_info = self._parse_filename_attribute(attr_data)
                if file_name_info:
                    entry.update(file_name_info)

            elif attr_type == self.ATTR_STANDARD_INFO:
                std_info = self._parse_standard_info(attr_data)
                if std_info:
                    entry.update(std_info)

            entry['attributes'].append({
                'type': attr_type,
                'length': attr_length
            })

            offset += attr_length

        return entry if entry.get('file_name') else None

    def _parse_filename_attribute(self, data: bytes) -> Optional[Dict]:
        """Parse $FILE_NAME attribute."""
        try:
            # Non-resident flag
            non_resident = data[8]

            if non_resident:
                return None

            # Get attribute data offset
            attr_offset = struct.unpack('<H', data[20:22])[0]
            attr_data = data[attr_offset:]

            # Parse filename
            filename_length = attr_data[64]
            filename_type = attr_data[65]

            if filename_length > 0:
                # UTF-16LE encoded filename
                filename_data = attr_data[66:66 + filename_length * 2]
                filename = filename_data.decode('utf-16le', errors='ignore')

                # Parse timestamps (Windows FILETIME format)
                created = self._parse_filetime(attr_data[8:16])
                modified = self._parse_filetime(attr_data[16:24])
                mft_modified = self._parse_filetime(attr_data[24:32])
                accessed = self._parse_filetime(attr_data[32:40])

                # File size
                file_size = struct.unpack('<Q', attr_data[48:56])[0]

                return {
                    'file_name': filename,
                    'created': created,
                    'modified': modified,
                    'accessed': accessed,
                    'mft_modified': mft_modified,
                    'file_size': file_size
                }

        except Exception:
            pass

        return None

    def _parse_standard_info(self, data: bytes) -> Optional[Dict]:
        """Parse $STANDARD_INFORMATION attribute."""
        try:
            non_resident = data[8]

            if non_resident:
                return None

            attr_offset = struct.unpack('<H', data[20:22])[0]
            attr_data = data[attr_offset:]

            # Parse flags
            flags = struct.unpack('<I', data[32:36])[0] if len(data) > 36 else 0

            return {
                'flags': flags,
                'is_hidden': bool(flags & 0x02),
                'is_system': bool(flags & 0x04),
                'is_archive': bool(flags & 0x20)
            }

        except Exception:
            pass

        return None

    @staticmethod
    def _parse_filetime(data: bytes) -> str:
        """
        Convert Windows FILETIME to ISO format.

        Args:
            data: 8-byte FILETIME value

        Returns:
            ISO format timestamp
        """
        try:
            filetime = struct.unpack('<Q', data)[0]

            # Convert from Windows epoch (1601-01-01) to Unix epoch
            # FILETIME is in 100-nanosecond intervals
            if filetime == 0:
                return ""

            unix_timestamp = (filetime / 10000000.0) - 11644473600

            dt = datetime.utcfromtimestamp(unix_timestamp)
            return dt.isoformat() + 'Z'

        except Exception:
            return ""

    def recover_deleted_files(self) -> List[Dict]:
        """
        Recover deleted files by scanning MFT for deleted entries.

        Returns:
            List of deleted file entries
        """
        deleted_files = []

        # Extract MFT
        mft_entries = self.extract_mft()

        for entry in mft_entries:
            # Check if file is deleted (not in use)
            if not entry.get('in_use', True) and entry.get('file_name'):
                deleted_files.append({
                    'file_name': entry['file_name'],
                    'record_number': entry['record_number'],
                    'file_size': entry.get('file_size', 0),
                    'deleted': True,
                    'modified': entry.get('modified', ''),
                    'created': entry.get('created', '')
                })

        return deleted_files

    def list_files(self, path: str = '/') -> List[Dict]:
        """
        List files in a directory.

        Args:
            path: Directory path

        Returns:
            List of file entries
        """
        # Simplified implementation - in production use pytsk3
        mft_entries = self.extract_mft()

        files = []
        for entry in mft_entries:
            if entry.get('in_use') and entry.get('file_name'):
                files.append({
                    'name': entry['file_name'],
                    'size': entry.get('file_size', 0),
                    'is_directory': entry.get('is_directory', False),
                    'created': entry.get('created', ''),
                    'modified': entry.get('modified', ''),
                    'accessed': entry.get('accessed', '')
                })

        return files

    def extract_file(self, file_path: str, output_path: str):
        """
        Extract a file from the image.

        Note: This is a placeholder. For production use, implement
        proper data run parsing or use pytsk3.
        """
        raise NotImplementedError("File extraction requires pytsk3 library")

    def get_file_metadata(self, file_path: str) -> Dict:
        """Get metadata for a specific file."""
        mft_entries = self.extract_mft()

        for entry in mft_entries:
            if entry.get('file_name') == file_path:
                return entry

        return {}

    def find_files(self, pattern: str) -> List[Dict]:
        """Find files matching a pattern."""
        import fnmatch

        files = self.list_files()
        return [f for f in files if fnmatch.fnmatch(f['name'], pattern)]

    def get_timeline(self) -> List[Dict]:
        """Get file system timeline."""
        timeline = []
        mft_entries = self.extract_mft()

        for entry in mft_entries:
            if not entry.get('file_name'):
                continue

            # Add creation event
            if entry.get('created'):
                timeline.append({
                    'timestamp': entry['created'],
                    'event': 'FILE_CREATED',
                    'file': entry['file_name'],
                    'size': entry.get('file_size', 0)
                })

            # Add modification event
            if entry.get('modified'):
                timeline.append({
                    'timestamp': entry['modified'],
                    'event': 'FILE_MODIFIED',
                    'file': entry['file_name'],
                    'size': entry.get('file_size', 0)
                })

        # Sort by timestamp
        timeline.sort(key=lambda x: x['timestamp'])

        return timeline
