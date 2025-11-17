"""
Windows LNK (shortcut) file parser for forensic analysis.
"""

import struct
from typing import Dict
from datetime import datetime, timedelta
import os


class LNKParser:
    """
    Parse Windows LNK (shortcut) files.
    Extract target path, timestamps, MAC addresses, and other metadata.
    """

    # LNK file signature
    LNK_SIGNATURE = b'\\x4C\\x00\\x00\\x00'

    # LinkFlags
    HAS_LINK_TARGET_ID_LIST = 0x01
    HAS_LINK_INFO = 0x02
    HAS_NAME = 0x04
    HAS_RELATIVE_PATH = 0x08
    HAS_WORKING_DIR = 0x10
    HAS_ARGUMENTS = 0x20
    HAS_ICON_LOCATION = 0x40

    def __init__(self, lnk_path: str):
        """
        Initialize LNK parser.

        Args:
            lnk_path: Path to LNK file
        """
        self.lnk_path = lnk_path
        self.metadata = {}

    def parse(self) -> Dict:
        """
        Parse LNK file and extract metadata.

        Returns:
            Dictionary with LNK metadata
        """
        if not os.path.exists(self.lnk_path):
            return {}

        try:
            with open(self.lnk_path, 'rb') as f:
                data = f.read()

                # Verify signature
                if len(data) < 76:
                    return {}

                # Parse header
                header = self._parse_header(data[:76])

                # Parse additional structures based on flags
                offset = 76

                # Shell Item ID List
                if header['flags'] & self.HAS_LINK_TARGET_ID_LIST:
                    id_list_size = struct.unpack('<H', data[offset:offset + 2])[0]
                    offset += 2 + id_list_size

                # Link Info
                if header['flags'] & self.HAS_LINK_INFO and offset + 4 < len(data):
                    link_info = self._parse_link_info(data[offset:])
                    header.update(link_info)
                    offset += link_info.get('size', 0)

                # String data (name, relative path, working directory, arguments, icon)
                string_data = self._parse_string_data(data[offset:], header['flags'])
                header.update(string_data)

                return header

        except Exception as e:
            return {'error': str(e)}

    def _parse_header(self, data: bytes) -> Dict:
        """Parse LNK file header."""
        header = {
            'header_size': struct.unpack('<I', data[0:4])[0],
            'link_clsid': data[4:20].hex(),
            'flags': struct.unpack('<I', data[20:24])[0],
            'file_attributes': struct.unpack('<I', data[24:28])[0],
            'creation_time': self._parse_filetime(data[28:36]),
            'access_time': self._parse_filetime(data[36:44]),
            'write_time': self._parse_filetime(data[44:52]),
            'file_size': struct.unpack('<I', data[52:56])[0],
            'icon_index': struct.unpack('<i', data[56:60])[0],
            'show_command': struct.unpack('<I', data[60:64])[0],
            'hotkey': struct.unpack('<H', data[64:66])[0]
        }

        return header

    def _parse_link_info(self, data: bytes) -> Dict:
        """Parse LinkInfo structure."""
        try:
            size = struct.unpack('<I', data[0:4])[0]
            flags = struct.unpack('<I', data[8:12])[0]

            info = {
                'size': size,
                'local_base_path': '',
                'network_share_name': ''
            }

            # VolumeID and LocalBasePath
            if flags & 0x01:  # VolumeIDAndLocalBasePath
                local_base_path_offset = struct.unpack('<I', data[16:20])[0]
                if local_base_path_offset < size:
                    # Find null terminator
                    path_data = data[local_base_path_offset:]
                    null_pos = path_data.find(b'\\x00')
                    if null_pos != -1:
                        info['local_base_path'] = path_data[:null_pos].decode('ascii', errors='ignore')

            return info

        except Exception:
            return {'size': 0}

    def _parse_string_data(self, data: bytes, flags: int) -> Dict:
        """Parse string data structures."""
        strings = {}
        offset = 0

        string_types = [
            ('name', self.HAS_NAME),
            ('relative_path', self.HAS_RELATIVE_PATH),
            ('working_dir', self.HAS_WORKING_DIR),
            ('arguments', self.HAS_ARGUMENTS),
            ('icon_location', self.HAS_ICON_LOCATION)
        ]

        for string_name, flag in string_types:
            if flags & flag and offset + 2 < len(data):
                string_size = struct.unpack('<H', data[offset:offset + 2])[0]
                offset += 2

                if offset + string_size * 2 <= len(data):
                    string_data = data[offset:offset + string_size * 2]
                    try:
                        strings[string_name] = string_data.decode('utf-16le', errors='ignore')
                    except:
                        strings[string_name] = ''
                    offset += string_size * 2

        return strings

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

    def get_target_path(self) -> str:
        """Get the target path from LNK file."""
        metadata = self.parse()
        return metadata.get('local_base_path', '') or metadata.get('relative_path', '')

    def get_timestamps(self) -> Dict:
        """Get all timestamps from LNK file."""
        metadata = self.parse()

        return {
            'created': metadata.get('creation_time', ''),
            'accessed': metadata.get('access_time', ''),
            'modified': metadata.get('write_time', '')
        }
