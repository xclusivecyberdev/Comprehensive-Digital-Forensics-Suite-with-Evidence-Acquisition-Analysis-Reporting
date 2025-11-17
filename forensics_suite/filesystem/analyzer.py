"""
Main file system analyzer with support for multiple file systems.
"""

import os
import struct
from typing import Optional, List, Dict
from pathlib import Path

from .ntfs import NTFSAnalyzer
from .fat import FATAnalyzer
from .ext import EXTAnalyzer
from .apfs import APFSAnalyzer


class FileSystemAnalyzer:
    """
    Universal file system analyzer supporting NTFS, FAT, EXT, and APFS.
    Automatically detects file system type and uses appropriate parser.
    """

    # File system signatures
    FS_SIGNATURES = {
        'NTFS': {
            'offset': 3,
            'signature': b'NTFS    '
        },
        'FAT12': {
            'offset': 54,
            'signature': b'FAT12   '
        },
        'FAT16': {
            'offset': 54,
            'signature': b'FAT16   '
        },
        'FAT32': {
            'offset': 82,
            'signature': b'FAT32   '
        },
        'EXT2': {
            'offset': 1080,
            'signature': b'\x53\xEF'
        },
        'EXT3': {
            'offset': 1080,
            'signature': b'\x53\xEF'
        },
        'EXT4': {
            'offset': 1080,
            'signature': b'\x53\xEF'
        },
        'APFS': {
            'offset': 32,
            'signature': b'NXSB'  # NX superblock
        }
    }

    def __init__(self, image_path: str):
        """
        Initialize file system analyzer.

        Args:
            image_path: Path to disk image
        """
        self.image_path = image_path
        self.fs_type = None
        self.analyzer = None

        # Detect file system type
        self._detect_filesystem()

        # Initialize appropriate analyzer
        self._init_analyzer()

    def _detect_filesystem(self):
        """Detect the file system type from image."""
        if not os.path.exists(self.image_path):
            raise FileNotFoundError(f"Image not found: {self.image_path}")

        with open(self.image_path, 'rb') as f:
            # Read first 4KB (enough for all signatures)
            header = f.read(4096)

            # Check each signature
            for fs_name, sig_info in self.FS_SIGNATURES.items():
                offset = sig_info['offset']
                signature = sig_info['signature']

                if len(header) > offset + len(signature):
                    if header[offset:offset + len(signature)] == signature:
                        # For EXT, need additional check to distinguish versions
                        if fs_name.startswith('EXT'):
                            self.fs_type = self._detect_ext_version(header)
                        else:
                            self.fs_type = fs_name
                        return

            # If no signature matched, try heuristics
            self.fs_type = self._detect_by_heuristics(header)

    def _detect_ext_version(self, header: bytes) -> str:
        """
        Distinguish between EXT2, EXT3, and EXT4.

        Args:
            header: File system header data

        Returns:
            EXT version string
        """
        # Check feature flags at offset 1120
        if len(header) > 1124:
            incompat_features = struct.unpack('<I', header[1120:1124])[0]

            # EXT4 features
            if incompat_features & 0x0040:  # INCOMPAT_64BIT
                return 'EXT4'
            # EXT3 features (has journal)
            elif incompat_features & 0x0004:  # INCOMPAT_RECOVER
                return 'EXT3'
            else:
                return 'EXT2'

        return 'EXT2'

    def _detect_by_heuristics(self, header: bytes) -> Optional[str]:
        """
        Detect file system by heuristics when signature fails.

        Args:
            header: File system header data

        Returns:
            Detected file system type or None
        """
        # Check for boot signature (0x55AA at offset 510)
        if len(header) > 511 and header[510:512] == b'\x55\xAA':
            # Likely FAT or NTFS
            if b'FAT' in header[:512]:
                return 'FAT32'
            elif b'NTFS' in header[:512]:
                return 'NTFS'

        return None

    def _init_analyzer(self):
        """Initialize the appropriate file system analyzer."""
        if not self.fs_type:
            raise ValueError("Unknown file system type")

        if self.fs_type == 'NTFS':
            self.analyzer = NTFSAnalyzer(self.image_path)
        elif self.fs_type in ['FAT12', 'FAT16', 'FAT32']:
            self.analyzer = FATAnalyzer(self.image_path, self.fs_type)
        elif self.fs_type in ['EXT2', 'EXT3', 'EXT4']:
            self.analyzer = EXTAnalyzer(self.image_path, self.fs_type)
        elif self.fs_type == 'APFS':
            self.analyzer = APFSAnalyzer(self.image_path)
        else:
            raise ValueError(f"Unsupported file system: {self.fs_type}")

    def get_filesystem_info(self) -> Dict:
        """
        Get file system information.

        Returns:
            Dictionary with file system metadata
        """
        if not self.analyzer:
            return {}

        return {
            'type': self.fs_type,
            'image_path': self.image_path,
            **self.analyzer.get_info()
        }

    def list_files(self, path: str = '/') -> List[Dict]:
        """
        List files in a directory.

        Args:
            path: Directory path

        Returns:
            List of file entries
        """
        if not self.analyzer:
            return []

        return self.analyzer.list_files(path)

    def extract_file(self, file_path: str, output_path: str):
        """
        Extract a file from the image.

        Args:
            file_path: Path to file in image
            output_path: Output path for extracted file
        """
        if not self.analyzer:
            raise ValueError("No analyzer initialized")

        self.analyzer.extract_file(file_path, output_path)

    def recover_deleted_files(self) -> List[Dict]:
        """
        Recover deleted files from file system.

        Returns:
            List of recoverable deleted files
        """
        if not self.analyzer:
            return []

        return self.analyzer.recover_deleted_files()

    def extract_mft(self) -> List[Dict]:
        """
        Extract Master File Table entries (NTFS only).

        Returns:
            List of MFT entries
        """
        if self.fs_type != 'NTFS':
            raise ValueError("MFT extraction only supported for NTFS")

        return self.analyzer.extract_mft()

    def get_file_metadata(self, file_path: str) -> Dict:
        """
        Get detailed metadata for a file.

        Args:
            file_path: Path to file

        Returns:
            File metadata dictionary
        """
        if not self.analyzer:
            return {}

        return self.analyzer.get_file_metadata(file_path)

    def find_files(self, pattern: str) -> List[Dict]:
        """
        Find files matching a pattern.

        Args:
            pattern: Search pattern (supports wildcards)

        Returns:
            List of matching files
        """
        if not self.analyzer:
            return []

        return self.analyzer.find_files(pattern)

    def get_timeline(self) -> List[Dict]:
        """
        Get file system timeline (creation, modification, access times).

        Returns:
            List of timeline events
        """
        if not self.analyzer:
            return []

        return self.analyzer.get_timeline()
