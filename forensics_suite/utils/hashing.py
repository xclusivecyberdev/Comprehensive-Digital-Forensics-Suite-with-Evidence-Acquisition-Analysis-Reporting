"""
Cryptographic hashing utilities for forensic integrity verification.
"""

import hashlib
import os
from typing import Dict, BinaryIO, Optional


class HashCalculator:
    """
    Calculate multiple cryptographic hashes simultaneously for forensic verification.
    Supports MD5, SHA-1, SHA-256, SHA-512.
    """

    BUFFER_SIZE = 65536  # 64KB chunks for efficient reading

    SUPPORTED_ALGORITHMS = {
        'md5': hashlib.md5,
        'sha1': hashlib.sha1,
        'sha256': hashlib.sha256,
        'sha512': hashlib.sha512
    }

    def __init__(self, algorithms: Optional[list] = None):
        """
        Initialize hash calculator.

        Args:
            algorithms: List of algorithms to use. Defaults to ['md5', 'sha1', 'sha256']
        """
        if algorithms is None:
            algorithms = ['md5', 'sha1', 'sha256']

        self.algorithms = algorithms
        self.hashers = {}
        self._init_hashers()

    def _init_hashers(self):
        """Initialize hash objects for all requested algorithms."""
        for algo in self.algorithms:
            if algo.lower() not in self.SUPPORTED_ALGORITHMS:
                raise ValueError(f"Unsupported algorithm: {algo}")
            self.hashers[algo.lower()] = self.SUPPORTED_ALGORITHMS[algo.lower()]()

    def update(self, data: bytes):
        """
        Update all hash calculations with new data.

        Args:
            data: Bytes to hash
        """
        for hasher in self.hashers.values():
            hasher.update(data)

    def hash_file(self, file_path: str) -> Dict[str, str]:
        """
        Calculate hashes for a file.

        Args:
            file_path: Path to the file

        Returns:
            Dictionary mapping algorithm names to hex digests
        """
        self._init_hashers()  # Reset hashers

        if not os.path.exists(file_path):
            raise FileNotFoundError(f"File not found: {file_path}")

        with open(file_path, 'rb') as f:
            while True:
                data = f.read(self.BUFFER_SIZE)
                if not data:
                    break
                self.update(data)

        return self.get_hashes()

    def hash_stream(self, stream: BinaryIO, total_bytes: Optional[int] = None) -> Dict[str, str]:
        """
        Calculate hashes for a binary stream.

        Args:
            stream: Binary stream to hash
            total_bytes: Optional total bytes for progress tracking

        Returns:
            Dictionary mapping algorithm names to hex digests
        """
        self._init_hashers()  # Reset hashers

        bytes_processed = 0
        while True:
            data = stream.read(self.BUFFER_SIZE)
            if not data:
                break
            self.update(data)
            bytes_processed += len(data)

            if total_bytes:
                progress = (bytes_processed / total_bytes) * 100
                # Progress can be tracked by caller if needed

        return self.get_hashes()

    def get_hashes(self) -> Dict[str, str]:
        """
        Get current hash values.

        Returns:
            Dictionary mapping algorithm names to hex digests
        """
        return {
            algo: hasher.hexdigest()
            for algo, hasher in self.hashers.items()
        }

    def verify_hash(self, file_path: str, expected_hash: str, algorithm: str = 'sha256') -> bool:
        """
        Verify a file's hash matches the expected value.

        Args:
            file_path: Path to the file
            expected_hash: Expected hash value (hex string)
            algorithm: Hash algorithm to use

        Returns:
            True if hash matches, False otherwise
        """
        calc = HashCalculator([algorithm])
        hashes = calc.hash_file(file_path)
        actual_hash = hashes[algorithm.lower()]
        return actual_hash.lower() == expected_hash.lower()

    @staticmethod
    def quick_hash(file_path: str, algorithm: str = 'sha256') -> str:
        """
        Quick single-algorithm hash calculation.

        Args:
            file_path: Path to the file
            algorithm: Hash algorithm to use

        Returns:
            Hex digest string
        """
        calc = HashCalculator([algorithm])
        hashes = calc.hash_file(file_path)
        return hashes[algorithm.lower()]
