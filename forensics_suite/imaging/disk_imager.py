"""
Disk imaging module with DD-style bit-level copying and forensic integrity verification.
"""

import os
import time
from pathlib import Path
from typing import Optional, Dict, Callable
from datetime import datetime

from ..utils.hashing import HashCalculator
from ..utils.logging import ForensicLogger
from ..utils.write_blocker import WriteBlocker, ReadOnlyFile
from .formats import ImageFormat, RawFormat, E01Format, AFFFormat


class DiskImager:
    """
    Forensic disk imager supporting multiple formats with hash verification.
    Implements DD-style bit-level copying with forensic integrity.
    """

    SUPPORTED_FORMATS = {
        'raw': RawFormat,
        'dd': RawFormat,  # Alias for raw
        'e01': E01Format,
        'encase': E01Format,  # Alias for e01
        'aff': AFFFormat
    }

    DEFAULT_BLOCK_SIZE = 512  # 512 bytes (standard sector size)
    DEFAULT_BUFFER_SIZE = 65536  # 64KB for efficient I/O

    def __init__(self, case_id: Optional[str] = None, investigator: str = "Unknown"):
        """
        Initialize disk imager.

        Args:
            case_id: Case identifier for logging
            investigator: Name of investigator
        """
        self.case_id = case_id or f"CASE_{datetime.now().strftime('%Y%m%d_%H%M%S')}"
        self.investigator = investigator
        self.logger = ForensicLogger(self.case_id, investigator=investigator)
        self.write_blocker = WriteBlocker()

        self.stats = {
            'bytes_read': 0,
            'bytes_written': 0,
            'read_errors': 0,
            'start_time': None,
            'end_time': None
        }

    def create_image(self,
                    source: str,
                    output: str,
                    format: str = 'raw',
                    block_size: int = DEFAULT_BLOCK_SIZE,
                    verify: bool = True,
                    compress: bool = False,
                    description: str = "",
                    case_number: str = "",
                    evidence_number: str = "",
                    examiner: str = "",
                    notes: str = "",
                    use_write_blocker: bool = True,
                    progress_callback: Optional[Callable[[int, int], None]] = None) -> Dict:
        """
        Create a forensic disk image from source device/file.

        Args:
            source: Source device or file path
            output: Output image path
            format: Image format ('raw', 'e01', 'aff')
            block_size: Block size for reading (default: 512 bytes)
            verify: Verify image integrity with hashing
            compress: Enable compression (format-dependent)
            description: Evidence description
            case_number: Case number
            evidence_number: Evidence number
            examiner: Examiner name
            notes: Additional notes
            use_write_blocker: Enable software write-blocker
            progress_callback: Optional callback function(bytes_processed, total_bytes)

        Returns:
            Dictionary with image metadata and hash values

        Raises:
            FileNotFoundError: If source doesn't exist
            ValueError: If unsupported format
            PermissionError: If insufficient permissions
        """
        # Validate source
        if not os.path.exists(source):
            raise FileNotFoundError(f"Source not found: {source}")

        # Validate format
        format_lower = format.lower()
        if format_lower not in self.SUPPORTED_FORMATS:
            raise ValueError(f"Unsupported format: {format}. Supported: {list(self.SUPPORTED_FORMATS.keys())}")

        # Log acquisition start
        self.logger.log_action(
            "IMAGE_ACQUISITION_START",
            f"Starting image acquisition from {source}",
            {
                "source": source,
                "output": output,
                "format": format,
                "case_number": case_number,
                "evidence_number": evidence_number
            }
        )

        # Get source size
        source_size = self._get_source_size(source)
        self.logger.info(f"Source size: {source_size:,} bytes ({source_size / (1024**3):.2f} GB)")

        # Enable write blocker if requested
        if use_write_blocker:
            try:
                self.write_blocker.protect_device(source)
                self.logger.info(f"Write-blocker enabled for {source}")
            except PermissionError:
                self.logger.warning("Cannot enable write-blocker (need elevated privileges)")

        # Initialize format handler
        format_class = self.SUPPORTED_FORMATS[format_lower]
        format_handler = format_class(
            output_path=output,
            compress=compress,
            case_number=case_number,
            evidence_number=evidence_number,
            examiner=examiner or self.investigator,
            description=description,
            notes=notes
        )

        # Initialize hash calculator
        hash_calc = HashCalculator(['md5', 'sha1', 'sha256'])

        # Reset stats
        self.stats = {
            'bytes_read': 0,
            'bytes_written': 0,
            'read_errors': 0,
            'start_time': time.time(),
            'end_time': None
        }

        try:
            # Open source with write blocker
            if use_write_blocker:
                source_file = ReadOnlyFile(source)
            else:
                source_file = open(source, 'rb')

            # Open destination
            format_handler.open()

            # Copy data block by block
            bytes_processed = 0
            last_progress_update = 0

            while True:
                # Read block
                try:
                    data = source_file.read(block_size)
                    if not data:
                        break

                    self.stats['bytes_read'] += len(data)

                except IOError as e:
                    self.logger.warning(f"Read error at offset {bytes_processed}: {e}")
                    self.stats['read_errors'] += 1

                    # Write zeros for bad sectors (standard forensic practice)
                    data = b'\x00' * block_size

                # Update hash
                hash_calc.update(data)

                # Write to image
                format_handler.write(data)
                self.stats['bytes_written'] += len(data)

                bytes_processed += len(data)

                # Progress callback
                if progress_callback and bytes_processed - last_progress_update >= self.DEFAULT_BUFFER_SIZE:
                    progress_callback(bytes_processed, source_size)
                    last_progress_update = bytes_processed

            # Close files
            source_file.close()
            format_handler.close()

            self.stats['end_time'] = time.time()

            # Get hash values
            hashes = hash_calc.get_hashes()

            # Calculate statistics
            elapsed_time = self.stats['end_time'] - self.stats['start_time']
            speed_mbps = (self.stats['bytes_read'] / (1024 * 1024)) / elapsed_time if elapsed_time > 0 else 0

            # Create metadata
            metadata = {
                'source': source,
                'output': output,
                'format': format,
                'size': self.stats['bytes_read'],
                'block_size': block_size,
                'hashes': hashes,
                'timestamp': datetime.utcnow().isoformat() + 'Z',
                'case_id': self.case_id,
                'case_number': case_number,
                'evidence_number': evidence_number,
                'examiner': examiner or self.investigator,
                'description': description,
                'notes': notes,
                'stats': {
                    'bytes_read': self.stats['bytes_read'],
                    'bytes_written': self.stats['bytes_written'],
                    'read_errors': self.stats['read_errors'],
                    'elapsed_time_seconds': elapsed_time,
                    'speed_mbps': speed_mbps
                }
            }

            # Save metadata
            metadata_file = output + '.metadata.json'
            import json
            with open(metadata_file, 'w') as f:
                json.dump(metadata, f, indent=2)

            # Log completion
            self.logger.log_evidence(
                evidence_id=evidence_number or os.path.basename(output),
                evidence_type="disk_image",
                location=output,
                hashes=hashes
            )

            self.logger.log_action(
                "IMAGE_ACQUISITION_COMPLETE",
                f"Image acquisition completed: {output}",
                metadata
            )

            # Verify image if requested
            if verify:
                self.logger.info("Verifying image integrity...")
                verification_result = self.verify_image(output, hashes['sha256'])
                metadata['verified'] = verification_result

                if verification_result:
                    self.logger.info("Image verification PASSED")
                else:
                    self.logger.error("Image verification FAILED")

            return metadata

        finally:
            # Disable write blocker
            if use_write_blocker:
                self.write_blocker.unprotect_device(source)

    def verify_image(self, image_path: str, expected_hash: str, algorithm: str = 'sha256') -> bool:
        """
        Verify the integrity of a disk image.

        Args:
            image_path: Path to image file
            expected_hash: Expected hash value
            algorithm: Hash algorithm to use

        Returns:
            True if verification successful
        """
        self.logger.info(f"Verifying image: {image_path}")

        try:
            hash_calc = HashCalculator([algorithm])
            actual_hashes = hash_calc.hash_file(image_path)
            actual_hash = actual_hashes[algorithm]

            match = actual_hash.lower() == expected_hash.lower()

            self.logger.log_action(
                "IMAGE_VERIFICATION",
                f"Image verification {'PASSED' if match else 'FAILED'}",
                {
                    'image': image_path,
                    'algorithm': algorithm,
                    'expected': expected_hash,
                    'actual': actual_hash,
                    'result': 'PASS' if match else 'FAIL'
                }
            )

            return match

        except Exception as e:
            self.logger.error(f"Verification error: {e}")
            return False

    def _get_source_size(self, source: str) -> int:
        """
        Get the size of the source device or file.

        Args:
            source: Source path

        Returns:
            Size in bytes
        """
        try:
            # For regular files
            if os.path.isfile(source):
                return os.path.getsize(source)

            # For block devices
            with open(source, 'rb') as f:
                f.seek(0, 2)  # Seek to end
                return f.tell()

        except Exception as e:
            self.logger.warning(f"Cannot determine source size: {e}")
            return 0

    def list_devices(self) -> list:
        """
        List available storage devices (Linux only).

        Returns:
            List of device paths
        """
        devices = []

        try:
            # List block devices
            if os.path.exists('/sys/block'):
                for device in os.listdir('/sys/block'):
                    if device.startswith('sd') or device.startswith('hd') or device.startswith('nvme'):
                        devices.append(f'/dev/{device}')

        except Exception as e:
            self.logger.warning(f"Cannot list devices: {e}")

        return devices

    def get_device_info(self, device: str) -> Dict:
        """
        Get information about a storage device.

        Args:
            device: Device path

        Returns:
            Dictionary with device information
        """
        info = {
            'device': device,
            'size': 0,
            'model': 'Unknown',
            'serial': 'Unknown'
        }

        try:
            info['size'] = self._get_source_size(device)

            # Try to get additional info from sysfs (Linux)
            device_name = os.path.basename(device)
            sysfs_path = f'/sys/block/{device_name}'

            if os.path.exists(sysfs_path):
                # Model
                model_file = os.path.join(sysfs_path, 'device/model')
                if os.path.exists(model_file):
                    with open(model_file, 'r') as f:
                        info['model'] = f.read().strip()

                # Serial
                serial_file = os.path.join(sysfs_path, 'device/serial')
                if os.path.exists(serial_file):
                    with open(serial_file, 'r') as f:
                        info['serial'] = f.read().strip()

        except Exception as e:
            self.logger.debug(f"Cannot get device info: {e}")

        return info
