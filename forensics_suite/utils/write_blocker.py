"""
Software write-blocker simulation to prevent accidental evidence modification.
"""

import os
import stat
from pathlib import Path
from typing import Optional
import fcntl


class WriteBlocker:
    """
    Software-based write-blocker to prevent modification of evidence sources.
    Simulates hardware write-blocker functionality at the software level.
    """

    def __init__(self):
        """Initialize write blocker."""
        self.protected_devices = set()
        self.protected_files = {}

    def protect_device(self, device_path: str) -> bool:
        """
        Enable write protection for a device or file.

        Args:
            device_path: Path to device or file to protect

        Returns:
            True if protection enabled successfully

        Raises:
            PermissionError: If insufficient permissions
            FileNotFoundError: If device doesn't exist
        """
        if not os.path.exists(device_path):
            raise FileNotFoundError(f"Device not found: {device_path}")

        # Store original permissions
        original_mode = os.stat(device_path).st_mode

        try:
            # Make read-only
            os.chmod(device_path, stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH)

            self.protected_devices.add(device_path)
            self.protected_files[device_path] = original_mode

            return True

        except PermissionError as e:
            raise PermissionError(f"Cannot protect device (need root/admin): {e}")

    def unprotect_device(self, device_path: str) -> bool:
        """
        Disable write protection for a device or file.

        Args:
            device_path: Path to device or file to unprotect

        Returns:
            True if protection disabled successfully
        """
        if device_path not in self.protected_devices:
            return False

        try:
            # Restore original permissions
            original_mode = self.protected_files.get(device_path)
            if original_mode:
                os.chmod(device_path, original_mode)

            self.protected_devices.remove(device_path)
            del self.protected_files[device_path]

            return True

        except Exception:
            return False

    def is_protected(self, device_path: str) -> bool:
        """
        Check if a device is write-protected.

        Args:
            device_path: Path to check

        Returns:
            True if device is protected
        """
        return device_path in self.protected_devices

    def open_readonly(self, device_path: str, binary: bool = True):
        """
        Open a file/device in read-only mode with write-blocker protection.

        Args:
            device_path: Path to open
            binary: Open in binary mode

        Returns:
            File object opened in read-only mode

        Raises:
            PermissionError: If attempting to open in write mode
        """
        mode = 'rb' if binary else 'r'

        # Verify file is not opened for writing
        try:
            fd = os.open(device_path, os.O_RDONLY)

            # On Linux, try to set additional read-only flags
            try:
                # This requires root privileges on block devices
                fcntl.fcntl(fd, fcntl.F_SETFL, os.O_RDONLY)
            except:
                pass  # Best effort

            # Convert fd to file object
            return os.fdopen(fd, mode)

        except Exception as e:
            raise PermissionError(f"Cannot open device in read-only mode: {e}")

    def verify_readonly(self, file_obj) -> bool:
        """
        Verify a file object is opened in read-only mode.

        Args:
            file_obj: File object to verify

        Returns:
            True if file is read-only
        """
        try:
            # Try to write - should fail
            file_obj.write(b'')
            return False
        except (io.UnsupportedOperation, OSError):
            return True

    def get_protected_devices(self) -> list:
        """
        Get list of currently protected devices.

        Returns:
            List of protected device paths
        """
        return list(self.protected_devices)

    @staticmethod
    def check_device_writeable(device_path: str) -> bool:
        """
        Check if a device is writeable without modifying it.

        Args:
            device_path: Path to check

        Returns:
            True if device is writeable
        """
        try:
            mode = os.stat(device_path).st_mode
            return bool(mode & stat.S_IWUSR)
        except:
            return False

    def create_readonly_handle(self, device_path: str):
        """
        Create a read-only file handle with explicit write-blocking.

        Args:
            device_path: Path to open

        Returns:
            ReadOnlyFile wrapper object
        """
        return ReadOnlyFile(device_path)


class ReadOnlyFile:
    """
    Wrapper for read-only file access with write-blocking enforcement.
    """

    def __init__(self, file_path: str):
        """
        Initialize read-only file wrapper.

        Args:
            file_path: Path to file
        """
        self.file_path = file_path
        self._file = None
        self._open()

    def _open(self):
        """Open file in read-only mode."""
        self._file = open(self.file_path, 'rb')

    def read(self, size: int = -1) -> bytes:
        """Read data from file."""
        return self._file.read(size)

    def seek(self, offset: int, whence: int = 0):
        """Seek to position in file."""
        return self._file.seek(offset, whence)

    def tell(self) -> int:
        """Get current position."""
        return self._file.tell()

    def close(self):
        """Close file."""
        if self._file:
            self._file.close()

    def write(self, data):
        """Write operation - always raises exception."""
        raise PermissionError("Write-blocker: Write operations are not allowed")

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self.close()

    def __iter__(self):
        return iter(self._file)
