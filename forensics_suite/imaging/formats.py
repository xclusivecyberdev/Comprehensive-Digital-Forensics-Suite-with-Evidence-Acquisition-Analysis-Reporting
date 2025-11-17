"""
Image format handlers for Raw/DD, E01 (EnCase), and AFF formats.
"""

import os
import struct
import zlib
from abc import ABC, abstractmethod
from datetime import datetime
from typing import Optional
import io


class ImageFormat(ABC):
    """Base class for forensic image formats."""

    def __init__(self, output_path: str, **kwargs):
        """
        Initialize image format handler.

        Args:
            output_path: Path for output image
            **kwargs: Format-specific parameters
        """
        self.output_path = output_path
        self.file = None
        self.bytes_written = 0

    @abstractmethod
    def open(self):
        """Open the image file for writing."""
        pass

    @abstractmethod
    def write(self, data: bytes):
        """Write data to the image."""
        pass

    @abstractmethod
    def close(self):
        """Close the image file."""
        pass


class RawFormat(ImageFormat):
    """
    Raw/DD format handler - simple bit-for-bit copy.
    Most compatible format, no compression, no metadata.
    """

    def __init__(self, output_path: str, **kwargs):
        """Initialize raw format handler."""
        super().__init__(output_path, **kwargs)

    def open(self):
        """Open raw image file for writing."""
        self.file = open(self.output_path, 'wb')

    def write(self, data: bytes):
        """Write data directly to file."""
        if self.file:
            written = self.file.write(data)
            self.bytes_written += written

    def close(self):
        """Close the file."""
        if self.file:
            self.file.close()


class E01Format(ImageFormat):
    """
    E01 (EnCase) format handler.
    Industry standard format with compression and metadata support.

    Note: This is a simplified implementation. For production use,
    consider using libewf library via pyewf bindings.
    """

    # E01 signature
    EWF_SIGNATURE = b'EVF\x09\x0d\x0a\xff\x00'

    # Chunk size (64KB is standard for E01)
    CHUNK_SIZE = 64 * 1024

    def __init__(self, output_path: str, compress: bool = True,
                 case_number: str = "", evidence_number: str = "",
                 examiner: str = "", description: str = "", notes: str = "",
                 **kwargs):
        """
        Initialize E01 format handler.

        Args:
            output_path: Output file path
            compress: Enable compression
            case_number: Case number
            evidence_number: Evidence number
            examiner: Examiner name
            description: Evidence description
            notes: Additional notes
        """
        super().__init__(output_path, **kwargs)
        self.compress = compress
        self.case_number = case_number
        self.evidence_number = evidence_number
        self.examiner = examiner
        self.description = description
        self.notes = notes
        self.chunks = []
        self.current_chunk = bytearray()

    def open(self):
        """Open E01 file and write header."""
        # Ensure .E01 extension
        if not self.output_path.lower().endswith('.e01'):
            self.output_path += '.E01'

        self.file = open(self.output_path, 'wb')

        # Write E01 header
        self._write_header()

    def _write_header(self):
        """Write E01 file header with metadata."""
        # Write signature
        self.file.write(self.EWF_SIGNATURE)

        # Write fields length (simplified)
        fields_start = 13

        # Create header fields
        header_data = self._create_header_fields()

        # Write header section
        self.file.write(struct.pack('<H', len(header_data)))
        self.file.write(header_data)

        # Padding to align
        padding = (512 - (self.file.tell() % 512)) % 512
        self.file.write(b'\x00' * padding)

    def _create_header_fields(self) -> bytes:
        """Create E01 header fields."""
        fields = io.BytesIO()

        # Case number
        if self.case_number:
            fields.write(b'c\t' + self.case_number.encode('utf-8') + b'\n')

        # Evidence number
        if self.evidence_number:
            fields.write(b'n\t' + self.evidence_number.encode('utf-8') + b'\n')

        # Examiner
        if self.examiner:
            fields.write(b'e\t' + self.examiner.encode('utf-8') + b'\n')

        # Description
        if self.description:
            fields.write(b't\t' + self.description.encode('utf-8') + b'\n')

        # Notes
        if self.notes:
            fields.write(b'm\t' + self.notes.encode('utf-8') + b'\n')

        # Acquisition date
        acq_date = datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S')
        fields.write(b'a\t' + acq_date.encode('utf-8') + b'\n')

        return fields.getvalue()

    def write(self, data: bytes):
        """Write data to E01 format with optional compression."""
        self.current_chunk.extend(data)

        # Write chunks when they reach target size
        while len(self.current_chunk) >= self.CHUNK_SIZE:
            chunk_data = bytes(self.current_chunk[:self.CHUNK_SIZE])
            self.current_chunk = self.current_chunk[self.CHUNK_SIZE:]

            self._write_chunk(chunk_data)

    def _write_chunk(self, data: bytes):
        """Write a single compressed chunk."""
        if self.compress:
            # Compress chunk
            compressed = zlib.compress(data, level=6)

            # Only use compression if it actually reduces size
            if len(compressed) < len(data):
                chunk_data = compressed
                is_compressed = True
            else:
                chunk_data = data
                is_compressed = False
        else:
            chunk_data = data
            is_compressed = False

        # Write chunk header (simplified format)
        # In real E01, this would be more complex
        chunk_header = struct.pack('<I', len(chunk_data))
        chunk_header += struct.pack('<B', 1 if is_compressed else 0)

        self.file.write(chunk_header)
        self.file.write(chunk_data)

        self.bytes_written += len(data)
        self.chunks.append(len(chunk_data))

    def close(self):
        """Close E01 file and write footer."""
        # Write remaining data
        if self.current_chunk:
            self._write_chunk(bytes(self.current_chunk))

        # Write section footer (simplified)
        if self.file:
            # In real E01, this would include hash tree and other metadata
            self.file.write(b'DONE')
            self.file.close()


class AFFFormat(ImageFormat):
    """
    AFF (Advanced Forensics Format) handler.
    Open format with compression and extensible metadata.

    Note: This is a simplified implementation. For production use,
    consider using pyafflib or afflib bindings.
    """

    # AFF signature
    AFF_SIGNATURE = b'AFF\x00'

    # Segment types
    SEG_HEADER = 0x01
    SEG_PAGE = 0x02
    SEG_METADATA = 0x03
    SEG_HASH = 0x04

    # Page size (typically 16MB)
    PAGE_SIZE = 16 * 1024 * 1024

    def __init__(self, output_path: str, compress: bool = True,
                 case_number: str = "", evidence_number: str = "",
                 examiner: str = "", description: str = "", notes: str = "",
                 **kwargs):
        """
        Initialize AFF format handler.

        Args:
            output_path: Output file path
            compress: Enable compression
            case_number: Case number
            evidence_number: Evidence number
            examiner: Examiner name
            description: Evidence description
            notes: Additional notes
        """
        super().__init__(output_path, **kwargs)
        self.compress = compress
        self.case_number = case_number
        self.evidence_number = evidence_number
        self.examiner = examiner
        self.description = description
        self.notes = notes
        self.current_page = bytearray()
        self.page_number = 0

    def open(self):
        """Open AFF file and write header."""
        # Ensure .aff extension
        if not self.output_path.lower().endswith('.aff'):
            self.output_path += '.aff'

        self.file = open(self.output_path, 'wb')

        # Write AFF header
        self._write_header()

        # Write metadata segments
        self._write_metadata()

    def _write_header(self):
        """Write AFF file header."""
        # Write signature
        self.file.write(self.AFF_SIGNATURE)

        # Write version
        self.file.write(struct.pack('<H', 1))  # Version 1

        # Write flags
        flags = 0x01 if self.compress else 0x00
        self.file.write(struct.pack('<I', flags))

    def _write_metadata(self):
        """Write metadata segments."""
        metadata_items = [
            ('case_num', self.case_number),
            ('evidence_num', self.evidence_number),
            ('examiner', self.examiner),
            ('description', self.description),
            ('notes', self.notes),
            ('acquisition_date', datetime.utcnow().isoformat() + 'Z')
        ]

        for key, value in metadata_items:
            if value:
                self._write_segment(self.SEG_METADATA, key.encode('utf-8'), value.encode('utf-8'))

    def _write_segment(self, seg_type: int, name: bytes, data: bytes):
        """Write an AFF segment."""
        # Segment header
        self.file.write(struct.pack('<B', seg_type))
        self.file.write(struct.pack('<H', len(name)))
        self.file.write(name)
        self.file.write(struct.pack('<I', len(data)))
        self.file.write(data)

    def write(self, data: bytes):
        """Write data to AFF format in pages."""
        self.current_page.extend(data)

        # Write pages when they reach target size
        while len(self.current_page) >= self.PAGE_SIZE:
            page_data = bytes(self.current_page[:self.PAGE_SIZE])
            self.current_page = self.current_page[self.PAGE_SIZE:]

            self._write_page(page_data)

    def _write_page(self, data: bytes):
        """Write a single page."""
        page_data = data

        if self.compress:
            # Compress page
            compressed = zlib.compress(data, level=6)

            # Use compression if beneficial
            if len(compressed) < len(data):
                page_data = compressed
            else:
                page_data = data

        # Write page segment
        page_name = f'page{self.page_number}'.encode('utf-8')
        self._write_segment(self.SEG_PAGE, page_name, page_data)

        self.bytes_written += len(data)
        self.page_number += 1

    def close(self):
        """Close AFF file."""
        # Write remaining data
        if self.current_page:
            self._write_page(bytes(self.current_page))

        if self.file:
            self.file.close()


class AFF4Format(ImageFormat):
    """
    AFF4 (Advanced Forensics Format v4) handler.
    Modern format with cloud support and flexible storage.

    Note: Placeholder for future implementation.
    Consider using pyaff4 library for full support.
    """

    def __init__(self, output_path: str, **kwargs):
        """Initialize AFF4 format handler."""
        super().__init__(output_path, **kwargs)
        raise NotImplementedError("AFF4 format support coming soon. Use AFF or E01 instead.")

    def open(self):
        pass

    def write(self, data: bytes):
        pass

    def close(self):
        pass
