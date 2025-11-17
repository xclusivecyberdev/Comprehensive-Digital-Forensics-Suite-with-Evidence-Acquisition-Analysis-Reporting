"""
String extraction from memory dumps.
"""

import re
from typing import List, Dict


class StringExtractor:
    """
    Extract and search strings from memory dumps.
    """

    def __init__(self, memory_dump: str):
        """
        Initialize string extractor.

        Args:
            memory_dump: Path to memory dump
        """
        self.memory_dump = memory_dump

    def extract_strings(self, min_length: int = 4, encoding: str = 'ascii',
                       max_strings: int = 100000) -> List[str]:
        """
        Extract strings from memory dump.

        Args:
            min_length: Minimum string length
            encoding: String encoding ('ascii' or 'unicode')
            max_strings: Maximum number of strings to extract

        Returns:
            List of extracted strings
        """
        strings = []

        try:
            with open(self.memory_dump, 'rb') as f:
                if encoding == 'ascii':
                    pattern = b'[\\x20-\\x7E]{' + str(min_length).encode() + b',}'
                else:  # unicode
                    pattern = b'(?:[\\x20-\\x7E]\\x00){' + str(min_length).encode() + b',}'

                # Read in chunks
                chunk_size = 1024 * 1024  # 1MB chunks
                offset = 0

                while len(strings) < max_strings:
                    chunk = f.read(chunk_size)
                    if not chunk:
                        break

                    # Find printable strings
                    if encoding == 'ascii':
                        matches = re.findall(b'[\\x20-\\x7E]{%d,}' % min_length, chunk)
                        strings.extend([m.decode('ascii', errors='ignore') for m in matches[:1000]])
                    else:
                        # Unicode (UTF-16LE)
                        matches = re.findall(b'(?:[\\x20-\\x7E]\\x00){%d,}' % min_length, chunk)
                        strings.extend([m.decode('utf-16le', errors='ignore') for m in matches[:1000]])

                    offset += chunk_size

        except Exception:
            pass

        return strings[:max_strings]

    def search_strings(self, pattern: str, regex: bool = False,
                      max_results: int = 1000) -> List[Dict]:
        """
        Search for specific strings in memory.

        Args:
            pattern: Search pattern
            regex: Use regex matching
            max_results: Maximum results to return

        Returns:
            List of matches with context
        """
        matches = []

        try:
            with open(self.memory_dump, 'rb') as f:
                chunk_size = 1024 * 1024
                offset = 0

                while len(matches) < max_results:
                    chunk = f.read(chunk_size)
                    if not chunk:
                        break

                    # Search for pattern
                    if regex:
                        pattern_bytes = pattern.encode('ascii', errors='ignore')
                        found = re.finditer(pattern_bytes, chunk)

                        for match in found:
                            matches.append({
                                'offset': offset + match.start(),
                                'match': match.group().decode('ascii', errors='ignore'),
                                'context': chunk[max(0, match.start() - 50):match.end() + 50]
                                              .decode('ascii', errors='ignore')
                            })
                    else:
                        pattern_bytes = pattern.encode('ascii', errors='ignore')
                        pos = chunk.find(pattern_bytes)

                        while pos != -1 and len(matches) < max_results:
                            matches.append({
                                'offset': offset + pos,
                                'match': pattern,
                                'context': chunk[max(0, pos - 50):pos + len(pattern) + 50]
                                              .decode('ascii', errors='ignore')
                            })
                            pos = chunk.find(pattern_bytes, pos + 1)

                    offset += chunk_size

        except Exception:
            pass

        return matches[:max_results]

    def find_urls(self) -> List[str]:
        """
        Extract URLs from memory.

        Returns:
            List of URLs found in memory
        """
        url_pattern = r'https?://[\\w\\.-]+[/\\w\\.-]*'
        strings = self.extract_strings(min_length=10, max_strings=50000)

        urls = []
        for s in strings:
            matches = re.findall(url_pattern, s)
            urls.extend(matches)

        return list(set(urls))[:1000]  # Deduplicate and limit

    def find_ip_addresses(self) -> List[str]:
        """
        Extract IP addresses from memory.

        Returns:
            List of IP addresses
        """
        ip_pattern = r'\\b(?:[0-9]{1,3}\\.){3}[0-9]{1,3}\\b'
        strings = self.extract_strings(min_length=7, max_strings=50000)

        ips = []
        for s in strings:
            matches = re.findall(ip_pattern, s)
            ips.extend(matches)

        return list(set(ips))[:1000]

    def find_email_addresses(self) -> List[str]:
        """
        Extract email addresses from memory.

        Returns:
            List of email addresses
        """
        email_pattern = r'\\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Z|a-z]{2,}\\b'
        strings = self.extract_strings(min_length=5, max_strings=50000)

        emails = []
        for s in strings:
            matches = re.findall(email_pattern, s)
            emails.extend(matches)

        return list(set(emails))[:1000]

    def find_registry_keys(self) -> List[str]:
        """
        Extract Windows registry keys from memory.

        Returns:
            List of registry keys
        """
        reg_pattern = r'HKEY_[A-Z_]+\\\\[\\w\\\\]+'
        strings = self.extract_strings(min_length=10, max_strings=50000)

        keys = []
        for s in strings:
            matches = re.findall(reg_pattern, s, re.IGNORECASE)
            keys.extend(matches)

        return list(set(keys))[:1000]
