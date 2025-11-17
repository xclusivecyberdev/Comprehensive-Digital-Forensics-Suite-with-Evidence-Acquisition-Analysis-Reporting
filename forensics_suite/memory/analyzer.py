"""
Main memory forensics analyzer for RAM dump analysis.
"""

import os
from typing import List, Dict, Optional
from pathlib import Path

from .processes import ProcessExtractor
from .network import NetworkExtractor
from .strings import StringExtractor
from .yara_scanner import YaraScanner


class MemoryAnalyzer:
    """
    Comprehensive memory forensics analyzer.
    Analyzes RAM dumps to extract processes, network connections,
    DLLs, strings, and detect malware.
    """

    def __init__(self, memory_dump: str, profile: str = None):
        """
        Initialize memory analyzer.

        Args:
            memory_dump: Path to memory dump file
            profile: Memory profile (e.g., 'Win10x64', 'Win7SP1x64')
                     If None, will attempt auto-detection
        """
        self.memory_dump = memory_dump
        self.profile = profile or self._detect_profile()

        # Initialize extractors
        self.process_extractor = ProcessExtractor(memory_dump, self.profile)
        self.network_extractor = NetworkExtractor(memory_dump, self.profile)
        self.string_extractor = StringExtractor(memory_dump)
        self.yara_scanner = YaraScanner(memory_dump)

        # Cache for extracted data
        self._processes = None
        self._network_connections = None

    def _detect_profile(self) -> str:
        """
        Auto-detect memory dump profile.

        Returns:
            Detected profile string
        """
        # Simplified profile detection
        # In production, use Volatility's imageinfo plugin
        return 'Win10x64_19041'

    def get_info(self) -> Dict:
        """
        Get information about the memory dump.

        Returns:
            Memory dump metadata
        """
        size = os.path.getsize(self.memory_dump) if os.path.exists(self.memory_dump) else 0

        return {
            'dump_path': self.memory_dump,
            'dump_size': size,
            'dump_size_mb': size / (1024 * 1024),
            'profile': self.profile
        }

    def extract_processes(self, cached: bool = True) -> List[Dict]:
        """
        Extract running processes from memory dump.

        Args:
            cached: Use cached results if available

        Returns:
            List of process information
        """
        if cached and self._processes is not None:
            return self._processes

        self._processes = self.process_extractor.extract_processes()
        return self._processes

    def extract_process_tree(self) -> Dict:
        """
        Extract process tree showing parent-child relationships.

        Returns:
            Process tree structure
        """
        return self.process_extractor.build_process_tree()

    def extract_dlls(self, pid: Optional[int] = None) -> List[Dict]:
        """
        Extract loaded DLLs from processes.

        Args:
            pid: Optional process ID to filter by

        Returns:
            List of DLL information
        """
        return self.process_extractor.extract_dlls(pid)

    def extract_handles(self, pid: Optional[int] = None) -> List[Dict]:
        """
        Extract process handles.

        Args:
            pid: Optional process ID to filter by

        Returns:
            List of handles
        """
        return self.process_extractor.extract_handles(pid)

    def extract_network_connections(self, cached: bool = True) -> List[Dict]:
        """
        Extract network connections from memory.

        Args:
            cached: Use cached results if available

        Returns:
            List of network connections
        """
        if cached and self._network_connections is not None:
            return self._network_connections

        self._network_connections = self.network_extractor.extract_connections()
        return self._network_connections

    def extract_sockets(self) -> List[Dict]:
        """
        Extract open sockets.

        Returns:
            List of open sockets
        """
        return self.network_extractor.extract_sockets()

    def extract_strings(self, min_length: int = 4, encoding: str = 'ascii') -> List[str]:
        """
        Extract strings from memory dump.

        Args:
            min_length: Minimum string length
            encoding: String encoding ('ascii' or 'unicode')

        Returns:
            List of extracted strings
        """
        return self.string_extractor.extract_strings(min_length, encoding)

    def search_strings(self, pattern: str, regex: bool = False) -> List[Dict]:
        """
        Search for specific strings in memory.

        Args:
            pattern: Search pattern
            regex: Use regex matching

        Returns:
            List of matches with context
        """
        return self.string_extractor.search_strings(pattern, regex)

    def yara_scan(self, rules_path: str) -> List[Dict]:
        """
        Scan memory with YARA rules.

        Args:
            rules_path: Path to YARA rules file or directory

        Returns:
            List of YARA matches
        """
        return self.yara_scanner.scan(rules_path)

    def detect_injections(self) -> List[Dict]:
        """
        Detect code injection techniques.

        Returns:
            List of potential injections
        """
        return self.process_extractor.detect_injections()

    def detect_hollowing(self) -> List[Dict]:
        """
        Detect process hollowing.

        Returns:
            List of potential hollowed processes
        """
        return self.process_extractor.detect_hollowing()

    def extract_cmdlines(self) -> List[Dict]:
        """
        Extract command lines for all processes.

        Returns:
            List of process command lines
        """
        return self.process_extractor.extract_cmdlines()

    def find_process_by_name(self, name: str) -> List[Dict]:
        """
        Find processes by name.

        Args:
            name: Process name to search for

        Returns:
            Matching processes
        """
        processes = self.extract_processes()
        return [p for p in processes if name.lower() in p.get('name', '').lower()]

    def find_suspicious_processes(self) -> List[Dict]:
        """
        Identify potentially suspicious processes.

        Returns:
            List of suspicious processes
        """
        suspicious = []
        processes = self.extract_processes()

        for proc in processes:
            suspicion_score = 0
            reasons = []

            # Check for suspicious characteristics
            # 1. No parent process (orphaned)
            if proc.get('ppid') == 0 or proc.get('ppid') == 4:
                suspicion_score += 1
                reasons.append('Orphaned process')

            # 2. Hidden from process list
            if proc.get('hidden'):
                suspicion_score += 3
                reasons.append('Hidden from process list')

            # 3. Suspicious parent (e.g., Office spawning cmd.exe)
            parent_name = proc.get('parent_name', '')
            proc_name = proc.get('name', '')

            if any(x in parent_name.lower() for x in ['winword', 'excel', 'powerpnt']) and \
               any(x in proc_name.lower() for x in ['cmd', 'powershell', 'wscript']):
                suspicion_score += 2
                reasons.append('Office app spawned scripting process')

            # 4. Process in unusual location
            if proc.get('path') and 'temp' in proc.get('path', '').lower():
                suspicion_score += 1
                reasons.append('Running from temp directory')

            if suspicion_score > 0:
                suspicious.append({
                    **proc,
                    'suspicion_score': suspicion_score,
                    'suspicion_reasons': reasons
                })

        # Sort by suspicion score
        suspicious.sort(key=lambda x: x['suspicion_score'], reverse=True)

        return suspicious

    def generate_memory_report(self) -> Dict:
        """
        Generate comprehensive memory analysis report.

        Returns:
            Complete analysis report
        """
        return {
            'dump_info': self.get_info(),
            'processes': {
                'total': len(self.extract_processes()),
                'suspicious': len(self.find_suspicious_processes()),
                'list': self.extract_processes()
            },
            'network': {
                'connections': self.extract_network_connections(),
                'sockets': self.extract_sockets()
            },
            'injections': self.detect_injections(),
            'hollowing': self.detect_hollowing()
        }
