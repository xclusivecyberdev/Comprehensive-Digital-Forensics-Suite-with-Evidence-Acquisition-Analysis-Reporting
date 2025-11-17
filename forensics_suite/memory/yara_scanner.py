"""
YARA scanner for malware detection in memory dumps.
"""

import os
from typing import List, Dict


class YaraScanner:
    """
    YARA-based malware scanner for memory dumps.
    Scans memory for known malware signatures and suspicious patterns.
    """

    def __init__(self, memory_dump: str):
        """
        Initialize YARA scanner.

        Args:
            memory_dump: Path to memory dump
        """
        self.memory_dump = memory_dump
        self.yara_available = False

        # Try to import yara
        try:
            import yara
            self.yara = yara
            self.yara_available = True
        except ImportError:
            self.yara = None
            self.yara_available = False

    def scan(self, rules_path: str, fast_mode: bool = False) -> List[Dict]:
        """
        Scan memory dump with YARA rules.

        Args:
            rules_path: Path to YARA rules file or directory
            fast_mode: Enable fast scanning (less thorough)

        Returns:
            List of YARA matches
        """
        if not self.yara_available:
            return [{
                'error': 'YARA not available',
                'message': 'Install yara-python to enable YARA scanning'
            }]

        if not os.path.exists(rules_path):
            return [{
                'error': 'Rules not found',
                'path': rules_path
            }]

        matches = []

        try:
            # Compile rules
            if os.path.isfile(rules_path):
                rules = self.yara.compile(filepath=rules_path)
            else:
                # Compile all .yar files in directory
                rule_files = {}
                for filename in os.listdir(rules_path):
                    if filename.endswith('.yar') or filename.endswith('.yara'):
                        namespace = os.path.splitext(filename)[0]
                        rule_files[namespace] = os.path.join(rules_path, filename)

                if not rule_files:
                    return [{'error': 'No YARA rules found in directory'}]

                rules = self.yara.compile(filepaths=rule_files)

            # Scan memory dump
            yara_matches = rules.match(self.memory_dump, timeout=300 if not fast_mode else 60)

            for match in yara_matches:
                match_data = {
                    'rule_name': match.rule,
                    'namespace': match.namespace,
                    'tags': match.tags,
                    'strings': []
                }

                # Extract matched strings
                for string_match in match.strings:
                    match_data['strings'].append({
                        'offset': string_match[0],
                        'identifier': string_match[1],
                        'data': string_match[2].decode('utf-8', errors='ignore')
                    })

                # Add metadata if available
                if hasattr(match, 'meta'):
                    match_data['metadata'] = match.meta

                matches.append(match_data)

        except Exception as e:
            matches.append({
                'error': 'Scan failed',
                'message': str(e)
            })

        return matches

    def scan_process_memory(self, pid: int, rules_path: str) -> List[Dict]:
        """
        Scan specific process memory space.

        Args:
            pid: Process ID
            rules_path: Path to YARA rules

        Returns:
            List of YARA matches for the process
        """
        # This would require extracting process memory first
        # Simplified implementation
        return self.scan(rules_path)

    def create_basic_rules(self, output_path: str):
        """
        Create basic YARA rules for common malware patterns.

        Args:
            output_path: Path to save rules file
        """
        basic_rules = '''
rule Suspicious_PE_In_Memory
{
    meta:
        description = "Detects PE file in suspicious memory location"
        author = "Forensics Suite"
        date = "2025-01-15"

    strings:
        $mz = "MZ"
        $pe = "PE\\x00\\x00"

    condition:
        $mz at 0 and $pe
}

rule Suspicious_PowerShell_Download
{
    meta:
        description = "Detects PowerShell download cradle"
        author = "Forensics Suite"

    strings:
        $s1 = "Net.WebClient" nocase
        $s2 = "DownloadString" nocase
        $s3 = "DownloadFile" nocase
        $s4 = "IEX" nocase
        $s5 = "Invoke-Expression" nocase

    condition:
        ($s1 and ($s2 or $s3)) or ($s4 or $s5)
}

rule Suspicious_Base64_Encoded_PE
{
    meta:
        description = "Detects base64 encoded PE file"
        author = "Forensics Suite"

    strings:
        $b64_mz = "TVqQAAMAAAAEAAAA" // MZ header base64
        $b64_pe = "UEVQAAoADgEA"     // PE header base64

    condition:
        $b64_mz or $b64_pe
}

rule Credential_Dumping_Keywords
{
    meta:
        description = "Detects credential dumping keywords"
        author = "Forensics Suite"

    strings:
        $m1 = "mimikatz" nocase
        $m2 = "sekurlsa" nocase
        $m3 = "lsadump" nocase
        $p1 = "procdump" nocase
        $p2 = "lsass.exe" nocase

    condition:
        any of them
}

rule Suspicious_Network_Activity
{
    meta:
        description = "Detects suspicious network patterns"
        author = "Forensics Suite"

    strings:
        $c2_1 = /\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}:\\d{4,5}/
        $c2_2 = "cmd.exe" nocase
        $c2_3 = "powershell.exe" nocase

    condition:
        $c2_1 and ($c2_2 or $c2_3)
}
'''

        try:
            with open(output_path, 'w') as f:
                f.write(basic_rules)
            return True
        except Exception:
            return False

    def get_rule_info(self, rules_path: str) -> Dict:
        """
        Get information about YARA rules.

        Args:
            rules_path: Path to rules file/directory

        Returns:
            Rules information
        """
        if not self.yara_available:
            return {'error': 'YARA not available'}

        info = {
            'path': rules_path,
            'rules': [],
            'total_rules': 0
        }

        try:
            if os.path.isfile(rules_path):
                rules = self.yara.compile(filepath=rules_path)
                # Extract rule names (simplified)
                info['total_rules'] = 1
            else:
                rule_count = 0
                for filename in os.listdir(rules_path):
                    if filename.endswith(('.yar', '.yara')):
                        rule_count += 1

                info['total_rules'] = rule_count

        except Exception as e:
            info['error'] = str(e)

        return info
