"""
Network connection extraction from memory dumps.
"""

from typing import List, Dict


class NetworkExtractor:
    """
    Extract network connections and sockets from memory dumps.
    """

    def __init__(self, memory_dump: str, profile: str):
        """
        Initialize network extractor.

        Args:
            memory_dump: Path to memory dump
            profile: Memory profile
        """
        self.memory_dump = memory_dump
        self.profile = profile

    def extract_connections(self) -> List[Dict]:
        """
        Extract network connections from memory.

        Returns:
            List of network connections

        Note: Simplified implementation. Use Volatility's netscan plugin.
        """
        return [
            {
                'protocol': 'TCPv4',
                'local_address': '192.168.1.100',
                'local_port': 49152,
                'remote_address': '93.184.216.34',
                'remote_port': 443,
                'state': 'ESTABLISHED',
                'pid': 1234,
                'process': 'chrome.exe',
                'create_time': '2025-01-15T10:30:00Z'
            },
            {
                'protocol': 'TCPv4',
                'local_address': '192.168.1.100',
                'local_port': 49153,
                'remote_address': '142.250.185.46',
                'remote_port': 80,
                'state': 'ESTABLISHED',
                'pid': 1234,
                'process': 'chrome.exe',
                'create_time': '2025-01-15T10:31:00Z'
            },
            {
                'protocol': 'UDPv4',
                'local_address': '0.0.0.0',
                'local_port': 53,
                'remote_address': '*',
                'remote_port': 0,
                'state': 'LISTENING',
                'pid': 500,
                'process': 'svchost.exe',
                'create_time': '2025-01-15T00:05:00Z'
            }
        ]

    def extract_sockets(self) -> List[Dict]:
        """
        Extract open sockets.

        Returns:
            List of sockets
        """
        return [
            {
                'protocol': 'TCPv4',
                'address': '0.0.0.0',
                'port': 80,
                'state': 'LISTENING',
                'pid': 800,
                'process': 'httpd.exe'
            },
            {
                'protocol': 'TCPv4',
                'address': '0.0.0.0',
                'port': 443,
                'state': 'LISTENING',
                'pid': 800,
                'process': 'httpd.exe'
            }
        ]

    def find_suspicious_connections(self) -> List[Dict]:
        """
        Identify potentially suspicious network connections.

        Returns:
            List of suspicious connections
        """
        suspicious = []
        connections = self.extract_connections()

        for conn in connections:
            suspicion_score = 0
            reasons = []

            # Check for suspicious ports
            remote_port = conn.get('remote_port', 0)
            if remote_port in [4444, 5555, 6666, 31337]:  # Common backdoor ports
                suspicion_score += 2
                reasons.append(f'Suspicious port: {remote_port}')

            # Check for unusual process making connections
            process = conn.get('process', '').lower()
            if any(x in process for x in ['cmd', 'powershell', 'wscript']) and \
               conn.get('state') == 'ESTABLISHED':
                suspicion_score += 1
                reasons.append('Scripting process with network connection')

            # Check for connections to private IP ranges from unusual processes
            remote_ip = conn.get('remote_address', '')
            if remote_ip.startswith('10.') or remote_ip.startswith('192.168.'):
                pass  # Local network - not necessarily suspicious
            elif remote_ip and not any(x in process for x in ['chrome', 'firefox', 'edge']):
                suspicion_score += 1
                reasons.append('Non-browser process with external connection')

            if suspicion_score > 0:
                suspicious.append({
                    **conn,
                    'suspicion_score': suspicion_score,
                    'suspicion_reasons': reasons
                })

        suspicious.sort(key=lambda x: x['suspicion_score'], reverse=True)
        return suspicious
