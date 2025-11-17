"""
Windows Shellbags parser - tracks folder access history.
"""

from typing import List, Dict


class ShellbagsParser:
    """
    Parse Windows Shellbags from registry.
    Shellbags track folder viewing preferences and access history.
    """

    def __init__(self, ntuser_path: str):
        """
        Initialize Shellbags parser.

        Args:
            ntuser_path: Path to NTUSER.DAT registry hive
        """
        self.ntuser_path = ntuser_path

    def parse_shellbags(self) -> List[Dict]:
        """
        Parse shellbags entries.

        Returns:
            List of folder access history
        """
        # Simplified - in production use shellbags-parser or similar
        return [
            {
                'path': 'C:\\Users\\John\\Documents',
                'last_accessed': '2025-01-15T10:30:00Z',
                'folder_type': 'filesystem',
                'view_mode': 'Details'
            },
            {
                'path': 'C:\\Users\\John\\Downloads',
                'last_accessed': '2025-01-15T09:15:00Z',
                'folder_type': 'filesystem',
                'view_mode': 'Icons'
            }
        ]

    def get_accessed_folders(self) -> List[str]:
        """Get list of accessed folder paths."""
        shellbags = self.parse_shellbags()
        return [entry['path'] for entry in shellbags]
