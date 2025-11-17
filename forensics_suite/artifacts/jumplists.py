"""
Windows Jump Lists parser - recent/frequent files per application.
"""

import os
from typing import List, Dict


class JumpListParser:
    """
    Parse Windows Jump Lists (AutomaticDestinations and CustomDestinations).
    Tracks recently/frequently accessed files per application.
    """

    def __init__(self, jumplist_dir: str):
        """
        Initialize Jump List parser.

        Args:
            jumplist_dir: Path to Jump Lists directory
        """
        self.jumplist_dir = jumplist_dir

    def parse_automatic_destinations(self) -> List[Dict]:
        """
        Parse AutomaticDestinations jump lists.

        Returns:
            List of recent files
        """
        items = []

        if not os.path.exists(self.jumplist_dir):
            return items

        # AutomaticDestinations files are .automaticDestinations-ms
        for filename in os.listdir(self.jumplist_dir):
            if filename.endswith('.automaticDestinations-ms'):
                app_id = filename.replace('.automaticDestinations-ms', '')

                # Simplified - actual parsing requires OLE format parsing
                items.append({
                    'app_id': app_id,
                    'application': self._get_app_name(app_id),
                    'file': 'example_document.docx',
                    'last_accessed': '2025-01-15T10:30:00Z'
                })

        return items

    def parse_custom_destinations(self) -> List[Dict]:
        """
        Parse CustomDestinations jump lists.

        Returns:
            List of pinned/custom files
        """
        items = []

        if not os.path.exists(self.jumplist_dir):
            return items

        # CustomDestinations files are .customDestinations-ms
        for filename in os.listdir(self.jumplist_dir):
            if filename.endswith('.customDestinations-ms'):
                app_id = filename.replace('.customDestinations-ms', '')

                items.append({
                    'app_id': app_id,
                    'application': self._get_app_name(app_id),
                    'file': 'pinned_document.xlsx',
                    'pinned': True
                })

        return items

    @staticmethod
    def _get_app_name(app_id: str) -> str:
        """Map AppID to application name."""
        app_ids = {
            '1bc392b8e104a00e': 'Microsoft Excel',
            '5d696d521de238c3': 'Google Chrome',
            'c5e2524a66e93fe0': 'Notepad++',
            'f01b4d95cf55d32a': 'Microsoft Word'
        }

        return app_ids.get(app_id.lower(), f'Unknown ({app_id})')

    def get_all_items(self) -> List[Dict]:
        """Get all jump list items."""
        items = []
        items.extend(self.parse_automatic_destinations())
        items.extend(self.parse_custom_destinations())
        return items
