"""
Browser history parser supporting Chrome, Firefox, Edge, and Safari.
"""

import sqlite3
import json
from typing import List, Dict
from datetime import datetime
import os


class BrowserHistoryParser:
    """
    Parse browser history from various browsers.
    Supports Chrome, Firefox, Edge, Safari.
    """

    # Browser database paths (relative to user profile)
    BROWSER_PATHS = {
        'chrome': {
            'history': 'AppData/Local/Google/Chrome/User Data/Default/History',
            'type': 'chromium'
        },
        'edge': {
            'history': 'AppData/Local/Microsoft/Edge/User Data/Default/History',
            'type': 'chromium'
        },
        'firefox': {
            'history': 'AppData/Roaming/Mozilla/Firefox/Profiles/*/places.sqlite',
            'type': 'firefox'
        },
        'safari': {
            'history': 'Library/Safari/History.db',
            'type': 'safari'
        }
    }

    def __init__(self, db_path: str, browser_type: str = None):
        """
        Initialize browser history parser.

        Args:
            db_path: Path to browser history database
            browser_type: Browser type (chrome, firefox, edge, safari)
        """
        self.db_path = db_path
        self.browser_type = browser_type or self._detect_browser_type()

    def _detect_browser_type(self) -> str:
        """Auto-detect browser type from path."""
        path_lower = self.db_path.lower()

        if 'chrome' in path_lower:
            return 'chrome'
        elif 'edge' in path_lower:
            return 'edge'
        elif 'firefox' in path_lower:
            return 'firefox'
        elif 'safari' in path_lower:
            return 'safari'

        return 'unknown'

    def parse_history(self, limit: int = 1000) -> List[Dict]:
        """
        Parse browsing history.

        Args:
            limit: Maximum number of entries to return

        Returns:
            List of history entries
        """
        if not os.path.exists(self.db_path):
            return []

        try:
            if self.browser_type in ['chrome', 'edge']:
                return self._parse_chromium_history(limit)
            elif self.browser_type == 'firefox':
                return self._parse_firefox_history(limit)
            elif self.browser_type == 'safari':
                return self._parse_safari_history(limit)
        except Exception as e:
            return []

        return []

    def _parse_chromium_history(self, limit: int) -> List[Dict]:
        """Parse Chrome/Edge history."""
        history = []

        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()

            query = """
            SELECT url, title, visit_count, last_visit_time
            FROM urls
            ORDER BY last_visit_time DESC
            LIMIT ?
            """

            cursor.execute(query, (limit,))

            for row in cursor.fetchall():
                url, title, visit_count, last_visit = row

                # Chrome timestamps are microseconds since 1601-01-01
                if last_visit:
                    timestamp = self._chrome_timestamp_to_iso(last_visit)
                else:
                    timestamp = ""

                history.append({
                    'url': url,
                    'title': title or '',
                    'visit_count': visit_count,
                    'last_visit': timestamp,
                    'browser': self.browser_type
                })

            conn.close()

        except Exception:
            pass

        return history

    def _parse_firefox_history(self, limit: int) -> List[Dict]:
        """Parse Firefox history."""
        history = []

        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()

            query = """
            SELECT url, title, visit_count, last_visit_date
            FROM moz_places
            ORDER BY last_visit_date DESC
            LIMIT ?
            """

            cursor.execute(query, (limit,))

            for row in cursor.fetchall():
                url, title, visit_count, last_visit = row

                # Firefox timestamps are microseconds since Unix epoch
                if last_visit:
                    timestamp = datetime.utcfromtimestamp(last_visit / 1000000).isoformat() + 'Z'
                else:
                    timestamp = ""

                history.append({
                    'url': url,
                    'title': title or '',
                    'visit_count': visit_count,
                    'last_visit': timestamp,
                    'browser': 'firefox'
                })

            conn.close()

        except Exception:
            pass

        return history

    def _parse_safari_history(self, limit: int) -> List[Dict]:
        """Parse Safari history."""
        history = []

        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()

            query = """
            SELECT url, title, visit_count
            FROM history_items
            ORDER BY visit_time DESC
            LIMIT ?
            """

            cursor.execute(query, (limit,))

            for row in cursor.fetchall():
                url, title, visit_count = row

                history.append({
                    'url': url,
                    'title': title or '',
                    'visit_count': visit_count,
                    'browser': 'safari'
                })

            conn.close()

        except Exception:
            pass

        return history

    def parse_downloads(self) -> List[Dict]:
        """Parse download history."""
        downloads = []

        try:
            if self.browser_type in ['chrome', 'edge']:
                conn = sqlite3.connect(self.db_path)
                cursor = conn.cursor()

                query = """
                SELECT target_path, tab_url, total_bytes, start_time, end_time
                FROM downloads
                ORDER BY start_time DESC
                """

                cursor.execute(query)

                for row in cursor.fetchall():
                    target_path, url, size, start_time, end_time = row

                    downloads.append({
                        'file': target_path,
                        'url': url,
                        'size': size,
                        'start_time': self._chrome_timestamp_to_iso(start_time) if start_time else '',
                        'end_time': self._chrome_timestamp_to_iso(end_time) if end_time else '',
                        'browser': self.browser_type
                    })

                conn.close()

        except Exception:
            pass

        return downloads

    def parse_cookies(self, domain: str = None) -> List[Dict]:
        """
        Parse browser cookies.

        Args:
            domain: Optional domain filter

        Returns:
            List of cookies
        """
        cookies = []

        # Cookies are typically in separate database
        cookie_path = self.db_path.replace('History', 'Cookies')

        if not os.path.exists(cookie_path):
            return []

        try:
            conn = sqlite3.connect(cookie_path)
            cursor = conn.cursor()

            if domain:
                query = "SELECT host_key, name, value, path, expires_utc FROM cookies WHERE host_key LIKE ?"
                cursor.execute(query, (f'%{domain}%',))
            else:
                query = "SELECT host_key, name, value, path, expires_utc FROM cookies LIMIT 1000"
                cursor.execute(query)

            for row in cursor.fetchall():
                host, name, value, path, expires = row

                cookies.append({
                    'host': host,
                    'name': name,
                    'value': value,
                    'path': path,
                    'expires': self._chrome_timestamp_to_iso(expires) if expires else ''
                })

            conn.close()

        except Exception:
            pass

        return cookies

    @staticmethod
    def _chrome_timestamp_to_iso(timestamp: int) -> str:
        """
        Convert Chrome timestamp to ISO format.

        Chrome uses microseconds since 1601-01-01.

        Args:
            timestamp: Chrome timestamp

        Returns:
            ISO format string
        """
        try:
            # Convert from Windows epoch to Unix epoch
            unix_timestamp = (timestamp / 1000000.0) - 11644473600

            dt = datetime.utcfromtimestamp(unix_timestamp)
            return dt.isoformat() + 'Z'
        except Exception:
            return ""

    def search_history(self, keyword: str) -> List[Dict]:
        """
        Search history for keyword.

        Args:
            keyword: Search keyword

        Returns:
            Matching history entries
        """
        all_history = self.parse_history(limit=10000)

        return [
            entry for entry in all_history
            if keyword.lower() in entry['url'].lower() or
               keyword.lower() in entry.get('title', '').lower()
        ]
