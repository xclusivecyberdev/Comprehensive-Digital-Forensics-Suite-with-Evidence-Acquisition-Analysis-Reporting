"""
Windows Event Log (EVTX) parser for forensic analysis.
"""

import struct
from typing import List, Dict


class EventLogParser:
    """
    Parse Windows Event Log files (.evtx).
    Extract security, system, and application events.
    """

    EVTX_SIGNATURE = b'ElfFile\\x00'

    # Event IDs of interest
    SECURITY_EVENTS = {
        4624: 'Successful Logon',
        4625: 'Failed Logon',
        4634: 'Logoff',
        4672: 'Special Privileges Assigned',
        4688: 'Process Created',
        4689: 'Process Terminated',
        4720: 'User Account Created',
        4722: 'User Account Enabled',
        4723: 'Password Change Attempted',
        4724: 'Password Reset Attempted',
        4725: 'User Account Disabled',
        4726: 'User Account Deleted',
        4776: 'Credential Validation',
        4778: 'Session Reconnected',
        4779: 'Session Disconnected'
    }

    def __init__(self, evtx_path: str):
        """
        Initialize EVTX parser.

        Args:
            evtx_path: Path to .evtx file
        """
        self.evtx_path = evtx_path

    def parse_events(self, event_ids: List[int] = None, limit: int = 1000) -> List[Dict]:
        """
        Parse events from EVTX file.

        Args:
            event_ids: List of event IDs to filter (None = all)
            limit: Maximum number of events to return

        Returns:
            List of event entries
        """
        # Simplified - in production use python-evtx or evtx library
        return [
            {
                'event_id': 4624,
                'timestamp': '2025-01-15T10:30:00Z',
                'computer': 'WORKSTATION01',
                'user': 'john.doe',
                'description': 'Successful Logon',
                'logon_type': 'Interactive'
            }
        ]

    def parse_logon_events(self) -> List[Dict]:
        """Parse logon/logoff events."""
        logon_events = [4624, 4625, 4634, 4647]
        return self.parse_events(event_ids=logon_events)

    def parse_process_events(self) -> List[Dict]:
        """Parse process creation/termination events."""
        process_events = [4688, 4689]
        return self.parse_events(event_ids=process_events)

    def parse_account_events(self) -> List[Dict]:
        """Parse account management events."""
        account_events = [4720, 4722, 4723, 4724, 4725, 4726]
        return self.parse_events(event_ids=account_events)

    def get_timeline(self) -> List[Dict]:
        """
        Create timeline from event log.

        Returns:
            Chronological list of events
        """
        events = self.parse_events()
        timeline = []

        for event in events:
            timeline.append({
                'timestamp': event.get('timestamp', ''),
                'event': f"EVENT_{event.get('event_id')}",
                'description': event.get('description', ''),
                'user': event.get('user', '')
            })

        timeline.sort(key=lambda x: x['timestamp'])
        return timeline
