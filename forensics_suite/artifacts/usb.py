"""
USB device history parser from Windows registry and setupapi.dev.log.
"""

import re
from typing import List, Dict
from datetime import datetime


class USBEventParser:
    """
    Parse USB device connection history from Windows artifacts.
    Sources: SYSTEM registry, setupapi.dev.log
    """

    def __init__(self, system_hive_path: str = None, setupapi_log_path: str = None):
        """
        Initialize USB event parser.

        Args:
            system_hive_path: Path to SYSTEM registry hive
            setupapi_log_path: Path to setupapi.dev.log
        """
        self.system_hive_path = system_hive_path
        self.setupapi_log_path = setupapi_log_path

    def parse_usb_devices(self) -> List[Dict]:
        """
        Parse USB device history.

        Returns:
            List of USB devices
        """
        devices = []

        # Parse from setupapi.dev.log if available
        if self.setupapi_log_path:
            devices.extend(self._parse_setupapi_log())

        return devices

    def _parse_setupapi_log(self) -> List[Dict]:
        """Parse setupapi.dev.log for USB device installations."""
        devices = []

        try:
            with open(self.setupapi_log_path, 'r', encoding='utf-16', errors='ignore') as f:
                content = f.read()

                # Find USB device entries
                # Pattern: >>>  [Device Install - USB\VID_xxxx&PID_xxxx\serial]
                device_pattern = r'\[Device Install.*?USB\\VID_([0-9A-F]+)&PID_([0-9A-F]+)\\([^\]]+)\]'
                timestamp_pattern = r'>>>  Section start (\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}\.\d+)'

                matches = re.finditer(device_pattern, content, re.IGNORECASE)

                for match in matches:
                    vid = match.group(1)
                    pid = match.group(2)
                    serial = match.group(3)

                    # Find timestamp before this match
                    section_start = content.rfind('>>>  Section start', 0, match.start())
                    timestamp = ''

                    if section_start != -1:
                        ts_match = re.search(timestamp_pattern, content[section_start:section_start + 100])
                        if ts_match:
                            timestamp = ts_match.group(1)

                    devices.append({
                        'vendor_id': vid,
                        'product_id': pid,
                        'serial': serial,
                        'install_time': timestamp,
                        'device_type': 'USB Storage'
                    })

        except Exception:
            pass

        return devices

    def get_usb_timeline(self) -> List[Dict]:
        """
        Create timeline of USB device connections.

        Returns:
            Chronological list of USB events
        """
        devices = self.parse_usb_devices()
        timeline = []

        for device in devices:
            if device.get('install_time'):
                timeline.append({
                    'timestamp': device['install_time'],
                    'event': 'USB_CONNECTED',
                    'device': f"{device['vendor_id']}:{device['product_id']}",
                    'serial': device['serial']
                })

        # Sort by timestamp
        timeline.sort(key=lambda x: x.get('timestamp', ''))

        return timeline

    def find_device_by_serial(self, serial: str) -> List[Dict]:
        """
        Find USB device by serial number.

        Args:
            serial: Device serial number

        Returns:
            Matching devices
        """
        devices = self.parse_usb_devices()

        return [d for d in devices if serial.lower() in d.get('serial', '').lower()]
