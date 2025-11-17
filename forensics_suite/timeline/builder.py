"""
Timeline builder for forensic analysis.
Merges events from multiple sources into a unified timeline.
"""

import json
from typing import List, Dict, Optional
from datetime import datetime
from pathlib import Path

from ..filesystem.analyzer import FileSystemAnalyzer
from ..artifacts.registry import RegistryParser
from ..artifacts.browser import BrowserHistoryParser
from ..artifacts.prefetch import PrefetchParser
from ..artifacts.evtx import EventLogParser
from ..memory.analyzer import MemoryAnalyzer


class TimelineBuilder:
    """
    Build comprehensive forensic timelines from multiple artifact sources.
    Merges file system events, registry changes, browser history,
    program execution, and more into a unified timeline.
    """

    def __init__(self, case_id: str = None):
        """
        Initialize timeline builder.

        Args:
            case_id: Case identifier
        """
        self.case_id = case_id or f"TIMELINE_{datetime.now().strftime('%Y%m%d_%H%M%S')}"
        self.events = []
        self.sources = []

    def add_filesystem_events(self, image_path: str, source_name: str = "FileSystem"):
        """
        Add file system timeline events.

        Args:
            image_path: Path to disk image
            source_name: Name for this event source
        """
        try:
            fs_analyzer = FileSystemAnalyzer(image_path)
            fs_timeline = fs_analyzer.get_timeline()

            for event in fs_timeline:
                self.events.append({
                    'source': source_name,
                    'timestamp': event.get('timestamp', ''),
                    'event_type': event.get('event', 'FILE_EVENT'),
                    'description': f"{event.get('event')}: {event.get('file', '')}",
                    'details': event
                })

            self.sources.append(source_name)

        except Exception as e:
            self.events.append({
                'source': source_name,
                'timestamp': datetime.utcnow().isoformat() + 'Z',
                'event_type': 'ERROR',
                'description': f'Failed to parse filesystem: {str(e)}',
                'details': {}
            })

    def add_registry_events(self, hive_path: str, source_name: str = "Registry"):
        """
        Add registry-based timeline events.

        Args:
            hive_path: Path to registry hive
            source_name: Name for this event source
        """
        try:
            reg_parser = RegistryParser(hive_path)
            artifacts = reg_parser.extract_all_artifacts()

            # Process different artifact types
            if 'artifacts' in artifacts:
                # Recent docs
                for doc in artifacts['artifacts'].get('recent_docs', []):
                    if doc.get('last_opened'):
                        self.events.append({
                            'source': source_name,
                            'timestamp': doc['last_opened'],
                            'event_type': 'DOCUMENT_OPENED',
                            'description': f"Opened document: {doc.get('filename', '')}",
                            'details': doc
                        })

                # UserAssist
                for prog in artifacts['artifacts'].get('user_assist', []):
                    if prog.get('last_execution'):
                        self.events.append({
                            'source': source_name,
                            'timestamp': prog['last_execution'],
                            'event_type': 'PROGRAM_EXECUTED',
                            'description': f"Executed: {prog.get('program', '')}",
                            'details': prog
                        })

            self.sources.append(source_name)

        except Exception as e:
            pass

    def add_browser_history(self, history_db_path: str, browser_type: str = None,
                           source_name: str = "BrowserHistory"):
        """
        Add browser history timeline events.

        Args:
            history_db_path: Path to browser history database
            browser_type: Browser type (chrome, firefox, edge, safari)
            source_name: Name for this event source
        """
        try:
            browser_parser = BrowserHistoryParser(history_db_path, browser_type)
            history = browser_parser.parse_history(limit=10000)

            for entry in history:
                if entry.get('last_visit'):
                    self.events.append({
                        'source': source_name,
                        'timestamp': entry['last_visit'],
                        'event_type': 'WEB_BROWSING',
                        'description': f"Visited: {entry.get('url', '')}",
                        'details': entry
                    })

            self.sources.append(source_name)

        except Exception as e:
            pass

    def add_prefetch_events(self, prefetch_dir: str, source_name: str = "Prefetch"):
        """
        Add prefetch (program execution) events.

        Args:
            prefetch_dir: Path to Prefetch directory
            source_name: Name for this event source
        """
        try:
            prefetch_parser = PrefetchParser(prefetch_dir)
            timeline = prefetch_parser.get_execution_timeline()

            for event in timeline:
                self.events.append({
                    'source': source_name,
                    'timestamp': event.get('timestamp', ''),
                    'event_type': event.get('event', 'PROGRAM_EXECUTED'),
                    'description': f"Executed: {event.get('program', '')} (count: {event.get('run_count', 0)})",
                    'details': event
                })

            self.sources.append(source_name)

        except Exception as e:
            pass

    def add_event_log_events(self, evtx_path: str, source_name: str = "EventLog"):
        """
        Add Windows Event Log events.

        Args:
            evtx_path: Path to .evtx file
            source_name: Name for this event source
        """
        try:
            evtx_parser = EventLogParser(evtx_path)
            timeline = evtx_parser.get_timeline()

            for event in timeline:
                self.events.append({
                    'source': source_name,
                    'timestamp': event.get('timestamp', ''),
                    'event_type': event.get('event', 'SYSTEM_EVENT'),
                    'description': event.get('description', ''),
                    'details': event
                })

            self.sources.append(source_name)

        except Exception as e:
            pass

    def add_memory_events(self, memory_dump: str, source_name: str = "Memory"):
        """
        Add memory analysis events.

        Args:
            memory_dump: Path to memory dump
            source_name: Name for this event source
        """
        try:
            mem_analyzer = MemoryAnalyzer(memory_dump)

            # Add process creation times
            processes = mem_analyzer.extract_processes()
            for proc in processes:
                if proc.get('create_time'):
                    self.events.append({
                        'source': source_name,
                        'timestamp': proc['create_time'],
                        'event_type': 'PROCESS_CREATED',
                        'description': f"Process started: {proc.get('name', '')} (PID: {proc.get('pid')})",
                        'details': proc
                    })

            # Add network connections
            connections = mem_analyzer.extract_network_connections()
            for conn in connections:
                if conn.get('create_time'):
                    self.events.append({
                        'source': source_name,
                        'timestamp': conn['create_time'],
                        'event_type': 'NETWORK_CONNECTION',
                        'description': f"Connection: {conn.get('remote_address')}:{conn.get('remote_port')}",
                        'details': conn
                    })

            self.sources.append(source_name)

        except Exception as e:
            pass

    def add_custom_event(self, timestamp: str, event_type: str,
                        description: str, source: str = "Custom",
                        details: Dict = None):
        """
        Add a custom event to the timeline.

        Args:
            timestamp: ISO format timestamp
            event_type: Type of event
            description: Event description
            source: Event source
            details: Additional details dictionary
        """
        self.events.append({
            'source': source,
            'timestamp': timestamp,
            'event_type': event_type,
            'description': description,
            'details': details or {}
        })

    def build(self) -> List[Dict]:
        """
        Build and sort the final timeline.

        Returns:
            Sorted list of timeline events
        """
        # Sort events by timestamp
        self.events.sort(key=lambda x: x.get('timestamp', ''))

        return self.events

    def filter_by_timerange(self, start: str, end: str) -> List[Dict]:
        """
        Filter timeline by time range.

        Args:
            start: Start timestamp (ISO format)
            end: End timestamp (ISO format)

        Returns:
            Filtered events
        """
        timeline = self.build()

        return [
            event for event in timeline
            if start <= event.get('timestamp', '') <= end
        ]

    def filter_by_event_type(self, event_types: List[str]) -> List[Dict]:
        """
        Filter timeline by event types.

        Args:
            event_types: List of event types to include

        Returns:
            Filtered events
        """
        timeline = self.build()

        return [
            event for event in timeline
            if event.get('event_type') in event_types
        ]

    def filter_by_source(self, sources: List[str]) -> List[Dict]:
        """
        Filter timeline by source.

        Args:
            sources: List of sources to include

        Returns:
            Filtered events
        """
        timeline = self.build()

        return [
            event for event in timeline
            if event.get('source') in sources
        ]

    def search(self, keyword: str) -> List[Dict]:
        """
        Search timeline for keyword.

        Args:
            keyword: Search keyword

        Returns:
            Matching events
        """
        timeline = self.build()
        keyword_lower = keyword.lower()

        return [
            event for event in timeline
            if keyword_lower in event.get('description', '').lower() or
               keyword_lower in json.dumps(event.get('details', {})).lower()
        ]

    def export_json(self, output_path: str):
        """
        Export timeline to JSON.

        Args:
            output_path: Output file path
        """
        timeline = self.build()

        output_data = {
            'case_id': self.case_id,
            'generated': datetime.utcnow().isoformat() + 'Z',
            'sources': self.sources,
            'event_count': len(timeline),
            'events': timeline
        }

        with open(output_path, 'w') as f:
            json.dump(output_data, f, indent=2)

    def export_csv(self, output_path: str):
        """
        Export timeline to CSV.

        Args:
            output_path: Output file path
        """
        import csv

        timeline = self.build()

        with open(output_path, 'w', newline='') as f:
            writer = csv.writer(f)

            # Header
            writer.writerow(['Timestamp', 'Source', 'Event Type', 'Description'])

            # Events
            for event in timeline:
                writer.writerow([
                    event.get('timestamp', ''),
                    event.get('source', ''),
                    event.get('event_type', ''),
                    event.get('description', '')
                ])

    def export_html(self, output_path: str):
        """
        Export timeline to HTML.

        Args:
            output_path: Output file path
        """
        timeline = self.build()

        html_content = self._generate_html_timeline(timeline)

        with open(output_path, 'w') as f:
            f.write(html_content)

    def _generate_html_timeline(self, timeline: List[Dict]) -> str:
        """Generate HTML representation of timeline."""
        html = '''
<!DOCTYPE html>
<html>
<head>
    <title>Forensic Timeline - {case_id}</title>
    <style>
        body {{ font-family: Arial, sans-serif; margin: 20px; background: #f5f5f5; }}
        .header {{ background: #2c3e50; color: white; padding: 20px; margin-bottom: 20px; }}
        .event {{ background: white; padding: 15px; margin-bottom: 10px; border-left: 4px solid #3498db; }}
        .event.file {{ border-left-color: #27ae60; }}
        .event.network {{ border-left-color: #e74c3c; }}
        .event.process {{ border-left-color: #f39c12; }}
        .timestamp {{ color: #7f8c8d; font-size: 0.9em; }}
        .event-type {{ display: inline-block; background: #3498db; color: white; padding: 2px 8px; border-radius: 3px; font-size: 0.8em; }}
        .source {{ color: #95a5a6; font-size: 0.9em; }}
        .description {{ margin-top: 5px; }}
        .stats {{ background: white; padding: 15px; margin-bottom: 20px; }}
    </style>
</head>
<body>
    <div class="header">
        <h1>Forensic Timeline</h1>
        <p>Case ID: {case_id}</p>
        <p>Generated: {generated}</p>
    </div>

    <div class="stats">
        <strong>Total Events:</strong> {event_count}<br>
        <strong>Sources:</strong> {sources}
    </div>

    <div class="timeline">
'''.format(
            case_id=self.case_id,
            generated=datetime.utcnow().isoformat() + 'Z',
            event_count=len(timeline),
            sources=', '.join(self.sources)
        )

        # Add events
        for event in timeline:
            event_class = ''
            if 'FILE' in event.get('event_type', ''):
                event_class = 'file'
            elif 'NETWORK' in event.get('event_type', ''):
                event_class = 'network'
            elif 'PROCESS' in event.get('event_type', ''):
                event_class = 'process'

            html += f'''
        <div class="event {event_class}">
            <div class="timestamp">{event.get('timestamp', '')}</div>
            <div class="source">Source: {event.get('source', '')}</div>
            <span class="event-type">{event.get('event_type', '')}</span>
            <div class="description">{event.get('description', '')}</div>
        </div>
'''

        html += '''
    </div>
</body>
</html>
'''

        return html

    def get_statistics(self) -> Dict:
        """
        Get timeline statistics.

        Returns:
            Statistics dictionary
        """
        timeline = self.build()

        # Count events by type
        event_types = {}
        for event in timeline:
            event_type = event.get('event_type', 'UNKNOWN')
            event_types[event_type] = event_types.get(event_type, 0) + 1

        # Count events by source
        sources = {}
        for event in timeline:
            source = event.get('source', 'UNKNOWN')
            sources[source] = sources.get(source, 0) + 1

        return {
            'total_events': len(timeline),
            'sources': sources,
            'event_types': event_types,
            'time_range': {
                'start': timeline[0].get('timestamp', '') if timeline else '',
                'end': timeline[-1].get('timestamp', '') if timeline else ''
            }
        }
