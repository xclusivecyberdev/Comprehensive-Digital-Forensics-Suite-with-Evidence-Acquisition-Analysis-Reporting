"""Timeline visualization utilities."""

from typing import List, Dict


class TimelineVisualizer:
    """Visualize forensic timelines."""

    @staticmethod
    def generate_ascii_timeline(events: List[Dict], max_events: int = 50) -> str:
        """
        Generate ASCII art timeline.

        Args:
            events: List of events
            max_events: Maximum events to display

        Returns:
            ASCII timeline string
        """
        output = []
        output.append("=" * 80)
        output.append("FORENSIC TIMELINE")
        output.append("=" * 80)

        for i, event in enumerate(events[:max_events]):
            timestamp = event.get('timestamp', '')[:19]  # YYYY-MM-DD HH:MM:SS
            event_type = event.get('event_type', 'UNKNOWN')[:20]
            description = event.get('description', '')[:50]

            output.append(f"{timestamp} | {event_type:20s} | {description}")

        if len(events) > max_events:
            output.append(f"... and {len(events) - max_events} more events")

        output.append("=" * 80)

        return '\n'.join(output)
