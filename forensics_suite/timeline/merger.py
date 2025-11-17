"""Event merger and deduplication for timeline analysis."""

from typing import List, Dict


class EventMerger:
    """Merge and deduplicate timeline events from multiple sources."""

    @staticmethod
    def merge_events(event_lists: List[List[Dict]]) -> List[Dict]:
        """
        Merge multiple event lists.

        Args:
            event_lists: List of event lists to merge

        Returns:
            Merged and sorted event list
        """
        all_events = []
        for events in event_lists:
            all_events.extend(events)

        # Sort by timestamp
        all_events.sort(key=lambda x: x.get('timestamp', ''))

        return all_events

    @staticmethod
    def deduplicate_events(events: List[Dict]) -> List[Dict]:
        """
        Remove duplicate events based on timestamp and description.

        Args:
            events: List of events

        Returns:
            Deduplicated event list
        """
        seen = set()
        unique_events = []

        for event in events:
            # Create a signature for the event
            signature = (
                event.get('timestamp', ''),
                event.get('event_type', ''),
                event.get('description', '')
            )

            if signature not in seen:
                seen.add(signature)
                unique_events.append(event)

        return unique_events
