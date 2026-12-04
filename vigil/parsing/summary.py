"""Running summary of a parsed log set: what was loaded, from when, from where."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from vigil.models import Event


@dataclass(slots=True)
class EventSummary:
    events: int = 0
    first: datetime | None = None
    last: datetime | None = None
    hosts: Counter[str] = field(default_factory=Counter)
    channels: Counter[str] = field(default_factory=Counter)
    event_ids: Counter[tuple[str, int]] = field(default_factory=Counter)  # (channel, id)
    users: Counter[str] = field(default_factory=Counter)

    def add(self, event: Event) -> None:
        """Update with one event; summaries are built while streaming, never from a full list."""
        self.events += 1
        if self.first is None or event.timestamp < self.first:
            self.first = event.timestamp
        if self.last is None or event.timestamp > self.last:
            self.last = event.timestamp
        self.hosts[event.computer] += 1
        self.channels[event.channel] += 1
        self.event_ids[(event.channel, event.event_id)] += 1
        for user in set(u.lower() for u in event.users):
            self.users[user] += 1

    def to_dict(self, top: int = 20) -> dict[str, Any]:
        return {
            "events": self.events,
            "first": self.first.isoformat() if self.first else None,
            "last": self.last.isoformat() if self.last else None,
            "hosts": dict(self.hosts.most_common()),
            "channels": dict(self.channels.most_common()),
            "top_event_ids": [
                {"channel": ch, "event_id": eid, "count": n}
                for (ch, eid), n in self.event_ids.most_common(top)
            ],
            "top_users": dict(self.users.most_common(top)),
        }
