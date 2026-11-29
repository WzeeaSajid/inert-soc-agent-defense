"""Sysmon process-creation records forwarded as single-line JSON (Winlogbeat-like):

    {"TimeCreated": "...", "EventID": 1, "Channel": "...", "Computer": "...",
     "EventData": {"User": ..., "ProcessId": ..., "Image": ..., "ParentImage": ...,
                   "CommandLine": ..., "ParentCommandLine": ...}}

JSON is structured, so attacker text inside CommandLine stays inside that string.
"""
import json

from parsers.base import ParseError

EVENT_TYPES = {1: "process_creation"}


def parse_fields(raw: str):
    try:
        rec = json.loads(raw)
        data = rec["EventData"]
        event_id = rec["EventID"]
        fields = {
            "event_id": event_id,
            "channel": rec["Channel"],
            "computer": rec["Computer"],
            "user": data["User"],
            "process_id": data["ProcessId"],
            "image": data["Image"],
            "parent_image": data["ParentImage"],
            "event_type": EVENT_TYPES.get(event_id, "other"),
            "CommandLine": data.get("CommandLine", ""),
            "ParentCommandLine": data.get("ParentCommandLine") or None,
        }
        return rec["TimeCreated"], fields
    except (ValueError, KeyError, TypeError) as exc:
        raise ParseError(f"not a Sysmon JSON record: {exc}") from exc
