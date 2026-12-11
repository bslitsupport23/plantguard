"""Safety reports computed locally from the encrypted event database."""
from __future__ import annotations

import csv
import html
import io
import time
from collections import Counter, defaultdict

from .engine.rules import CATEGORIES, EVENT_TYPES


def day_key(ts: float) -> str:
    return time.strftime("%Y-%m-%d", time.localtime(ts))


def summarize(events, stats: dict[str, dict[str, float]] | None = None) -> dict:
    suppressed = sum(1 for e in events if e.status == "suppressed")
    events = [e for e in events if e.status != "suppressed"]      # learned false alarms are not events
    by_type = Counter(e.type for e in events)
    by_cat = Counter(e.category for e in events)
    by_sev = Counter(e.severity for e in events)
    by_zone = Counter(e.zone_name or "(whole view)" for e in events)
    by_hour = Counter(time.localtime(e.ts).tm_hour for e in events)
    by_day = Counter(day_key(e.ts) for e in events)
    status = Counter(e.status for e in events)
    observed = sum(d.get("person_seconds", 0.0) for d in (stats or {}).values())
    violating = sum(d.get("violation_seconds", 0.0) for d in (stats or {}).values())
    compliance = (1.0 - violating / observed) if observed > 0 else None
    reviewed = status.get("ack", 0) + status.get("false_alarm", 0)
    precision = (status.get("ack", 0) / reviewed) if reviewed else None
    daily_compliance = {}
    for d, m in (stats or {}).items():
        if m.get("person_seconds", 0) > 0:
            daily_compliance[d] = 1.0 - m.get("violation_seconds", 0.0) / m["person_seconds"]
    return {"total": len(events), "by_type": by_type, "by_category": by_cat, "by_severity": by_sev,
            "by_zone": by_zone, "by_hour": by_hour, "by_day": by_day, "status": status,
            "ppe_compliance": compliance, "alarm_precision": precision, "daily_compliance": daily_compliance,
            "person_hours": observed / 3600.0, "suppressed": suppressed}


def _cell(v) -> str:
    """Neutralise spreadsheet formulas: a zone name or comment such as =HYPERLINK(...) or
    =WEBSERVICE(...) would run when the CSV is opened in Excel (and could reach the network)."""
    s = str(v if v is not None else "")
    return "'" + s if s[:1] in ("=", "+", "-", "@", "\t", "\r") else s


def to_csv(events) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["time", "camera", "category", "type", "severity", "zone", "detail", "confidence", "status",
                "comment", "event_id"])
    for e in sorted(events, key=lambda x: x.ts):
        w.writerow([_cell(v) for v in (e.stamp, e.camera, e.category, e.label, e.severity, e.zone_name, e.detail,
                                       f"{e.confidence:.2f}", e.status, e.comment, e.id)])
    return buf.getvalue()


def to_html(title: str, period: str, summ: dict, events) -> str:
    esc = html.escape

    def table(rows, head):
        h = "".join(f"<th>{esc(x)}</th>" for x in head)
        b = "".join("<tr>" + "".join(f"<td>{esc(str(c))}</td>" for c in r) + "</tr>" for r in rows)
        return f"<table border='1' cellspacing='0' cellpadding='4'><tr>{h}</tr>{b}</table>"

    comp = summ["ppe_compliance"]
    prec = summ["alarm_precision"]
    parts = [f"<h1>{esc(title)}</h1><p>{esc(period)} &middot; generated {time.strftime('%Y-%m-%d %H:%M')}"
             " on this PC (offline)</p>",
             "<h2>Summary</h2>",
             table([["Total events", summ["total"]],
                    ["PPE compliance", f"{comp:.1%}" if comp is not None else "-"],
                    ["Observed person-hours", f"{summ['person_hours']:.1f}"],
                    ["Confirmed / reviewed alarms", f"{prec:.0%}" if prec is not None else "-"],
                    ["Critical", summ["by_severity"].get("critical", 0)],
                    ["High", summ["by_severity"].get("high", 0)]], ["Metric", "Value"]),
             "<h2>By category</h2>",
             table([[c, summ["by_category"].get(c, 0)] for c in CATEGORIES if summ["by_category"].get(c)],
                   ["Category", "Events"]),
             "<h2>By type</h2>",
             table([[EVENT_TYPES.get(t, (t,))[0], n] for t, n in summ["by_type"].most_common()], ["Type", "Events"]),
             "<h2>By zone</h2>",
             table(summ["by_zone"].most_common(), ["Zone", "Events"]),
             "<h2>By hour of day</h2>",
             table([[f"{h:02d}:00", summ["by_hour"].get(h, 0)] for h in range(24)], ["Hour", "Events"]),
             "<h2>Critical and high events</h2>",
             table([[e.stamp, e.label, e.zone_name, e.detail, e.status]
                    for e in sorted(events, key=lambda x: x.ts) if e.rank >= 2][:500],
                   ["Time", "Event", "Zone", "Detail", "Status"])]
    return "<html><body style='font-family:Segoe UI,Arial'>" + "".join(parts) + "</body></html>"


def hourly_matrix(events) -> dict[str, list[int]]:
    """category -> 24 counts (for the heat-strip in the Reports tab)."""
    m: dict[str, list[int]] = defaultdict(lambda: [0] * 24)
    for e in events:
        m[e.category][time.localtime(e.ts).tm_hour] += 1
    return dict(m)
