"""A local dashboard that streams the runtime record as it grows.

Everything stays on the machine: a standard-library HTTP server reads the same
JSONL file the collector appends to, serves one HTML page, and pushes new events
over Server-Sent Events. There is no backend and no account.

Routes:

``/``                       the page
``/api/events``             all events as JSON (``?session=ID`` to filter)
``/api/sessions``           session ids with event counts
``/stream``                 SSE: one ``event`` message per new JSON line
"""

from __future__ import annotations

import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Dict, List
from urllib.parse import parse_qs, urlparse

from .collector import Collector
from .schema import Event, summarize

PAGE = """<!doctype html>
<html><head><meta charset="utf-8"><title>agent runtime record</title>
<style>
 body{font:13px/1.4 ui-monospace,Menlo,Consolas,monospace;margin:0;background:#0b0f14;color:#d6deeb}
 header{padding:10px 14px;border-bottom:1px solid #1e2a36;display:flex;gap:16px;align-items:center}
 header b{color:#fff} select{background:#121a23;color:#d6deeb;border:1px solid #2a3a4a;padding:3px}
 table{width:100%;border-collapse:collapse} td,th{padding:4px 8px;border-bottom:1px solid #16202a;text-align:left;vertical-align:top}
 th{color:#8aa0b8;font-weight:normal;position:sticky;top:0;background:#0b0f14}
 .observed{color:#7ee787} .inferred{color:#f0b429} .action{color:#79c0ff} .what{white-space:pre-wrap;word-break:break-all}
</style></head><body>
<header><b>agent runtime record</b><span id="count">0 events</span>
<label>session <select id="session"><option value="">all</option></select></label></header>
<table><thead><tr><th>time</th><th>session</th><th>harness</th><th>action</th><th>fidelity</th><th>what</th></tr></thead>
<tbody id="rows"></tbody></table>
<script>
const rows=document.getElementById('rows'),count=document.getElementById('count'),sel=document.getElementById('session');
const seen=new Set();let all=[];
function what(e){const d=e.detail||{};for(const k of ['command.line','file.path','tool.name','model.name','approval.subject','network.url']){if(d[k])return d[k]}return ''}
function render(){const f=sel.value;rows.innerHTML='';let n=0;for(const e of all){if(f&&e.session_id!==f)continue;n++;
 const tr=document.createElement('tr');tr.innerHTML=`<td>${e.timestamp}</td><td>${e.session_id.slice(0,8)}</td><td>${e.harness}</td>`+
 `<td class="action">${e.action}</td><td class="${e.fidelity}">${e.fidelity}</td><td class="what"></td>`;tr.lastChild.textContent=what(e);rows.appendChild(tr)}
 count.textContent=n+' events'}
function add(e){if(seen.has(e.event_id))return;seen.add(e.event_id);all.push(e);
 if(![...sel.options].some(o=>o.value===e.session_id)){const o=document.createElement('option');o.value=e.session_id;o.textContent=e.session_id.slice(0,12);sel.appendChild(o)}}
sel.onchange=render;
fetch('/api/events').then(r=>r.json()).then(es=>{es.forEach(add);render()});
const es=new EventSource('/stream');es.onmessage=m=>{add(JSON.parse(m.data));render()};
</script></body></html>
"""


def make_handler(collector: Collector, poll_seconds: float = 0.5):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):  # quiet by default
            return

        def _json(self, payload, status: int = 200) -> None:
            body = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:  # noqa: N802 - http.server API
            url = urlparse(self.path)
            if url.path == "/":
                body = PAGE.encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            elif url.path == "/api/events":
                session = parse_qs(url.query).get("session", [""])[0]
                events = collector.session(session) if session else collector.events()
                self._json([e.to_dict() for e in events])
            elif url.path == "/api/sessions":
                self._json({sid: len(evs) for sid, evs in collector.sessions().items()})
            elif url.path == "/stream":
                self._stream()
            else:
                self._json({"error": "not found"}, 404)

        def _stream(self) -> None:
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-cache")
            self.end_headers()
            offset = collector.size()
            try:
                while True:
                    for event in collector.follow(offset):
                        self.wfile.write(f"data: {event.to_json()}\n\n".encode("utf-8"))
                    self.wfile.flush()
                    offset = collector.size()
                    time.sleep(poll_seconds)
            except (BrokenPipeError, ConnectionResetError):
                return

    return Handler


def serve(collector: Collector, host: str = "127.0.0.1", port: int = 4321, block: bool = True):
    """Start the dashboard. Returns the server; call ``shutdown()`` to stop it."""
    server = ThreadingHTTPServer((host, port), make_handler(collector))
    if block:
        print(f"dashboard on http://{host}:{port}  (record: {collector.path})")
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            server.server_close()
        return server
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server


def render_text(events: List[Event]) -> str:
    """The same table as the page, for terminals."""
    lines = [f"{'time':<24}  {'session':<8}  {'harness':<12} {'action':<18} {'fidelity':<8} what"]
    lines.extend(summarize(e) for e in events)
    return "\n".join(lines)


def session_counts(events: List[Event]) -> Dict[str, int]:
    counts: Dict[str, int] = {}
    for event in events:
        counts[event.session_id] = counts.get(event.session_id, 0) + 1
    return counts
