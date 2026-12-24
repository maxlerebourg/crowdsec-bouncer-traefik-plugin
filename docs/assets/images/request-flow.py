#!/usr/bin/env python3
"""Write request-flow.svg and request-flow-portrait.svg, the animated request diagram of the home page and the README.

Edit the layouts or the scenes below, then run: python3 docs/assets/images/request-flow.py
"""

import json
import textwrap
from html import escape
from math import dist
from pathlib import Path

FADE = 0.2
TRAIL = 70

LIGHT = {
    "bg": "#faf9fd", "border": "#e4def2", "node": "#ffffff", "stroke": "#b9a5dd", "hero": "#ede5fa", "hero-stroke": "#7e57c2",
    "text": "#211a31", "muted": "#6a6380", "edge": "#b3abc6", "on": "#ffffff",
    "ok": "#1f8a4c", "bad": "#cf3a35", "warn": "#b96a00", "info": "#7e57c2",
}
DARK = {
    "bg": "#1c1926", "border": "#302a40", "node": "#262134", "stroke": "#5d4f85", "hero": "#3a3058", "hero-stroke": "#a58ce0",
    "text": "#ece8f6", "muted": "#a39cb9", "edge": "#6f6886", "on": "#1c1926",
    "ok": "#4cc27f", "bad": "#f4726d", "warn": "#f2a33a", "info": "#b39ddb",
}

# Material Design Icons, the icon set of the site (Apache 2.0)
ICONS = {
    "client": "M4 6h16v10H4m16 2a2 2 0 0 0 2-2V6a2 2 0 0 0-2-2H4c-1.11 0-2 .89-2 2v10a2 2 0 0 0 2 2H0v2h24v-2z",
    "traefik": "M3 4v8.5l3-3L9 13c1 1 1 2 1 2v6h4v-7s0-1-.53-2S12 10 12 10L9 6.58 11.5 4M18 4l-4.46 4.47L14 9s.93 1 1.47 2c.21.4.33.79.4 1.13L21 7",
    "bouncer": "M12 1 3 5v6c0 5.55 3.84 10.74 9 12 5.16-1.26 9-6.45 9-12V5zm0 6c1.4 0 2.8 1.1 2.8 2.5V11c.6 0 1.2.6 1.2 1.3v3.5c0 .6-.6 1.2-1.3 1.2H9.2c-.6 0-1.2-.6-1.2-1.3v-3.5c0-.6.6-1.2 1.2-1.2V9.5C9.2 8.1 10.6 7 12 7m0 1.2c-.8 0-1.5.5-1.5 1.3V11h3V9.5c0-.8-.7-1.3-1.5-1.3",
    "appsec": "m22.14 15.34-.02.01c.23.28.43.59.58.92l.09.19c.71 1.69.21 3.64-1.1 4.86-1.19 1.09-2.85 1.38-4.39 1.18-1.46-.18-2.8-1.1-3.57-2.37-.23-.39-.43-.83-.53-1.28-.13-.35-.17-.73-.2-1.1-.09-1.6.55-3.3 1.76-4.3-.55 1.21-.42 2.72.39 3.77l.11.13c.14.12.31.15.47.09.15-.06.27-.21.27-.37l-.07-.24c-.88-2.33-.14-5.03 1.73-6.56.51-.42 1.14-.8 1.8-.97-.68 1.36-.46 3.14.63 4.2.46.5 1.02.79 1.49 1.23zM19.86 20l-.01-.03c.45-.39.7-1.06.68-1.66L20.5 18c-.2-1-1.07-1.34-1.63-2.07l-.43-.78c-.22.5-.24.97-.15 1.51.1.57.32 1.06.21 1.65-.16.65-.67 1.3-1.56 1.51.5.49 1.31.88 2.12.6.26-.07.59-.26.8-.42M3 16h8.06L11 17c0 1.41.36 2.73 1 3.88V21H3zm-1-6h6v5H2zm7 0h6v.07A8.03 8.03 0 0 0 11.25 15H9zM3 4h8v5H3zm9 0h9v5h-9z",
    "service": "M4 1h16a1 1 0 0 1 1 1v4a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1V2a1 1 0 0 1 1-1m0 8h16a1 1 0 0 1 1 1v4a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1v-4a1 1 0 0 1 1-1m0 8h16a1 1 0 0 1 1 1v4a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1v-4a1 1 0 0 1 1-1M9 5h1V3H9zm0 8h1v-2H9zm0 8h1v-2H9zM5 3v2h2V3zm0 8v2h2v-2zm0 8v2h2v-2z",
    "captcha": "M20 4h-2V3h2.5c.28 0 .5.22.5.5v2c0 .28-.22.5-.5.5H20v1h-1V5h1zm-1 5h1V8h-1zm-2-6h-1v4h1zm6 12v3c0 .55-.45 1-1 1h-1v1c0 1.11-.89 2-2 2H5a2 2 0 0 1-2-2v-1H2c-.55 0-1-.45-1-1v-3c0-.55.45-1 1-1h1c0-3.87 3.13-7 7-7h1V5.73c-.6-.34-1-.99-1-1.73 0-1.1.9-2 2-2s2 .9 2 2c0 .74-.4 1.39-1 1.73V7h1c.34 0 .67.03 1 .08V10h4.74A6.94 6.94 0 0 1 21 14h1c.55 0 1 .45 1 1m-13 .5a2.5 2.5 0 0 0-5 0 2.5 2.5 0 0 0 5 0m9 0a2.5 2.5 0 0 0-5 0 2.5 2.5 0 0 0 5 0M17 8h-1v1h1z",
    "ban": "M12 2c5.5 0 10 4.5 10 10s-4.5 10-10 10S2 17.5 2 12 6.5 2 12 2m0 2c-1.9 0-3.6.6-4.9 1.7l11.2 11.2c1-1.4 1.7-3.1 1.7-4.9 0-4.4-3.6-8-8-8m4.9 14.3L5.7 7.1C4.6 8.4 4 10.1 4 12c0 4.4 3.6 8 8 8 1.9 0 3.6-.6 4.9-1.7",
    "agent": "m19.31 18.9 3.08 3.1L21 23.39l-3.12-3.07c-.69.43-1.51.68-2.38.68-2.5 0-4.5-2-4.5-4.5s2-4.5 4.5-4.5 4.5 2 4.5 4.5c0 .88-.25 1.71-.69 2.4m-3.81.1a2.5 2.5 0 0 0 0-5 2.5 2.5 0 0 0 0 5M21 4v2H3V4zM3 16v-2h6v2zm0-5V9h18v2h-2.03c-1.01-.63-2.2-1-3.47-1s-2.46.37-3.47 1z",
    "lapi": "M12 3C7.58 3 4 4.79 4 7s3.58 4 8 4 8-1.79 8-4-3.58-4-8-4M4 9v3c0 2.21 3.58 4 8 4s8-1.79 8-4V9c0 2.21-3.58 4-8 4s-8-1.79-8-4m0 5v3c0 2.21 3.58 4 8 4s8-1.79 8-4v-3c0 2.21-3.58 4-8 4s-8-1.79-8-4",
}
LABELS = {
    "client": "Client", "traefik": "Traefik", "bouncer": "Bouncer", "appsec": "CrowdSec AppSec", "service": "Your service",
    "captcha": "Captcha page", "ban": "403 / ban page", "agent": "CrowdSec agent", "lapi": "CrowdSec LAPI",
}

# nodes: x, y, width, height. edges: points, dotted, arrows at both ends. labels: x, y, anchor, text. routes: points a request follows.
LANDSCAPE = {
    "file": "request-flow", "size": (960, 432), "font": 15, "caption": (480, 40, 100), "steps": 60, "request": (28, 158), "stacked": (),
    "nodes": {
        "client": (28, 191, 136, 48), "traefik": (232, 191, 132, 48), "bouncer": (432, 165, 176, 100), "appsec": (426, 82, 188, 46),
        "service": (736, 95, 196, 48), "captcha": (736, 191, 196, 48), "ban": (736, 287, 196, 48),
        "agent": (208, 364, 180, 46), "lapi": (432, 364, 176, 46),
    },
    "edges": [
        ([(164, 215), (232, 215)], False, False), ([(364, 215), (432, 215)], False, False), ([(608, 215), (736, 215)], False, False),
        ([(608, 215), (672, 215), (672, 119), (736, 119)], False, False), ([(608, 215), (672, 215), (672, 311), (736, 311)], False, False),
        ([(520, 165), (520, 128)], True, True), ([(298, 239), (298, 364)], True, False), ([(388, 387), (432, 387)], False, False),
        ([(520, 364), (520, 265)], True, False),
    ],
    "labels": [(532, 151, "start", "request check"), (310, 306, "start", "access logs"), (532, 320, "start", "decisions")],
    "routes": {
        "in": [(96, 215), (520, 215)], "service": [(520, 215), (672, 215), (672, 119), (834, 119)], "captcha": [(520, 215), (834, 215)],
        "ban": [(520, 215), (672, 215), (672, 311), (834, 311)], "appsec": [(520, 215), (520, 105)], "answer": [(520, 105), (520, 215)], "log": [(298, 215), (298, 387)],
        "alert": [(298, 387), (520, 387)], "decision": [(520, 387), (520, 215)],
    },
}
PORTRAIT = {
    "file": "request-flow-portrait", "size": (400, 568), "font": 13, "caption": (200, 32, 46), "steps": 74, "request": (18, 120),
    "stacked": ("service", "captcha", "ban"),
    "nodes": {
        "client": (222, 100, 128, 44), "traefik": (222, 184, 128, 44), "bouncer": (198, 280, 176, 124),
        "agent": (12, 184, 156, 44), "lapi": (12, 286, 156, 44), "appsec": (12, 354, 156, 44),
        "service": (12, 480, 118, 70), "captcha": (141, 480, 118, 70), "ban": (270, 480, 118, 70),
    },
    "edges": [
        ([(286, 144), (286, 184)], False, False), ([(286, 228), (286, 280)], False, False), ([(286, 404), (286, 442), (329, 442), (329, 480)], False, False),
        ([(286, 404), (286, 442), (200, 442), (200, 480)], False, False), ([(286, 404), (286, 442), (71, 442), (71, 480)], False, False),
        ([(222, 206), (168, 206)], True, False), ([(90, 228), (90, 286)], False, False), ([(168, 308), (198, 308)], True, False),
        ([(198, 376), (168, 376)], True, True),
    ],
    "labels": [(193, 176, "middle", "access logs"), (190, 272, "end", "decisions"), (90, 416, "middle", "request check")],
    "routes": {
        "in": [(286, 122), (286, 342)], "service": [(286, 342), (286, 442), (71, 442), (71, 515)], "captcha": [(286, 342), (286, 442), (200, 442), (200, 515)],
        "ban": [(286, 342), (286, 442), (329, 442), (329, 515)], "appsec": [(286, 376), (90, 376)], "answer": [(90, 376), (286, 376)], "log": [(286, 206), (90, 206)],
        "alert": [(90, 206), (90, 308)], "decision": [(90, 308), (286, 308)],
    },
}
DURATION = {"in": 1.0, "service": 0.9, "captcha": 0.75, "ban": 0.9, "appsec": 0.45, "answer": 0.45, "log": 0.5, "alert": 0.6, "decision": 0.6}


def rounded(points, radius=12):
    """Return the SVG path of a polyline with rounded corners, and points sampled along it."""
    d, samples = f"M{points[0][0]} {points[0][1]}", [points[0]]
    for a, corner, b in zip(points, points[1:], points[2:]):
        enter, leave = (tuple(c + (p - c) * radius / dist(q, corner) for p, c in zip(q, corner)) for q in (a, b))
        d += f"L{enter[0]:g} {enter[1]:g}Q{corner[0]} {corner[1]} {leave[0]:g} {leave[1]:g}"
        for t in (0, 0.25, 0.5, 0.75, 1):
            samples.append(tuple((1 - t) ** 2 * e + 2 * t * (1 - t) * c + t * t * f for e, c, f in zip(enter, corner, leave)))
    return d + f"L{points[-1][0]} {points[-1][1]}", samples + [points[-1]]


class Diagram:
    def __init__(self, layout):
        self.layout, self.name = layout, "portrait" if layout["stacked"] else "landscape"
        self.id = f"rf-{self.name[0]}"
        self.keyframes, self.steps, self.end = [], [], 0.0
        self.movers, self.glows, self.overlays = [], [], []

    def animate(self, frames):
        name = f"{self.id}-{len(self.keyframes)}"
        self.keyframes.append((name, frames))
        return f"rf-anim {name}"

    def show(self, start, stop, fade=FADE):
        self.end = max(self.end, stop)
        return self.animate([(0, {"opacity": 0}), (start, {"opacity": 0}), (start + fade, {"opacity": 1}), (stop - fade, {"opacity": 1}), (stop, {"opacity": 0})])

    def move(self, route, color, start, size=7):
        """Send a dot and its trail along a route; return the arrival time."""
        d, points = rounded(self.layout["routes"][route])
        lengths = [0.0]
        for a, b in zip(points, points[1:]):
            lengths.append(lengths[-1] + dist(a, b))
        total, duration = lengths[-1], DURATION[route]
        trail = min(TRAIL, total / 2)
        gone = start + duration * (1 + trail / total)
        frames = [(start + duration * s / total, {"transform": f"translate({p[0]:.4g}px,{p[1]:.4g}px)"}) for p, s in zip(points, lengths)]
        dot = self.animate([(0, {"opacity": 0}), (start - 0.01, {"opacity": 0}), (start, {"opacity": 1}), (start + duration, {"opacity": 1}), (start + duration + 0.01, {"opacity": 0})] + frames)
        tail = self.animate([
            (0, {"opacity": 0}), (start - 0.01, {"opacity": 0}), (start, {"opacity": 0.45, "stroke-dashoffset": f"{trail:.0f}"}),
            (gone, {"opacity": 0.45, "stroke-dashoffset": f"{-total:.0f}"}), (gone + 0.01, {"opacity": 0}),
        ])
        self.movers.append(f'<path class="rf-trail rf-{color} {tail}" d="{d}" stroke-width="{size}" stroke-dasharray="{trail:.0f} {2 * total:.0f}"/>')
        self.movers.append(f'<circle class="rf-dot rf-{color} {dot}" r="{size}"/>')
        return start + duration

    def glow(self, node, color, start, stop):
        x, y, w, h = self.layout["nodes"][node]
        self.glows.append(f'<rect class="rf-glow rf-{color} {self.show(start, stop)}" x="{x}" y="{y}" width="{w}" height="{h}" rx="{radius(node, h)}"/>')

    def status(self, node, color, code, start, stop):
        x, y, w, _ = self.layout["nodes"][node]
        cx = x + w - 28
        self.overlays.append(
            f'<g class="{self.show(start, stop)}"><rect class="rf-dot rf-{color}" x="{cx - 21}" y="{y - 11}" width="42" height="22" rx="11"/>'
            f'<text class="rf-status" x="{cx}" y="{y + 5}">{code}</text></g>'
        )

    def cache(self, color, text, start, stop):
        """Show what the bouncer finds in its cache for the client IP."""
        self.overlays.append(f'<g class="{self.show(start, stop)}">{self.slot(f"rf-chip rf-line-{color}", "rf-chip-text", text)}</g>')

    def slot(self, rect, cls, text):
        x, y, w, h = self.layout["nodes"]["bouncer"]
        return f'<rect class="{rect}" x="{x + 12}" y="{y + h - 38}" width="{w - 24}" height="26" rx="13"/><text class="{cls}" x="{x + w / 2:g}" y="{y + h - 21}">{escape(text)}</text>'

    def caption(self, text, start, stop):
        self.overlays.append(self.lines(text, f"rf-caption {self.show(start, stop)}"))

    def lines(self, text, cls):
        x, y, width = self.layout["caption"]
        rows = textwrap.wrap(text, width)
        spans = "".join(f'<tspan x="{x}" y="{y + 21 * i}">{escape(row)}</tspan>' for i, row in enumerate(rows))
        return f'<text class="{cls}">{spans}</text>'

    def request(self, ip, lines, start, stop):
        x, y = self.layout["request"]
        self.overlays.append(f'<text class="rf-ip {self.show(start, stop)}" x="{x}" y="{y}">{ip}</text>')
        for i, (line, shown) in enumerate(lines):
            until = lines[i + 1][1] if i + 1 < len(lines) else stop
            fade = 0.05 if len(lines) > 1 else FADE
            self.overlays.append(f'<text class="rf-req {self.show(shown, until, fade)}" x="{x}" y="{y + 18}">{escape(line)}</text>')


def radius(node, height):
    return height // 2 if node == "client" else 12


def visit(diagram, start, ip, color, cached, outcome, code, caption):
    """Play a request whose fate depends on the decision for its IP only; return the end of the scene."""
    checked = diagram.move("in", "info", start + 0.3)
    diagram.glow("bouncer", color, checked - 0.1, checked + 0.9)
    diagram.cache(color, cached, checked - 0.05, checked + 1.3)
    done = diagram.move(outcome, color, checked + 0.5)
    diagram.glow(outcome, color, done - 0.15, done + 1.5)
    if code:
        diagram.status(outcome, color, code, done - 0.05, done + 1.5)
    stop = done + 1.6
    diagram.caption(caption, start, stop)
    diagram.request(ip, [("GET /", start)], start, stop)
    return stop


def scenes(diagram):
    diagram.steps.append(("Allowed", 0.0))
    stop = visit(diagram, 0.0, "198.51.100.20", "ok", "no decision", "service", "200", "No decision for 198.51.100.20: the request reaches your service.")

    start = stop
    diagram.steps.append(("Detected", start))
    sent = [start + 0.3 + 0.4 * i for i in range(3)]
    seen = [diagram.move("in", "info", t) for t in sent]
    served = [diagram.move("service", "info", t) for t in seen]
    diagram.glow("bouncer", "info", seen[0] - 0.1, seen[-1] + 0.3)
    diagram.cache("ok", "no decision", seen[0] - 0.05, seen[-1] + 0.3)
    diagram.glow("service", "info", served[0] - 0.15, served[-1] + 0.7)
    diagram.status("service", "muted", "404", served[0] - 0.05, served[-1] + 0.7)
    logged = [diagram.move("log", "muted", t + 0.1, 5) for t in served]
    diagram.glow("agent", "warn", logged[0] - 0.1, logged[-1] + 0.9)
    alerted = diagram.move("alert", "bad", logged[-1] + 0.6, 5)
    diagram.glow("lapi", "bad", alerted - 0.1, alerted + 0.9)
    banned = diagram.move("decision", "bad", alerted + 0.4, 5)
    diagram.glow("bouncer", "bad", banned - 0.25, banned + 1.4)
    stop = banned + 1.6
    turn = logged[-1] + 0.4
    diagram.caption("203.0.113.7 scans the site, and the CrowdSec agent sees it in Traefik's access logs.", start, turn)
    diagram.caption("The agent detects the scan, the LAPI bans the IP, and the bouncer gets the decision.", turn, stop)
    diagram.request("203.0.113.7", [("GET /admin", start), ("GET /backup.zip", sent[1]), ("GET /old/db.sql", sent[2])], start, stop)

    diagram.steps.append(("Banned", stop))
    cached = banned - 0.25
    stop = visit(diagram, stop, "203.0.113.7", "bad", "ban 203.0.113.7", "ban", "403", "The next request from 203.0.113.7 stops at the bouncer with a 403.")
    diagram.cache("bad", "ban 203.0.113.7", cached, stop)

    diagram.steps.append(("Captcha", stop))
    stop = visit(diagram, stop, "192.0.2.15", "warn", "captcha 192.0.2.15", "captcha", None, "192.0.2.15 has a captcha decision: it must solve a captcha to go on.")

    start = stop
    diagram.steps.append(("AppSec", start))
    checked = diagram.move("in", "info", start + 0.3)
    diagram.glow("bouncer", "info", checked - 0.1, checked + 0.7)
    diagram.cache("ok", "no decision", checked - 0.05, checked + 2.2)
    asked = diagram.move("appsec", "info", checked + 0.5)
    diagram.glow("appsec", "bad", asked - 0.1, asked + 1.0)
    answered = diagram.move("answer", "bad", asked + 0.5)
    diagram.glow("bouncer", "bad", answered - 0.15, answered + 0.8)
    done = diagram.move("ban", "bad", answered + 0.3)
    diagram.glow("ban", "bad", done - 0.15, done + 1.6)
    diagram.status("ban", "bad", "403", done - 0.05, done + 1.6)
    stop = done + 1.8
    diagram.caption("With AppSec, the bouncer also checks the request: this probe for /.env gets a 403.", start, stop)
    diagram.request("198.51.100.42", [("GET /.env", start)], start, stop)


def style(diagram, cycle):
    def palette(colors):
        return ";".join(f"--rf-{name}:{value}" for name, value in colors.items())

    font, scope = diagram.layout["font"], f".rf-{diagram.name}"
    rules = [
        f".rf{{{palette(LIGHT)};font-family:var(--md-text-font-family,system-ui,-apple-system,'Segoe UI',Roboto,sans-serif)}}",
        f"@media (prefers-color-scheme:dark){{.rf{{{palette(DARK)}}}}}",
        f"[data-md-color-scheme=default] .rf{{{palette(LIGHT)}}}",
        f"[data-md-color-scheme=slate] .rf{{{palette(DARK)}}}",
        ".rf-bg{fill:var(--rf-bg);stroke:var(--rf-border)}",
        ".rf-node{fill:var(--rf-node);stroke:var(--rf-stroke);stroke-width:1.5}",
        ".rf-node.rf-hero{fill:var(--rf-hero);stroke:var(--rf-hero-stroke);stroke-width:2}",
        ".rf-icon{fill:var(--rf-hero-stroke)}",
        f".rf-label{{fill:var(--rf-text);font-weight:500}}{scope} .rf-label{{font-size:{font}px}}",
        ".rf .rf-label.rf-hero{font-size:17px;font-weight:700}",
        ".rf-edge{fill:none;stroke:var(--rf-edge);stroke-width:1.6}",
        ".rf-dotted{stroke-dasharray:2 5;stroke-linecap:round}",
        ".rf-arrow{fill:var(--rf-edge)}",
        ".rf-edge-label{fill:var(--rf-muted);font-size:12px}",
        f".rf-caption{{fill:var(--rf-text);font-weight:600;text-anchor:middle}}{scope} .rf-caption{{font-size:{font + 3}px}}",
        ".rf-ip,.rf-req,.rf-chip-text,.rf-slot-text{font-family:var(--md-code-font-family,ui-monospace,SFMono-Regular,Menlo,Consolas,monospace);font-size:12px}",
        ".rf-ip{fill:var(--rf-text);font-size:13px;font-weight:700}.rf-req{fill:var(--rf-muted)}",
        ".rf-slot{fill:none;stroke:var(--rf-hero-stroke);stroke-opacity:.5;stroke-dasharray:3 4}.rf-slot-text{fill:var(--rf-muted);text-anchor:middle}",
        ".rf-chip{fill:var(--rf-bg);stroke-width:1.8}.rf-chip-text{fill:var(--rf-text);font-weight:700;text-anchor:middle}",
        ".rf-status{fill:var(--rf-on);font-size:13px;font-weight:700;text-anchor:middle}",
        ".rf-glow{fill-opacity:.14;stroke-width:3}",
        ".rf-trail{fill:none;stroke-linecap:round}",
        ".rf-step{fill:var(--rf-edge);fill-opacity:.45}.rf-step-done{fill:var(--rf-hero-stroke);transform-box:fill-box;transform-origin:0 50%}",
    ]
    for color in ("ok", "bad", "warn", "info", "muted"):
        rules.append(f".rf-glow.rf-{color},.rf-dot.rf-{color}{{fill:var(--rf-{color})}}.rf-glow.rf-{color},.rf-trail.rf-{color},.rf-line-{color}{{stroke:var(--rf-{color})}}")
    rules += [
        f".rf-anim{{opacity:0;animation:{cycle:.2f}s linear infinite}}",
        ".rf-still{opacity:0}",
        "@media (prefers-reduced-motion:reduce){.rf .rf-anim{animation:none}.rf-steps{display:none}.rf-still{opacity:1}}",
    ]
    for name, frames in diagram.keyframes:
        merged = {}
        for time, properties in frames:
            merged.setdefault(round(100 * max(time, 0) / cycle, 2), {}).update(properties)
        body = "".join(f"{at:g}%{{{';'.join(f'{k}:{v}' for k, v in merged[at].items())}}}" for at in sorted(merged))
        rules.append(f".rf .{name}{{animation-name:{name}}}@keyframes {name}{{{body}}}")
    return "\n".join(rules)


def draw(layout):
    diagram = Diagram(layout)
    scenes(diagram)
    cycle = diagram.end
    width, height = layout["size"]
    edges, nodes, steps = [], [], []
    for points, dotted, both in layout["edges"]:
        start = f' marker-start="url(#{diagram.id}-arrow)"' if both else ""
        edges.append(f'<path class="rf-edge{" rf-dotted" if dotted else ""}" d="{rounded(points)[0]}"{start} marker-end="url(#{diagram.id}-arrow)"/>')
    edges += [f'<text class="rf-edge-label" x="{x}" y="{y}" text-anchor="{anchor}">{text}</text>' for x, y, anchor, text in layout["labels"]]
    boxes = []
    for node, (x, y, w, h) in layout["nodes"].items():
        hero = " rf-hero" if node == "bouncer" else ""
        boxes.append(f'<rect class="rf-node{hero}" x="{x}" y="{y}" width="{w}" height="{h}" rx="{radius(node, h)}"/>')
        size = 24 if hero else 20
        text_width = len(LABELS[node]) * (9.6 if hero else layout["font"] * 0.58)
        if node in layout["stacked"]:
            icon, label, anchor = (x + w / 2 - 10, y + 13), (x + w / 2, y + h - 14), ' text-anchor="middle"'
        else:
            left = x + (w - size - 8 - text_width) / 2
            middle = y + (h - 40) / 2 if hero else y + h / 2
            icon, label, anchor = (left, middle - size / 2), (left + size + 8, middle + 5 + (1 if hero else 0)), ""
        nodes.append(f'<path class="rf-icon" transform="translate({icon[0]:g} {icon[1]:g}) scale({size / 24:.4g})" d="{ICONS[node]}"/>')
        nodes.append(f'<text class="rf-label{hero}" x="{label[0]:g}" y="{label[1]:g}"{anchor}>{LABELS[node]}</text>')
    nodes.append(diagram.slot("rf-slot", "rf-slot-text", "decision cache"))
    for i, (_, start) in enumerate(diagram.steps):
        stop = diagram.steps[i + 1][1] if i + 1 < len(diagram.steps) else cycle
        x, y = width / 2 - 98 + 40 * i, layout["steps"]
        done = diagram.animate([(0, {"opacity": 1, "transform": "scaleX(0)"}), (start, {"transform": "scaleX(0)"}), (stop, {"transform": "scaleX(1)"}), (cycle, {"opacity": 1, "transform": "scaleX(1)"})])
        steps.append(f'<rect class="rf-step" x="{x:g}" y="{y}" width="36" height="4" rx="2"/><rect class="rf-step-done {done}" x="{x:g}" y="{y}" width="36" height="4" rx="2"/>')
    data = json.dumps([{"label": label, "at": round(start, 2)} for label, start in diagram.steps], separators=(",", ":"))
    still = diagram.lines("Every request goes through the bouncer: it reaches your service, gets a captcha page or a 403.", "rf-caption rf-still")
    parts = [
        f'<svg class="rf rf-{diagram.name}" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" width="{width}" height="{height}" role="img" aria-labelledby="{diagram.id}-title {diagram.id}-desc" data-steps=\'{data}\'>',
        f'<title id="{diagram.id}-title">How a request goes through the bouncer</title>',
        f'<desc id="{diagram.id}-desc">A request without a decision reaches the service. An IP that scans the site is seen by the CrowdSec agent in Traefik\'s access logs and banned by the LAPI, so its next request gets a 403. '
        "An IP with a captcha decision gets the captcha page. With AppSec, a probe for /.env gets a 403.</desc>",
        f"<style>\n{style(diagram, cycle)}\n</style>",
        f'<defs><marker id="{diagram.id}-arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path class="rf-arrow" d="M0 0L10 5L0 10z"/></marker></defs>',
        f'<rect class="rf-bg" x="0.5" y="0.5" width="{width - 1}" height="{height - 1}" rx="14"/>',
        *edges, *diagram.movers, *boxes, *diagram.glows, *nodes, *diagram.overlays, still,
        f'<g class="rf-steps">{"".join(steps)}</g>',
        "</svg>",
    ]
    Path(__file__).with_name(layout["file"] + ".svg").write_text("\n".join(parts) + "\n")


if __name__ == "__main__":
    draw(LANDSCAPE)
    draw(PORTRAIT)
