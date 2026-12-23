#!/usr/bin/env python3
"""Renders ios/AppIcon.png from the Android adaptive-icon vectors (run from repo root; needs rsvg-convert)."""
import subprocess, xml.etree.ElementTree as ET
A = "{http://schemas.android.com/apk/res/android}"; AAPT = "{http://schemas.android.com/aapt}"
defs, n = [], 0
def color(c):  # #AARRGGBB -> (rgb, opacity)
    return ("#" + c[3:], int(c[1:3], 16) / 255) if len(c) == 9 else (c, 1)
def convert(el):
    global n
    if el.tag == "group":
        clip, body = "", ""
        for ch in el:
            if ch.tag == "clip-path":
                n += 1; defs.append(f'<clipPath id="c{n}"><path d="{ch.get(A+"pathData")}"/></clipPath>'); clip = f' clip-path="url(#c{n})"'
            else: body += convert(ch)
        return f"<g{clip}>{body}</g>"
    if el.tag != "path": return ""
    attrs = 'fill="none"'
    if el.get(A+"fillColor"):
        c, o = color(el.get(A+"fillColor")); attrs = f'fill="{c}" fill-opacity="{o:.3f}"'
    g = el.find(f"{AAPT}attr/gradient")
    if g is not None:
        n += 1
        stops = "".join(f'<stop offset="{i.get(A+"offset")}" stop-color="{color(i.get(A+"color"))[0]}"/>' for i in g)
        defs.append(f'<linearGradient id="g{n}" gradientUnits="userSpaceOnUse" x1="{g.get(A+"startX")}" y1="{g.get(A+"startY")}" x2="{g.get(A+"endX")}" y2="{g.get(A+"endY")}">{stops}</linearGradient>')
        attrs = f'fill="url(#g{n})"'
    if el.get(A+"strokeColor"):
        c, o = color(el.get(A+"strokeColor"))
        attrs += f' stroke="{c}" stroke-opacity="{o:.3f}" stroke-width="{el.get(A+"strokeWidth")}" stroke-linecap="{el.get(A+"strokeLineCap","butt")}"'
    return f'<path d="{el.get(A+"pathData")}" {attrs}/>'
body = ""
for f in ("background", "foreground"):
    body += "".join(convert(e) for e in ET.parse(f"app/src/main/res/drawable/ic_launcher_{f}.xml").getroot())
svg = f'<svg xmlns="http://www.w3.org/2000/svg" width="1024" height="1024" viewBox="18 18 72 72"><defs>{"".join(defs)}</defs>{body}</svg>'
subprocess.run(["rsvg-convert", "-b", "#0D1530", "-o", "ios/AppIcon.png"], input=svg.encode(), check=True)
