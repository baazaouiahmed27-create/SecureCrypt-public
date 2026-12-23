#!/usr/bin/env python3
"""Generates Localizable.strings + Errors.strings for iOS from the Android sources (run from repo root)."""
import re, xml.etree.ElementTree as ET
from pathlib import Path
RES = Path("app/src/main/res"); OUT = Path("ios/Sources/SecureCryptApp/Resources")
DIRS = {"values":"ar","values-en":"en","values-fr":"fr","values-es":"es","values-de":"de","values-tr":"tr",
        "values-ru":"ru","values-pt-rBR":"pt-BR","values-in":"id","values-hi":"hi"}
def unescape(s):
    return re.sub(r'\\(u[0-9a-fA-F]{4}|.)', lambda m: chr(int(m[1][1:],16)) if len(m[1])>1 else {"n":"\n","t":"\t"}.get(m[1],m[1]), s, flags=re.S)
def fmt(s):  # Java format -> Foundation format
    s = re.sub(r'%(\d+\$)?s', r'%\1@', s)
    return re.sub(r'%(\d+\$)?d', r'%\1ld', s)
def esc(s): return s.replace('\\','\\\\').replace('"','\\"').replace('\n','\\n')
def write(path, d): path.write_text("".join(f'"{k}" = "{esc(v)}";\n' for k,v in d.items()), encoding="utf-8")

src = Path("app/src/main/java/com/securecrypt/app/ErrorMessages.kt").read_text(encoding="utf-8")
names = {"AR":"ar","EN":"en","FR":"fr","ES":"es","DE":"de","TR":"tr","RU":"ru","PT_BR":"pt-BR","ID":"id","HI":"hi"}
errors = {}
for name, lang in names.items():
    block = re.search(rf'private val {name}: Map<String, String> = mapOf\((.*?)\n    \)', src, re.S)[1]
    errors[lang] = {k: fmt(unescape(v)) for k,v in re.findall(r'"([a-z0-9_]+)" to "((?:[^"\\]|\\.)*)"', block)}
for d, lang in DIRS.items():
    strings = {}
    for e in ET.parse(RES/d/"strings.xml").getroot().findall("string"):
        v = "".join(e.itertext())
        if len(v) >= 2 and v[0] == v[-1] == '"': v = v[1:-1]
        strings[e.get("name")] = fmt(unescape(v))
    p = OUT/f"{lang}.lproj"; p.mkdir(parents=True, exist_ok=True)
    write(p/"Localizable.strings", strings); write(p/"Errors.strings", errors[lang])
    print(lang, len(strings), len(errors[lang]))
