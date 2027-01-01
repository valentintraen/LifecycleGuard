"""Texts of the application that the languages must translate, read in its sources."""

import ast
import re
from pathlib import Path

ROOT = Path(__file__).parent.parent
TEMPLATES = sorted((ROOT / "templates").rglob("*.html"))
MARKED = re.compile(
    r'{% translate "((?:[^"\\]|\\.)*)" %}'
    r"|{% blocktranslate(?P<head>[^%]*)%}(?P<one>.*?)(?:{% plural %}(?P<many>.*?))?"
    r"{% endblocktranslate %}",
    re.DOTALL,
)


def _message(text):
    return re.sub(r"{{ (\w+) }}", r"%(\1)s", text.replace("%", "%%"))


def of_templates():
    """{text: its plural, or None}"""
    found = {}
    for file in TEMPLATES:
        source = file.read_text()
        for match in MARKED.finditer(source):
            if match[1] is not None:
                found.setdefault(match[1].replace('\\"', '"'), None)
            else:
                many = match["many"] and _message(match["many"])
                found[_message(match["one"])] = many or found.get(_message(match["one"]))
        for text in re.findall(r'default:_\("([^"]*)"\)', source):
            found.setdefault(text, None)
        for tag in re.findall(r"{% include .*?%}", source):
            for text in re.findall(r'\b(?!table=)\w+="([^"/]*[a-z][^"/]*)"', tag):
                found.setdefault(text, None)
    return found


def of_code():
    """[(file, line, text)] of the strings, those with values written with `{}`."""
    found = []
    for file in sorted(ROOT.glob("[!.]*/*.py")):
        if file.parent.name in ("tests", "docs", "locale"):
            continue
        tree = ast.parse(file.read_text())
        inside = {
            id(part)
            for node in ast.walk(tree)
            if isinstance(node, ast.JoinedStr)
            for part in ast.walk(node)
            if part is not node
        }
        for node in ast.walk(tree):
            if id(node) in inside:
                continue
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                found.append((file, node.lineno, node.value))
            elif isinstance(node, ast.JoinedStr):
                parts = [p.value if isinstance(p, ast.Constant) else "{}" for p in node.values]
                found.append((file, node.lineno, "".join(parts)))
    return found
