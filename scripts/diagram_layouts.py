"""Render authored nodes, routes, and annotations in their declared draw order."""
from __future__ import annotations

from html import escape
import json
from pathlib import Path
import textwrap

_CATALOG = Path(__file__).resolve().parents[1] / 'docs/diagrams/layouts.json'
_LAYOUTS = json.loads(_CATALOG.read_text(encoding='utf-8'))
_BOX_STYLE = {'guide': (280, 160, 12), 'example': (280, 128, 12), 'standard': (260, 112, 6),
              'compact': (260, 112, 6), 'memory': (260, 112, 12)}


def layout_kinds(style=None):
    return frozenset(key for key, diagram in _LAYOUTS.items() if style is None or diagram['style'] == style)


def edge(source, target, path, label=None, label_at=None):
    result = f'<path data-from="{escape(source)}" data-to="{escape(target)}" d="{escape(path)}" fill="none" stroke="#a60000" stroke-width="2.5" stroke-linejoin="round" marker-end="url(#arrow)"/>'
    if label:
        x, y = label_at
        result += f'<text x="{x}" y="{y}" text-anchor="middle" font-size="18" font-weight="600" fill="#760000" stroke="#fff" stroke-width="5" paint-order="stroke">{escape(label)}</text>'
    return result


def _geometry(shape, x, y, width, height, radius):
    left, top = x - width / 2, y - height / 2
    if shape == 'decision':
        return f'<polygon points="{x},{top} {x+width/2},{y} {x},{y+height/2} {left},{y}" fill="#fff4e5" stroke="#8f5200" stroke-width="2"/>'
    if shape == 'store':
        right, bottom = left + width, top + height
        return (f'<path d="M {left},{top+14} C {left},{top-5} {right},{top-5} {right},{top+14} V {bottom-14} C {right},{bottom+5} {left},{bottom+5} {left},{bottom-14} Z" fill="#fff" stroke="#6a6e73" stroke-width="2"/>'
                f'<path d="M {left},{top+14} C {left},{top+33} {right},{top+33} {right},{top+14}" fill="none" stroke="#6a6e73" stroke-width="2"/>')
    return f'<rect x="{left}" y="{top}" width="{width}" height="{height}" rx="{radius}" fill="#fff" stroke="#6a6e73" stroke-width="2"/>'


def _card_labels(node, shape, x, y, style):
    title, detail = node['title'], node['details']
    if style in ('guide', 'standard'):
        guide = style == 'guide'
        title_width = 22 if guide else 16 if shape == 'decision' else 25
        detail_width = 26 if guide else title_width
        lines = textwrap.wrap(title, title_width)
        details = [part for text in detail for part in textwrap.wrap(text, detail_width)]
        bold_size, spacing = 20, 24
    elif style == 'example':
        lines, details = textwrap.wrap(title, 23), detail
        bold_size, spacing = (19 if shape == 'decision' else 21), 26
    elif style == 'memory':
        lines, details, bold_size, spacing = [title], detail, 22, 27
    else:
        return (f'<text x="{x}" y="{y-8}" text-anchor="middle" dominant-baseline="central" font-size="17" font-weight="600">{escape(title)}</text>'
                f'<text x="{x}" y="{y+16}" text-anchor="middle" dominant-baseline="central" font-size="16">{escape(detail[0])}</text>')
    half = spacing / 2 if style == 'memory' else spacing // 2
    top = y - (len(lines) + len(details) - 1) * half
    if shape == 'store':
        top += 9
    return ''.join(f'<text x="{x}" y="{top+i*spacing}" text-anchor="middle" dominant-baseline="central" font-size="{bold_size if i < len(lines) else 18}" font-weight="{600 if i < len(lines) else 400}">{escape(line)}</text>'
                   for i, line in enumerate([*lines, *details]))


def _card(key, node, element, style):
    x, y = element['at']
    width, height, radius = _BOX_STYLE[style]
    shape = node.get('shape', 'process')
    width = element.get('width', width)
    height = node.get('height', 180 if style == 'guide' and shape == 'decision' else height)
    radius = {'result': 28, 'terminal': 32}.get(shape, radius)
    attrs = f'data-node="{escape(key)}" data-x="{x}" data-y="{y}" data-width="{width}" data-height="{height}"'
    geometry = _geometry(shape, x, y, width, height, radius)
    return f'<g {attrs}>{geometry}{_card_labels(node, shape, x, y, style)}</g>'


def standard_node(key, title, detail, x, y, *, shape='process', w=260, h=112):
    return _card(key, {'title': title, 'details': [detail], 'shape': shape, 'height': h},
                 {'at': (x, y), 'width': w}, 'standard')


def _panel(panel):
    x, y = panel['at']
    text_x, text_y = panel['text_at']
    shape = f'<rect x="{x}" y="{y}" width="{panel["width"]}" height="{panel["height"]}" rx="12" fill="#fff4e5" stroke="#8f5200" stroke-width="2"/>'
    return shape + ''.join(f'<text x="{text_x}" y="{text_y+i*panel["line_spacing"]}" font-size="{24 if i == 0 else 20}" font-weight="{600 if i == 0 else 400}">{escape(line)}</text>'
                           for i, line in enumerate(panel['lines']))


def _element(element, diagram):
    if 'node' in element:
        key = element['node']
        return _card(key, diagram['nodes'][key], element, diagram['style'])
    if 'from' in element:
        return edge(element['from'], element['to'], element['path'], element.get('label'), element.get('label_at'))
    if 'separator' in element:
        x1, y1, x2, y2 = element['separator']
        return f'<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" stroke="#6a6e73" stroke-width="1.5" stroke-dasharray="7 7"/>'
    if 'panel' in element:
        return _panel(element['panel'])
    x, y = element['at']
    return f'<text x="{x}" y="{y}" text-anchor="middle" font-size="{element.get("size", 18)}" font-weight="600">{escape(element["label"])}</text>'


def render_layout(kind, narrow=False):
    diagram = _LAYOUTS[kind]
    layout = diagram['narrow' if narrow else 'wide']
    return layout['width'], layout['height'], ''.join(_element(element, diagram) for element in layout['elements'])
