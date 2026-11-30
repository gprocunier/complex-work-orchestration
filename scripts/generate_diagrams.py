#!/usr/bin/env python3
"""Generate local SVG flowcharts and their responsive, text-equivalent figures."""
from __future__ import annotations

import argparse
from html import escape
import json
from pathlib import Path
import re
import sys

from diagram_layouts import edge, layout_kinds, render_layout, standard_node as node
from site_diagram_theme import svg_theme_style
from example_diagrams import EXAMPLE_KINDS
from guide_diagrams import GUIDE_KINDS

ROOT = Path(__file__).resolve().parents[1]
AUTHORED_KINDS = layout_kinds()


def sequence(diagram, narrow):
    width = 320 if narrow else 680
    positions = []
    for i in range(len(diagram['nodes'])):
        row, col = (i, 0) if narrow else divmod(i, 2)
        x = 160 if narrow else (160 if (col == 0) == (row % 2 == 0) else 520)
        positions.append((x, 80 + row * 180))
    paths = []
    for i, ((x1, y1), (x2, y2)) in enumerate(zip(positions, positions[1:])):
        if y1 == y2:
            direction = 1 if x2 > x1 else -1
            path = f'M {x1 + direction * 130},{y1} H {x2 - direction * 136}'
        else:
            path = f'M {x1},{y1+56} V {y2-62}'
        paths.append(edge(str(i), str(i + 1), path))
    nodes = [node(str(i), n['title'], n['detail'], x, y,
                  shape='terminal' if i in (0, len(positions)-1) else 'process')
             for i, (n, (x, y)) in enumerate(zip(diagram['nodes'], positions))]
    return width, positions[-1][1] + 80, ''.join(paths + nodes)


def render(diagram, narrow=False):
    kind = diagram['kind']
    width, height, body = render_layout(kind, narrow) if kind in AUTHORED_KINDS else sequence(diagram, narrow)
    marker = ('<marker id="arrow" markerUnits="userSpaceOnUse" viewBox="0 0 8 8" refX="8" refY="4" markerWidth="8" markerHeight="8" orient="auto-start-reverse"><path d="M 0 0 L 8 4 L 0 8 z" fill="#a60000"/></marker>' if diagram['kind'] in {'purpose-preserving', 'durable-recovery'} | EXAMPLE_KINDS | GUIDE_KINDS else
              '<marker id="arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M 0 0 L 10 5 L 0 10 z" fill="#a60000"/></marker>')
    font_family = 'DejaVu Sans, sans-serif' if diagram['kind'] in {'durable-recovery'} | EXAMPLE_KINDS | GUIDE_KINDS else 'system-ui, sans-serif'
    svg = f'''<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}" role="img" aria-labelledby="title desc" font-family="{font_family}" fill="#151515">
  <title id="title">{escape(diagram['title'])}</title>
  <desc id="desc">{escape(diagram['description'])}</desc>
  {svg_theme_style("flow")}
  <defs>{marker}</defs>
  {body}
</svg>
'''
    return svg, width, height


def figure(slug, diagram):
    _, wide_w, wide_h = render(diagram)
    _, narrow_w, narrow_h = render(diagram, True)
    anchor = f' id="{escape(slug, quote=True)}"' if diagram['kind'] in EXAMPLE_KINDS | GUIDE_KINDS else ''
    equivalent = ''
    if diagram['kind'] in GUIDE_KINDS:
        steps = diagram.get('text_equivalent')
        if not isinstance(steps, list) or not steps or not all(isinstance(s, str) and s.strip() for s in steps):
            raise ValueError(f'{slug}: guide diagrams require a detailed text equivalent')
        equivalent = ('\n            <details class="diagram-text"><summary>Read the diagram as text</summary><ul>' +
                      ''.join(f'<li>{escape(step)}</li>' for step in steps) + '</ul></details>')
    return f'''<!-- diagram:{slug} -->
            <figure{anchor} class="{escape(diagram.get('figure_class', 'flowchart'), quote=True)}">
              <picture>
                <source media="{escape(diagram.get('narrow_media', '(max-width: 40rem)'), quote=True)}" srcset="./diagrams/{slug}-narrow.svg" width="{narrow_w}" height="{narrow_h}">
                <img src="./diagrams/{slug}.svg" width="{wide_w}" height="{wide_h}" alt="{escape(diagram['title'], quote=True)} flowchart. Text equivalent follows." loading="lazy" decoding="async">
              </picture>
              <figcaption>{escape(diagram['description'])}</figcaption>
            </figure>{equivalent}
            <!-- /diagram:{slug} -->'''


def figure_pages(diagram):
    additional = diagram.get('additional_pages', [])
    if not isinstance(additional, list) or not all(isinstance(p, str) for p in additional):
        raise ValueError('additional_pages must be a list of page names')
    pages = [diagram['page'], *additional]
    if len(pages) != len(set(pages)) or not all(re.fullmatch(r'[a-z][a-z0-9-]*\.html', p) for p in pages):
        raise ValueError('figure pages must be unique local HTML page names')
    return pages


def outputs(root=ROOT, *, source_pages=False):
    diagrams = json.loads((root / 'docs/diagrams/flows.json').read_text(encoding='utf-8'))
    expected = {}
    for slug, diagram in diagrams.items():
        if not re.fullmatch(r'[a-z][a-z0-9-]*', slug):
            raise ValueError(f'Invalid diagram name: {slug}')
        for narrow in (False, True):
            path = root / 'docs/diagrams' / f'{slug}{"-narrow" if narrow else ""}.svg'
            expected[path] = render(diagram, narrow)[0]
        for page_name in figure_pages(diagram):
            page = (root / 'docs/src' / page_name).with_suffix('.md') if source_pages else root / 'docs' / page_name
            source = expected.get(page, page.read_text(encoding='utf-8'))
            pattern = rf'<!-- diagram:{slug} -->.*?<!-- /diagram:{slug} -->'
            source, count = re.subn(pattern, lambda _: figure(slug, diagram), source, flags=re.S)
            if count != 1:
                raise ValueError(f'{page.name}: expected exactly one diagram marker for {slug}; found {count}')
            expected[page] = source
    return expected


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument('--write', action='store_true')
    modes.add_argument('--check', action='store_true')
    args = parser.parse_args(argv)
    changed = []
    for path, source in outputs(source_pages=args.write).items():
        if not path.exists() or path.read_text(encoding='utf-8') != source:
            changed.append(path.relative_to(ROOT))
            if args.write:
                path.write_text(source, encoding='utf-8')
    if changed:
        print(('Updated' if args.write else 'Stale') + ' diagram outputs: ' + ', '.join(map(str, changed)))
    else:
        print('SVG diagrams and responsive figures are current.')
    return int(bool(changed) and not args.write)


if __name__ == '__main__':
    sys.exit(main())
