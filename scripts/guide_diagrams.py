"""Guide diagram layouts and their existing renderer entry."""

from diagram_layouts import layout_kinds, render_layout as render_guide

GUIDE_KINDS = layout_kinds('guide')
__all__ = ['GUIDE_KINDS', 'render_guide']
