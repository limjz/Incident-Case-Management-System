"""Shared Jinja2 templates object. Autoescape is always on."""
from pathlib import Path

import jinja2
from fastapi.templating import Jinja2Templates

TEMPLATE_DIR = Path(__file__).parent / "templates"

_env = jinja2.Environment(
    loader=jinja2.FileSystemLoader(TEMPLATE_DIR),
    autoescape=True,  # never turn this off
)
templates = Jinja2Templates(env=_env)
