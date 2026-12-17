# Vercel entry point: exposes the WSGI app from server/app.py.
# Vercel's Python runtime looks for a WSGI callable named `app` here.
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "server"))

from app import app  # noqa: E402  (WSGI callable)
