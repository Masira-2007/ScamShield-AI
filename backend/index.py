"""Vercel WSGI entry point for the ScamShield AI Flask API."""

from app import create_app

app = create_app()
