"""Service health endpoint."""

from flask import Blueprint, jsonify


health_routes = Blueprint("health_routes", __name__)


@health_routes.get("/api/health")
@health_routes.get("/health")
def health():
    return jsonify(success=True, status="ok")
