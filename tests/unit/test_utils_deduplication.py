# Copyright 2024 Canonical Ltd.
# See LICENSE file for licensing details.

"""Tests for utils.py deduplication functions."""

from models import BackendRef, HTTPPathMatch, HTTPRouteMatch
from utils import clear_conflicting_routes, deduplicate_http_routes


def test_deduplicate_http_routes_no_conflicts():
    """Test HTTP route deduplication when no conflicts exist."""
    all_http_routes = [
        {
            "name": "route1",
            "listener_port": 80,
            "listener_protocol": "HTTP",
            "namespace": "model1",
            "source_app": "app1",
            "source_relation": "ingress",
            "matches": [HTTPRouteMatch(path=HTTPPathMatch(type="PathPrefix", value="/api"))],
            "backend_refs": [BackendRef(name="svc1", port=8080, namespace="model1")],
            "filters": [],
        },
        {
            "name": "route2",
            "listener_port": 80,
            "listener_protocol": "HTTP",
            "namespace": "model1",
            "source_app": "app1",
            "source_relation": "ingress",
            "matches": [HTTPRouteMatch(path=HTTPPathMatch(type="PathPrefix", value="/api"))],
            "backend_refs": [BackendRef(name="svc1", port=8080, namespace="model1")],
            "filters": [],
        },
        {
            "name": "route3",
            "listener_port": 80,
            "listener_protocol": "HTTP",
            "namespace": "model2",
            "source_app": "app2",
            "source_relation": "ingress",
            "matches": [HTTPRouteMatch(path=HTTPPathMatch(type="PathPrefix", value="/users"))],
            "backend_refs": [BackendRef(name="svc2", port=8080, namespace="model2")],
            "filters": [],
        },
    ]

    valid_routes, apps_to_clear = deduplicate_http_routes(all_http_routes)

    # No conflicts: same app can have duplicate paths, different apps have different paths
    assert len(apps_to_clear) == 0
    assert len(valid_routes) == 3


def test_deduplicate_http_routes_with_conflicts():
    """Test HTTP route deduplication when conflicts exist."""
    all_http_routes = [
        {
            "name": "route1",
            "listener_port": 80,
            "listener_protocol": "HTTP",
            "namespace": "model1",
            "source_app": "app1",
            "source_relation": "ingress",
            "matches": [HTTPRouteMatch(path=HTTPPathMatch(type="PathPrefix", value="/api"))],
            "backend_refs": [BackendRef(name="svc1", port=8080, namespace="model1")],
            "filters": [],
        },
        {
            "name": "route2",
            "listener_port": 80,
            "listener_protocol": "HTTP",
            "namespace": "model2",
            "source_app": "app2",
            "source_relation": "ingress",
            "matches": [HTTPRouteMatch(path=HTTPPathMatch(type="PathPrefix", value="/api"))],
            "backend_refs": [BackendRef(name="svc2", port=8080, namespace="model2")],
            "filters": [],
        },
        {
            "name": "route3",
            "listener_port": 80,
            "listener_protocol": "HTTP",
            "namespace": "model3",
            "source_app": "app3",
            "source_relation": "ingress",
            "matches": [HTTPRouteMatch(path=HTTPPathMatch(type="PathPrefix", value="/users"))],
            "backend_refs": [BackendRef(name="svc3", port=8080, namespace="model3")],
            "filters": [],
        },
    ]

    valid_routes, apps_to_clear = deduplicate_http_routes(all_http_routes)

    # Conflict: app1 and app2 both want /api on HTTP:80
    assert len(apps_to_clear) > 0
    assert ("app1", "ingress") in apps_to_clear
    assert ("app2", "ingress") in apps_to_clear
    assert ("app3", "ingress") not in apps_to_clear

    # Only route3 (/users) should remain
    assert len(valid_routes) == 1
    assert valid_routes[0]["matches"][0].path.value == "/users"


def test_clear_conflicting_routes():
    """Test clearing conflicting routes from original data structures."""
    application_route_data = {
        ("app1", "ingress"): {
            "handler": None,
            "routes": [{"prefix": "/api", "service_name": "svc1", "port": 8080}],
        },
        ("app2", "ingress"): {
            "handler": None,
            "routes": [{"prefix": "/users", "service_name": "svc2", "port": 8080}],
        },
    }

    apps_to_clear = {("app1", "ingress")}

    clear_conflicting_routes(application_route_data, apps_to_clear)

    assert len(application_route_data[("app1", "ingress")]["routes"]) == 0
    assert len(application_route_data[("app2", "ingress")]["routes"]) == 1
