# Copyright 2024 Canonical Ltd.
# See LICENSE file for licensing details.

"""Tests for utils.py normalization functions."""

from models import FilterType
from utils import (
    deduplicate_listeners,
    get_unauthenticated_paths,
    normalize_ipa_listeners,
    normalize_ipa_routes,
)


def test_normalize_ipa_listeners_without_tls():
    """Test normalizing IPA listeners without TLS creates single HTTP listener."""
    tls_secret_name = None

    listeners = normalize_ipa_listeners(tls_secret_name)

    assert len(listeners) == 1
    assert listeners[0]["port"] == 80
    assert listeners[0]["gateway_protocol"] == "HTTP"
    assert listeners[0]["tls_secret_name"] is None
    assert listeners[0]["source_app"] == "ipa"


def test_normalize_ipa_listeners_with_tls():
    """Test normalizing IPA listeners with TLS creates HTTP and HTTPS listeners."""
    tls_secret_name = "my-tls-secret"

    listeners = normalize_ipa_listeners(tls_secret_name)

    assert len(listeners) == 2
    http_listener = [listener for listener in listeners if listener["port"] == 80][0]
    https_listener = [listener for listener in listeners if listener["port"] == 443][0]

    assert http_listener["gateway_protocol"] == "HTTP"
    assert http_listener["tls_secret_name"] is None

    assert https_listener["gateway_protocol"] == "HTTPS"
    assert https_listener["tls_secret_name"] == "my-tls-secret"


def test_merge_listeners_with_duplicates():
    """Test merging listeners keeps first occurrence for each port/protocol."""
    listeners = [
        {"port": 80, "gateway_protocol": "HTTP", "tls_secret_name": None, "source_app": "app1"},
        {"port": 80, "gateway_protocol": "HTTP", "tls_secret_name": None, "source_app": "app2"},
        {
            "port": 443,
            "gateway_protocol": "HTTPS",
            "tls_secret_name": "tls",
            "source_app": "app1",
        },
    ]

    merged = deduplicate_listeners(listeners)

    # Should deduplicate port 80 HTTP to a single listener (first one)
    assert len(merged) == 2
    assert merged[0]["port"] == 80
    assert merged[0]["gateway_protocol"] == "HTTP"
    assert merged[0]["source_app"] == "app1"  # First occurrence wins

    assert merged[1]["port"] == 443
    assert merged[1]["gateway_protocol"] == "HTTPS"
    assert merged[1]["source_app"] == "app1"


def test_normalize_ipa_routes_with_strip_prefix():
    """Test normalizing IPA routes includes URLRewrite filter when strip_prefix is True."""
    ipa_relations = {
        ("app1", "ingress"): {
            "routes": [
                {
                    "prefix": "/app1",
                    "service_name": "svc1",
                    "port": 8080,
                    "namespace": "model1",
                    "strip_prefix": True,
                }
            ],
        }
    }
    is_tls_enabled = False
    ingress_app_name = "envoy-k8s"

    http_routes = normalize_ipa_routes(ipa_relations, is_tls_enabled, ingress_app_name)

    assert len(http_routes) == 1
    route = http_routes[0]
    assert route["name"] == "svc1-httproute-http-80-envoy-k8s"
    assert route["listener_port"] == 80
    assert route["listener_protocol"] == "HTTP"
    assert len(route["filters"]) == 1
    assert route["filters"][0].type == FilterType.URLRewrite


def test_normalize_ipa_routes_with_tls_creates_redirect():
    """Test normalizing IPA routes with TLS creates redirect and HTTPS routes."""
    ipa_relations = {
        ("app1", "ingress"): {
            "routes": [
                {
                    "prefix": "/app1",
                    "service_name": "svc1",
                    "port": 8080,
                    "namespace": "model1",
                    "strip_prefix": True,
                }
            ],
        }
    }
    is_tls_enabled = True
    ingress_app_name = "envoy-k8s"

    http_routes = normalize_ipa_routes(ipa_relations, is_tls_enabled, ingress_app_name)

    # Should create 2 routes: HTTP redirect + HTTPS actual
    assert len(http_routes) == 2

    # First route should be HTTP redirect
    redirect_route = http_routes[0]
    assert redirect_route["name"] == "svc1-httproute-http-80-envoy-k8s"
    assert redirect_route["listener_port"] == 80
    assert redirect_route["listener_protocol"] == "HTTP"
    assert len(redirect_route["backend_refs"]) == 0
    assert len(redirect_route["filters"]) == 1
    assert redirect_route["filters"][0].type == FilterType.RequestRedirect
    assert redirect_route["filters"][0].requestRedirect.scheme == "https"
    assert redirect_route["filters"][0].requestRedirect.statusCode == 301

    # Second route should be HTTPS with backends
    https_route = http_routes[1]
    assert https_route["name"] == "svc1-httproute-https-443-envoy-k8s"
    assert https_route["listener_port"] == 443
    assert https_route["listener_protocol"] == "HTTPS"
    assert len(https_route["backend_refs"]) == 1
    assert https_route["backend_refs"][0].name == "svc1"
    assert https_route["backend_refs"][0].port == 8080
    assert len(https_route["filters"]) == 1
    assert https_route["filters"][0].type == FilterType.URLRewrite


def test_get_unauthenticated_paths():
    """Test extracting unauthenticated paths from IPA includes wildcard suffixes."""
    application_route_data = {
        ("app1", "ingress-unauthenticated"): {
            "routes": [{"prefix": "/public"}],
        },
    }

    paths = get_unauthenticated_paths(application_route_data)

    assert "/public" in paths
    assert "/public/*" in paths
