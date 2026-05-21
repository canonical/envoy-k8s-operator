#!/usr/bin/env python3

# Copyright 2024 Canonical Ltd.
# See LICENSE file for licensing details.

"""Utility functions for envoy-k8s charm.

This module contains normalization, deduplication, and helper functions used by the charm.
Functions here are source-agnostic and work on normalized data structures.
"""

import hashlib
import logging
from collections import defaultdict
from typing import Dict, List, Optional, Set, Tuple, TypedDict

from ops import EventBase

from models import (
    BackendRef,
    HTTPPathMatch,
    HTTPRouteFilter,
    HTTPRouteMatch,
    PathModifier,
    PathModifierType,
    RequestRedirectFilter,
    RequestRedirectSpec,
    URLRewriteFilter,
    URLRewriteSpec,
)

logger = logging.getLogger(__name__)


# ============================================================================
# Constants
# ============================================================================
INGRESS_AUTHENTICATED_NAME = "ingress"
INGRESS_UNAUTHENTICATED_NAME = "ingress-unauthenticated"


# ============================================================================
# Exception Classes
# ============================================================================
class DataValidationError(RuntimeError):
    """Raised when data validation fails on IPU relation data."""


class DisabledCertHandler:
    """A mock CertHandler class that mimics being unavailable."""

    available: bool = False
    server_cert = None
    private_key = None


class RefreshCerts(EventBase):
    """Event raised when the charm wants the certs to be refreshed."""


# ============================================================================
# Adapter Schemas
# ============================================================================
class RouteInfo(TypedDict):
    """Class to hold route information."""

    service_name: str
    namespace: str
    port: int
    strip_prefix: bool
    prefix: Optional[str]


class GatewayListener(TypedDict):
    """Normalized Gateway listener data structure."""

    port: int
    gateway_protocol: str
    tls_secret_name: Optional[str]
    source_app: str


class HTTPRoute(TypedDict):
    """Normalized HTTPRoute data structure.

    All fields use charm models from models.py (K8s Gateway API format).
    """

    name: str
    listener_port: int
    listener_protocol: str  # Gateway protocol ("HTTP" or "HTTPS")
    namespace: str
    source_app: str
    source_relation: str
    matches: List[HTTPRouteMatch]
    backend_refs: List[BackendRef]
    filters: List[HTTPRouteFilter]


# ============================================================================
# Adapters
# ============================================================================
def normalize_ipa_listeners(tls_secret_name: Optional[str]) -> List[GatewayListener]:
    """Normalize IPA listeners to common format.

    IPA always uses standard ports: 80 for HTTP, 443 for HTTPS.

    Args:
        tls_secret_name: Name of TLS secret if TLS is enabled

    Returns:
        List of normalized listeners (http-80, and https-443 if TLS enabled)
    """
    listeners: List[GatewayListener] = [
        GatewayListener(
            port=80,
            gateway_protocol="HTTP",
            tls_secret_name=None,
            source_app="ipa",
        )
    ]

    if tls_secret_name:
        listeners.append(
            GatewayListener(
                port=443,
                gateway_protocol="HTTPS",
                tls_secret_name=tls_secret_name,
                source_app="ipa",
            )
        )

    return listeners


def _create_http_redirect_route(
    service_name: str,
    namespace: str,
    prefix: str,
    source_app: str,
    source_relation: str,
    ingress_app_name: str,
) -> HTTPRoute:
    """Create an HTTP->HTTPS redirect route between the standard http-80 and https-443 listeners.

    Args:
        service_name: Name of the backend service
        namespace: Namespace of the route
        prefix: URL path prefix
        source_app: Source application name
        source_relation: Source relation name
        ingress_app_name: Name of the ingress charm app

    Returns:
        HTTPRoute with RequestRedirect filter
    """
    section_name = "http-80"
    route_name = f"{service_name}-httproute-{section_name}-{ingress_app_name}"

    filters: List[HTTPRouteFilter] = []
    filters.append(
        RequestRedirectFilter(
            requestRedirect=RequestRedirectSpec(scheme="https", statusCode=301)
        )  # https redirection without port spec will always redirect to the standard 443 port.
    )

    return HTTPRoute(
        name=route_name,
        listener_port=80,
        listener_protocol="HTTP",
        namespace=namespace,
        source_app=source_app,
        source_relation=source_relation,
        matches=[HTTPRouteMatch(path=HTTPPathMatch(type="PathPrefix", value=prefix))],
        backend_refs=[],  # No backends for redirect routes
        filters=filters,
    )


def normalize_ipa_routes(
    application_route_data: dict, is_tls_enabled: bool, ingress_app_name: str
) -> List[HTTPRoute]:
    """Normalize IPA routes to common format with complete conversion to charm models.

    Converts IPA raw route data to fully normalized K8s Gateway API format using charm Pydantic models.
    IPA routes are always HTTPRoutes on standard ports (80/443).

    Args:
        application_route_data: Dict mapping (app_name, relation_name) to route data
        is_tls_enabled: Whether TLS is enabled
        ingress_app_name: Name of the ingress charm app (used in route naming)

    Returns:
        List of normalized HTTP routes with charm models (HTTPRouteMatch, BackendRef, HTTPRouteFilter)
    """
    routes: List[HTTPRoute] = []

    for (app_name, relation_name), route_data in application_route_data.items():
        for route in route_data["routes"]:
            # Common data for all routes
            matches = [
                HTTPRouteMatch(path=HTTPPathMatch(type="PathPrefix", value=route["prefix"]))
            ]
            backend_refs = [
                BackendRef(
                    name=route["service_name"],
                    port=route["port"],
                    namespace=route["namespace"],
                )
            ]

            # Build filters for URLRewrite if needed
            filters: List[HTTPRouteFilter] = []
            if route["strip_prefix"]:
                filters.append(
                    URLRewriteFilter(
                        urlRewrite=URLRewriteSpec(
                            path=PathModifier(type=PathModifierType.ReplacePrefixMatch, value="/")
                        )
                    )
                )

            if is_tls_enabled:
                # Create HTTP->HTTPS redirect route
                routes.append(
                    _create_http_redirect_route(
                        service_name=route["service_name"],
                        namespace=route["namespace"],
                        prefix=route["prefix"],
                        source_app=app_name,
                        source_relation=relation_name,
                        ingress_app_name=ingress_app_name,
                    )
                )

                # Create HTTPS route with backends
                section_name = "https-443"
                route_name = f"{route['service_name']}-httproute-{section_name}-{ingress_app_name}"
                routes.append(
                    HTTPRoute(
                        name=route_name,
                        listener_port=443,
                        listener_protocol="HTTPS",
                        namespace=route["namespace"],
                        source_app=app_name,
                        source_relation=relation_name,
                        matches=matches,
                        backend_refs=backend_refs,
                        filters=filters,
                    )
                )
            else:
                # Create HTTP route
                section_name = "http-80"
                route_name = f"{route['service_name']}-httproute-{section_name}-{ingress_app_name}"
                routes.append(
                    HTTPRoute(
                        name=route_name,
                        listener_port=80,
                        listener_protocol="HTTP",
                        namespace=route["namespace"],
                        source_app=app_name,
                        source_relation=relation_name,
                        matches=matches,
                        backend_refs=backend_refs,
                        filters=filters,
                    )
                )

    return routes


# ============================================================================
# Generic Processing Functions (work on normalized data)
# ============================================================================
def deduplicate_listeners(all_listeners: List[GatewayListener]) -> List[GatewayListener]:
    """Merge listeners by deduplicating on (port, gateway_protocol).

    Keeps the first occurrence of each unique (port, protocol) combination.
    This handles cases where multiple sources request the same port.

    For example, given input:
        [
            _GatewayListener(port=80, gateway_protocol="HTTP", source_app="ipa", ...),
            _GatewayListener(port=443, gateway_protocol="HTTPS", source_app="ipa", ...),
            _GatewayListener(port=80, gateway_protocol="HTTP", source_app="app1", ...),  # Duplicate
            _GatewayListener(port=8080, gateway_protocol="HTTP", source_app="app2", ...),
        ]

    This function would return:
        [
            _GatewayListener(port=80, gateway_protocol="HTTP", source_app="ipa", ...),    # First wins
            _GatewayListener(port=443, gateway_protocol="HTTPS", source_app="ipa", ...),
            _GatewayListener(port=8080, gateway_protocol="HTTP", source_app="app2", ...),
        ]

    Args:
        all_listeners: Combined list of all normalized listeners from all sources

    Returns:
        List of unique listeners (first occurrence wins for each unique port/protocol pair)
    """
    seen: Dict[Tuple[int, str], GatewayListener] = {}

    for listener in all_listeners:
        key = (listener["port"], listener["gateway_protocol"])
        if key not in seen:
            seen[key] = listener

    return list(seen.values())


def deduplicate_http_routes(
    all_http_routes: List[HTTPRoute],
) -> Tuple[List[HTTPRoute], Set[Tuple[str, str]]]:
    """Deduplicate HTTP routes by finding conflicts on (listener_port, listener_protocol, path).

    Routes from the same app can share the same path. Routes from different apps cannot.
    When a conflict is detected, ALL routes from ALL conflicting apps are removed.

    What constitutes a conflict:
    - Two or more routes from DIFFERENT apps requesting the same path on the same listener
    - Listener is identified by (port, protocol) combination
    - Path must match exactly

    Non-conflict examples:
    - App A: path="/api" on HTTP:80
      App A: path="/api" on HTTP:80  (same app = OK, multiple routes allowed)
    - App A: path="/api" on HTTP:80
      App B: path="/users" on HTTP:80  (different paths = OK)
    - App A: path="/api" on HTTP:80
      App B: path="/api" on HTTP:8080  (different listeners = OK)

    For example, given input:
        [
            _HTTPRoute(name="r0", listener_port=80, listener_protocol="HTTP",
                      path="/api", source_app="app0", source_relation="ingress"),  # <-- Duplicate /api
            _HTTPRoute(name="r1", listener_port=80, listener_protocol="HTTP",
                      path="/users", source_app="app1", source_relation="ingress"),
            _HTTPRoute(name="r2", listener_port=80, listener_protocol="HTTP",
                      path="/api", source_app="app2", source_relation="ingress"),  # <-- Duplicate /api
            _HTTPRoute(name="r3", listener_port=443, listener_protocol="HTTPS",
                      path="/admin", source_app="app3", source_relation="ingress"),  # <-- Duplicate /admin
            _HTTPRoute(name="r4", listener_port=443, listener_protocol="HTTPS",
                      path="/admin", source_app="app4", source_relation="ingress"),  # <-- Duplicate /admin
        ]

    This function would return:
        (
            [
                _HTTPRoute(...path="/users"...),  # No conflict
            ],
            {("app0", "ingress"), ("app2", "ingress"), ("app3", "ingress"), ("app4", "ingress")},
            True  # has_conflicts
        )

    The routes for /api on HTTP:80 and /admin on HTTPS:443 would be removed because multiple
    apps requested them. The /users route would remain because only one app requested it.

    Note: This function does NOT modify the original data structures. Use clear_conflicting_routes()
    to apply the clearing to the original application_route_data.

    TODO: The caller should set BlockedStatus when has_conflicts is True, since this is a
    user-actionable error.

    Args:
        all_http_routes: Combined list of all normalized HTTP routes from all sources

    Returns:
        Tuple of (valid_routes, apps_to_clear, has_conflicts) where:
        - valid_routes: List of non-conflicting routes
        - apps_to_clear: Set of (app_name, relation_name) tuples that have conflicts
        - has_conflicts: True if any conflicts were detected (caller should set BlockedStatus)
    """
    # Group routes by (listener_port, listener_protocol, path)
    # Extract path from first match in matches list
    route_groups: Dict[Tuple[int, str, str], List[HTTPRoute]] = defaultdict(list)

    for route in all_http_routes:
        # Extract path from first HTTPRouteMatch
        path = route["matches"][0].path.value if route["matches"] else "/"
        key = (route["listener_port"], route["listener_protocol"], path)
        route_groups[key].append(route)

    valid_routes: List[HTTPRoute] = []
    apps_to_clear: Set[Tuple[str, str]] = set()

    for key, routes in route_groups.items():
        # Get unique apps requesting this route
        unique_apps = {(r["source_app"], r["source_relation"]) for r in routes}

        if len(unique_apps) > 1:
            # Conflict detected - multiple apps want the same route
            listener_port, listener_protocol, path = key
            logger.error(
                f"Route conflict detected: Multiple applications requesting "
                f"{listener_protocol}:{listener_port}{path}. "
                f"Conflicting apps: {', '.join(f'{app}/{rel}' for app, rel in unique_apps)}. "
                f"No route will be created for this path."
            )
            # Mark all conflicting apps for clearing
            apps_to_clear.update(unique_apps)
        else:
            # No conflict - keep all routes (may be multiple from same app)
            valid_routes.extend(routes)

    return valid_routes, apps_to_clear


def clear_conflicting_routes(
    application_route_data: Dict,
    apps_to_clear: Set[Tuple[str, str]],
) -> None:
    """Clear routes for applications that have conflicts, modifying the input in place.

    For any app that has ANY conflicting route, ALL of its routes are removed.

    Side effects: Modifies application_route_data in place.

    Args:
        application_route_data: IPA route data dict (modified in place)
        apps_to_clear: Set of (app_name, relation_name) tuples to clear
    """
    for app_name, relation_name in apps_to_clear:
        app_key = (app_name, relation_name)

        if app_key in application_route_data:
            application_route_data[app_key]["routes"] = []
            logger.debug(f"Cleared IPA routes for {app_name}/{relation_name} due to conflict")


# ============================================================================
# Helper Functions
# ============================================================================
def get_unauthenticated_paths(application_route_data):
    """Return a list of the paths requested through the Gateway on the unauthenticated ingress."""
    unauthenticated_paths = []
    for (_, endpoint), route_data in application_route_data.items():
        if endpoint == INGRESS_UNAUTHENTICATED_NAME:
            for route in route_data["routes"]:
                # Ensure subpaths are also unauthenticated by appending /*
                prefix = route["prefix"].rstrip("/")
                unauthenticated_paths.extend([prefix, prefix + "/*"])
    return unauthenticated_paths


def get_relation_by_name_and_app(relations, remote_app_name):
    """Return the relation object associated with a given remote app."""
    for rel in relations:
        if rel.app.name == remote_app_name:
            return rel
    raise KeyError(f"Could not find relation with remote_app_name={remote_app_name}")


def generate_telemetry_labels(app_name: str, model_name: str) -> Dict[str, str]:
    """Generate telemetry labels for the application, ensuring it is always <=63 characters and usually unique.

    The telemetry labels need to be unique for each application in order to prevent one application from scraping
    another's metrics (eg: one charm scraping the workloads of another).  Ideally, this would be done by
    including model_name and app_name in the label key or value, but Kubernetes label keys and values have a 63
    character limit.  This, thus function returns:
    * a label with a key that includes model_name and app_name, if that key is less than 63 characters
    * a label with a key that is truncated to 63 characters but includes a hash of the full model_name and app_name, to
      attempt to ensure uniqueness.

    The hash is included because simply truncating the model or app names may lead to collisions.  Consider if
    a charm is deployed to two different models of names `really-long-model-name1` and `really-long-model-name2`,
    they'd truncate to the same key.  To reduce this risk, we also include a hash of the model and app names which very
    likely differs between two applications.
    """
    key = f"charms.canonical.com/{model_name}.{app_name}.telemetry"
    if len(key) > 63:
        # Truncate the key to fit within the 63-character limit.  Include a hash of the real model_name.app_name to
        # avoid collisions with some other truncated key.
        hash = hashlib.md5(f"{model_name}.{app_name}".encode()).hexdigest()[:10]
        key = f"charms.canonical.com/{model_name[:10]}.{app_name[:10]}.{hash}.telemetry"
    return {
        key: "aggregated",
    }
