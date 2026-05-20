# Copyright 2024 Canonical Ltd.
# See LICENSE file for licensing details.
import json
from unittest.mock import MagicMock, PropertyMock, patch

import pytest
import scenario
from ops import ActiveStatus, BlockedStatus

from charm import EnvoyIngressCharm
from models import (
    BackendRef,
    HTTPPathMatch,
    HTTPRouteMatch,
    RequestRedirectFilter,
    RequestRedirectSpec,
)
from tests.unit.test_gateway import generate_certificates_relation
from utils import HTTPRoute, RouteInfo, get_unauthenticated_paths


def create_test_http_routes(routes_info, with_tls=False):
    """Create normalized HTTPRoute list for testing."""
    http_routes = []
    for route_info in routes_info:
        if with_tls:
            # When TLS is enabled, HTTP route (port 80) should be a redirect
            http_routes.append(
                HTTPRoute(
                    name=route_info["service_name"],
                    listener_port=80,
                    listener_protocol="HTTP",
                    namespace=route_info["namespace"],
                    source_app=route_info["service_name"],
                    source_relation="ingress",
                    matches=[
                        HTTPRouteMatch(
                            path=HTTPPathMatch(type="PathPrefix", value=route_info["prefix"])
                        )
                    ],
                    backend_refs=[],  # Redirects don't have backends
                    filters=[
                        RequestRedirectFilter(
                            requestRedirect=RequestRedirectSpec(scheme="https", statusCode=301)
                        )
                    ],
                )
            )
            # HTTPS route on port 443 with actual backend
            http_routes.append(
                HTTPRoute(
                    name=route_info["service_name"] + "-https",
                    listener_port=443,
                    listener_protocol="HTTPS",
                    namespace=route_info["namespace"],
                    source_app=route_info["service_name"],
                    source_relation="ingress",
                    matches=[
                        HTTPRouteMatch(
                            path=HTTPPathMatch(type="PathPrefix", value=route_info["prefix"])
                        )
                    ],
                    backend_refs=[
                        BackendRef(
                            name=route_info["service_name"],
                            port=route_info["port"],
                            namespace=route_info["namespace"],
                        )
                    ],
                    filters=[],
                )
            )
        else:
            # Without TLS, just create normal HTTP route on port 80
            http_routes.append(
                HTTPRoute(
                    name=route_info["service_name"],
                    listener_port=80,
                    listener_protocol="HTTP",
                    namespace=route_info["namespace"],
                    source_app=route_info["service_name"],
                    source_relation="ingress",
                    matches=[
                        HTTPRouteMatch(
                            path=HTTPPathMatch(type="PathPrefix", value=route_info["prefix"])
                        )
                    ],
                    backend_refs=[
                        BackendRef(
                            name=route_info["service_name"],
                            port=route_info["port"],
                            namespace=route_info["namespace"],
                        )
                    ],
                    filters=[],
                )
            )
    return http_routes


def generate_ingress_relation_data(
    name, model, port=80, ip="1.2.3.4", host=None, strip_prefix=False, endpoint="ingress"
):
    if host is None:
        host = f"{name}.example.com"
    return scenario.Relation(
        endpoint=endpoint,
        interface="ingress",
        remote_app_name=name,
        remote_app_data={
            "name": json.dumps(name),
            "model": json.dumps(model),
            "port": json.dumps(port),
            "strip-prefix": json.dumps(strip_prefix),
        },
        remote_units_data={
            0: {
                "host": json.dumps(host),
                "ip": json.dumps(ip),
            },
        },
    )


@pytest.mark.parametrize(
    "routes, expected_ingressed_prefixes",
    [
        # no relations
        ([], []),
        # with a single relation that has all data
        (
            [
                RouteInfo(
                    service_name="remote-app0",
                    namespace="remote-model0",
                    port=1234,
                    strip_prefix=False,
                    prefix="/path0",
                ),
            ],
            ["/path0"],
        ),
        # with multiple relations that have all data
        (
            [
                RouteInfo(
                    service_name="remote-app0",
                    namespace="remote-model0",
                    port=1234,
                    strip_prefix=False,
                    prefix="/path0",
                ),
                RouteInfo(
                    service_name="remote-app1",
                    namespace="remote-model1",
                    port=1234,
                    strip_prefix=False,
                    prefix="/path1",
                ),
            ],
            [
                "/path0",
                "/path1",
            ],
        ),
    ],
)
@patch(
    "charm.EnvoyIngressCharm._ingress_url", new_callable=PropertyMock, return_value="example.com"
)
def test_sync_ingress_resources(
    _mock_ingress_url,
    routes,
    expected_ingressed_prefixes,
    envoy_ingress_charm,
    envoy_ingress_context,
):
    """Test that the _sync_ingress_resources constructs HTTP routes when TLS is not configured."""
    mock_ingress_manager = MagicMock()
    mock_ingress_manager_factory = MagicMock(return_value=mock_ingress_manager)

    with patch.object(EnvoyIngressCharm, "_is_ready"), envoy_ingress_context(
        envoy_ingress_context.on.update_status(),
        state=scenario.State(leader=True),
    ) as manager:
        charm: EnvoyIngressCharm = manager.charm
        charm._get_ingress_route_resource_manager = mock_ingress_manager_factory

        http_routes = create_test_http_routes(routes)
        charm._sync_ingress_resources(http_routes=http_routes)

        mock_ingress_manager.reconcile.assert_called_once()
        ingress_resources = mock_ingress_manager.reconcile.call_args[0][0]

        assert len(ingress_resources) == len(expected_ingressed_prefixes)

        for route, prefix in zip(ingress_resources, expected_ingressed_prefixes):
            assert len(route.spec["parentRefs"]) == 1
            assert route.spec["parentRefs"][0]["sectionName"] == "http-80"
            assert route.spec["rules"][0]["matches"][0]["path"]["value"] == prefix


@pytest.mark.parametrize(
    "routes, n_routes_expected",
    [
        ([], 0),
        (
            [
                RouteInfo(
                    service_name="remote-app0",
                    namespace="remote-model0",
                    port=1234,
                    strip_prefix=False,
                    prefix="/path0",
                ),
            ],
            2,
        ),
        (
            [
                RouteInfo(
                    service_name="remote-app0",
                    namespace="remote-model0",
                    port=1234,
                    strip_prefix=False,
                    prefix="/path0",
                ),
                RouteInfo(
                    service_name="remote-app1",
                    namespace="remote-model1",
                    port=1234,
                    strip_prefix=False,
                    prefix="/path1",
                ),
            ],
            4,
        ),
    ],
)
@patch(
    "charm.EnvoyIngressCharm._ingress_url", new_callable=PropertyMock, return_value="example.com"
)
def test_sync_ingress_resources_with_tls(
    _mock_ingress_url,
    routes,
    n_routes_expected,
    envoy_ingress_charm,
    envoy_ingress_context,
):
    """Test that HTTP redirect and HTTPS routes are created when TLS is configured."""
    mock_krm = MagicMock()
    mock_krm_factory = MagicMock(return_value=mock_krm)

    with patch.object(EnvoyIngressCharm, "_is_ready"), envoy_ingress_context(
        envoy_ingress_context.on.update_status(),
        state=scenario.State(
            relations=[generate_certificates_relation(subject="example.com")["relation"]],
            leader=True,
        ),
    ) as manager:
        charm: EnvoyIngressCharm = manager.charm
        charm._get_ingress_route_resource_manager = mock_krm_factory
        http_routes = create_test_http_routes(routes, with_tls=True)
        charm._sync_ingress_resources(http_routes=http_routes)

        charm._get_ingress_route_resource_manager().reconcile.assert_called_once()
        resources = charm._get_ingress_route_resource_manager().reconcile.call_args[0][0]

        assert len(resources) == n_routes_expected
        for route in resources:
            if route.spec["parentRefs"][0]["sectionName"] == "http-80":
                assert len(route.spec["rules"]) == 1
                assert len(route.spec["rules"][0]["filters"]) == 1
                assert route.spec["rules"][0]["filters"][0]["type"] == "RequestRedirect"
            elif route.spec["parentRefs"][0]["sectionName"] == "https-443":
                assert len(route.spec["parentRefs"]) == 1
                assert route.spec["parentRefs"][0]["sectionName"] == "https-443"


@pytest.mark.parametrize(
    "ingress_relations, paths_expected",
    [
        ([], {}),
        (
            [generate_ingress_relation_data("remote-app0", "remote-model0")],
            {("remote-app0", "ingress"): ["/remote-model0-remote-app0"]},
        ),
        (
            [
                generate_ingress_relation_data("remote-app0", "remote-model0"),
                generate_ingress_relation_data("remote-app1", "remote-model1"),
                generate_ingress_relation_data("remote-app2", "remote-model2"),
            ],
            {
                ("remote-app0", "ingress"): ["/remote-model0-remote-app0"],
                ("remote-app1", "ingress"): ["/remote-model1-remote-app1"],
                ("remote-app2", "ingress"): ["/remote-model2-remote-app2"],
            },
        ),
        (
            [
                generate_ingress_relation_data("remote-app0", "remote-model0"),
                generate_ingress_relation_data(
                    "remote-app1", "remote-model1", endpoint="ingress-unauthenticated"
                ),
                generate_ingress_relation_data("remote-app2", "remote-model2"),
            ],
            {
                ("remote-app0", "ingress"): ["/remote-model0-remote-app0"],
                ("remote-app1", "ingress-unauthenticated"): ["/remote-model1-remote-app1"],
                ("remote-app2", "ingress"): ["/remote-model2-remote-app2"],
            },
        ),
    ],
)
@patch(
    "charm.EnvoyIngressCharm._ingress_url", new_callable=PropertyMock, return_value="example.com"
)
def test_get_routes(
    _mock_ingress_url,
    ingress_relations,
    paths_expected,
    envoy_ingress_charm,
    envoy_ingress_context,
):
    """Test that .get_routes returns the expected routes for given ingress relations."""
    with patch.object(EnvoyIngressCharm, "_is_ready"), envoy_ingress_context(
        envoy_ingress_context.on.update_status(),
        state=scenario.State(
            relations=ingress_relations,
            leader=True,
        ),
    ) as manager:
        charm: EnvoyIngressCharm = manager.charm
        routes = charm._get_routes()

        path_map_actual = {
            k: [r["prefix"] for r in route_data["routes"]] for k, route_data in routes.items()
        }
        assert path_map_actual == paths_expected


@pytest.mark.parametrize(
    "application_route_data, unauthenticated_paths_expected",
    [
        ({}, []),
        (
            {
                ("remote-app0", "ingress-unauthenticated"): {
                    "routes": [{"prefix": "/remote-model0-remote-app0"}],
                },
            },
            ["/remote-model0-remote-app0", "/remote-model0-remote-app0/*"],
        ),
        (
            {
                ("remote-app0", "ingress-unauthenticated"): {
                    "routes": [{"prefix": "/remote-model0-remote-app0"}],
                },
                ("remote-app1", "ingress-unauthenticated"): {
                    "routes": [{"prefix": "/remote-model1-remote-app1"}],
                },
            },
            [
                "/remote-model0-remote-app0",
                "/remote-model0-remote-app0/*",
                "/remote-model1-remote-app1",
                "/remote-model1-remote-app1/*",
            ],
        ),
        (
            {
                ("remote-app0", "ingress"): {
                    "routes": [{"prefix": "/remote-model0-remote-app0"}],
                },
                ("remote-app1", "ingress-unauthenticated"): {
                    "routes": [{"prefix": "/remote-model1-remote-app1"}],
                },
                ("remote-app2", "ingress-unauthenticated"): {
                    "routes": [{"prefix": "/remote-model2-remote-app2"}],
                },
            },
            [
                "/remote-model1-remote-app1",
                "/remote-model1-remote-app1/*",
                "/remote-model2-remote-app2",
                "/remote-model2-remote-app2/*",
            ],
        ),
    ],
)
def test_get_unauthenticated_paths(application_route_data, unauthenticated_paths_expected):
    """Test that unauthenticated paths are extracted correctly."""
    unauthenticated_paths_actual = get_unauthenticated_paths(application_route_data)
    assert sorted(unauthenticated_paths_actual) == sorted(unauthenticated_paths_expected)


@pytest.mark.parametrize(
    "ingress_relations, expected_ingress_data_sent, expected_final_status",
    [
        (
            (
                generate_ingress_relation_data("remote-app0", "remote-model0"),
                generate_ingress_relation_data(
                    "remote-app1", "remote-model1", endpoint="ingress-unauthenticated"
                ),
            ),
            (
                {"ingress": json.dumps({"url": "http://example.com/remote-model0-remote-app0"})},
                {"ingress": json.dumps({"url": "http://example.com/remote-model1-remote-app1"})},
            ),
            ActiveStatus,
        ),
        (
            (
                generate_ingress_relation_data("remote-app0", "remote-model0"),
                generate_ingress_relation_data(
                    "remote-app1", "remote-model1", endpoint="ingress-unauthenticated"
                ),
                generate_ingress_relation_data("remote-app2", "remote-model2"),
                generate_ingress_relation_data(
                    "remote-app2", "remote-model2", endpoint="ingress-unauthenticated"
                ),
            ),
            (
                {"ingress": json.dumps({"url": "http://example.com/remote-model0-remote-app0"})},
                {"ingress": json.dumps({"url": "http://example.com/remote-model1-remote-app1"})},
                {},  # removed because it is a duplicate
                {},  # removed because it is a duplicate
            ),
            BlockedStatus,
        ),
    ],
)
@patch("charm.EnvoyIngressCharm._is_ready", return_value=True)
@patch(
    "charm.EnvoyIngressCharm._ingress_url", new_callable=PropertyMock, return_value="example.com"
)
def test_ingress_e2e(
    _mock_ingress_url,
    _mock_is_ready,
    ingress_relations,
    expected_ingress_data_sent,
    expected_final_status,
    envoy_ingress_charm,
    envoy_ingress_context,
):
    """Test end-to-end operation of the charm with ingress relations."""
    state_out = envoy_ingress_context.run(
        envoy_ingress_context.on.config_changed(),
        state=scenario.State(
            relations=ingress_relations,
            leader=True,
            containers=[
                scenario.Container(
                    "metrics-proxy",
                    can_connect=True,
                )
            ],
        ),
    )

    for i, relation in enumerate(ingress_relations):
        assert state_out.get_relation(relation.id).local_app_data == expected_ingress_data_sent[i]

    assert isinstance(state_out.unit_status, expected_final_status)
