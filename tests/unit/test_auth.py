# Copyright 2025 Canonical Ltd.
# See LICENSE file for licensing details.
import json
from unittest.mock import patch

import pytest
import scenario
from ops import ActiveStatus, BlockedStatus

from charm import EnvoyIngressCharm


@pytest.mark.parametrize(
    "forward_auth_relation, expected_decision",
    [
        # When a forward-auth relation exists, its decisions address should be used.
        (
            scenario.Relation(
                endpoint="forward-auth",
                interface="forward_auth",
                remote_app_data={
                    "decisions_address": "http://auth-service:80",
                    "app_names": json.dumps(["my-app"]),
                    "headers": json.dumps([]),
                },
            ),
            "http://auth-service:80",
        ),
        # When no forward-auth relation exists, expected decision remains None.
        (None, None),
    ],
)
@patch.object(EnvoyIngressCharm, "_sync_security_policy")
@patch.object(EnvoyIngressCharm, "_setup_proxy_pebble_service")
@patch.object(EnvoyIngressCharm, "_is_ready", return_value=True)
def test_security_policy_setup(
    mock_is_ready,
    mock_setup,
    mock_sync,
    forward_auth_relation,
    expected_decision,
    envoy_ingress_charm,
    envoy_ingress_context,
):
    """Test external auth configuration setup via Envoy Gateway SecurityPolicy."""
    relations = []
    if forward_auth_relation:
        relations.append(forward_auth_relation)

    state = scenario.State(relations=relations, leader=True)
    out = envoy_ingress_context.run(envoy_ingress_context.on.config_changed(), state)

    # forward_auth_headers will be None because the test fixture has empty headers
    mock_sync.assert_called_once_with(expected_decision, None)
    assert isinstance(out.unit_status, ActiveStatus)
    assert out.unit_status.message.startswith("Serving at")


def test_auth_incomplete(
    envoy_ingress_charm,
    envoy_ingress_context,
):
    """Test that charm goes blocked when forward-auth relation exists but no decisions address."""
    forward_auth_relation = scenario.Relation(
        endpoint="forward-auth",
        interface="forward_auth",
        remote_app_data={},  # forward-auth relation has empty data
    )

    state = scenario.State(relations=[forward_auth_relation], leader=True)

    with patch.object(envoy_ingress_charm, "_remove_gateway_resources") as mock_remove:
        out = envoy_ingress_context.run(envoy_ingress_context.on.config_changed(), state)
        assert isinstance(out.unit_status, BlockedStatus)
        assert out.unit_status.message == "Authentication configuration incomplete; ingress is disabled."
        mock_remove.assert_called_once()


def test_construct_security_policy(
    envoy_ingress_charm,
    envoy_ingress_context,
):
    """Test that _construct_security_policy creates a valid Envoy Gateway SecurityPolicy."""
    with patch.object(EnvoyIngressCharm, "_is_ready"), envoy_ingress_context(
        envoy_ingress_context.on.update_status(),
        state=scenario.State(leader=True),
    ) as manager:
        charm: EnvoyIngressCharm = manager.charm

        policy = charm._construct_security_policy(
            decisions_address="http://oauth2-proxy.auth-ns.svc.cluster.local:4180/oauth2/auth",
            headers=["authorization", "cookie"],
        )

        assert policy.spec["targetRefs"][0]["kind"] == "Gateway"
        assert policy.spec["targetRefs"][0]["name"] == charm.app.name
        assert policy.spec["extAuth"]["http"]["backendRef"]["name"] == "oauth2-proxy"
        assert policy.spec["extAuth"]["http"]["backendRef"]["namespace"] == "auth-ns"
        assert policy.spec["extAuth"]["http"]["backendRef"]["port"] == 4180
        assert policy.spec["extAuth"]["http"]["path"] == "/oauth2/auth"
        assert policy.spec["extAuth"]["http"]["headersToBackend"] == ["authorization", "cookie"]


def test_construct_security_policy_default_headers(
    envoy_ingress_charm,
    envoy_ingress_context,
):
    """Test that default headers are used when none are provided."""
    with patch.object(EnvoyIngressCharm, "_is_ready"), envoy_ingress_context(
        envoy_ingress_context.on.update_status(),
        state=scenario.State(leader=True),
    ) as manager:
        charm: EnvoyIngressCharm = manager.charm

        policy = charm._construct_security_policy(
            decisions_address="http://auth-service:80",
            headers=None,
        )

        # Default headers should include common auth-related headers
        headers = policy.spec["extAuth"]["http"]["headersToBackend"]
        assert "authorization" in headers
        assert "cookie" in headers
