#!/usr/bin/env python3

# Copyright 2024 Canonical Ltd.
# See LICENSE file for licensing details.

"""Envoy Gateway Ingress Charm."""

import ipaddress
import logging
import re
import time
from typing import Any, Dict, List, Optional, cast
from urllib.parse import urlparse

from charmed_service_mesh_helpers.interfaces import GatewayMetadata, GatewayMetadataProvider
from charms.oauth2_proxy_k8s.v0.forward_auth import ForwardAuthRequirer, ForwardAuthRequirerConfig
from charms.observability_libs.v1.cert_handler import CertHandler
from charms.prometheus_k8s.v0.prometheus_scrape import MetricsEndpointProvider
from charms.tempo_coordinator_k8s.v0.charm_tracing import trace_charm
from charms.tempo_coordinator_k8s.v0.tracing import TracingEndpointRequirer
from charms.traefik_k8s.v2.ingress import IngressPerAppProvider as IPAv2
from charms.traefik_k8s.v2.ingress import IngressPerAppRequirer
from lightkube.core.client import Client
from lightkube.core.exceptions import ApiError
from lightkube.generic_resource import create_global_resource, create_namespaced_resource
from lightkube.models.meta_v1 import ObjectMeta
from lightkube.resources.apps_v1 import Deployment
from lightkube.resources.core_v1 import Secret, Service
from lightkube.types import PatchType
from lightkube_extensions.batch import KubernetesResourceManager, create_charm_default_labels
from ops import BlockedStatus, CollectStatusEvent, main
from ops.charm import CharmBase
from ops.model import ActiveStatus, MaintenanceStatus, WaitingStatus
from ops.pebble import ChangeError, Layer

from models import (
    AllowedRoutes,
    GatewayResource,
    GatewaySpec,
    GatewayTLSConfig,
    HTTPRouteResource,
    HTTPRouteResourceSpec,
    HTTPRouteRule,
    Listener,
    Metadata,
    ParentRef,
    SecretObjectReference,
)
from utils import (
    INGRESS_AUTHENTICATED_NAME,
    INGRESS_UNAUTHENTICATED_NAME,
    DisabledCertHandler,
    GatewayListener,
    HTTPRoute,
    RefreshCerts,
    RouteInfo,
    clear_conflicting_routes,
    deduplicate_http_routes,
    deduplicate_listeners,
    generate_telemetry_labels,
    get_relation_by_name_and_app,
    get_unauthenticated_paths,
    normalize_ipa_listeners,
    normalize_ipa_routes,
)

logger = logging.getLogger(__name__)


RESOURCE_TYPES = {
    "Gateway": create_namespaced_resource(
        "gateway.networking.k8s.io", "v1", "Gateway", "gateways"
    ),
    "GatewayClass": create_global_resource(
        "gateway.networking.k8s.io", "v1", "GatewayClass", "gatewayclasses"
    ),
    "HTTPRoute": create_namespaced_resource(
        "gateway.networking.k8s.io", "v1", "HTTPRoute", "httproutes"
    ),
    "ReferenceGrant": create_namespaced_resource(
        "gateway.networking.k8s.io", "v1beta1", "ReferenceGrant", "referencegrants"
    ),
    "SecurityPolicy": create_namespaced_resource(
        "gateway.envoyproxy.io", "v1alpha1", "SecurityPolicy", "securitypolicies"
    ),
}

GATEWAY_RESOURCE_TYPES = {RESOURCE_TYPES["Gateway"], Secret}
INGRESS_RESOURCE_TYPES = {
    RESOURCE_TYPES["ReferenceGrant"],
    RESOURCE_TYPES["HTTPRoute"],
}
SECURITY_POLICY_RESOURCE_TYPES = {RESOURCE_TYPES["SecurityPolicy"]}

GATEWAY_SCOPE = "envoy-gateway"
INGRESS_SCOPE = "envoy-ingress"
SECURITY_POLICY_SCOPE = "envoy-security-policy"

FORWARD_AUTH_RELATION = "forward-auth"
UPSTREAM_INGRESS_RELATION = "upstream-ingress"
PEERS_RELATION = "peers"

# Envoy Gateway's default GatewayClass name
GATEWAY_CLASS_NAME = "eg"

# Envoy Gateway system namespace (default deployment mode)
ENVOY_GATEWAY_SYSTEM_NAMESPACE = "envoy-gateway-system"

# Labels used by Envoy Gateway on managed proxy resources
EG_OWNING_GATEWAY_NAMESPACE_LABEL = "gateway.envoyproxy.io/owning-gateway-namespace"
EG_OWNING_GATEWAY_NAME_LABEL = "gateway.envoyproxy.io/owning-gateway-name"


@trace_charm(
    tracing_endpoint="_charm_tracing_endpoint",
    extra_types=[
        MetricsEndpointProvider,
    ],
)
class EnvoyIngressCharm(CharmBase):
    """Charm the service."""

    def __init__(self, *args):
        super().__init__(*args)

        # display a status based on the current state
        self.framework.observe(self.on.collect_unit_status, self._on_collect_status)

        # Add a custom event that we can emit to request a cert refresh
        self.on.define_event("refresh_certs", RefreshCerts)

        self._ingress_url_ = None

        self._lightkube_field_manager: str = self.app.name
        self._lightkube_client = None

        # Map of ingress_relation_name to the handler that manages that relation
        self.ingress_relation_handlers = {
            INGRESS_AUTHENTICATED_NAME: IPAv2(
                charm=self,
                relation_name=INGRESS_AUTHENTICATED_NAME,
            ),
            INGRESS_UNAUTHENTICATED_NAME: IPAv2(
                charm=self,
                relation_name=INGRESS_UNAUTHENTICATED_NAME,
            ),
        }

        self.telemetry_labels = generate_telemetry_labels(self.app.name, self.model.name)

        # Setup 'upstream-ingress' relation to allow this gateway to be ingressed
        # through another ingress provider (e.g., to layer multiple ingresses).
        self.upstream_ingress = IngressPerAppRequirer(
            charm=self,
            relation_name=UPSTREAM_INGRESS_RELATION,
            strip_prefix=True,
            host=self._local_gateway_address,
            port=80,
        )

        # Configure Observability
        self._scraping = MetricsEndpointProvider(
            self,
            jobs=[{"static_configs": [{"targets": ["*:15090"]}]}],
        )
        self.charm_tracing = TracingEndpointRequirer(
            self, relation_name="charm-tracing", protocols=["otlp_http"]
        )
        self._charm_tracing_endpoint = (
            self.charm_tracing.get_endpoint("otlp_http") if self.charm_tracing.relations else None
        )
        self.forward_auth = ForwardAuthRequirer(self)
        self.gateway_metadata_provider = GatewayMetadataProvider(
            self,
            relation_name="gateway-metadata",
        )

        self.framework.observe(self.on.config_changed, self._on_config_changed)
        self.framework.observe(self.on.start, self._on_start)
        self.framework.observe(self.forward_auth.on.auth_config_changed, self._handle_auth_config)
        self.framework.observe(self.forward_auth.on.auth_config_removed, self._handle_auth_config)
        self.framework.observe(self.on.remove, self._on_remove)
        for relation_handler in self.ingress_relation_handlers.values():
            self.framework.observe(
                relation_handler.on.data_provided, self._on_ingress_data_provided
            )
            self.framework.observe(relation_handler.on.data_removed, self._on_ingress_data_removed)
        self.framework.observe(
            self.on.metrics_proxy_pebble_ready, self._metrics_proxy_pebble_ready
        )
        self.framework.observe(self.on.leader_elected, self._on_leader_elected)
        self.framework.observe(self.on[PEERS_RELATION].relation_changed, self._on_peers_changed)
        self.framework.observe(self.on[PEERS_RELATION].relation_departed, self._on_peers_changed)
        self.framework.observe(
            self.on["gateway-metadata"].relation_changed,
            self._on_gateway_metadata_relation_changed,
        )
        self.framework.observe(
            self.upstream_ingress.on.ready, self._handle_upstream_ingress_changed
        )
        self.framework.observe(
            self.upstream_ingress.on.revoked, self._handle_upstream_ingress_changed
        )

        # During the initialisation of the charm, we do not have a LoadBalancer and thus a LoadBalancer external IP.
        # If we need that IP to request the certs, disable cert handling until we have it.
        # Always use the local gateway address for certs (not cascaded upstream address).
        if (external_hostname := self._local_gateway_address) is None:
            logger.debug(
                "External hostname is not set and no load balancer ip available.  TLS certificate generation disabled"
            )
            self._cert_handler = DisabledCertHandler()
        else:
            self._cert_handler = CertHandler(
                self,
                key="envoy-ingress-cert",
                peer_relation_name=PEERS_RELATION,
                certificates_relation_name="certificates",
                sans=[external_hostname],
                cert_subject=external_hostname,
                refresh_events=[self.on.refresh_certs],
            )
            self.framework.observe(
                self._cert_handler.on.cert_changed, self._on_cert_handler_cert_changed
            )

    @property
    def lightkube_client(self):
        """Returns a lightkube client configured for this charm."""
        if self._lightkube_client is None:
            self._lightkube_client = Client(
                namespace=self.model.name, field_manager=self._lightkube_field_manager
            )
        return self._lightkube_client

    def _get_gateway_proxy_labels(self) -> dict:
        """Return label selectors for finding Envoy Gateway proxy resources."""
        return {
            EG_OWNING_GATEWAY_NAMESPACE_LABEL: self.model.name,
            EG_OWNING_GATEWAY_NAME_LABEL: self.app.name,
        }

    def _find_gateway_proxy_service(self) -> Optional[Service]:
        """Find the proxy Service created by Envoy Gateway for this Gateway.

        Envoy Gateway names proxy resources as envoy-{namespace}-{gateway}-{hash},
        so we must discover them via labels rather than by name.
        """
        labels = self._get_gateway_proxy_labels()
        for ns in [self.model.name, ENVOY_GATEWAY_SYSTEM_NAMESPACE]:
            try:
                services = list(self.lightkube_client.list(Service, namespace=ns, labels=labels))
                if services:
                    return services[0]
            except Exception:
                continue
        return None

    def _find_gateway_proxy_deployment(self) -> Optional[Deployment]:
        """Find the proxy Deployment created by Envoy Gateway for this Gateway."""
        labels = self._get_gateway_proxy_labels()
        for ns in [self.model.name, ENVOY_GATEWAY_SYSTEM_NAMESPACE]:
            try:
                deployments = list(
                    self.lightkube_client.list(Deployment, namespace=ns, labels=labels)
                )
                if deployments:
                    return deployments[0]
            except Exception:
                continue
        return None

    def _setup_proxy_pebble_service(self):
        """Define and start the metrics broadcast proxy Pebble service."""
        proxy_container = self.unit.get_container("metrics-proxy")
        if not proxy_container.can_connect():
            return
        proxy_layer = Layer(
            {
                "summary": "Metrics Broadcast Proxy Layer",
                "description": "Pebble layer for the metrics broadcast proxy",
                "services": {
                    "metrics-proxy": {
                        "override": "replace",
                        "summary": "Metrics Broadcast Proxy",
                        "command": "metrics-proxy",
                        "startup": "enabled",
                        "environment": {
                            "POD_LABEL_SELECTOR": self.format_labels(self.telemetry_labels)
                        },
                    }
                },
            }
        )

        proxy_container.add_layer("metrics-proxy", proxy_layer, combine=True)

        try:
            proxy_container.replan()
        except ChangeError as e:
            logger.error(f"Error while replanning proxy container: {e}")

    def _get_gateway_resource_manager(self):
        return KubernetesResourceManager(
            labels=create_charm_default_labels(
                self.app.name, self.model.name, scope=GATEWAY_SCOPE
            ),
            resource_types=GATEWAY_RESOURCE_TYPES,  # pyright: ignore
            lightkube_client=self.lightkube_client,
            logger=logger,
        )

    def _get_ingress_route_resource_manager(self):
        return KubernetesResourceManager(
            labels=create_charm_default_labels(
                self.app.name, self.model.name, scope=INGRESS_SCOPE
            ),
            resource_types=INGRESS_RESOURCE_TYPES,  # pyright: ignore
            lightkube_client=self.lightkube_client,
            logger=logger,
        )

    def _get_security_policy_resource_manager(self):
        """Get KubernetesResourceManager for Envoy Gateway SecurityPolicy resources."""
        return KubernetesResourceManager(
            labels=create_charm_default_labels(
                self.app.name, self.model.name, scope=SECURITY_POLICY_SCOPE
            ),
            resource_types=SECURITY_POLICY_RESOURCE_TYPES,  # pyright: ignore
            lightkube_client=self.lightkube_client,
            logger=logger,
        )

    def _on_cert_handler_cert_changed(self, _):
        """Event handler for when tls certificates have changed."""
        self._sync_all_resources()

    def _on_config_changed(self, _):
        """Event handler for config changed."""
        self._sync_all_resources()

    def _on_start(self, _):
        """Event handler for start."""
        self._sync_all_resources()

    def _metrics_proxy_pebble_ready(self, _):
        """Event handler for metrics_proxy_pebble_ready."""
        self._sync_all_resources()

    def _handle_auth_config(self, _):
        """Event handler for forward_auth config changes."""
        self._sync_all_resources()

    def _on_leader_elected(self, _):
        """Event handler for leader election."""
        self._sync_all_resources()

    def _on_peers_changed(self, _):
        """Event handler for whenever peer topology changes."""
        self._sync_all_resources()

    def _on_gateway_metadata_relation_changed(self, _):
        """Event handler for gateway-metadata relation events."""
        self._sync_all_resources()

    def _on_remove(self, _):
        """Event handler for remove.

        The objective of this handler is to remove all application-scoped resources when the application is being scaled
        to 0 or removed.
        """
        if self.model.app.planned_units() > 0:
            logger.info(
                "Handling remove event: skipping resource removal because application is not scaling to 0."
            )
            return
        logger.info(
            "Handling remove event: Attempting to remove application resources because application is scaling to 0."
        )

        # Remove ingress resources
        krm_ingress_routes = self._get_ingress_route_resource_manager()
        krm_ingress_routes.delete()

        # Remove gateway resources
        self._remove_gateway_resources()

        # Remove security policies
        krm_security_policy = self._get_security_policy_resource_manager()
        krm_security_policy.delete()

    def _on_ingress_data_provided(self, _):
        """Handle a unit providing data requesting IPU."""
        self._sync_all_resources()

    def _on_ingress_data_removed(self, _):
        """Handle a unit removing the data needed to provide ingress."""
        self._sync_all_resources()

    def _remove_gateway_resources(self):
        kgm = self._get_gateway_resource_manager()
        kgm.delete()

    def _is_gateway_ready(self) -> bool:
        """Check if the Gateway resource is programmed and ready."""
        timeout = int(self.config["ready-timeout"])
        check_interval = 10
        attempts = timeout // check_interval

        for _ in range(attempts):
            if self._check_gateway_programmed():
                return True
            logger.warning("Gateway not programmed yet, retrying...")
            time.sleep(check_interval)

        return False

    def _check_gateway_programmed(self) -> bool:
        """Single non-blocking check if the Gateway is programmed."""
        try:
            gateway = self.lightkube_client.get(
                RESOURCE_TYPES["Gateway"], name=self.app.name, namespace=self.model.name
            )
            status = gateway.get("status", {})
            conditions = status.get("conditions", [])
            for condition in conditions:
                if condition.get("type") == "Programmed" and condition.get("status") == "True":
                    return True
            return False
        except Exception:
            return False

    def _is_load_balancer_ready(self) -> bool:
        """Wait for the LoadBalancer to be created."""
        timeout = int(self.config["ready-timeout"])
        check_interval = 10
        attempts = timeout // check_interval

        for _ in range(attempts):
            lb_status = self._get_lb_external_address
            if lb_status:
                return True

            logger.warning("Loadbalancer not ready, retrying...")
            time.sleep(check_interval)
        return False

    @property
    def _get_lb_external_address(self) -> Optional[str]:
        """Get the external address from the Gateway status or the Service."""
        # First try to get the address from the Gateway status (standard Gateway API approach)
        try:
            gateway = self.lightkube_client.get(
                RESOURCE_TYPES["Gateway"], name=self.app.name, namespace=self.model.name
            )
            addresses = gateway.get("status", {}).get("addresses", [])
            if addresses:
                return addresses[0].get("value")
        except Exception:
            # ApiError if the resource doesn't exist; httpx.HTTPStatusError if the CRD
            # isn't installed yet or the API server returns an unexpected error
            pass

        # Fallback: find the proxy Service created by Envoy Gateway via labels
        lb = self._find_gateway_proxy_service()
        if lb is None:
            return None

        if not (status := getattr(lb, "status", None)):
            return None
        if not (load_balancer_status := getattr(status, "loadBalancer", None)):
            return None
        if not (ingress_addresses := getattr(load_balancer_status, "ingress", None)):
            return None
        if not (ingress_address := ingress_addresses[0]):
            return None

        return ingress_address.hostname or ingress_address.ip

    def _is_ready(self) -> bool:
        return self._is_gateway_ready() and self._is_load_balancer_ready()

    def _construct_gateway_tls_secret(self):
        """Return the TLS secret resource for the gateway if TLS is configured, otherwise None."""
        if not self._cert_handler.available:
            return None

        return Secret(
            metadata=ObjectMeta(name=self._certificate_secret_name),
            type="kubernetes.io/tls",
            stringData={
                "tls.crt": self._cert_handler.server_cert,
                "tls.key": self._cert_handler.private_key,
            },
        )

    def _construct_gateway(self, normalized_listeners: List[GatewayListener]):
        """Construct the Gateway resource from normalized listeners.

        Args:
            normalized_listeners: List of normalized Gateway listeners

        Returns:
            Gateway lightkube resource
        """
        allowed_routes = AllowedRoutes(namespaces={"from": "All"})
        # Use local gateway address for the K8s Gateway resource hostname,
        # not the cascaded upstream address
        hostname = (
            self._local_gateway_address
            if self._is_valid_hostname(self._local_gateway_address)
            else None
        )

        listeners = []
        for norm_listener in normalized_listeners:
            # Derive listener name from Gateway protocol and port
            listener_name = f"{norm_listener['gateway_protocol'].lower()}-{norm_listener['port']}"

            listener = Listener(
                name=listener_name,
                port=norm_listener["port"],
                protocol=norm_listener["gateway_protocol"],
                allowedRoutes=allowed_routes,
                hostname=hostname,
            )

            # Add TLS config if this is an HTTPS listener
            if norm_listener["gateway_protocol"] == "HTTPS" and norm_listener["tls_secret_name"]:
                listener.tls = GatewayTLSConfig(
                    certificateRefs=[SecretObjectReference(name=norm_listener["tls_secret_name"])]
                )

            listeners.append(listener)

        gateway = GatewayResource(
            metadata=Metadata(
                name=self.app.name,
                namespace=self.model.name,
                labels={**self.telemetry_labels},
            ),
            spec=GatewaySpec(
                gatewayClassName=GATEWAY_CLASS_NAME,
                listeners=listeners,
            ),
        )
        gateway_resource = RESOURCE_TYPES["Gateway"]
        return gateway_resource(
            metadata=ObjectMeta.from_dict(gateway.metadata.model_dump()),
            spec=gateway.spec.model_dump(exclude_none=True),
        )

    def _construct_gateway_security_policy(
        self,
        decisions_address: str,
        headers: Optional[List[str]],
    ):
        """Return an Envoy Gateway SecurityPolicy targeting the Gateway.

        This applies ext_authz to all routes by default. Unauthenticated routes
        are exempted via a separate override SecurityPolicy.

        Args:
            decisions_address: URL of the external auth service (e.g., http://oauth2-proxy:4180/oauth2/auth)
            headers: List of headers to forward to the auth service
        """
        parsed_url = urlparse(decisions_address)
        service_name = parsed_url.hostname
        port = parsed_url.port or 80
        path_override = parsed_url.path.rstrip("/") or None

        # Parse namespace from FQDN if available (e.g., service.namespace.svc.cluster.local)
        namespace = self.model.name
        if service_name and "." in service_name:
            parts = service_name.split(".")
            service_name = parts[0]
            if len(parts) > 1:
                namespace = parts[1]

        headers_to_backend = headers or [
            "authorization",
            "cookie",
            "x-forwarded-for",
            "x-forwarded-host",
            "x-forwarded-proto",
            "x-forwarded-uri",
        ]

        http_ext_auth: dict = {
            "backendRef": {
                "name": service_name,
                "namespace": namespace,
                "port": port,
            },
            "headersToBackend": headers_to_backend,
        }
        if path_override:
            http_ext_auth["pathOverride"] = path_override

        return RESOURCE_TYPES["SecurityPolicy"](
            metadata=ObjectMeta(
                name=f"ext-auth-{self.app.name}",
                namespace=self.model.name,
            ),
            spec={
                "targetRefs": [
                    {
                        "group": "gateway.networking.k8s.io",
                        "kind": "Gateway",
                        "name": self.app.name,
                    }
                ],
                "extAuth": {
                    "http": http_ext_auth,
                },
            },
        )

    def _construct_unauthenticated_override_policy(self, http_routes: List[HTTPRoute]):
        """Return a SecurityPolicy that overrides gateway-level auth for unauthenticated routes.

        A route-level SecurityPolicy takes precedence over a gateway-level one.
        By targeting unauthenticated HTTPRoutes with an empty SecurityPolicy (no extAuth),
        those routes are exempted from authentication.

        Args:
            http_routes: List of normalized HTTP routes to filter for unauthenticated ones
        """
        target_refs = []
        for route in http_routes:
            if route["source_relation"] != INGRESS_UNAUTHENTICATED_NAME:
                continue
            if not route["backend_refs"]:
                continue
            target_refs.append(
                {
                    "group": "gateway.networking.k8s.io",
                    "kind": "HTTPRoute",
                    "name": route["name"],
                }
            )

        if not target_refs:
            return None

        return RESOURCE_TYPES["SecurityPolicy"](
            metadata=ObjectMeta(
                name=f"ext-auth-{self.app.name}-unauthenticated",
                namespace=self.model.name,
            ),
            spec={
                "targetRefs": target_refs,
            },
        )

    def _is_tls_enabled(self) -> bool:
        return self._construct_gateway_tls_secret() is not None

    def _get_normalized_ipa_routes(self) -> List[HTTPRoute]:
        """Return the normalized IPA routes."""
        return normalize_ipa_routes(self._get_routes(), self._is_tls_enabled(), self.app.name)

    def _sync_security_policy(
        self,
        auth_decisions_address: Optional[str],
        headers: Optional[List[str]],
        http_routes: List[HTTPRoute],
    ):
        """Reconcile the Envoy Gateway SecurityPolicy for external authentication."""
        krm = self._get_security_policy_resource_manager()
        resources = []

        if auth_decisions_address:
            resources.append(
                self._construct_gateway_security_policy(auth_decisions_address, headers)
            )
            override = self._construct_unauthenticated_override_policy(http_routes)
            if override is not None:
                resources.append(override)

        krm.reconcile(resources)

    def _sync_all_resources(self):
        """Synchronize all resources including authentication, gateway, and ingress.

        Flow:
        * Check authentication configuration.
        * If auth relation exists but no decisions address, set to blocked and remove gateway.
        * Fetch route information from the ingress relation.
        * Aggregate and deduplicate the routes and listeners.
        * Synchronize security policy for external authentication.
        * Reconcile gateway resources.
        * Validate the external hostname.
        * Synchronize ingress resources.
        * Publish route information to ingressed applications.
        * Set up the proxy service.
        * Update forward auth relation data with ingressed apps.
        * Request certificate inspection.
        """
        if not self.unit.is_leader():
            return

        # Early check: ensure GatewayClass exists (i.e., Envoy Gateway is installed)
        if not self._check_gateway_class_exists():
            logger.warning(
                "GatewayClass '%s' not found. Is Envoy Gateway installed?", GATEWAY_CLASS_NAME
            )
            return

        # Check authentication configuration.
        auth_decisions_address = self._get_oauth_decisions_address()
        forward_auth_headers = self._get_forward_auth_headers()

        # If auth relation exists but no decisions address, remove gateway.
        if self.model.get_relation(FORWARD_AUTH_RELATION) and not auth_decisions_address:
            self._remove_gateway_resources()
            return

        # Fetch raw route data from IPA
        application_route_data = self._get_routes()

        # Normalize data to common intermediate formats
        tls_secret_name = self._certificate_secret_name if self._is_tls_enabled() else None

        # Normalize listeners
        ipa_listeners = normalize_ipa_listeners(tls_secret_name)

        # Normalize routes
        ipa_http_routes = self._get_normalized_ipa_routes()

        # Merge and deduplicate
        unique_listeners = deduplicate_listeners(ipa_listeners)
        valid_http_routes, http_apps_to_clear = deduplicate_http_routes(ipa_http_routes)

        # Clear conflicts from original structures (needed for publishing back to apps)
        clear_conflicting_routes(application_route_data, http_apps_to_clear)

        # Synchronize security policy for external authentication
        self._sync_security_policy(auth_decisions_address, forward_auth_headers, valid_http_routes)

        # Reconcile gateway resources
        self._sync_gateway_resources(unique_listeners)
        if not self._is_ready():
            return

        # Validate external hostname.
        if not self._ingress_url:
            return

        # Update upstream ingress relation with current host, port, and scheme.
        self.upstream_ingress.provide_ingress_requirements(
            **self._generate_upstream_ingress_route_configuration()
        )

        # Synchronize ingress resources
        try:
            self._sync_ingress_resources(http_routes=valid_http_routes)
        except ApiError as e:
            logger.error("Ingress sync failed: %s", e)
            raise e

        # Publish route information to ingressed applications (IPA)
        self._publish_routes_to_ingressed_applications(application_route_data)

        # Set up the proxy service.
        self._setup_proxy_pebble_service()

        # Update forward auth relation data with ingressed apps.
        if self.model.get_relation(FORWARD_AUTH_RELATION):
            ingressed_apps = [app for app, _ in application_route_data.keys()]
            self.forward_auth.update_requirer_relation_data(
                ForwardAuthRequirerConfig(ingress_app_names=ingressed_apps)
            )

        # Publish gateway metadata to related charms
        self._publish_gateway_metadata()

        # Request certificate inspection.
        logger.info(
            "Requesting CertHandler inspect certs to decide if our CSR has changed and we should re-request"
        )
        self.on.refresh_certs.emit()

    def _check_gateway_class_exists(self) -> bool:
        """Check if the required GatewayClass exists in the cluster."""
        try:
            self.lightkube_client.get(RESOURCE_TYPES["GatewayClass"], name=GATEWAY_CLASS_NAME)
            return True
        except Exception:
            return False

    def _on_collect_status(self, event: CollectStatusEvent):
        """Collect unit status from sub-collectors."""
        if not self.unit.is_leader():
            self._collect_leadership_status(event)
            return

        if not self._check_gateway_class_exists():
            event.add_status(
                BlockedStatus(
                    f"GatewayClass '{GATEWAY_CLASS_NAME}' not found. Is Envoy Gateway installed?"
                )
            )
            return

        self._collect_auth_decisions_status(event)
        self._collect_route_collision_status(event)
        self._collect_readiness_status(event)
        self._collect_external_hostname_status(event)
        event.add_status(ActiveStatus(f"Serving at {self._ingress_url}"))

    def _collect_leadership_status(self, event: CollectStatusEvent):
        """Non-leader units are considered active."""
        event.add_status(ActiveStatus("Backup unit; standing by for leader takeover"))

    def _collect_auth_decisions_status(self, event: CollectStatusEvent):
        """Set to blocked if auth relation exists but no decisions address."""
        auth_decisions_address = self._get_oauth_decisions_address()
        if self.model.get_relation(FORWARD_AUTH_RELATION) and not auth_decisions_address:
            event.add_status(
                BlockedStatus("Authentication configuration incomplete; ingress is disabled.")
            )

    def _collect_route_collision_status(self, event: CollectStatusEvent):
        """Set to blocked if routes have been removed."""
        if self._are_routes_removed():
            event.add_status(
                BlockedStatus("Route conflict detected. Check the logs for more information.")
            )

    def _are_routes_removed(self) -> bool:
        """Return if there are routes removed because of collision."""
        ipa_http_routes = self._get_normalized_ipa_routes()
        _, http_apps_to_clear = deduplicate_http_routes(ipa_http_routes)
        return len(http_apps_to_clear) > 0

    def _collect_readiness_status(self, event: CollectStatusEvent):
        """Set to maintenance/blocked if gateway resources are not ready.

        Uses non-blocking single checks to avoid blocking the charm agent.
        """
        gateway_ready = self._check_gateway_programmed()
        lb_ready = bool(self._get_lb_external_address)

        if gateway_ready and lb_ready:
            return

        event.add_status(MaintenanceStatus("Validating gateway readiness"))
        if not gateway_ready:
            event.add_status(WaitingStatus("Waiting for gateway to be programmed"))
        if not lb_ready:
            event.add_status(WaitingStatus("Waiting for gateway load balancer address"))

    def _collect_external_hostname_status(self, event: CollectStatusEvent):
        """Block on invalid external hostname."""
        if not self._ingress_url:
            event.add_status(
                BlockedStatus("Invalid hostname provided, Please ensure this adheres to RFC 1123.")
            )

    def _get_oauth_decisions_address(self) -> Optional[str]:
        """Retrieve the auth configuration decisions_address if it exists."""
        auth_info = self.forward_auth.get_provider_info()
        if not auth_info:
            logger.debug("Auth relation exists but auth_info is missing.")
            return None

        if not auth_info.decisions_address:
            logger.debug("Auth relation exists but decisions_address is missing.")
            return None

        return auth_info.decisions_address

    def _get_forward_auth_headers(self) -> Optional[List[str]]:
        """Retrieve auth headers from forward-auth relation if available."""
        auth_info = self.forward_auth.get_provider_info()
        if not auth_info:
            return None
        if not auth_info.headers:
            logger.warning("Auth relation exists but headers are missing; using default headers.")
            return None
        return auth_info.headers

    def _get_routes(self):
        """Return the routes requested by all applications on all ingress relations."""
        routes = {}
        for relation_name in self.ingress_relation_handlers.keys():
            for app_name, app_route_data in self._get_routes_from_ingress(relation_name).items():
                route_key = (app_name, relation_name)
                routes[route_key] = app_route_data

        return routes

    def _get_routes_from_ingress(self, relation_name: str):
        """Retrieve all routes from the given relation, and associated relation_handlers."""
        application_route_data = {}
        relation_handler = self.ingress_relation_handlers[relation_name]

        for rel in self.model.relations[relation_name]:
            key = rel.app.name
            if key not in application_route_data:
                application_route_data[key] = {"handler": relation_handler, "routes": []}

            if not rel.active or not relation_handler.is_ready(rel):
                continue

            data = relation_handler.get_data(rel)
            application_route_data[key]["routes"].append(
                RouteInfo(
                    service_name=data.app.name,
                    namespace=data.app.model,
                    port=data.app.port,
                    strip_prefix=data.app.strip_prefix or False,
                    prefix=self._generate_default_path(data.app.name, data.app.model),
                )
            )
        return application_route_data

    def _publish_routes_to_ingressed_applications(self, route_data):
        """Update the ingress relation for all routes."""
        ingress_url = self._ingress_url_with_scheme()
        for (app_name, relation_name), this_route_data in route_data.items():
            relation_handler = this_route_data["handler"]
            routes = this_route_data["routes"]
            rel = get_relation_by_name_and_app(self.model.relations[relation_name], app_name)

            if len(routes) != 1:
                if len(routes) > 1:
                    logger.error(
                        f"Cannot publish routes to {app_name} in {relation_name} because there are too many routes."
                        f"  Expected <=1 route, got {routes}"
                    )
                relation_handler.wipe_ingress_data(rel)
                continue

            relation_handler.publish_url(rel, ingress_url + routes[0]["prefix"])

    def _sync_gateway_resources(self, normalized_listeners: List[GatewayListener]):
        """Synchronize Gateway resources using normalized listeners."""
        krm = self._get_gateway_resource_manager()
        resources_list = []

        if secret := self._construct_gateway_tls_secret():
            resources_list.append(secret)

        resources_list.append(self._construct_gateway(normalized_listeners))

        # Use PatchType.MERGE to remove stale fields
        krm.reconcile(resources_list, patch_type=PatchType.MERGE)

    def _construct_httproutes(self, http_routes: List[HTTPRoute]) -> List:
        """Construct HTTPRoute K8s resources from normalized HTTP routes."""
        httproutes = []

        for route in http_routes:
            listener_name = f"{route['listener_protocol'].lower()}-{route['listener_port']}"

            http_route_resource = HTTPRouteResource(
                metadata=Metadata(
                    name=route["name"],
                    namespace=route["namespace"],
                ),
                spec=HTTPRouteResourceSpec(
                    parentRefs=[
                        ParentRef(
                            name=self.app.name,
                            namespace=self.model.name,
                            sectionName=listener_name,
                        )
                    ],
                    rules=[
                        HTTPRouteRule(
                            matches=route["matches"],
                            backendRefs=route["backend_refs"],
                            filters=route["filters"] if route["filters"] else None,
                        )
                    ],
                ),
            )

            httproute_lk_resource = RESOURCE_TYPES["HTTPRoute"]
            httproutes.append(
                httproute_lk_resource(
                    metadata=ObjectMeta.from_dict(http_route_resource.metadata.model_dump()),
                    spec=http_route_resource.spec.model_dump(exclude_none=True),
                )
            )

        return httproutes

    def _sync_ingress_resources(self, http_routes: List[HTTPRoute]):
        """Synchronize all ingress resources (HTTPRoutes) from normalized data."""
        if not self.unit.is_leader():
            raise RuntimeError("Ingress can only be provided on the leader unit.")

        httproutes = self._construct_httproutes(http_routes)

        route_krm = self._get_ingress_route_resource_manager()
        route_krm.reconcile(httproutes)

    def _ingress_url_with_scheme(self) -> str:
        """Return the url to the ingress managed by this charm, including scheme."""
        return f"{self._ingressed_scheme}://{self._ingress_url}"

    @property
    def _ingress_url(self) -> Optional[str]:
        """Return the external address for the ingress gateway.

        This will return one of (in order of preference):
        1. the value cached from a previous call to _ingress_url
        2. the upstream ingress URL if an upstream ingress is configured and ready
        3. the `external-hostname` config if that is set
        4. the load balancer address for the ingress gateway, if it exists and has an IP
        5. None
        """
        if self._ingress_url_ is not None:
            return self._ingress_url_

        # Cascade: use upstream ingress URL if available
        if self.upstream_ingress.is_ready():
            url = cast(str, self.upstream_ingress.url)
            parsed = urlparse(url)
            address = url.replace(f"{parsed.scheme}://", "", 1).rstrip("/")
            self._ingress_url_ = address
            return self._ingress_url_

        # Fallback to local gateway address
        if local_address := self._local_gateway_address:
            self._ingress_url_ = local_address
            return self._ingress_url_

        logger.debug(
            "Load balancer address not available.  This is likely a transient issue that will resolve itself, but"
            " could be because the cluster does not have a load balancer provider."
        )

        return None

    @property
    def _local_gateway_address(self) -> Optional[str]:
        """Return the LOCAL address of this gateway (external_hostname or LB address)."""
        if external_hostname := self.model.config.get("external_hostname"):
            hostname = cast(str, external_hostname)
            if self._is_valid_hostname(hostname):
                return hostname
            return None
        return self._get_lb_external_address

    @property
    def _ingressed_scheme(self) -> str:
        """Return the scheme for the ingressed address."""
        if self.upstream_ingress.is_ready():
            return str(urlparse(self.upstream_ingress.url).scheme)
        return "https" if self._construct_gateway_tls_secret() is not None else "http"

    def _generate_upstream_ingress_route_configuration(self) -> Dict[str, Any]:
        """Return the scheme, host, port, and ip needed for the upstream ingress relation."""
        is_tls = self._construct_gateway_tls_secret() is not None
        return {
            "scheme": "https" if is_tls else "http",
            "host": self._local_gateway_address,
            "port": 443 if is_tls else 80,
            "ip": self._get_lb_external_address,
        }

    def _handle_upstream_ingress_changed(self, _):
        """Handle change in the upstream ingress relation."""
        self._sync_all_resources()

    @staticmethod
    def _generate_default_path(app_name: str, model: str) -> str:
        """Generate the default path for an ingressed route."""
        app_name = app_name.replace("/", "-")
        return f"/{model}-{app_name}"

    def _is_valid_hostname(self, hostname: Optional[str]) -> bool:
        """Check if the provided hostname is a valid DNS hostname according to RFC 1123."""
        if not hostname or not (1 <= len(hostname) <= 253):
            return False

        try:
            ipaddress.ip_address(hostname)
            return False
        except ValueError:
            pass

        hostname_regex = re.compile(
            r"^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$"
        )

        if not hostname_regex.match(hostname):
            return False

        return True

    @property
    def _certificate_secret_name(self) -> str:
        """Return the name of the Kubernetes secret used to hold TLS certificate information."""
        return f"{self.app.name}-tls-certificate"

    def _publish_gateway_metadata(self):
        """Publish Gateway workload metadata to related charms."""
        deployment = self._find_gateway_proxy_deployment()
        if deployment:
            deployment_name = deployment.metadata.name
            sa = getattr(deployment.spec, "template", None)
            sa = getattr(sa, "spec", None) if sa else None
            service_account = getattr(sa, "serviceAccountName", deployment_name) or deployment_name
        else:
            deployment_name = ""
            service_account = ""

        metadata = GatewayMetadata(
            namespace=self.model.name,
            gateway_name=self.app.name,
            deployment_name=deployment_name,
            service_account=service_account,
        )
        self.gateway_metadata_provider.publish_metadata(metadata)

    @staticmethod
    def format_labels(label_dict: Dict[str, str]) -> str:
        """Format a dictionary into a comma-separated string of key=value pairs."""
        return ",".join(f"{key}={value}" for key, value in label_dict.items())


if __name__ == "__main__":
    main(EnvoyIngressCharm)
