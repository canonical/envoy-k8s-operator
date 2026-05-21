#!/usr/bin/env python3

# Copyright 2024 Canonical Ltd.
# See LICENSE file for licensing details.
"""This module defines Pydantic schemas for various resources used in the Kubernetes Gateway API."""

from enum import Enum
from typing import Dict, List, Optional, Union

from pydantic import BaseModel, Field, computed_field, model_serializer, model_validator


# ============================================================================
# Filter models (Gateway API standard filter types)
# ============================================================================
class PathModifierType(str, Enum):
    """Path modifier types."""

    ReplaceFullPath = "ReplaceFullPath"
    ReplacePrefixMatch = "ReplacePrefixMatch"


class PathModifier(BaseModel):
    """Path modification configuration."""

    type: PathModifierType = Field(description="Type of path modification")
    value: str = Field(description="Replacement value for the path")

    @model_validator(mode="before")
    @classmethod
    def validate_path_modifier(cls, data):
        """Handle deserialization from K8s Gateway API format."""
        if isinstance(data, dict):
            if "replacePrefixMatch" in data:
                return {
                    "type": data.get("type", PathModifierType.ReplacePrefixMatch),
                    "value": data["replacePrefixMatch"],
                }
            elif "replaceFullPath" in data:
                return {
                    "type": data.get("type", PathModifierType.ReplaceFullPath),
                    "value": data["replaceFullPath"],
                }
        return data

    @model_serializer
    def serialize_model(self) -> Optional[dict]:
        """Serialize with correct field name for K8s Gateway API."""
        if self.type == PathModifierType.ReplaceFullPath:
            return {"type": self.type.value, "replaceFullPath": self.value}
        elif self.type == PathModifierType.ReplacePrefixMatch:
            return {"type": self.type.value, "replacePrefixMatch": self.value}


class FilterType(str, Enum):
    """Filter type values."""

    URLRewrite = "URLRewrite"
    RequestRedirect = "RequestRedirect"


class URLRewriteSpec(BaseModel):
    """Specification for URL rewrite configuration."""

    hostname: Optional[str] = Field(default=None, description="Hostname to rewrite the request to")
    path: Optional[PathModifier] = Field(
        default=None, description="Path modification configuration"
    )


class URLRewriteFilter(BaseModel):
    """URLRewrite filter for modifying request URL before proxying upstream."""

    urlRewrite: URLRewriteSpec = Field(description="URL rewrite specification")

    @computed_field
    @property
    def type(self) -> FilterType:
        """Filter type."""
        return FilterType.URLRewrite


class RequestRedirectSpec(BaseModel):
    """Specification for request redirect configuration."""

    scheme: Optional[str] = Field(
        default=None, description="Scheme to redirect to (http or https)"
    )
    hostname: Optional[str] = Field(default=None, description="Hostname to redirect to")
    path: Optional[PathModifier] = Field(
        default=None, description="Path modification for redirect"
    )
    port: Optional[int] = Field(default=None, ge=1, le=65535, description="Port to redirect to")
    statusCode: int = Field(default=301, description="HTTP status code for redirect (default 301)")


class RequestRedirectFilter(BaseModel):
    """Request redirect filter for HTTP/gRPC redirects."""

    requestRedirect: RequestRedirectSpec = Field(description="Request redirect specification")

    @computed_field
    @property
    def type(self) -> FilterType:
        """Filter type."""
        return FilterType.RequestRedirect


HTTPRouteFilter = Union[URLRewriteFilter, RequestRedirectFilter]
GRPCRouteFilter = Union[RequestRedirectFilter]


# Global metadata schema
class Metadata(BaseModel):
    """Global metadata schema for Kubernetes resources."""

    name: str
    namespace: str
    labels: Optional[Dict[str, str]] = None
    annotations: Optional[Dict[str, str]] = None


# Gateway schema
class AllowedRoutes(BaseModel):
    """AllowedRoutes defines namespaces from which traffic is allowed."""

    namespaces: Dict[str, str]


class SecretObjectReference(BaseModel):
    """SecretObjectReference defines a reference to a Kubernetes secret."""

    group: Optional[str] = None
    kind: Optional[str] = None
    name: str
    namespace: Optional[str] = None


class GatewayTLSConfig(BaseModel):
    """GatewayTLSConfig defines the TLS configuration for a listener."""

    certificateRefs: Optional[List[SecretObjectReference]] = None
    # Not yet implemented:
    # mode
    # frontendValidation
    # options


class Listener(BaseModel):
    """Listener defines a port and protocol configuration."""

    name: str
    port: int
    protocol: str
    allowedRoutes: AllowedRoutes  # noqa: N815
    hostname: Optional[str] = None
    tls: Optional[GatewayTLSConfig] = None


class GatewaySpec(BaseModel):
    """GatewaySpec defines the specification of a gateway."""

    gatewayClassName: str  # noqa: N815
    listeners: List[Listener]


class GatewayResource(BaseModel):
    """GatewayResource defines the structure of a Gateway Kubernetes resource."""

    metadata: Metadata
    spec: GatewaySpec


# HTTPRoute schema
class ParentRef(BaseModel):
    """ParentRef specifies the parent gateway resource for this route."""

    name: str
    namespace: str
    sectionName: str


class HTTPPathMatch(BaseModel):
    """HTTPPathMatch defines the type and value of path matching."""

    type: str = "PathPrefix"
    value: str


class HTTPRouteMatch(BaseModel):
    """HTTPRouteMatch defines the path matching configuration."""

    path: HTTPPathMatch


class BackendRef(BaseModel):
    """BackendRef specifies the backend service reference that traffic will be routed to."""

    name: str
    port: int
    namespace: str


class HTTPRouteRule(BaseModel):
    """HTTPRouteRule defines the routing rule configuration."""

    matches: List[HTTPRouteMatch]
    backendRefs: Optional[List[BackendRef]] = []  # noqa: N815
    filters: Optional[List[HTTPRouteFilter]] = []


class HTTPRouteResourceSpec(BaseModel):
    """HTTPRouteResourceSpec defines the specification of an HTTPRoute Kubernetes resource."""

    parentRefs: List[ParentRef]  # noqa: N815
    rules: List[HTTPRouteRule]

    # TODO: uncomment the below when support is added for both wildcards and using subdomains
    # hostnames: Optional[List[str]] = []


class HTTPRouteResource(BaseModel):
    """HTTPRouteResource defines the structure of an HTTPRoute Kubernetes resource."""

    metadata: Metadata
    spec: HTTPRouteResourceSpec


# GRPCRoute schema
class GRPCMethodMatch(BaseModel):
    """GRPCMethodMatch defines the gRPC method matching configuration."""

    service: Optional[str] = None
    method: Optional[str] = None


class GRPCRouteMatch(BaseModel):
    """GRPCRouteMatch defines the matching configuration for gRPC routes."""

    method: Optional[GRPCMethodMatch] = None


class GRPCRouteRule(BaseModel):
    """GRPCRouteRule defines the routing rule configuration for gRPC routes."""

    matches: Optional[List[GRPCRouteMatch]] = None
    backendRefs: Optional[List[BackendRef]] = []  # noqa: N815
    filters: Optional[List[GRPCRouteFilter]] = []


class GRPCRouteResourceSpec(BaseModel):
    """GRPCRouteResourceSpec defines the specification of a GRPCRoute Kubernetes resource."""

    parentRefs: List[ParentRef]  # noqa: N815
    rules: List[GRPCRouteRule]


class GRPCRouteResource(BaseModel):
    """GRPCRouteResource defines the structure of a GRPCRoute Kubernetes resource."""

    metadata: Metadata
    spec: GRPCRouteResourceSpec
