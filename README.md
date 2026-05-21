# envoy-k8s


## Description

[Envoy Gateway](https://gateway.envoyproxy.io/) is an open source project that manages Envoy Proxy as a standalone or Kubernetes-based application gateway. It uses the Kubernetes Gateway API to configure routing, TLS, and other ingress capabilities.

This [Juju](https://juju.is) charmed operator, written with the [Operator Lifecycle Manager Framework](https://juju.is/docs/olm), powers _ingress controller-like_ capabilities on Kubernetes. The envoy-k8s charmed operator exposes Juju applications to the outside of a Kubernetes cluster, **without** relying on the [`ingress` resource](https://kubernetes.io/docs/concepts/services-networking/ingress/) of Kubernetes.

Instead, envoy-k8s is instructed to expose Juju applications through relations with them and **utilizes the** [Kubernetes Gateway API](https://gateway-api.sigs.k8s.io/). The operator requires Envoy Gateway to be pre-installed in the cluster.

## Usage

**todo**