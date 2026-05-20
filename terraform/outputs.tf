output "app_name" {
  value = juju_application.this_app.name
}

output "provides" {
  value = {
    ingress                 = "ingress"
    ingress-unauthenticated = "ingress-unauthenticated"
    metrics-endpoint        = "metrics-endpoint"
    gateway-metadata        = "gateway-metadata"
  }
}

output "requires" {
  value = {
    certificates     = "certificates"
    charm-tracing    = "charm-tracing"
    forward-auth     = "forward-auth"
    upstream-ingress = "upstream-ingress"
  }
}
