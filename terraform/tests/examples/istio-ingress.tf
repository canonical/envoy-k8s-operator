terraform {
  required_version = ">= 1.5"
  required_providers {
    juju = {
      source  = "juju/juju"
      version = "~> 1.0"
    }
  }
}

provider "juju" {}

# Create a model for testing
resource "juju_model" "envoy_ingress_test" {
  name = "envoy-ingress-test"
}

# Deploy Envoy Ingress using the module
module "envoy_ingress" {
  source = "../.."

  model_uuid = juju_model.envoy_ingress_test.uuid
  channel    = "1/edge"

  app_name = "envoy-ingress"
  units    = 1

  config = {
    external_hostname = ""
    ready-timeout     = 100
  }

  constraints = "arch=amd64"
}

output "envoy_ingress_app_name" {
  value       = module.envoy_ingress.app_name
  description = "The name of the deployed Envoy Ingress application"
}

output "envoy_ingress_endpoints" {
  value       = module.envoy_ingress.endpoints
  description = "Available endpoints for the Envoy Ingress charm"
}
