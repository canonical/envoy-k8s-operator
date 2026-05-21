/**
 * # Envoy Ingress Terraform Module
 *
 * This is a Terraform module facilitating the deployment of envoy-k8s, using the [Terraform juju provider](https://github.com/juju/terraform-provider-juju/). For more information, refer to the provider [documentation](https://registry.terraform.io/providers/juju/juju/latest/docs).
 *
 * ## Usage
 *
 * Create `main.tf`:
 *
 * ```hcl
 * module "envoy-ingress" {
 *   source  = "./terraform"
 *   model   = juju_model.k8s.name
 *   channel = "1/stable"
 * }
 * ```
 *
 * ```sh
 * $ terraform apply
 * ```
 */

resource "juju_application" "this_app" {
  name               = var.app_name
  config             = var.config
  constraints        = var.constraints
  model_uuid         = var.model_uuid
  storage_directives = var.storage_directives
  trust              = true
  units              = var.units

  charm {
    name     = "envoy-k8s"
    channel  = var.channel
    revision = var.revision
  }
}
