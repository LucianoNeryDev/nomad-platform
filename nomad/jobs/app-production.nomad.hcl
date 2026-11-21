# Generic web application, production environment.
#
# app-staging.nomad.hcl and app-production.nomad.hcl are separate jobs with
# separate names, ports, Nomad Variables and service names, so a staging
# deploy can never touch production. CI deploys staging on every merge to the
# integration branch and promotes the *same image digest* to production on a
# release.
#
#   nomad job run \
#     -var app_image=registry.example.com/acme/app@sha256:<64 hex> \
#     -var vcs_ref=<40-hex commit SHA> \
#     nomad/jobs/app-production.nomad.hcl
#
# Deploys are rolling and health-gated: a new allocation must pass its checks
# for min_healthy_time within healthy_deadline, or the deployment fails and
# Nomad rolls back to the last stable version (auto_revert). The app binds a
# static loopback port and keeps one allocation, so the update is
# stop-then-start; with a dynamic port and count > 1, add canary = 1 and
# auto_promote = true to the update block for blue/green-style promotion.

variable "app_image" {
  type        = string
  description = "Immutable image pinned by digest: <registry>/<name>@sha256:<64 hex>."

  # Nomad's HCL has no regex functions: split on the digest marker, then check
  # the length and that only lowercase hex follows it.
  validation {
    condition = (
      length(split("@sha256:", var.app_image)) == 2
      && strlen(element(split("@sha256:", var.app_image), 1)) == 64
      && length([
        for character in split("", element(split("@sha256:", var.app_image), 1)) : character
        if !contains(["0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "a", "b", "c", "d", "e", "f"], character)
      ]) == 0
    )
    error_message = "app_image must be pinned by digest; floating tags are refused."
  }
}

# The commit the image was built from, recorded in the job meta so the live
# release can be read back from Nomad.
variable "vcs_ref" {
  type    = string
  default = ""

  validation {
    condition = var.vcs_ref == "" || (strlen(var.vcs_ref) == 40 && length([
      for character in split("", var.vcs_ref) : character
      if !contains(["0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "a", "b", "c", "d", "e", "f"], character)
    ]) == 0)
    error_message = "vcs_ref must be empty or a 40-hex commit SHA."
  }
}

job "app-production" {
  datacenters = ["dc-a"]
  type        = "service"

  meta {
    environment = "production"
    vcs_ref     = var.vcs_ref
  }

  constraint {
    attribute = "${node.class}"
    value     = "general"
  }

  group "app" {
    count = 1

    # One allocation at a time (the static port allows no overlap); a
    # deployment whose checks do not pass within the deadline rolls back on
    # its own.
    update {
      max_parallel      = 1
      health_check      = "checks"
      min_healthy_time  = "10s"
      healthy_deadline  = "5m"
      progress_deadline = "10m"
      auto_revert       = true
    }

    network {
      mode = "host"
      port "http" {
        static = 8080
      }
    }

    restart {
      attempts = 3
      interval = "5m"
      delay    = "15s"
      mode     = "fail"
    }

    reschedule {
      attempts  = 3
      interval  = "1h"
      delay     = "30s"
      unlimited = false
    }

    task "app" {
      driver       = "docker"
      kill_timeout = "30s"

      config {
        image           = var.app_image
        force_pull      = false # the deploy pipeline pulls the exact digest first
        network_mode    = "host"
        readonly_rootfs = true
        cap_drop        = ["ALL"]
        security_opt    = ["no-new-privileges"]
        mount {
          type   = "tmpfs"
          target = "/tmp"
          tmpfs_options {
            size = 16777216
          }
        }
      }

      # Non-secret settings live in the job. Host nginx publishes the
      # loopback port under an explicit hostname.
      env {
        APP_ENV        = "production"
        APP_BIND_HOST  = "127.0.0.1"
        APP_BIND_PORT  = "8080"
        APP_PUBLIC_URL = "https://app.example.com"
      }

      # Secrets come from a Nomad Variable scoped to this job and task, never
      # from a job variable (which anyone who can read the job could see).
      template {
        destination          = "secrets/runtime.env"
        env                  = true
        change_mode          = "restart"
        error_on_missing_key = true
        perms                = "0600"
        data                 = <<-EOT
        {{ with nomadVar "nomad/jobs/app-production/app/app" }}
        APP_DATABASE_URL={{ .APP_DATABASE_URL }}
        APP_SESSION_SECRET={{ .APP_SESSION_SECRET }}
        {{ end }}
        EOT
      }

      resources {
        cpu        = 500
        memory     = 512
        memory_max = 1024
      }

      logs {
        max_files     = 5
        max_file_size = 10
      }

      service {
        provider     = "nomad"
        name         = "app-production"
        port         = "http"
        address      = "127.0.0.1"
        address_mode = "auto"

        # Readiness: dependencies reachable and migrations applied. Gates the
        # deployment; never restarts the task.
        check {
          name     = "ready"
          type     = "http"
          path     = "/ready"
          interval = "15s"
          timeout  = "3s"
        }

        # Liveness: the process answers. Repeated failure restarts it.
        check {
          name     = "live"
          type     = "http"
          path     = "/health"
          interval = "15s"
          timeout  = "3s"

          check_restart {
            limit = 4
            grace = "30s"
          }
        }
      }
    }
  }
}
