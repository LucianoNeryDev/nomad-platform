# Forgejo Actions runner, scheduled by Nomad.
#
# Host side (unprivileged user, rootless dockerd, socket, registration token,
# Nomad host volume): playbooks/ci-runner-host.yml. CI jobs run in that user's
# rootless Docker through the socket in the host volume, never on the host
# daemon and never in a privileged container. The host volume also pins the
# job: only a node that defines it is eligible.
#
#   nomad job run \
#     -var runner_uuid=<uuid from the runner registration> \
#     nomad/jobs/forgejo-runner.nomad.hcl

variable "forgejo_url" {
  type        = string
  default     = "https://git.example.com/"
  description = "Base URL of the Forgejo instance the runner serves."
}

variable "runner_uuid" {
  type        = string
  description = "UUID of the runner registration (not a secret; the token is)."
  # Nomad's HCL has no regex functions: length, dash layout, then hex only.
  validation {
    condition = (
      strlen(var.runner_uuid) == 36
      && length(split("-", var.runner_uuid)) == 5
      && substr(var.runner_uuid, 8, 1) == "-" && substr(var.runner_uuid, 13, 1) == "-"
      && substr(var.runner_uuid, 18, 1) == "-" && substr(var.runner_uuid, 23, 1) == "-"
      && length([
        for character in split("", replace(var.runner_uuid, "-", "")) : character
        if !contains(["0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "a", "b", "c", "d", "e", "f"], character)
      ]) == 0
    )
    error_message = "runner_uuid must be a lowercase UUID."
  }
}

variable "runner_name" {
  type    = string
  default = "default"
}

variable "runner_uid" {
  type        = string
  default     = "2101"
  description = "uid:gid of the CI user that owns the rootless Docker socket."
}

job "forgejo-runner" {
  datacenters = ["dc-a"]
  type        = "service"

  group "runner" {
    count = 1

    volume "docker" {
      type      = "host"
      source    = "ci-${var.runner_name}"
      read_only = false
    }

    restart {
      attempts = 3
      interval = "10m"
      delay    = "30s"
      mode     = "delay"
    }

    task "runner" {
      driver       = "docker"
      user         = "${var.runner_uid}:${var.runner_uid}"
      kill_timeout = "30s"

      config {
        # forgejo/runner 13.2.0, pinned by digest.
        image    = "code.forgejo.org/forgejo/runner@sha256:ca3d5eea46004789a175d1369eec6829d3ea9bfbe2011a06625b4bdaa55f7552"
        args     = ["/bin/forgejo-runner", "daemon", "--config", "/local/config.yml"]
        work_dir = "/local"
      }

      volume_mount {
        volume      = "docker"
        destination = "/ci"
      }

      env {
        DOCKER_HOST = "unix:///ci/docker.sock"
        HOME        = "/local"
      }

      template {
        destination = "local/config.yml"
        data        = <<CFG
log:
  level: info
runner:
  capacity: 1
  timeout: 1h
  shutdown_timeout: 25s
  fetch_timeout: 30s
  fetch_interval: 5s
  labels:
    - "docker:docker://node:22-bookworm"
    - "ubuntu-latest:docker://node:22-bookworm"
cache:
  enabled: false
container:
  network: ""
  privileged: false
  options: "--cpus=1.5 --memory=4g --pids-limit=2048"
  valid_volumes: []
  docker_host: "-"
server:
  connections:
    forgejo:
      url: ${var.forgejo_url}
      uuid: ${var.runner_uuid}
      token_url: file:/ci/runner-token
CFG
      }

      resources {
        cpu    = 100
        memory = 192
      }
    }
  }
}
