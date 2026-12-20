# Disposable two-replica echo service. Each replica listens on the node's
# private-network address only (host_network "overlay"); host nginx on a public
# edge proxies an explicit hostname to it. Nomad-native service discovery and
# an HTTP health check, one replica per node.
job "echo" {
  datacenters = ["dc-a", "dc-b"]
  type        = "service"

  # One replica per node, as a hard rule. The spread alone is a preference:
  # tailscale0 carries an IPv4 and an IPv6 address, so after a node failure
  # Nomad placed the replacement on the surviving node's IPv6 address with
  # the same static port, and both replicas stayed there once the failed node
  # returned. With distinct_hosts the replacement waits for a free node.
  constraint {
    operator = "distinct_hosts"
    value    = "true"
  }

  group "echo" {
    count = 2

    network {
      port "http" {
        static       = 8088
        to           = 8080
        host_network = "overlay"
      }
    }

    service {
      name     = "echo"
      port     = "http"
      provider = "nomad"

      check {
        type     = "http"
        path     = "/"
        interval = "10s"
        timeout  = "2s"
      }
    }

    restart {
      attempts = 2
      interval = "30m"
      delay    = "15s"
      mode     = "fail"
    }

    task "httpd" {
      driver = "docker"

      config {
        # Pinned by digest like every other image (checked against two registry
        # mirrors); the tag is kept for readability.
        image   = "busybox:1.37.0@sha256:5b0da975d434fb4475a57a353c505122dffbe8b066b7414a3a4391e20bc41028"
        command = "sh"
        args    = ["-c", "printf 'nomad-platform-echo\\n' > /tmp/index.html && exec httpd -f -p 8080 -h /tmp"]
        ports   = ["http"]
      }

      resources {
        cpu    = 50
        memory = 64
      }
    }
  }
}
