# Disposable two-replica echo service. Each replica listens on the node's
# private-network address only (host_network "overlay"); host nginx on a public
# edge proxies an explicit hostname to it. Nomad-native service discovery and
# an HTTP health check, spread across nodes.
job "echo" {
  datacenters = ["dc-a", "dc-b"]
  type        = "service"

  spread {
    attribute = "${node.unique.id}"
    weight    = 100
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
        image   = "busybox:1.37.0"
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
