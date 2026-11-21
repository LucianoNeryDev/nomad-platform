# Submit and inspect jobs. No node drain, no snapshots, no alloc-exec.
namespace "*" {
  policy       = "read"
  capabilities = ["submit-job", "dispatch-job", "read-logs", "parse-job"]
}

node {
  policy = "read"
}

plugin {
  policy = "read"
}

# Jobs that mount a host volume need it named here, mount only: creating and
# deleting volumes stays with the operator. Add one block per volume a CI
# pipeline may deploy against, for example:
#
# host_volume "app-data" {
#   capabilities = ["mount-readwrite"]
# }
