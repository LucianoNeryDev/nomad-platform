# Read-only view of jobs, nodes, and agent health.
namespace "*" {
  policy = "read"
}

node {
  policy = "read"
}

node_pool "*" {
  policy = "read"
}

agent {
  policy = "read"
}

plugin {
  policy = "read"
}

# Needed for the Nomad UI Servers page (Raft configuration).
operator {
  policy = "read"
}
