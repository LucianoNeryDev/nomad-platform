# Day-to-day cluster operator. Not the bootstrap management token.
namespace "*" {
  policy = "write"
}

node {
  policy = "write"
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

operator {
  policy = "read"
}

host_volume "*" {
  policy = "write"
}
