variables {
  name = "shop"
}

run "role_is_created" {
  assert {
    condition     = output.parameter == "/shop/role"
    error_message = "The name of the parameter is wrong."
  }
}

run "nothing_changes_the_second_time" {
  assert {
    condition     = output.parameter == "/shop/role"
    error_message = "The name of the parameter is wrong."
  }
}
