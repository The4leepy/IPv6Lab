///|
test "defaults preserve unknown snapshots" {
  let opts = parse_options(["example.log"][:])
  assert_eq(opts.path, "example.log")
  assert_eq(opts.address, None)
  assert_eq(opts.route, None)
}

///|
test "snapshot flags may appear in either order" {
  let opts = parse_options(
    ["an example.log", "--route", "absent", "--address", "present"][:],
  )
  assert_eq(opts.path, "an example.log")
  assert_eq(opts.address, Some(true))
  assert_eq(opts.route, Some(false))
}

///|
test "explicit unknown not equivalent to absent" {
  let opts = parse_options(
    ["example.log", "--address", "unknown", "--route", "present"][:],
  )
  assert_eq(opts.address, None)
  assert_eq(opts.route, Some(true))
}

///|
test "invalid arguments rejected" {
  let cases : Array[Array[String]] = [
    [],
    ["--address", "present"],
    ["--version"],
    ["--version", "--json"],
    ["example.log", "--version"],
    ["example.log", "--route"],
    ["example.log", "--route", "wrong"],
    ["example.log", "--address", "absent", "--address", "present"],
    ["example.log", "--unknown", "present"],
    ["example.log", "another.log"],
  ]
  for args in cases {
    assert_true(
      (Ok(parse_options(args[:])) catch { e => Err(e) })
      is Err(InvalidArguments),
    )
  }
}

///|
test "json is opt-in and may be combined with snapshots" {
  let plain = parse_options(["x"][:])
  assert_false(plain.json)
  let machine = parse_options(["x", "--json", "--route", "absent"][:])
  assert_true(machine.json)
  assert_eq(machine.route, Some(false))
  assert_true(
    (Ok(parse_options(["x", "--json", "--json"][:])) catch { e => Err(e) })
    is Err(InvalidArguments),
  )
}
