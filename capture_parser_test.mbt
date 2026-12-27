///|
test "one solicitation" {
  let actual = @ipv6lab.parse_capture(
    "00:00:00 IP6 fe80::1 > ff02::2: ICMP6, router solicitation, length 8",
  )
  assert_eq(actual.router_solicitations, 1U)
  assert_eq(actual.router_advertisements, 0U)
  assert_eq(actual.malformed_candidates, 0U)
  assert_eq(actual.ignored_nonblank_lines, 0U)
}

///|
test "two kinds and mixed CRLF" {
  let actual = @ipv6lab.parse_capture(
    "00:00:00 IP6 fe80::1 > ff02::2: ICMP6, router solicitation, length 8\r\n" +
    "00:00:01 IP6 fe80::a > ff02::1: [icmp6 sum ok] ICMP6, router advertisement, length 64\n" +
    "00:00:02 IP6 fe80::1 > ff02::2: ICMP6, router solicitation, length 16",
  )
  assert_eq(actual.router_solicitations, 2U)
  assert_eq(actual.router_advertisements, 1U)
  assert_eq(actual.malformed_candidates, 0U)
  assert_eq(actual.ignored_nonblank_lines, 0U)
}

///|
test "blank sample and unrelated textual lines" {
  let actual = @ipv6lab.parse_capture(
    "\r\n   \n tcpdump: listening on en0\nrouter advertisement documentation\nIP6 fe80::1 > ff02::2: ICMP6, echo request, length 16\n",
  )
  assert_eq(actual.router_solicitations, 0U)
  assert_eq(actual.router_advertisements, 0U)
  assert_eq(actual.malformed_candidates, 0U)
  assert_eq(actual.ignored_nonblank_lines, 3U)
}

///|
test "reject malformed candidate and lengths" {
  let actual = @ipv6lab.parse_capture(
    "ICMP6, router solicitation, length 8\n" +
    "IP6 fe80::1 > ff02::2: ICMP6, router solicitation, length 7\n" +
    "IP6 fe80::1 > ff02::2: ICMP6, router advertisement, length abc\n" +
    "IP6 fe80::1 > ff02::2: ICMP6, router advertisement, length 15\n" +
    "IP6 fe80::1 > ff02::2: ICMP6, router solicitation, length 99999999999\n" +
    "IP6 fe80::1 > ff02::2: ICMP6, router solicitation, length 8 ICMP6, router advertisement, length 16",
  )
  assert_eq(actual.router_solicitations, 0U)
  assert_eq(actual.router_advertisements, 0U)
  assert_eq(actual.malformed_candidates, 6U)
  assert_eq(actual.ignored_nonblank_lines, 0U)
}

///|
test "minimum/maximum valid lengths, no inference from capture only" {
  let actual = @ipv6lab.parse_capture(
    "IP6 fe80::1 > ff02::2: ICMP6, router advertisement, length 16\n" +
    "IP6 fe80::1 > ff02::2: ICMP6, router solicitation, length 65535\n" +
    "IP6 fe80::1 > ff02::2: ICMP6, router solicitation, length 65536",
  )
  assert_eq(actual.router_solicitations, 1U)
  assert_eq(actual.router_advertisements, 1U)
  assert_eq(actual.malformed_candidates, 1U)
  assert_true(
    @ipv6lab.analyze(actual.to_evidence(None, None))
    is [AdvertisementObserved, AddressSnapshotMissing, RouteSnapshotMissing],
  )
}

///|
test "verbose tcpdump summary and advertisement only" {
  let actual = @ipv6lab.parse_capture(
    "00:00:04 IP6 (flowlabel 0x12345, hlim 255, next-header ICMPv6 (58) payload length: 16) fe80::f > ff02::1: [icmp6 sum ok] ICMP6, router advertisement, length 16",
  )
  assert_eq(actual.router_solicitations, 0U)
  assert_eq(actual.router_advertisements, 1U)
  assert_eq(actual.malformed_candidates, 0U)
}

///|
test "incomplete and lookalike records are not captured evidence" {
  let actual = @ipv6lab.parse_capture(
    "IP6 fe80::1 > ff02::2: ICMP6, router solicitation\n" +
    "IP6 fe80::1 > ff02::2: ICMP6, router solicitation, length 8abc\n" +
    "IP6 fe80::1 > ff02::2: ICMP6, router solicitation, length -8\n" +
    "IP6 fe80::1 > ff02::2: ICMP6, router solicitation extra, length 8\n" +
    "IP6 fe80::1 > ff02::2: ICMP6, neighbor solicitation, length 32\n" +
    "IP6 fe80::1 > ff02::2: ICMP6, router solicitation, length \n",
  )
  assert_eq(actual.router_solicitations, 0U)
  assert_eq(actual.router_advertisements, 0U)
  assert_eq(actual.malformed_candidates, 5U)
  assert_eq(actual.ignored_nonblank_lines, 1U)
}
