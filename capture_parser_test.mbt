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
    is [
      AdvertisementSummaryRecognized,
      AddressSnapshotMissing,
      RouteSnapshotMissing,
    ],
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

///|
test "reject fake prefixes, garbage endpoints and bad checksum candidates" {
  let actual = @ipv6lab.parse_capture(
    "warning: IP6 junk > nonsense: ICMP6, router advertisement, length 32\n" +
    "warning: IP6 fe80::1 > ff02::2: ICMP6, router advertisement, length 32\n" +
    "IP6 junk > nonsense: ICMP6, router advertisement, length 32\n" +
    "99:09:00 IP6 fe80::1 > ff02::2: ICMP6, router solicitation, length 8\n" +
    "IP6 fe80:::1 > ff02::2: ICMP6, router solicitation, length 8\n" +
    "IP6 fe80::1 > ff02::2: [bad icmp6 cksum 0xabcd -> 0x1234] ICMP6, router advertisement, length 32\n" +
    "IP6 1:2:3:4:5:6:7:8:9 > ff02::2: ICMP6, router solicitation, length 8\n" +
    "IP6 fe80::1 > ff02::2: random text ICMP6, router advertisement, length 32",
  )
  assert_eq(actual.router_solicitations, 0U)
  assert_eq(actual.router_advertisements, 0U)
  assert_eq(actual.malformed_candidates, 8U)
  assert_eq(actual.ignored_nonblank_lines, 0U)
}

///|
test "supported literal shapes and fractional clock" {
  let actual = @ipv6lab.parse_capture(
    "23:59:59.001234567 IP6 FE80::1%en0 > ff02::2: ICMP6, router solicitation, length 8\n" +
    "IP6 :: > ff02::2: ICMP6, router solicitation, length 8\n" +
    "IP6 2001:db8:1:2:3:4:5:6 > ff02::1: [icmp6 sum ok] ICMP6, router advertisement, length 32\n" +
    "IP6 2001:db8::1::2 > ff02::1: ICMP6, router advertisement, length 16",
  )
  assert_eq(actual.router_solicitations, 2U)
  assert_eq(actual.router_advertisements, 1U)
  assert_eq(actual.malformed_candidates, 1U)
}

///|
test "wrapped summary is unsupported and not evidence of absence" {
  let parsed = @ipv6lab.parse_capture(
    "00:00:00 IP6 (hlim 255, next-header ICMPv6 (58)) fe80::a > ff02::1:\n" +
    "    ICMP6, router advertisement, length 32",
  )
  assert_eq(parsed.router_advertisements, 0U)
  assert_eq(parsed.malformed_candidates, 1U)
  assert_eq(parsed.ignored_nonblank_lines, 1U)
  guard @ipv6lab.analyze(parsed.to_evidence(None, None)) is [first, ..] else {
    fail("missing finding")
  }
  assert_eq(first.code(), "no_supported_summary_recognized")
  assert_true(first.message().contains("cannot infer absence"))
}

///|
test "verbose fields are exact, ordered and bounded; invalid text is not RA" {
  let prefix = "IP6 ("
  let suffix = ") fe80::1 > ff02::1: ICMP6, router advertisement, length 16"
  for
    header in [
      "not-a-hlim X, not-next-header ICMPv6BAD", "hlim X, next-header ICMPv6 (58)",
      "hlim 256, next-header ICMPv6 (58)", "hlim -1, next-header ICMPv6 (58)", "hlim 255, hlim 0, next-header ICMPv6 (58)",
      "hlim 255, not-next-header ICMPv6 (58)", "hlim 255, next-header ICMPv6BAD (58)",
      "hlim 255, next-header ICMPv6 (6)", "hlim 255, next-header ICMPv6 (58) extra",
      "hlim 255, next-header ICMPv6 (58) payload length: 65536", "hlim 255, next-header ICMPv6 (58), payload length 65536",
      "hlim 255, next-header ICMPv6 (58), payload length -1", "hlim 255, next-header ICMPv6 (58), payload length 16x",
      "hlim 255, next-header ICMPv6 (58), payload length 16, payload length 16",
      "hlim 255, next-header ICMPv6 (58), payload length: 16", "hlim 255, next-header ICMPv6 (58) payload length 16",
      "hlim 255, next-header ICMPv6 (58), not-payload length 16", "class 0x100, hlim 255, next-header ICMPv6 (58)",
      "flowlabel 0xg, hlim 255, next-header ICMPv6 (58)",
    ] {
    let counts = @ipv6lab.parse_capture(prefix + header + suffix)
    assert_eq(counts.router_advertisements, 0U)
    assert_eq(counts.malformed_candidates, 1U)
  }
}

///|
test "verbose headers accept syntactic hop limits without validating packets" {
  for
    header in [
      "hlim 0, next-header ICMPv6 (58)", "hlim 1, next-header ICMPv6 (58) payload length: 16",
      "class 0xF0, flowlabel 0xabcde, hlim 254, next-header ICMPv6 (58) payload length: 16",
      "hlim 255, next-header ICMPv6 (58)",
    ] {
    let line = "IP6 (" +
      header +
      ") fe80::1 > ff02::1: ICMP6, router advertisement, length 16"
    let counts = @ipv6lab.parse_capture(line)
    assert_eq(counts.router_advertisements, 1U)
    assert_eq(counts.malformed_candidates, 0U)
  }
}

///|
test "one BOM is accepted strictly at the beginning of a whole sample" {
  let bom = "\u{FEFF}"
  let rs = "IP6 fe80::1 > ff02::2: ICMP6, router solicitation, length 8"
  let ra = "IP6 fe80::1 > ff02::1: ICMP6, router advertisement, length 16"
  assert_eq(@ipv6lab.parse_capture(bom + rs), @ipv6lab.parse_capture(rs))
  assert_eq(@ipv6lab.parse_capture(bom), @ipv6lab.parse_capture(""))
  let a = @ipv6lab.parse_capture(bom + rs + "\r\n" + bom + ra + "\n" + ra)
  assert_eq(a.router_solicitations, 1U)
  assert_eq(a.router_advertisements, 1U)
  assert_eq(a.malformed_candidates, 1U)
  assert_eq(a.ignored_nonblank_lines, 0U)
  for line in [bom + bom + ra, " " + bom + ra, "\n" + bom + ra, ra + bom] {
    let counts = @ipv6lab.parse_capture(line)
    assert_eq(counts.router_advertisements, 0U)
    assert_eq(counts.malformed_candidates, 1U)
  }
}

///|
test "tcpdump 4.99.4 and 4.99.6 verbose header spelling compatibility" {
  // Synthetic single-line summaries, derived from documented printer fields:
  // https://github.com/the-tcpdump-group/tcpdump/blob/tcpdump-4.99.4/print-ip6.c
  // https://github.com/the-tcpdump-group/tcpdump/blob/tcpdump-4.99.6/print-ip6.c
  let prefix = "IP6 (class 0x01, flowlabel 0x00002, hlim 255, next-header ICMPv6 (58)"
  for separator in [" payload length: ", ", payload length "] {
    let rs = prefix +
      separator +
      "8) fe80::1 > ff02::2: [icmp6 sum ok] ICMP6, router solicitation, length 8"
    let ra = prefix +
      separator +
      "16) fe80::2 > ff02::1: [icmp6 sum ok] ICMP6, router advertisement, length 16"
    let counts = @ipv6lab.parse_capture(rs + "\n" + ra)
    assert_eq(counts.router_advertisements, 1U)
    assert_eq(counts.router_solicitations, 1U)
    assert_eq(counts.malformed_candidates, 0U)
    assert_eq(counts.ignored_nonblank_lines, 0U)
  }
}
