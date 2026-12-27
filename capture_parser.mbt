///|
/// Counts of supported summary lines in a finite text sample, plus lines that
/// were not interpreted. This is not packet validation or a live capture.
#derive(Eq, Debug)
pub(all) struct CaptureCounts {
  router_solicitations : UInt32
  router_advertisements : UInt32
  malformed_candidates : UInt32
  ignored_nonblank_lines : UInt32
}

///|
priv enum PacketLine {
  Solicitation
  Advertisement
  Malformed
  Ignored
  Blank
}

///|
/// Parse a decimal length with a conservative upper bound; no numeric overflow.
fn valid_length(text : StringView, minimum : Int32) -> Bool {
  let mut n = 0
  let mut digits = 0
  for c in text.iter() {
    if c < '0' || c > '9' || digits >= 5 {
      return false
    }
    n = n * 10 + c.to_int() - '0'.to_int()
    digits = digits + 1
  }
  digits > 0 && n >= minimum && n <= 65535
}

///|
fn decimal_value(text : StringView) -> Int32? {
  if text == "" || text.length() > 2 {
    return None
  }
  let mut value = 0
  for c in text.iter() {
    if c < '0' || c > '9' {
      return None
    }
    value = value * 10 + c.to_int() - '0'.to_int()
  }
  Some(value)
}

///|
fn valid_clock(text : StringView) -> Bool {
  let (clock, fraction) = match text.split_once(".") {
    Some((clock, frac)) => (clock, Some(frac))
    None => (text, None)
  }
  if fraction is Some(frac) {
    if frac == "" ||
      frac.length() > 9 ||
      !frac.all(fn(c) { c >= '0' && c <= '9' }) {
      return false
    }
  }
  let pieces = clock.split(":").collect()
  guard pieces is [h, m, s] else { return false }
  guard h.length() == 2 && m.length() == 2 && s.length() == 2 else {
    return false
  }
  match (decimal_value(h), decimal_value(m), decimal_value(s)) {
    (Some(hh), Some(mm), Some(ss)) => hh < 24 && mm < 60 && ss < 60
    _ => false
  }
}

///|
fn hex_groups(text : StringView) -> Int32? {
  if text == "" {
    return Some(0)
  }
  let mut count = 0
  for group in text.split(":") {
    if group == "" ||
      group.length() > 4 ||
      !group.all(fn(c) {
        (c >= '0' && c <= '9') ||
        (c >= 'a' && c <= 'f') ||
        (c >= 'A' && c <= 'F')
      }) {
      return None
    }
    count = count + 1
  }
  Some(count)
}

///|
/// Conservative literal syntax: hexadecimal IPv6 groups, optional one ::,
/// optional simple scoped zone. IPv4-embedded/hostnames are out of scope.
fn supported_ipv6_literal(text : StringView) -> Bool {
  let address = match text.split_once("%") {
    Some((address, zone)) => {
      guard zone != "" &&
        zone.all(fn(c) {
          (c >= '0' && c <= '9') ||
          (c >= 'a' && c <= 'z') ||
          (c >= 'A' && c <= 'Z') ||
          c == '_' ||
          c == '-' ||
          c == '.'
        }) else {
        return false
      }
      address
    }
    None => text
  }
  guard address.contains(":") else { return false }
  match address.split_once("::") {
    Some((left, right)) =>
      match (hex_groups(left), hex_groups(right)) {
        (Some(l), Some(r)) => l + r < 8
        _ => false
      }
    None =>
      match hex_groups(address) {
        Some(n) => n == 8
        None => false
      }
  }
}

///|
/// Only the numeric spelling used by the supported tcpdump header is accepted.
fn header_hex(token : StringView, max_digits : Int32) -> Bool {
  guard token.strip_prefix("0x") is Some(digits) else { return false }
  digits.length() > 0 &&
  digits.length() <= max_digits &&
  digits.all(fn(c) {
    (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
  })
}

///|
/// Contents of a single verbose parenthesis, not a search for keywords.
/// Optional class / flowlabel precede hlim. Support the two exact payload
/// length suffixes from tcpdump 4.99.4 and 4.99.6 respectively.
/// The hop limit is parsed, not used to infer a valid ND packet.
fn valid_verbose_header(header : StringView) -> Bool {
  let mut rest = header
  if rest.strip_prefix("class ") is Some(tail) {
    guard tail.split_once(", ") is Some((bits, more)) else { return false }
    guard header_hex(bits, 2) else { return false }
    rest = more
  }
  if rest.strip_prefix("flowlabel ") is Some(tail) {
    guard tail.split_once(", ") is Some((bits, more)) else { return false }
    guard header_hex(bits, 5) else { return false }
    rest = more
  }
  guard rest.strip_prefix("hlim ") is Some(tail) else { return false }
  guard tail.split_once(", ") is Some((hop, proto)) else { return false }
  guard hop != "" && hop.length() <= 3 else { return false }
  let mut value = 0
  for c in hop.iter() {
    guard c >= '0' && c <= '9' else { return false }
    value = value * 10 + c.to_int() - '0'.to_int()
  }
  guard value <= 255 else { return false }
  guard proto.strip_prefix("next-header ICMPv6 (58)") is Some(suffix) else {
    return false
  }
  if suffix == "" {
    return true
  }
  if suffix.strip_prefix(" payload length: ") is Some(length) {
    return valid_length(length, 0)
  }
  if suffix.strip_prefix(", payload length ") is Some(length) {
    return valid_length(length, 0)
  }
  false
}

///|
/// Prefix must start with explicit IP6 or an HH:MM:SS[.fraction] clock.
/// Endpoint tokens must be plausible hexadecimal IPv6 literals; optionally
/// accept tcpdump's verbose header and known "icmp6 sum ok" annotation.
/// A malformed/bad-checksum candidate is not recognized as a supported summary.
/// Structural matching is NOT proof of any real packet, checksum or capture.
fn valid_prefix(prefix : StringView) -> Bool {
  let body = match prefix.strip_prefix("IP6 ") {
    Some(rest) => rest
    None => {
      guard prefix.split_once(" IP6 ") is Some((clock, rest)) else {
        return false
      }
      guard valid_clock(clock) else { return false }
      rest
    }
  }
  let endpoint_text = if body.strip_prefix("(") is Some(verbose) {
    guard verbose.rev_split_once(") ") is Some((header, endpoints)) else {
      return false
    }
    guard valid_verbose_header(header) else { return false }
    endpoints
  } else {
    body
  }
  guard endpoint_text.split_once(" > ") is Some((source, right)) else {
    return false
  }
  guard right.split_once(": ") is Some((destination, annotation)) else {
    return false
  }
  supported_ipv6_literal(source) &&
  supported_ipv6_literal(destination) &&
  (annotation == "" || annotation == "[icmp6 sum ok] ")
}

///|
/// Recognize only the common single-line English tcpdump IP6 summary format:
/// IP6 ... > ...: ... ICMP6, router solicitation, length N
/// IP6 ... > ...: ... ICMP6, router advertisement, length N
/// Other text is not evidence of a capture. Wrapped summaries are unsupported.
fn classify_line(line : StringView) -> PacketLine {
  let line = line.trim()
  if line == "" {
    return Blank
  }
  let candidate = line.contains("ICMP6,") &&
    (
      line.contains("router solicitation") ||
      line.contains("router advertisement")
    )
  if !candidate {
    return Ignored
  }
  match line.split_once("ICMP6, ") {
    Some((prefix, payload)) => {
      if !valid_prefix(prefix) || payload.contains("ICMP6,") {
        return Malformed
      }
      match payload.split_once(", length ") {
        Some(("router solicitation", length)) =>
          if valid_length(length, 8) {
            Solicitation
          } else {
            Malformed
          }
        Some(("router advertisement", length)) =>
          if valid_length(length, 16) {
            Advertisement
          } else {
            Malformed
          }
        _ => Malformed
      }
    }
    None => Malformed
  }
}

///|
/// Count supported summaries in newline-separated text. Blank lines do not
/// count; CRLF is accepted via per-line whitespace trimming. Remove one
/// optional leading Unicode signature; embedded or repeated BOMs remain data.
pub fn parse_capture(text : String) -> CaptureCounts {
  let mut rs = 0U
  let mut ra = 0U
  let mut malformed = 0U
  let mut ignored = 0U
  let contents = match text.strip_prefix("\u{FEFF}") {
    Some(rest) => rest
    None => text[:]
  }
  for line in contents.split("\n") {
    match classify_line(line) {
      Solicitation => rs = rs + 1U
      Advertisement => ra = ra + 1U
      Malformed => malformed = malformed + 1U
      Ignored => ignored = ignored + 1U
      Blank => ()
    }
  }
  {
    router_solicitations: rs,
    router_advertisements: ra,
    malformed_candidates: malformed,
    ignored_nonblank_lines: ignored,
  }
}

///|
/// Attach optional host observations without guessing missing snapshots.
/// The caller should display malformed/ignored counters separately.
pub fn CaptureCounts::to_evidence(
  self : CaptureCounts,
  non_link_local_address : Bool?,
  default_route : Bool?,
) -> Evidence {
  {
    router_solicitations: self.router_solicitations,
    router_advertisements: self.router_advertisements,
    non_link_local_address,
    default_route,
  }
}
