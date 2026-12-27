///|
/// Counts of packet-summary lines in a finite text sample, plus lines that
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
      if !(prefix.contains("IP6 ") &&
        prefix.contains(" > ") &&
        prefix.contains(": ")) ||
        payload.contains("ICMP6,") {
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
/// count; CRLF is accepted via per-line whitespace trimming.
pub fn parse_capture(text : String) -> CaptureCounts {
  let mut rs = 0U
  let mut ra = 0U
  let mut malformed = 0U
  let mut ignored = 0U
  for line in text.split("\n") {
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
