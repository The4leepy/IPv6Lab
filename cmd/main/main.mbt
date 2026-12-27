///|
/// Synthetic example, no actual host or packet data is read.
fn main {
  let text = "00:00:00 IP6 fe80::1 > ff02::2: ICMP6, router solicitation, length 8\n" +
    "00:00:01 IP6 fe80::1 > ff02::2: ICMP6, router solicitation, length 8\n" +
    "00:00:02 IP6 fe80::1 > ff02::2: ICMP6, router advertisement, length abc\n" +
    "tcpdump: synthetic example"
  let counts = @lib.parse_capture(text)
  println("Synthetic IPv6 observation:")
  println(
    "RS=\{counts.router_solicitations} RA=\{counts.router_advertisements} malformed=\{counts.malformed_candidates} ignored=\{counts.ignored_nonblank_lines}",
  )
  for finding in @lib.analyze(counts.to_evidence(Some(false), None)) {
    println(finding.message())
  }
}
