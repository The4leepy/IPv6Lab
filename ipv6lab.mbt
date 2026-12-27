///|
/// Information manually transcribed from a finite capture and an optional
/// host snapshot. These are observations, not a diagnosis of the ISP.
/// Non-link-local does not mean globally routable (e.g. ULA).
pub(all) struct Evidence {
  router_solicitations : UInt32
  router_advertisements : UInt32
  non_link_local_address : Bool?
  default_route : Bool?
}

///|
/// Stable observations returned by the diagnostic starter. A missing datum
/// (None) is deliberately not treated as a negative observation.
#derive(Eq, Debug)
pub(all) enum Finding {
  NoSupportedSummaryRecognized
  SolicitationSummaryWithoutAdvertisementSummary
  AdvertisementSummaryRecognized
  NoNonLinkLocalAddressObserved
  NoDefaultRouteObserved
  ConfigurationPresentReachabilityUntested
  AddressSnapshotMissing
  RouteSnapshotMissing
}

///|
/// Classify a finite observation without inventing the cause of a failure.
pub fn analyze(evidence : Evidence) -> Array[Finding] {
  let findings : Array[Finding] = []
  if evidence.router_advertisements > 0U {
    findings.push(AdvertisementSummaryRecognized)
  } else if evidence.router_solicitations > 0U {
    findings.push(SolicitationSummaryWithoutAdvertisementSummary)
  } else {
    findings.push(NoSupportedSummaryRecognized)
  }
  match evidence.non_link_local_address {
    Some(false) => findings.push(NoNonLinkLocalAddressObserved)
    None => findings.push(AddressSnapshotMissing)
    Some(true) => ()
  }
  match evidence.default_route {
    Some(false) => findings.push(NoDefaultRouteObserved)
    None => findings.push(RouteSnapshotMissing)
    Some(true) => ()
  }
  if evidence.non_link_local_address == Some(true) &&
    evidence.default_route == Some(true) {
    findings.push(ConfigurationPresentReachabilityUntested)
  }
  findings
}

///|
/// Human-readable report strings are intentionally cautious.
pub fn Finding::message(self : Finding) -> String {
  match self {
    NoSupportedSummaryRecognized =>
      "No supported RS/RA summary recognized in this text; cannot infer absence from the sample."
    SolicitationSummaryWithoutAdvertisementSummary =>
      "Recognized RS summary; no supported RA summary recognized in this text. Cannot infer absence of RA."
    AdvertisementSummaryRecognized =>
      "Recognized at least one supported RA summary; this does not verify a real packet or IPv6 connectivity."
    NoNonLinkLocalAddressObserved =>
      "The host snapshot contains no non-link-local address."
    NoDefaultRouteObserved =>
      "The host snapshot contains no IPv6 default route."
    ConfigurationPresentReachabilityUntested =>
      "A non-link-local address and a default route are present; external reachability is untested."
    AddressSnapshotMissing => "No address snapshot was supplied."
    RouteSnapshotMissing => "No route snapshot was supplied."
  }
}

///|
/// Stable machine-readable identifier. Unlike prose, callers may compare
/// this value without depending on English presentation.
pub fn Finding::code(self : Finding) -> String {
  match self {
    NoSupportedSummaryRecognized => "no_supported_summary_recognized"
    SolicitationSummaryWithoutAdvertisementSummary =>
      "solicitation_summary_without_advertisement_summary"
    AdvertisementSummaryRecognized => "advertisement_summary_recognized"
    NoNonLinkLocalAddressObserved => "no_non_link_local_address_observed"
    NoDefaultRouteObserved => "no_default_route_observed"
    ConfigurationPresentReachabilityUntested =>
      "configuration_present_reachability_untested"
    AddressSnapshotMissing => "address_snapshot_missing"
    RouteSnapshotMissing => "route_snapshot_missing"
  }
}
