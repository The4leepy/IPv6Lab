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
  NothingCaptured
  SolicitationWithoutAdvertisement
  AdvertisementObserved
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
    findings.push(AdvertisementObserved)
  } else if evidence.router_solicitations > 0U {
    findings.push(SolicitationWithoutAdvertisement)
  } else {
    findings.push(NothingCaptured)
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
    NothingCaptured =>
      "No router solicitation or advertisement was observed in this sample."
    SolicitationWithoutAdvertisement =>
      "Solicitation observed; no advertisement was captured in this sample."
    AdvertisementObserved =>
      "At least one router advertisement was captured; this alone does not prove IPv6 connectivity."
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
    NothingCaptured => "nothing_captured"
    SolicitationWithoutAdvertisement => "solicitation_without_advertisement"
    AdvertisementObserved => "advertisement_observed"
    NoNonLinkLocalAddressObserved => "no_non_link_local_address_observed"
    NoDefaultRouteObserved => "no_default_route_observed"
    ConfigurationPresentReachabilityUntested =>
      "configuration_present_reachability_untested"
    AddressSnapshotMissing => "address_snapshot_missing"
    RouteSnapshotMissing => "route_snapshot_missing"
  }
}
