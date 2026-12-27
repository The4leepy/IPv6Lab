///|
test "RS only with missing snapshots is not proof of absence" {
  let evidence : @ipv6lab.Evidence = {
    router_solicitations: 3U,
    router_advertisements: 0U,
    non_link_local_address: None,
    default_route: None,
  }
  let actual = @ipv6lab.analyze(evidence)
  assert_true(
    actual
    is [
      SolicitationWithoutAdvertisement,
      AddressSnapshotMissing,
      RouteSnapshotMissing,
    ],
  )
}

///|
test "an RA alone is not connectivity" {
  let evidence : @ipv6lab.Evidence = {
    router_solicitations: 1U,
    router_advertisements: 1U,
    non_link_local_address: Some(false),
    default_route: Some(true),
  }
  assert_true(
    @ipv6lab.analyze(evidence)
    is [AdvertisementObserved, NoNonLinkLocalAddressObserved],
  )
}

///|
test "known address and route are configuration only" {
  let evidence : @ipv6lab.Evidence = {
    router_solicitations: 0U,
    router_advertisements: 0U,
    non_link_local_address: Some(true),
    default_route: Some(true),
  }
  assert_true(
    @ipv6lab.analyze(evidence)
    is [NothingCaptured, ConfigurationPresentReachabilityUntested],
  )
}

///|
test "known missing route is distinct from missing snapshot" {
  let evidence : @ipv6lab.Evidence = {
    router_solicitations: 0U,
    router_advertisements: 0U,
    non_link_local_address: None,
    default_route: Some(false),
  }
  assert_true(
    @ipv6lab.analyze(evidence)
    is [NothingCaptured, AddressSnapshotMissing, NoDefaultRouteObserved],
  )
}

///|
test "stable finding codes cover each variant" {
  let findings : Array[@ipv6lab.Finding] = [
    NothingCaptured,
    SolicitationWithoutAdvertisement,
    AdvertisementObserved,
    NoNonLinkLocalAddressObserved,
    NoDefaultRouteObserved,
    ConfigurationPresentReachabilityUntested,
    AddressSnapshotMissing,
    RouteSnapshotMissing,
  ]
  assert_eq(findings.map(fn(finding) { finding.code() }), [
    "nothing_captured", "solicitation_without_advertisement", "advertisement_observed",
    "no_non_link_local_address_observed", "no_default_route_observed", "configuration_present_reachability_untested",
    "address_snapshot_missing", "route_snapshot_missing",
  ])
}
