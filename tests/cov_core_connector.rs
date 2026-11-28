//! Coverage group `core`: the outbound denylist's handling of IPv6 forms that embed an IPv4
//! address, and of a lookup that answers nothing.

use std::net::{IpAddr, Ipv6Addr, SocketAddr};

use probation::http::service_connector::{
    Denylist, TargetError, resolve_checked, resolve_checked_on,
};

fn v6(text: &str) -> IpAddr {
    IpAddr::V6(text.parse::<Ipv6Addr>().unwrap())
}

/// Every wrapper of 127.0.0.1 (or of an address a control-plane range holds) is denied as the
/// address it wraps; a global IPv6 address that wraps nothing is not.
#[test]
fn ipv6_forms_wrapping_a_denied_ipv4_address_are_denied() {
    let deny = Denylist::new(None, vec!["10.1.0.0/16".parse().unwrap()]);
    for (form, text) in [
        ("IPv4-compatible", "::7f00:1"),
        ("NAT64 /96", "64:ff9b::7f00:1"),
        (
            "NAT64 local-use /48 (RFC 6052 skips octet 8)",
            "64:ff9b:1:0:7f:0:100:0",
        ),
        ("6to4", "2002:7f00:1::"),
        ("ISATAP", "2001:db8::5efe:7f00:1"),
        (
            "ISATAP of a control-plane address",
            "2001:db8::5efe:a01:203",
        ),
    ] {
        assert!(deny.denies(v6(text)), "{form}: {text}");
    }
    assert!(
        !deny.denies(v6("2606:4700::1111")),
        "a plain global address"
    );
    assert!(!deny.denies(v6("2002:808:808::")), "6to4 of 8.8.8.8");
}

/// The listener's own address is refused on its own port however it is spelled, and only there.
#[test]
fn a_wrapped_listener_address_is_refused_on_the_listeners_port_only() {
    let listener: SocketAddr = "192.0.2.10:8443".parse().unwrap();
    let deny = Denylist::new(Some(listener), vec![]);

    assert!(
        deny.denies_endpoint(v6("2002:c000:20a::"), 8443),
        "6to4 of the listener"
    );
    assert!(
        deny.denies_endpoint(v6("::ffff:192.0.2.10"), 8443),
        "mapped"
    );
    assert!(
        !deny.denies_endpoint(v6("2002:c000:20a::"), 9000),
        "another port"
    );
    assert!(
        !deny.denies_endpoint(v6("2606:4700::1111"), 8443),
        "an address that wraps nothing"
    );
    assert!(!Denylist::new(None, vec![]).denies_endpoint(v6("2606:4700::1111"), 8443));
}

#[test]
fn a_lookup_that_answers_nothing_is_unresolved_whatever_the_port() {
    let deny = Denylist::new(None, vec![]);
    let mut nothing = |_: &str| Vec::new();
    assert_eq!(
        resolve_checked("registry.example", &mut nothing, &deny),
        Err(TargetError::Unresolved)
    );
    assert_eq!(
        resolve_checked_on("registry.example", 443, &mut nothing, &deny),
        Err(TargetError::Unresolved)
    );
}
