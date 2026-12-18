#[cfg(test)]
mod tests {
    use crate::geoip::*;
    use crate::ha::*;
    use crate::nat::*;
    use crate::ratelimit::*;
    use crate::rule::*;
    use crate::schedule::{
        ScheduleSpec, normalize_days_of_week, normalize_time_ranges, rule_schedule_active,
    };
    use crate::tls::*;
    use crate::types::*;
    use crate::vpn::*;
    use chrono::Utc;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    #[test]
    fn test_address_parse_any() {
        assert_eq!(Address::parse("any").unwrap(), Address::Any);
    }

    #[test]
    fn test_address_parse_single_ipv4() {
        let addr = Address::parse("192.168.1.1").unwrap();
        assert_eq!(
            addr,
            Address::Single(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)))
        );
    }

    #[test]
    fn test_address_parse_single_ipv6() {
        let addr = Address::parse("::1").unwrap();
        assert_eq!(addr, Address::Single(IpAddr::V6(Ipv6Addr::LOCALHOST)));
    }

    #[test]
    fn test_address_parse_network() {
        let addr = Address::parse("10.0.0.0/8").unwrap();
        assert_eq!(
            addr,
            Address::Network(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)), 8)
        );
    }

    #[test]
    fn test_address_parse_table() {
        let addr = Address::parse("<blocklist>").unwrap();
        assert_eq!(addr, Address::Table("blocklist".to_string()));
    }

    #[test]
    fn test_address_parse_table_rejects_injection() {
        // SEC-H6: a newline in the table name would render `<x\n...>` and let pf
        // parse the rest as a separate rule. Reject it (and other non-table chars).
        assert!(Address::parse("<x\n pass quick all keep state #>").is_err());
        assert!(Address::parse("<bad name>").is_err());
        assert!(Address::parse("<bad;name>").is_err());
        assert!(Address::parse("<>").is_err());
    }

    #[test]
    fn test_address_deserialize_table_rejects_injection() {
        // The serde map form `{"Table": "..."}` constructs Address::Table without
        // going through parse() — it must validate the name too.
        let bad = r#"{"Table":"x\n pass quick all"}"#;
        assert!(serde_json::from_str::<Address>(bad).is_err());

        let good = r#"{"Table":"blocklist"}"#;
        assert_eq!(
            serde_json::from_str::<Address>(good).unwrap(),
            Address::Table("blocklist".to_string())
        );
    }

    #[test]
    fn test_address_display() {
        assert_eq!(Address::Any.to_string(), "any");
        assert_eq!(
            Address::Single(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))).to_string(),
            "1.2.3.4"
        );
        assert_eq!(
            Address::Network(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)), 8).to_string(),
            "10.0.0.0/8"
        );
        assert_eq!(
            Address::Table("bruteforce".to_string()).to_string(),
            "<bruteforce>"
        );
    }

    #[test]
    fn test_protocol_parse() {
        assert_eq!(Protocol::parse("tcp").unwrap(), Protocol::Tcp);
        assert_eq!(Protocol::parse("UDP").unwrap(), Protocol::Udp);
        assert_eq!(Protocol::parse("icmp").unwrap(), Protocol::Icmp);
        assert_eq!(Protocol::parse("any").unwrap(), Protocol::Any);
        assert!(Protocol::parse("bogus").is_err());
    }

    #[test]
    fn test_port_range_display() {
        let single = PortRange { start: 80, end: 80 };
        assert_eq!(single.to_string(), "80");

        let range = PortRange {
            start: 8000,
            end: 9000,
        };
        assert_eq!(range.to_string(), "8000:9000");
    }

    #[test]
    fn test_rule_to_pf_block_ssh() {
        let rule = Rule::new(
            Action::Block,
            Direction::In,
            Protocol::Tcp,
            RuleMatch {
                src_addr: Address::Any,
                src_port: None,
                dst_addr: Address::Any,
                dst_port: Some(PortRange { start: 22, end: 22 }),
            },
        );
        let pf = rule.to_pf_rule("aifw");
        // Block rules always log, state tracking only on pass rules
        assert_eq!(pf, "block in log quick proto tcp to any port 22");
    }

    #[test]
    fn test_rule_to_pf_pass_web() {
        let mut rule = Rule::new(
            Action::Pass,
            Direction::In,
            Protocol::Tcp,
            RuleMatch {
                src_addr: Address::Any,
                src_port: None,
                dst_addr: Address::Any,
                dst_port: Some(PortRange {
                    start: 443,
                    end: 443,
                }),
            },
        );
        rule.log = true;
        rule.label = Some("allow-https".to_string());
        let pf = rule.to_pf_rule("aifw");
        // log comes before quick in pf syntax
        assert_eq!(
            pf,
            "pass in log quick proto tcp to any port 443 keep state label \"allow-https\""
        );
    }

    #[test]
    fn test_rule_to_pf_block_network() {
        let rule = Rule::new(
            Action::BlockDrop,
            Direction::In,
            Protocol::Any,
            RuleMatch {
                src_addr: Address::Network(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 0)), 24),
                src_port: None,
                dst_addr: Address::Any,
                dst_port: None,
            },
        );
        let pf = rule.to_pf_rule("aifw");
        // block drop doesn't auto-log (only plain "block" does), no state tracking on block
        assert_eq!(pf, "block drop in quick from 192.168.1.0/24");
    }

    #[test]
    fn test_rule_to_pf_table() {
        let rule = Rule::new(
            Action::BlockReturn,
            Direction::In,
            Protocol::Any,
            RuleMatch {
                src_addr: Address::Table("bruteforce".to_string()),
                src_port: None,
                dst_addr: Address::Any,
                dst_port: None,
            },
        );
        let pf = rule.to_pf_rule("aifw");
        assert_eq!(pf, "block return in quick from <bruteforce>");
    }

    #[test]
    fn test_rule_to_pf_modulate_state() {
        let mut rule = Rule::new(
            Action::Pass,
            Direction::In,
            Protocol::Tcp,
            RuleMatch {
                src_addr: Address::Any,
                src_port: None,
                dst_addr: Address::Any,
                dst_port: Some(PortRange { start: 22, end: 22 }),
            },
        );
        rule.state_options.tracking = StateTracking::ModulateState;
        let pf = rule.to_pf_rule("aifw");
        assert_eq!(pf, "pass in quick proto tcp to any port 22 modulate state");
    }

    #[test]
    fn test_rule_to_pf_synproxy_state() {
        let mut rule = Rule::new(
            Action::Pass,
            Direction::In,
            Protocol::Tcp,
            RuleMatch {
                src_addr: Address::Any,
                src_port: None,
                dst_addr: Address::Any,
                dst_port: Some(PortRange { start: 80, end: 80 }),
            },
        );
        rule.state_options.tracking = StateTracking::SynproxyState;
        rule.state_options.policy = Some(StatePolicy::IfBound);
        let pf = rule.to_pf_rule("aifw");
        assert_eq!(
            pf,
            "pass in quick proto tcp to any port 80 synproxy state (if-bound)"
        );
    }

    #[test]
    fn test_rule_to_pf_no_state() {
        let mut rule = Rule::new(
            Action::Block,
            Direction::In,
            Protocol::Any,
            RuleMatch {
                src_addr: Address::Any,
                src_port: None,
                dst_addr: Address::Any,
                dst_port: None,
            },
        );
        rule.state_options.tracking = StateTracking::None;
        let pf = rule.to_pf_rule("aifw");
        // Block rules always log
        assert_eq!(pf, "block in log quick");
    }

    // --- NAT tests ---

    #[test]
    fn test_nat_type_parse() {
        assert_eq!(NatType::parse("snat").unwrap(), NatType::Snat);
        assert_eq!(NatType::parse("dnat").unwrap(), NatType::Dnat);
        assert_eq!(NatType::parse("rdr").unwrap(), NatType::Dnat);
        assert_eq!(NatType::parse("masquerade").unwrap(), NatType::Masquerade);
        assert_eq!(NatType::parse("masq").unwrap(), NatType::Masquerade);
        assert_eq!(NatType::parse("binat").unwrap(), NatType::Binat);
        assert_eq!(NatType::parse("nat64").unwrap(), NatType::Nat64);
        assert_eq!(NatType::parse("nat46").unwrap(), NatType::Nat46);
        assert!(NatType::parse("bogus").is_err());
    }

    #[test]
    fn test_nat_snat_pf_rule() {
        let rule = NatRule::new(
            NatType::Snat,
            Interface("em0".to_string()),
            Protocol::Any,
            Address::Network(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 0)), 24),
            Address::Any,
            NatRedirect {
                address: Address::Single(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1))),
                port: None,
            },
        );
        let pf = rule.to_pf_rule();
        assert_eq!(pf, "nat on em0 from 192.168.1.0/24 to any -> 203.0.113.1");
    }

    #[test]
    fn test_nat_dnat_pf_rule() {
        let mut rule = NatRule::new(
            NatType::Dnat,
            Interface("em0".to_string()),
            Protocol::Tcp,
            Address::Any,
            Address::Single(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1))),
            NatRedirect {
                address: Address::Single(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10))),
                port: Some(PortRange {
                    start: 8080,
                    end: 8080,
                }),
            },
        );
        rule.dst_port = Some(PortRange { start: 80, end: 80 });
        let pf = rule.to_pf_rule();
        // DNAT emits two rules: the rdr itself and a NAT reflection rule
        // that SNATs forwarded traffic so replies route back through the
        // firewall (fixes asymmetric routing — commit 492b947).
        assert_eq!(
            pf,
            "rdr on em0 proto tcp to 203.0.113.1 port 80 -> 192.168.1.10 port 8080\n\
             nat on em0 proto tcp from any to 192.168.1.10 port 8080 -> (em0)"
        );
    }

    #[test]
    fn test_nat_masquerade_pf_rule() {
        let rule = NatRule::new(
            NatType::Masquerade,
            Interface("em0".to_string()),
            Protocol::Any,
            Address::Network(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)), 8),
            Address::Any,
            NatRedirect {
                address: Address::Any,
                port: None,
            },
        );
        let pf = rule.to_pf_rule();
        assert_eq!(pf, "nat on em0 from 10.0.0.0/8 to any -> (em0)");
    }

    /// #253: pf `static-port` is appended after the translation target on
    /// SNAT and masquerade rules.
    #[test]
    fn test_nat_static_port_pf_rule() {
        let mut masq = NatRule::new(
            NatType::Masquerade,
            Interface("em0".to_string()),
            Protocol::Udp,
            Address::Network(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)), 8),
            Address::Any,
            NatRedirect {
                address: Address::Any,
                port: None,
            },
        );
        masq.static_port = true;
        assert_eq!(
            masq.to_pf_rule(),
            "nat on em0 proto udp from 10.0.0.0/8 to any -> (em0) static-port"
        );

        let mut snat = NatRule::new(
            NatType::Snat,
            Interface("em0".to_string()),
            Protocol::Any,
            Address::Network(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 0)), 24),
            Address::Any,
            NatRedirect {
                address: Address::Single(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1))),
                port: None,
            },
        );
        snat.static_port = true;
        assert_eq!(
            snat.to_pf_rule(),
            "nat on em0 from 192.168.1.0/24 to any -> 203.0.113.1 static-port"
        );
    }

    /// #253: `nonat` renders as pf `no nat` with no translation target.
    #[test]
    fn test_nat_nonat_pf_rule() {
        let rule = NatRule::new(
            NatType::NoNat,
            Interface("em0".to_string()),
            Protocol::Any,
            Address::Network(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 0)), 24),
            Address::Network(IpAddr::V4(Ipv4Addr::new(10, 50, 0, 0)), 16),
            NatRedirect {
                address: Address::Any,
                port: None,
            },
        );
        assert_eq!(
            rule.to_pf_rule(),
            "no nat on em0 from 192.168.1.0/24 to 10.50.0.0/16"
        );
        assert_eq!(NatType::parse("nonat").unwrap(), NatType::NoNat);
        assert_eq!(NatType::parse("no-nat").unwrap(), NatType::NoNat);
        assert_eq!(NatType::NoNat.to_string(), "nonat");
    }

    #[test]
    fn test_nat_binat_pf_rule() {
        let rule = NatRule::new(
            NatType::Binat,
            Interface("em0".to_string()),
            Protocol::Any,
            Address::Single(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10))),
            Address::Any,
            NatRedirect {
                address: Address::Single(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))),
                port: None,
            },
        );
        let pf = rule.to_pf_rule();
        assert_eq!(pf, "binat on em0 from 192.168.1.10 to any -> 203.0.113.10");
    }

    #[test]
    fn test_nat_with_label() {
        let mut rule = NatRule::new(
            NatType::Snat,
            Interface("em0".to_string()),
            Protocol::Any,
            Address::Network(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)), 8),
            Address::Any,
            NatRedirect {
                address: Address::Single(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))),
                port: None,
            },
        );
        rule.label = Some("outbound-nat".to_string());
        let pf = rule.to_pf_rule();
        // pf NAT rules don't support labels — label stored in DB for UI only
        assert!(pf.starts_with("nat on em0"));
        assert!(!pf.contains("label"));
    }

    #[test]
    fn test_nat64_pf_rule() {
        // NAT64: v6 clients (src) hitting the /96 prefix (dst) are translated
        // to IPv4 sourced from the redirect address.
        let rule = NatRule::new(
            NatType::Nat64,
            Interface("em0".to_string()),
            Protocol::Any,
            Address::Any,
            Address::Network(IpAddr::V6("64:ff9b::".parse().unwrap()), 96),
            NatRedirect {
                address: Address::Single(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1))),
                port: None,
            },
        );
        let pf = rule.to_pf_rule();
        assert_eq!(
            pf,
            "pass in quick on em0 inet6 from any to 64:ff9b::/96 af-to inet from 203.0.113.1"
        );
    }

    #[test]
    fn test_nat64_pf_rule_proto_normalization_and_label() {
        // `icmp` on a NAT64 rule must render as `icmp6` (the rule matches
        // IPv6 ingress); af-to rules are filter-class so labels are emitted.
        let mut rule = NatRule::new(
            NatType::Nat64,
            Interface("em0".to_string()),
            Protocol::Icmp,
            Address::Network(IpAddr::V6("2001:db8:1::".parse().unwrap()), 64),
            Address::Network(IpAddr::V6("64:ff9b::".parse().unwrap()), 96),
            NatRedirect {
                address: Address::Single(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1))),
                port: None,
            },
        );
        rule.label = Some("nat64-icmp".to_string());
        assert_eq!(
            rule.to_pf_rule(),
            "pass in quick on em0 inet6 proto icmp6 from 2001:db8:1::/64 to 64:ff9b::/96 af-to inet from 203.0.113.1 label \"nat64-icmp\""
        );
        // tcp passes through untouched, with port clauses
        rule.protocol = Protocol::Tcp;
        rule.label = None;
        rule.dst_port = Some(PortRange { start: 80, end: 80 });
        assert_eq!(
            rule.to_pf_rule(),
            "pass in quick on em0 inet6 proto tcp from 2001:db8:1::/64 to 64:ff9b::/96 port 80 af-to inet from 203.0.113.1"
        );
    }

    #[test]
    fn test_nat46_pf_rule() {
        // NAT46: v4 clients (src) hitting a v4 destination are translated to
        // IPv6 sourced from the redirect address; translated destination is
        // the RFC 6052 embedding in the new source's /96 subnet (pf default).
        let mut rule = NatRule::new(
            NatType::Nat46,
            Interface("em1".to_string()),
            Protocol::Icmp6,
            Address::Any,
            Address::Single(IpAddr::V4(Ipv4Addr::new(10, 99, 1, 1))),
            NatRedirect {
                address: Address::Single(IpAddr::V6("2001:db8:2::1".parse().unwrap())),
                port: None,
            },
        );
        // `icmp6` normalizes to `icmp` (the rule matches IPv4 ingress)
        assert_eq!(
            rule.to_pf_rule(),
            "pass in quick on em1 inet proto icmp from any to 10.99.1.1 af-to inet6 from 2001:db8:2::1"
        );
        rule.protocol = Protocol::Any;
        assert_eq!(
            rule.to_pf_rule(),
            "pass in quick on em1 inet from any to 10.99.1.1 af-to inet6 from 2001:db8:2::1"
        );
        // #596: explicit translated destination renders as `to <v6>`
        rule.af_to_dst = Some(Address::Single(IpAddr::V6(
            "2001:db8:2::80".parse().unwrap(),
        )));
        assert_eq!(
            rule.to_pf_rule(),
            "pass in quick on em1 inet from any to 10.99.1.1 af-to inet6 from 2001:db8:2::1 to 2001:db8:2::80"
        );
        rule.label = Some("v4-to-v6-web".into());
        assert!(
            rule.to_pf_rule().ends_with(
                "af-to inet6 from 2001:db8:2::1 to 2001:db8:2::80 label \"v4-to-v6-web\""
            )
        );
    }

    #[test]
    fn test_embed_rfc6052() {
        let prefix: std::net::Ipv6Addr = "64:ff9b::".parse().unwrap();
        let embedded = crate::nat::embed_rfc6052(prefix, Ipv4Addr::new(10, 99, 2, 2));
        assert_eq!(
            embedded,
            "64:ff9b::a63:202".parse::<std::net::Ipv6Addr>().unwrap()
        );
        // embedding into a non-zero-host prefix overwrites only the low 32 bits
        let prefix: std::net::Ipv6Addr = "2001:db8:2::1".parse().unwrap();
        let embedded = crate::nat::embed_rfc6052(prefix, Ipv4Addr::new(10, 99, 1, 1));
        assert_eq!(
            embedded,
            "2001:db8:2::a63:101".parse::<std::net::Ipv6Addr>().unwrap()
        );
    }

    // --- Rate limiting / queue tests ---

    #[test]
    fn test_bandwidth_parse() {
        let bw = Bandwidth::parse("100Mb").unwrap();
        assert_eq!(bw.value, 100);
        assert_eq!(bw.unit, BandwidthUnit::Mbps);
        assert_eq!(bw.to_bits_per_sec(), 100_000_000);

        let bw = Bandwidth::parse("1Gb").unwrap();
        assert_eq!(bw.to_bits_per_sec(), 1_000_000_000);

        let bw = Bandwidth::parse("500Kb").unwrap();
        assert_eq!(bw.to_string(), "500Kb");
    }

    #[test]
    fn test_bandwidth_display() {
        let bw = Bandwidth {
            value: 10,
            unit: BandwidthUnit::Mbps,
        };
        assert_eq!(bw.to_string(), "10Mb");
        let bw = Bandwidth {
            value: 1000,
            unit: BandwidthUnit::Bps,
        };
        assert_eq!(bw.to_string(), "1000b");
    }

    #[test]
    fn test_queue_type_parse() {
        assert_eq!(QueueType::parse("codel").unwrap(), QueueType::Codel);
        assert_eq!(QueueType::parse("hfsc").unwrap(), QueueType::Hfsc);
        assert_eq!(QueueType::parse("priq").unwrap(), QueueType::Priq);
        assert!(QueueType::parse("bogus").is_err());
    }

    #[test]
    fn test_traffic_class_priority() {
        assert!(TrafficClass::Voip.priority() > TrafficClass::Interactive.priority());
        assert!(TrafficClass::Interactive.priority() > TrafficClass::Default.priority());
        assert!(TrafficClass::Default.priority() > TrafficClass::Bulk.priority());
    }

    #[test]
    fn test_queue_config_pf() {
        let mut q = QueueConfig::new(
            Interface("em0".to_string()),
            QueueType::Priq,
            Bandwidth {
                value: 100,
                unit: BandwidthUnit::Mbps,
            },
            "voip_queue".to_string(),
            TrafficClass::Voip,
        );
        q.default = false;
        let pf = q.to_pf_queue();
        assert!(pf.contains("queue voip_queue"));
        assert!(pf.contains("priority 7"));

        assert_eq!(q.to_pf_parent_queue(), "queue on em0 bandwidth 100Mb");
    }

    #[test]
    fn test_queue_config_default() {
        let mut q = QueueConfig::new(
            Interface("em0".to_string()),
            QueueType::Codel,
            Bandwidth {
                value: 50,
                unit: BandwidthUnit::Mbps,
            },
            "std".to_string(),
            TrafficClass::Default,
        );
        q.default = true;
        assert!(q.to_pf_queue().is_empty());
    }

    #[test]
    fn test_queue_config_bandwidth_pct() {
        let mut q = QueueConfig::new(
            Interface("em0".to_string()),
            QueueType::Hfsc,
            Bandwidth {
                value: 100,
                unit: BandwidthUnit::Mbps,
            },
            "web".to_string(),
            TrafficClass::Default,
        );
        q.bandwidth_pct = Some(30);
        let pf = q.to_pf_queue();
        assert!(pf.contains("bandwidth 30%"));
    }

    fn ssh_limit() -> RateLimitRule {
        let mut rl = RateLimitRule::new(
            "ssh-brute".to_string(),
            Protocol::Tcp,
            5,
            30,
            "bruteforce".to_string(),
        );
        rl.dst_port = Some(PortRange { start: 22, end: 22 });
        rl
    }

    fn pass_rule(protocol: Protocol, dst_port: Option<PortRange>) -> Rule {
        let mut r = Rule::new(
            Action::Pass,
            Direction::In,
            protocol,
            RuleMatch {
                src_addr: Address::Any,
                src_port: None,
                dst_addr: Address::Any,
                dst_port,
            },
        );
        r.interface = Some(Interface("em0".to_string()));
        r.label = Some("wan-in".to_string());
        r
    }

    #[test]
    fn test_rate_limit_state_limits() {
        assert_eq!(
            ssh_limit().state_limits(),
            "max-src-conn 5, max-src-conn-rate 5/30, overload <bruteforce> flush global"
        );
    }

    /// #736: a limit narrows a broader pass rule to what it covers and
    /// carries every other property of that pass rule.
    #[test]
    fn test_rate_limit_narrows_broader_pass_rule() {
        let rule = pass_rule(
            Protocol::TcpUdp,
            Some(PortRange {
                start: 1,
                end: 1024,
            }),
        );
        let limited = ssh_limit().limit_pass_rule(&rule).unwrap();
        let pf = limited.to_pf_rule_limited("aifw", None, Some(&ssh_limit().state_limits()));
        assert_eq!(
            pf,
            "pass in quick on em0 proto tcp to any port 22 keep state \
             (max-src-conn 5, max-src-conn-rate 5/30, overload <bruteforce> flush global) \
             label \"ratelimit-ssh-brute\""
        );
    }

    /// A limit never permits anything on its own: no covering pass rule,
    /// no limited rule.
    #[test]
    fn test_rate_limit_never_widens() {
        let rl = ssh_limit();
        // Disjoint port.
        let web = pass_rule(
            Protocol::Tcp,
            Some(PortRange {
                start: 443,
                end: 443,
            }),
        );
        assert!(rl.limit_pass_rule(&web).is_err());
        // Block rules, outbound, non-quick and stateless passes are skipped.
        let mut block = pass_rule(Protocol::Tcp, None);
        block.action = Action::Block;
        assert!(rl.limit_pass_rule(&block).is_err());
        let mut out = pass_rule(Protocol::Tcp, None);
        out.direction = Direction::Out;
        assert!(rl.limit_pass_rule(&out).is_err());
        let mut slow = pass_rule(Protocol::Tcp, None);
        slow.quick = false;
        assert!(rl.limit_pass_rule(&slow).is_err());
        let mut stateless = pass_rule(Protocol::Tcp, None);
        stateless.state_options.tracking = StateTracking::None;
        assert!(rl.limit_pass_rule(&stateless).is_err());
        // Different interface.
        let mut lan = RateLimitRule::new("x".into(), Protocol::Tcp, 5, 30, "t".into());
        lan.interface = Some(Interface("em1".to_string()));
        assert!(
            lan.limit_pass_rule(&pass_rule(Protocol::Tcp, None))
                .is_err()
        );
        // A negated source can't be narrowed in a single pf rule.
        let mut neg = pass_rule(Protocol::Tcp, None);
        neg.rule_match.src_addr = Address::Network(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)), 8);
        neg.src_invert = true;
        let mut from_net = ssh_limit();
        from_net.src_addr = Address::Single(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)));
        assert!(from_net.limit_pass_rule(&neg).is_err());
    }

    /// pf's connection limits only count TCP (#776 review): the limited
    /// rule is always the TCP part of the overlap, so `proto any` + a port
    /// becomes a valid TCP rule, and a UDP-only pass rule gets no limit.
    #[test]
    fn test_rate_limit_only_limits_tcp() {
        let mut any_port = RateLimitRule::new("x".into(), Protocol::Any, 5, 30, "t".into());
        any_port.dst_port = Some(PortRange { start: 22, end: 22 });
        let limited = any_port
            .limit_pass_rule(&pass_rule(Protocol::Any, None))
            .unwrap();
        assert_eq!(limited.protocol, Protocol::Tcp);
        assert!(
            any_port
                .limit_pass_rule(&pass_rule(Protocol::Udp, None))
                .is_err()
        );
        assert!(
            ssh_limit()
                .limit_pass_rule(&pass_rule(Protocol::Icmp, None))
                .is_err()
        );
    }

    /// Names end up in pf labels and table declarations: anything pfctl
    /// would reject is refused up front (#776 review).
    #[test]
    fn test_rate_limit_validation() {
        assert!(ssh_limit().validate().is_ok());
        let bad = |f: &dyn Fn(&mut RateLimitRule)| {
            let mut r = ssh_limit();
            f(&mut r);
            r.validate().is_err()
        };
        assert!(bad(&|r| r.name = "ssh \"limit\"".into()));
        assert!(bad(&|r| r.name = "n".repeat(41)));
        assert!(bad(&|r| r.name.clear()));
        assert!(bad(&|r| r.overload_table = "t".repeat(32)));
        assert!(bad(&|r| r.overload_table = "two words".into()));
        assert!(bad(&|r| r.overload_table = "1table".into()));
        assert!(bad(&|r| r.overload_table = "ai_blocked".into()));
        assert!(bad(&|r| r.max_connections = 0));
        assert!(bad(&|r| r.window_secs = 0));
        assert!(bad(&|r| r.protocol = Protocol::Udp));
        assert!(!bad(&|r| r.protocol = Protocol::TcpUdp));
    }

    /// Address families must agree with the pass rule's `inet`/`inet6`.
    #[test]
    fn test_rate_limit_refuses_family_mismatch() {
        let mut v6_rule = pass_rule(Protocol::Tcp, None);
        v6_rule.ip_version = IpVersion::Inet6;
        let mut v4_src = ssh_limit();
        v4_src.src_addr = Address::Single(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)));
        assert!(v4_src.limit_pass_rule(&v6_rule).is_err());
    }

    /// Policy, adaptive timeouts and a limit all share one option list.
    #[test]
    fn test_state_options_render_as_one_list() {
        let mut rule = pass_rule(Protocol::Tcp, Some(PortRange { start: 22, end: 22 }));
        rule.state_options.policy = Some(StatePolicy::IfBound);
        rule.state_options.adaptive_timeouts = Some(AdaptiveTimeouts {
            start: 6000,
            end: 12000,
        });
        let pf = rule.to_pf_rule_limited("aifw", None, Some("max-src-conn 5"));
        assert!(
            pf.contains(
                "keep state (if-bound, adaptive.start 6000, adaptive.end 12000, max-src-conn 5)"
            ),
            "{pf}"
        );
        assert_eq!(pf.matches('(').count(), 1, "{pf}");
    }

    /// The state policy and the limit share one option list.
    #[test]
    fn test_rule_state_limits_merge_with_policy() {
        let mut rule = pass_rule(Protocol::Tcp, Some(PortRange { start: 22, end: 22 }));
        rule.state_options.policy = Some(StatePolicy::IfBound);
        let pf = rule.to_pf_rule_limited("aifw", None, Some("max-src-conn 5"));
        assert!(pf.contains("keep state (if-bound, max-src-conn 5)"), "{pf}");
        // Without limits the rendering is unchanged.
        assert!(rule.to_pf_rule("aifw").contains("keep state (if-bound)"));
    }

    #[test]
    fn test_rate_limit_table() {
        let rl = RateLimitRule::new(
            "test".to_string(),
            Protocol::Tcp,
            10,
            60,
            "flood".to_string(),
        );
        assert_eq!(rl.to_pf_table(), "table <flood> persist");
        assert!(
            rl.to_pf_block_rule()
                .contains("block in quick from <flood>")
        );
    }

    #[test]
    fn test_rate_limit_no_flush() {
        let mut rl = RateLimitRule::new(
            "test".to_string(),
            Protocol::Tcp,
            10,
            60,
            "overload".to_string(),
        );
        rl.flush_states = false;
        assert!(!rl.state_limits().contains("flush"));
    }

    #[test]
    fn test_syn_flood_config() {
        let cfg = SynFloodConfig {
            interface: Interface("em0".to_string()),
            max_src_conn: 100,
            max_src_conn_rate: 15,
            rate_window_secs: 5,
            overload_table: "synflood".to_string(),
        };
        let rules = cfg.to_pf_rules();
        assert_eq!(rules.len(), 3);
        assert!(rules[0].contains("table <synflood>"));
        assert!(rules[1].contains("block in quick from <synflood>"));
        assert!(rules[2].contains("max-src-conn 100"));
        assert!(rules[2].contains("max-src-conn-rate 15/5"));
    }

    // --- VPN tests ---

    #[test]
    fn test_wg_tunnel_creation() {
        let tunnel = WgTunnel::new(
            "wg0-tunnel".to_string(),
            Interface("wg0".to_string()),
            51820,
            Address::Network(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 24),
        )
        .unwrap();
        assert_eq!(tunnel.name, "wg0-tunnel");
        assert_eq!(tunnel.listen_port, 51820);
        assert!(!tunnel.private_key.is_empty());
        assert!(!tunnel.public_key.is_empty());
        assert_ne!(tunnel.private_key, tunnel.public_key);
        assert_eq!(tunnel.status, VpnStatus::Down);
    }

    #[test]
    fn test_wg_tunnel_pf_rules() {
        let tunnel = WgTunnel::new(
            "wg0".to_string(),
            Interface("wg0".to_string()),
            51820,
            Address::Network(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 24),
        )
        .unwrap();
        let rules = tunnel.to_pf_rules();
        assert_eq!(rules.len(), 2);
        assert!(rules[0].contains("proto udp"));
        assert!(rules[0].contains("port 51820"));
        assert!(rules[1].contains("on wg0"));
    }

    #[test]
    fn test_wg_peer_cmd() {
        let mut peer = WgPeer::new(
            uuid::Uuid::new_v4(),
            "office".to_string(),
            "aBcDeFgHiJkLmNoPqRsTuVwXyZ123456789+/=AAA=".to_string(),
        );
        peer.endpoint = Some("1.2.3.4:51820".to_string());
        peer.allowed_ips = vec![Address::Network(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)), 24)];
        peer.persistent_keepalive = Some(25);

        let cmd = peer.to_wg_cmd(&Interface("wg0".to_string()));
        assert!(cmd.contains("wg set wg0 peer"));
        assert!(cmd.contains("endpoint 1.2.3.4:51820"));
        assert!(cmd.contains("allowed-ips 10.0.0.0/24"));
        assert!(cmd.contains("persistent-keepalive 25"));
    }

    #[test]
    fn test_ipsec_sa_pf_rules() {
        let sa = IpsecSa::new(
            "office-vpn".to_string(),
            Address::Single(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1))),
            Address::Single(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1))),
            IpsecProtocol::Esp,
            IpsecMode::Tunnel,
        );
        let rules = sa.to_pf_rules();
        assert_eq!(rules.len(), 5); // 2 esp + 2 ike + 1 enc0
        assert!(rules[0].contains("proto esp"));
        assert!(rules[2].contains("port { 500 4500 }"));
        assert!(rules[4].contains("on enc0"));
    }

    #[test]
    fn test_ipsec_transport_mode() {
        let sa = IpsecSa::new(
            "host-to-host".to_string(),
            Address::Single(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))),
            Address::Single(IpAddr::V4(Ipv4Addr::new(5, 6, 7, 8))),
            IpsecProtocol::Esp,
            IpsecMode::Transport,
        );
        let rules = sa.to_pf_rules();
        assert_eq!(rules.len(), 4); // no enc0 rule in transport mode
    }

    #[test]
    fn test_ipsec_protocol_parse() {
        assert_eq!(IpsecProtocol::parse("esp").unwrap(), IpsecProtocol::Esp);
        assert_eq!(IpsecProtocol::parse("ah").unwrap(), IpsecProtocol::Ah);
        assert_eq!(
            IpsecProtocol::parse("esp+ah").unwrap(),
            IpsecProtocol::EspAh
        );
        assert!(IpsecProtocol::parse("bogus").is_err());
    }

    // --- Policy routing render tests (#540) ---

    #[test]
    fn test_rule_route_to_rendering() {
        let mut rule = Rule::new(
            Action::Pass,
            Direction::In,
            Protocol::Tcp,
            RuleMatch {
                src_addr: Address::Any,
                src_port: None,
                dst_addr: Address::Any,
                dst_port: Some(PortRange {
                    start: 443,
                    end: 443,
                }),
            },
        );
        rule.interface = Some(Interface("igb0".to_string()));
        let pf = rule.to_pf_rule_routed("aifw", Some(("igb1", "203.0.113.1")));
        assert_eq!(
            pf,
            "pass in quick on igb0 route-to (igb1 203.0.113.1) proto tcp to any port 443 keep state"
        );
        // Without a resolved gateway the rule renders unchanged
        assert_eq!(
            rule.to_pf_rule_routed("aifw", None),
            rule.to_pf_rule("aifw")
        );
    }

    #[test]
    fn test_rule_route_to_ignored_on_block() {
        let rule = Rule::new(
            Action::Block,
            Direction::In,
            Protocol::Any,
            RuleMatch {
                src_addr: Address::Any,
                src_port: None,
                dst_addr: Address::Any,
                dst_port: None,
            },
        );
        let pf = rule.to_pf_rule_routed("aifw", Some(("igb1", "203.0.113.1")));
        assert!(
            !pf.contains("route-to"),
            "block rules must not emit route-to: {pf}"
        );
    }

    // --- Schedule window tests (#537) ---
    // All evaluations use an injected NaiveDateTime — no wall clock.
    // 2026-07-15 is a Wednesday.

    fn at(day: u32, h: u32, m: u32) -> chrono::NaiveDateTime {
        chrono::NaiveDate::from_ymd_opt(2026, 7, day)
            .unwrap()
            .and_hms_opt(h, m, 0)
            .unwrap()
    }

    #[test]
    fn test_schedule_business_hours() {
        let s = ScheduleSpec::parse("08:00-17:00", "mon,tue,wed,thu,fri", true).unwrap();
        assert!(s.is_active_at(at(15, 9, 0))); // Wed 09:00
        assert!(s.is_active_at(at(15, 8, 0))); // start inclusive
        assert!(!s.is_active_at(at(15, 7, 59)));
        assert!(!s.is_active_at(at(15, 17, 0))); // end exclusive
        assert!(!s.is_active_at(at(18, 9, 0))); // Saturday
        assert!(!s.is_active_at(at(19, 9, 0))); // Sunday
    }

    #[test]
    fn test_schedule_multiple_ranges() {
        let s = ScheduleSpec::parse("08:00-12:00,13:00-17:00", "wed", true).unwrap();
        assert!(s.is_active_at(at(15, 11, 59)));
        assert!(!s.is_active_at(at(15, 12, 30))); // lunch gap
        assert!(s.is_active_at(at(15, 13, 0)));
        assert!(!s.is_active_at(at(16, 11, 0))); // Thursday
    }

    #[test]
    fn test_schedule_overnight_wrap() {
        // Window belongs to the day it starts: Wed 22:00 → Thu 06:00
        let s = ScheduleSpec::parse("22:00-06:00", "wed", true).unwrap();
        assert!(s.is_active_at(at(15, 23, 30))); // Wed night
        assert!(s.is_active_at(at(16, 5, 59))); // Thu early morning
        assert!(!s.is_active_at(at(16, 6, 0))); // Thu past end
        assert!(!s.is_active_at(at(15, 5, 0))); // Wed morning is Tue's window
        assert!(!s.is_active_at(at(16, 23, 0))); // Thu night not listed
    }

    #[test]
    fn test_schedule_full_day_range() {
        // start == end means a 24h window on listed days
        let s = ScheduleSpec::parse("00:00-00:00", "sat,sun", true).unwrap();
        assert!(s.is_active_at(at(18, 0, 0)));
        assert!(s.is_active_at(at(19, 23, 59)));
        assert!(!s.is_active_at(at(15, 12, 0))); // Wednesday
    }

    #[test]
    fn test_schedule_parse_rejects_malformed() {
        assert!(ScheduleSpec::parse("25:00-26:00", "mon", true).is_none());
        assert!(ScheduleSpec::parse("08:00-17:60", "mon", true).is_none());
        assert!(ScheduleSpec::parse("08:00", "mon", true).is_none());
        assert!(ScheduleSpec::parse("08:00-17:00", "monday", true).is_none());
    }

    #[test]
    fn test_schedule_parse_days_case_insensitive() {
        // Rows saved by older UIs hold capitalized day names.
        let s = ScheduleSpec::parse("08:00-17:00", "Mon,WED, fri", true).unwrap();
        assert_eq!(
            s,
            ScheduleSpec::parse("08:00-17:00", "mon,wed,fri", true).unwrap()
        );
        assert!(s.is_active_at(at(15, 9, 0))); // Wed
        assert!(!s.is_active_at(at(16, 9, 0))); // Thu
    }

    #[test]
    fn test_is_active_on_matches_is_active_at() {
        let s = ScheduleSpec::parse("21:30-10:00", "sun,mon,tue,wed,thu", true).unwrap();
        for (d, h, m) in [
            (15, 9, 0),
            (15, 14, 0),
            (16, 22, 0),
            (17, 9, 59),
            (18, 9, 0),
            (19, 23, 0),
        ] {
            let t = at(d, h, m);
            use chrono::{Datelike, Timelike};
            assert_eq!(
                s.is_active_at(t),
                s.is_active_on(
                    t.weekday().num_days_from_monday() as u8,
                    (t.hour() * 60 + t.minute()) as u16
                ),
                "{t}"
            );
        }
    }

    #[test]
    fn test_normalize_days_of_week() {
        assert_eq!(normalize_days_of_week("Fri, mon,FRI").unwrap(), "mon,fri");
        assert_eq!(
            normalize_days_of_week("Sun,Sat,Fri,Thu,Wed,Tue,Mon").unwrap(),
            "mon,tue,wed,thu,fri,sat,sun"
        );
        let e = normalize_days_of_week("mon,Funday").unwrap_err();
        assert!(e.contains("Funday"), "{e}");
        assert!(normalize_days_of_week("monday").is_err());
        assert!(normalize_days_of_week("").is_err());
        assert!(normalize_days_of_week(" , ").is_err());
    }

    #[test]
    fn test_normalize_time_ranges() {
        assert_eq!(
            normalize_time_ranges(" 8:00-12:00, 13:00-17:5 ").unwrap(),
            "08:00-12:00,13:00-17:05"
        );
        assert_eq!(normalize_time_ranges("22:00-06:00").unwrap(), "22:00-06:00");
        for bad in [
            "",
            "08:00",
            "8am-5pm",
            "24:00-01:00",
            "08:00-17:60",
            "08:00-12:00-13:00",
        ] {
            assert!(
                normalize_time_ranges(bad).is_err(),
                "{bad:?} should be rejected"
            );
        }
        assert!(normalize_time_ranges("+8:00-17:00").is_err(), "no sign");
        assert!(
            normalize_time_ranges("008:00-17:00").is_err(),
            "two digits max"
        );
        let e = normalize_time_ranges("8am-5pm").unwrap_err();
        assert!(e.contains("8am-5pm"), "{e}");
    }

    #[test]
    fn test_rule_schedule_active_fail_open() {
        use std::collections::HashMap;
        let mut schedules = HashMap::new();
        schedules.insert(
            "off-now".to_string(),
            ScheduleSpec::parse("08:00-09:00", "mon", true).unwrap(),
        );
        schedules.insert(
            "disabled".to_string(),
            ScheduleSpec::parse("08:00-09:00", "mon", false).unwrap(),
        );
        let now = at(15, 12, 0); // Wed noon — outside every window above

        // No schedule → active
        assert!(rule_schedule_active(None, &schedules, now));
        // Dangling reference → fail open, stays active
        assert!(rule_schedule_active(Some("deleted"), &schedules, now));
        // Disabled schedule doesn't constrain
        assert!(rule_schedule_active(Some("disabled"), &schedules, now));
        // Enabled schedule outside its window → inactive
        assert!(!rule_schedule_active(Some("off-now"), &schedules, now));
    }

    #[test]
    fn test_wg_key_generation() {
        let (priv1, pub1) = generate_wg_keypair().unwrap();
        let (priv2, pub2) = generate_wg_keypair().unwrap();
        // Standard base64 of 32 bytes: 44 chars including one '=' pad
        assert_eq!(priv1.len(), 44);
        assert_eq!(pub1.len(), 44);
        assert_ne!(priv1, priv2);
        assert_ne!(pub1, pub2);
        assert_ne!(priv1, pub1);
        // The public key must derive from the private key (#541)
        assert_eq!(derive_wg_pubkey(&priv1).unwrap(), pub1);
        assert_eq!(derive_wg_pubkey(&priv2).unwrap(), pub2);
    }

    #[test]
    fn test_wg_keypair_matches_wireguard_tools() {
        // Cross-check in-process derivation against `wg pubkey` when
        // wireguard-tools is installed (FreeBSD CI / appliance); silently
        // skipped elsewhere.
        let Ok(probe) = std::process::Command::new("wg").arg("--version").output() else {
            return;
        };
        if !probe.status.success() {
            return;
        }
        let (privkey, pubkey) = generate_wg_keypair().unwrap();
        use std::io::Write;
        let mut child = std::process::Command::new("wg")
            .arg("pubkey")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(privkey.as_bytes())
            .unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success());
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), pubkey);
    }

    #[test]
    fn test_wg_psk_generation() {
        let a = generate_wg_psk().unwrap();
        let b = generate_wg_psk().unwrap();
        assert_eq!(a.len(), 44);
        assert_ne!(a, b);
    }

    #[test]
    fn test_wg_psk_validation() {
        assert!(validate_wg_psk(&generate_wg_psk().unwrap()).is_ok());
        // 16 bytes, not 32
        assert!(validate_wg_psk("AAAAAAAAAAAAAAAAAAAAAA==").is_err());
        assert!(validate_wg_psk("not base64 !!!").is_err());
        assert!(validate_wg_psk("").is_err());

        let mut p = WgPeer::new(uuid::Uuid::new_v4(), "p".into(), "PUB".into());
        assert!(p.validate().is_ok(), "no PSK is allowed");
        p.preshared_key = Some("garbage".into());
        assert!(p.validate().is_err());
        p.generate_preshared_key().unwrap();
        assert!(p.validate().is_ok());
    }

    #[test]
    fn test_derive_wg_pubkey_rejects_malformed_input() {
        assert!(derive_wg_pubkey("not base64 !!!").is_err());
        assert!(derive_wg_pubkey("").is_err());
        // Valid base64 but wrong length (16 bytes)
        assert!(derive_wg_pubkey("AAAAAAAAAAAAAAAAAAAAAA==").is_err());
    }

    // --- Geo-IP tests ---

    #[test]
    fn test_country_code_valid() {
        assert!(CountryCode::new("US").is_ok());
        assert!(CountryCode::new("cn").is_ok()); // auto-uppercase
        assert_eq!(CountryCode::new("ru").unwrap().0, "RU");
    }

    #[test]
    fn test_country_code_invalid() {
        assert!(CountryCode::new("").is_err());
        assert!(CountryCode::new("A").is_err());
        assert!(CountryCode::new("ABC").is_err());
        assert!(CountryCode::new("12").is_err());
    }

    #[test]
    fn test_geoip_action_parse() {
        assert_eq!(GeoIpAction::parse("block").unwrap(), GeoIpAction::Block);
        assert_eq!(GeoIpAction::parse("allow").unwrap(), GeoIpAction::Allow);
        assert_eq!(GeoIpAction::parse("deny").unwrap(), GeoIpAction::Block);
        assert_eq!(GeoIpAction::parse("pass").unwrap(), GeoIpAction::Allow);
        assert!(GeoIpAction::parse("bogus").is_err());
    }

    #[test]
    fn test_geoip_rule_defaults_and_legacy_table() {
        let rule = GeoIpRule::new(CountryCode::new("CN").unwrap(), GeoIpAction::Block);
        assert_eq!(rule.direction, GeoIpDirection::In);
        assert_eq!(rule.legacy_table_name(), "geoip_cn");
    }

    #[test]
    fn test_geoip_rule_without_direction_deserialises_inbound() {
        // Snapshots and backups written before #735 have no `direction`.
        let json = r#"{"id":"00000000-0000-0000-0000-000000000001","country":"RU",
            "action":"block","label":null,"status":"active",
            "created_at":"2026-01-01T00:00:00Z","updated_at":"2026-01-01T00:00:00Z"}"#;
        let rule: GeoIpRule = serde_json::from_str(json).unwrap();
        assert_eq!(rule.direction, GeoIpDirection::In);
    }

    #[test]
    fn test_geoip_direction_parse() {
        assert_eq!(GeoIpDirection::parse("in").unwrap(), GeoIpDirection::In);
        assert_eq!(
            GeoIpDirection::parse("Outbound").unwrap(),
            GeoIpDirection::Out
        );
        assert_eq!(GeoIpDirection::parse("both").unwrap(), GeoIpDirection::Both);
        assert!(GeoIpDirection::parse("sideways").is_err());
        assert!(GeoIpDirection::Both.inbound() && GeoIpDirection::Both.outbound());
        assert!(!GeoIpDirection::Out.inbound());
    }

    #[test]
    fn test_cidr_aggregation_removes_subnets() {
        let entries = vec![
            (IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)), 8),
            (IpAddr::V4(Ipv4Addr::new(10, 1, 0, 0)), 16), // subnet of /8
            (IpAddr::V4(Ipv4Addr::new(10, 2, 0, 0)), 16), // subnet of /8
        ];
        let result = aggregate_cidrs(entries);
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].1, 8);
    }

    #[test]
    fn test_cidr_aggregation_merges_adjacent() {
        let entries = vec![
            (IpAddr::V4(Ipv4Addr::new(192, 168, 0, 0)), 24),
            (IpAddr::V4(Ipv4Addr::new(192, 168, 1, 0)), 24),
        ];
        let result = aggregate_cidrs(entries);
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].1, 23); // merged into /23
    }

    #[test]
    fn test_cidr_aggregation_no_merge() {
        let entries = vec![
            (IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)), 24),
            (IpAddr::V4(Ipv4Addr::new(172, 16, 0, 0)), 24),
        ];
        let result = aggregate_cidrs(entries);
        assert_eq!(result.len(), 2);
    }

    #[test]
    fn test_geolite2_csv_parse() {
        let blocks = "network,geoname_id,registered_country_geoname_id\n\
                       1.0.0.0/24,2077456,2077456\n\
                       1.0.1.0/24,1814991,1814991\n";
        let locations = "geoname_id,locale_code,continent_code,continent_name,country_iso_code\n\
                         2077456,en,OC,Oceania,AU\n\
                         1814991,en,AS,Asia,CN\n";

        let blocks_parsed = parse_geolite2_blocks_csv(blocks);
        assert_eq!(blocks_parsed.len(), 2);
        assert_eq!(blocks_parsed[0].2, 2077456); // AU geoname

        let locs = parse_geolite2_locations_csv(locations);
        assert_eq!(locs.get(&2077456).unwrap(), "AU");
        assert_eq!(locs.get(&1814991).unwrap(), "CN");
    }

    #[test]
    fn test_geolite2_blocks_skips_bad_rows() {
        let blocks = "network,geoname_id,registered_country_geoname_id\n\
                       1.0.0.0/24,,2077456\n\
                       not-a-net,2077456,2077456\n\
                       1.0.1.0/33x,1814991,1814991\n\
                       2001:db8::/32,1814991,1814991\n";
        let rows: Vec<_> = geolite2_blocks(blocks).collect();
        // The unlocated row falls back to its registered country (#735).
        assert_eq!(rows.len(), 2);
        assert_eq!((rows[0].1, rows[0].2), (24, 2077456));
        assert_eq!((rows[1].1, rows[1].2), (32, 1814991));
    }

    #[test]
    fn test_geolite2_blocks_offers_registered_country_as_second_choice() {
        let blocks = "network,geoname_id,registered_country_geoname_id\n\
                       1.0.0.0/24,6255148,2921044\n\
                       1.0.1.0/24,2921044,2921044\n";
        let rows: Vec<_> = geolite2_blocks(blocks).collect();
        assert_eq!((rows[0].2, rows[0].3), (6255148, Some(2921044)));
        assert_eq!(rows[1].3, None, "no second choice when it's the same id");
    }

    #[test]
    fn test_geolite2_blocks_skips_rows_with_no_country_at_all() {
        let blocks = "network,geoname_id,registered_country_geoname_id\n\
                       1.0.0.0/24,,\n\
                       1.0.1.0/24,,,\n";
        assert_eq!(geolite2_blocks(blocks).count(), 0);
    }

    // --- CIDR aggregation properties (#735) ---

    /// Deterministic pseudo-random generator (no extra test crates).
    struct Lcg(u64);
    impl Lcg {
        fn next(&mut self) -> u64 {
            self.0 = self
                .0
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            self.0 >> 11
        }
    }

    /// Inclusive (start, end) ranges covered by `cidrs`, for one family.
    fn covered(cidrs: &[(IpAddr, u8)], v4: bool) -> Vec<(u128, u128)> {
        let mut r: Vec<(u128, u128)> = cidrs
            .iter()
            .filter(|(ip, _)| ip.is_ipv4() == v4)
            .map(|(ip, p)| {
                let (val, width) = match ip {
                    IpAddr::V4(a) => (u128::from(u32::from(*a)), 32u32),
                    IpAddr::V6(a) => (u128::from(*a), 128u32),
                };
                let host = width - u32::from(*p);
                let m = if host == 128 {
                    u128::MAX
                } else {
                    (1u128 << host) - 1
                };
                (val & !m, (val & !m) | m)
            })
            .collect();
        r.sort_unstable();
        let mut out: Vec<(u128, u128)> = Vec::new();
        for (s, e) in r {
            if let Some(l) = out.last_mut()
                && (s <= l.1 || s - 1 == l.1)
            {
                l.1 = l.1.max(e);
                continue;
            }
            out.push((s, e));
        }
        out
    }

    #[test]
    fn test_cidr_aggregation_covers_exactly_the_input() {
        let mut rng = Lcg(0x735);
        for round in 0..200 {
            let mut input = Vec::new();
            for _ in 0..(1 + rng.next() % 60) {
                if rng.next().is_multiple_of(2) {
                    // Cluster v4 addresses so overlaps and adjacency happen.
                    let a = 0x0a00_0000u32 | (rng.next() as u32 & 0x0000_ffff);
                    input.push((IpAddr::V4(Ipv4Addr::from(a)), 16 + (rng.next() % 17) as u8));
                } else {
                    let a = (0x2001_0db8u128 << 96) | (u128::from(rng.next()) << 64);
                    input.push((
                        IpAddr::V6(std::net::Ipv6Addr::from(a)),
                        32 + (rng.next() % 49) as u8,
                    ));
                }
            }
            let out = aggregate_cidrs(input.clone());
            for v4 in [true, false] {
                assert_eq!(covered(&out, v4), covered(&input, v4), "round {round}");
            }
            // Output blocks are sorted (v4 first) and never overlap.
            let ranges: Vec<(bool, u128, u128)> = out
                .iter()
                .map(|c| {
                    let r = covered(std::slice::from_ref(c), c.0.is_ipv4())[0];
                    (!c.0.is_ipv4(), r.0, r.1)
                })
                .collect();
            for w in ranges.windows(2) {
                assert!(
                    (w[0].0, w[0].2) < (w[1].0, w[1].1),
                    "round {round}: overlapping or unsorted output"
                );
            }
            assert_eq!(
                aggregate_cidrs(out.clone()),
                out,
                "round {round}: not a fixed point"
            );
        }
    }

    #[test]
    fn test_cidr_aggregation_keeps_families_apart() {
        // 32.0.0.0/8 and 2000::/8 share their top byte; the old aggregator
        // mapped both into one u128 space and dropped the IPv6 network.
        let input = vec![
            (IpAddr::V4(Ipv4Addr::new(32, 0, 0, 0)), 8),
            (IpAddr::V6("2000::".parse().unwrap()), 8),
        ];
        let out = aggregate_cidrs(input);
        assert_eq!(out.len(), 2);
        assert!(out[0].0.is_ipv4() && out[1].0.is_ipv6());
    }

    #[test]
    fn test_cidr_aggregation_recuts_unaligned_unions() {
        // .1.0/24 + .2.0/24 is not one CIDR; .1.0/24 + .2.0/23 → /24 + /23.
        let out = aggregate_cidrs(vec![
            (IpAddr::V4(Ipv4Addr::new(10, 0, 1, 0)), 24),
            (IpAddr::V4(Ipv4Addr::new(10, 0, 2, 0)), 23),
        ]);
        assert_eq!(
            out,
            vec![
                (IpAddr::V4(Ipv4Addr::new(10, 0, 1, 0)), 24),
                (IpAddr::V4(Ipv4Addr::new(10, 0, 2, 0)), 23),
            ]
        );
        // The whole space round-trips.
        let all = aggregate_cidrs(vec![
            (IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)), 1),
            (IpAddr::V4(Ipv4Addr::new(128, 0, 0, 0)), 1),
            (IpAddr::V6("::".parse().unwrap()), 0),
        ]);
        assert_eq!(
            all,
            vec![
                (IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)), 0),
                (IpAddr::V6("::".parse().unwrap()), 0),
            ]
        );
    }

    #[test]
    fn test_cidr_aggregation_drops_bad_prefixes_and_host_bits() {
        let out = aggregate_cidrs(vec![
            (IpAddr::V4(Ipv4Addr::new(10, 0, 0, 7)), 24), // host bits set
            (IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)), 33), // invalid
        ]);
        assert_eq!(out, vec![(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)), 24)]);
    }

    // --- Geo-IP policy compiler (#735) ---

    mod geoip_policy_tests {
        use super::*;
        use crate::geoip_policy::*;
        use std::collections::HashMap;

        fn net(s: &str) -> (IpAddr, u8) {
            let (ip, p) = s.split_once('/').unwrap();
            (ip.parse().unwrap(), p.parse().unwrap())
        }

        fn db() -> HashMap<String, Vec<(IpAddr, u8)>> {
            HashMap::from([
                ("RU".to_string(), vec![net("5.0.0.0/24"), net("2a00::/16")]),
                ("KP".to_string(), vec![net("5.0.1.0/24")]),
                ("US".to_string(), vec![net("8.8.8.0/24")]),
                ("CA".to_string(), vec![net("8.8.9.0/24")]),
            ])
        }

        fn rule(cc: &str, action: GeoIpAction, dir: GeoIpDirection) -> GeoIpRule {
            let mut r = GeoIpRule::new(CountryCode::new(cc).unwrap(), action);
            r.direction = dir;
            r
        }

        fn compile(rules: &[GeoIpRule], wan: &[&str]) -> GeoIpPlan {
            let db = db();
            let wan: Vec<String> = wan.iter().map(|s| s.to_string()).collect();
            compile_policy(
                rules,
                |cc| db.get(&cc.0).map(Vec::as_slice),
                &wan,
                &[net("203.0.113.0/24")],
            )
        }

        #[test]
        fn no_rules_is_off_and_empty() {
            let plan = compile(&[], &["em0"]);
            assert_eq!(plan.mode(), GeoIpMode::Off);
            assert!(plan.pf_rules().is_empty());
            assert_eq!(plan.entry_count(), 0);
        }

        #[test]
        fn blocklist_merges_countries_into_one_table_and_rule() {
            let plan = compile(
                &[
                    rule("RU", GeoIpAction::Block, GeoIpDirection::In),
                    rule("KP", GeoIpAction::Block, GeoIpDirection::In),
                ],
                &["em0"],
            );
            assert_eq!(plan.mode(), GeoIpMode::Blocklist);
            // 5.0.0.0/24 + 5.0.1.0/24 aggregate to one /23.
            assert_eq!(plan.block_in, vec![net("5.0.0.0/23"), net("2a00::/16")]);
            assert_eq!(
                plan.pf_rules(),
                vec![
                    "block drop in quick on em0 from <aifw_geoip_block_in> label \"geoip-block-in\""
                ]
            );
            assert!(plan.block_out.is_empty() && plan.allow_in.is_none());
        }

        #[test]
        fn rules_never_pass_and_never_define_tables() {
            let plan = compile(
                &[
                    rule("RU", GeoIpAction::Block, GeoIpDirection::Both),
                    rule("US", GeoIpAction::Allow, GeoIpDirection::In),
                ],
                &["em0", "em2"],
            );
            assert_eq!(plan.mode(), GeoIpMode::Both);
            let rules = plan.pf_rules();
            assert_eq!(rules.len(), 3);
            for r in &rules {
                assert!(r.starts_with("block "), "geo-ip must only block: {r}");
                assert!(r.contains(" on { em0 em2 } "), "{r}");
                assert!(
                    !r.starts_with("table"),
                    "anchor must not define tables (#704)"
                );
            }
            assert!(rules[1].contains("from ! <aifw_geoip_allow_in>"));
            assert!(rules[2].starts_with("block return out quick"));
        }

        #[test]
        fn allowlist_includes_bypass_ranges_and_wan_subnet() {
            let plan = compile(
                &[rule("US", GeoIpAction::Allow, GeoIpDirection::In)],
                &["em0"],
            );
            assert_eq!(plan.mode(), GeoIpMode::Allowlist);
            let allow = plan.allow_in.as_ref().unwrap();
            for must in [
                "8.8.8.0/24",
                "10.0.0.0/8",
                "100.64.0.0/10",
                "192.168.0.0/16",
                "fe80::/10",
                "203.0.113.0/24",
            ] {
                assert!(allow.contains(&net(must)), "{must} missing from allow-list");
            }
            assert!(!allow.contains(&net("5.0.0.0/24")));
        }

        #[test]
        fn outbound_only_block_leaves_inbound_alone() {
            let plan = compile(&[rule("RU", GeoIpAction::Block, GeoIpDirection::Out)], &[]);
            assert!(plan.block_in.is_empty());
            assert_eq!(plan.block_out.len(), 2);
            // No WAN known: no `on` clause.
            assert_eq!(
                plan.pf_rules(),
                vec!["block return out quick to <aifw_geoip_block_out> label \"geoip-block-out\""]
            );
        }

        #[test]
        fn disabled_rules_and_unknown_countries() {
            let mut off = rule("RU", GeoIpAction::Block, GeoIpDirection::In);
            off.status = GeoIpRuleStatus::Disabled;
            let plan = compile(
                &[off, rule("ZZ", GeoIpAction::Block, GeoIpDirection::In)],
                &["em0"],
            );
            assert!(plan.block_in.is_empty());
            assert!(plan.pf_rules().is_empty());
            assert_eq!(plan.empty_countries, vec![CountryCode("ZZ".into())]);
        }

        #[test]
        fn allowlist_suspended_when_an_allowed_country_has_no_networks() {
            // A missing database (or unknown code) must not blackhole the WAN.
            let plan = compile(
                &[
                    rule("ZZ", GeoIpAction::Allow, GeoIpDirection::In),
                    rule("RU", GeoIpAction::Block, GeoIpDirection::In),
                ],
                &["em0"],
            );
            assert!(plan.allow_in.is_none());
            assert!(plan.allowlist_suspended.as_deref().unwrap().contains("ZZ"));
            assert_eq!(plan.mode(), GeoIpMode::Blocklist, "blocks still apply");
            assert!(!plan.pf_rules().iter().any(|r| r.contains(TABLE_ALLOW_IN)));
        }

        #[test]
        fn allowlist_suspended_without_a_wan_interface() {
            let plan = compile(&[rule("US", GeoIpAction::Allow, GeoIpDirection::In)], &[]);
            assert!(plan.allow_in.is_none());
            assert!(plan.allowlist_suspended.as_deref().unwrap().contains("WAN"));
            assert!(plan.pf_rules().is_empty());
        }

        #[test]
        fn matcher_verdicts() {
            let plan = compile(
                &[
                    rule("RU", GeoIpAction::Block, GeoIpDirection::Both),
                    rule("US", GeoIpAction::Allow, GeoIpDirection::In),
                ],
                &["em0"],
            );
            let m = PlanMatcher::new(&plan);
            let v = |s: &str| m.verdict(s.parse().unwrap());
            assert!(
                v("5.0.0.9").blocked_in && v("5.0.0.9").in_blocklist && v("5.0.0.9").blocked_out
            );
            assert!(v("2a00:1::1").blocked_in, "IPv6 block");
            assert!(!v("8.8.8.8").blocked_in, "allow-listed");
            assert!(v("1.1.1.1").blocked_in && v("1.1.1.1").outside_allowlist);
            assert!(
                !v("192.168.1.10").blocked_in,
                "private ranges bypass the allow-list"
            );
            assert!(
                !v("203.0.113.7").blocked_in,
                "the WAN subnet bypasses the allow-list"
            );
            assert!(v("::ffff:5.0.0.9").blocked_in, "v4-mapped v6 matches as v4");
        }

        #[test]
        fn cidr_set_edges() {
            let set = CidrSet::new(&[net("10.0.0.0/8"), net("0.0.0.0/32"), net("::/0")]);
            assert!(set.contains("10.255.255.255".parse().unwrap()));
            assert!(!set.contains("11.0.0.0".parse().unwrap()));
            assert!(set.contains("0.0.0.0".parse().unwrap()));
            assert!(set.contains("ffff::1".parse().unwrap()));
            assert!(CidrSet::new(&[]).is_empty());
        }

        #[test]
        fn capacity_math() {
            assert_eq!(required_table_entries(0), 200_000);
            assert_eq!(required_table_entries(1), 250_000);
            // US-only allow-list from the real GeoLite2 release.
            assert_eq!(required_table_entries(262_029 + 11), 500_000);
            assert!(check_memory(262_040, None).is_ok());
            assert!(
                check_memory(262_040, Some(1 << 30)).is_ok(),
                "1 GiB box holds a US allow-list"
            );
            let err = check_memory(1_078_612, Some(1 << 30)).unwrap_err();
            assert!(err.to_string().contains("MiB"), "{err}");
        }

        #[test]
        fn tables_always_lists_all_three_so_stale_content_is_cleared() {
            let plan = compile(
                &[rule("RU", GeoIpAction::Block, GeoIpDirection::In)],
                &["em0"],
            );
            let names: Vec<_> = plan.tables().iter().map(|(n, _)| *n).collect();
            assert_eq!(names, TABLES.to_vec());
            assert!(plan.tables()[2].1.is_empty());
        }
    }

    // --- TLS tests ---

    #[test]
    fn test_tls_version_parse() {
        assert_eq!(TlsVersion::parse("tls12").unwrap(), TlsVersion::Tls12);
        assert_eq!(TlsVersion::parse("TLS13").unwrap(), TlsVersion::Tls13);
        assert_eq!(TlsVersion::parse("ssl30").unwrap(), TlsVersion::Ssl30);
        assert!(TlsVersion::parse("bogus").is_err());
    }

    #[test]
    fn test_tls_version_deprecated() {
        assert!(TlsVersion::Ssl30.is_deprecated());
        assert!(TlsVersion::Tls10.is_deprecated());
        assert!(TlsVersion::Tls11.is_deprecated());
        assert!(!TlsVersion::Tls12.is_deprecated());
        assert!(!TlsVersion::Tls13.is_deprecated());
    }

    #[test]
    fn test_tls_version_ordering() {
        assert!(TlsVersion::Tls13 > TlsVersion::Tls12);
        assert!(TlsVersion::Tls12 > TlsVersion::Tls11);
        assert!(TlsVersion::Tls11 > TlsVersion::Tls10);
    }

    #[test]
    fn test_tls_version_from_protocol() {
        assert_eq!(
            TlsVersion::from_protocol_version(3, 3),
            Some(TlsVersion::Tls12)
        );
        assert_eq!(
            TlsVersion::from_protocol_version(3, 4),
            Some(TlsVersion::Tls13)
        );
        assert_eq!(TlsVersion::from_protocol_version(4, 0), None);
    }

    #[test]
    fn test_ja3_fingerprint() {
        let ja3 = Ja3Fingerprint::compute(
            771, // TLS 1.2
            &[49195, 49199, 49196, 49200, 52393, 52392],
            &[0, 23, 65281, 10, 11, 35],
            &[29, 23, 24],
            &[0],
        );
        assert!(!ja3.hash.is_empty());
        assert_eq!(ja3.hash.len(), 32); // MD5 hex = 32 chars
        assert!(ja3.raw.contains("771,"));
    }

    #[test]
    fn test_ja3s_fingerprint() {
        let ja3s = Ja3sFingerprint::compute(771, 49199, &[65281, 0, 11]);
        assert_eq!(ja3s.hash.len(), 32);
        assert!(ja3s.raw.starts_with("771,49199,"));
    }

    #[test]
    fn test_ja3_deterministic() {
        let a = Ja3Fingerprint::compute(771, &[49195], &[0], &[29], &[0]);
        let b = Ja3Fingerprint::compute(771, &[49195], &[0], &[29], &[0]);
        assert_eq!(a.hash, b.hash);
    }

    #[test]
    fn test_sni_rule_exact_match() {
        let rule = SniRule::new("example.com".to_string(), SniAction::Block);
        assert!(rule.matches("example.com"));
        assert!(rule.matches("Example.COM"));
        assert!(!rule.matches("sub.example.com"));
        assert!(!rule.matches("notexample.com"));
    }

    #[test]
    fn test_sni_rule_wildcard() {
        let rule = SniRule::new("*.example.com".to_string(), SniAction::Block);
        assert!(rule.matches("sub.example.com"));
        assert!(rule.matches("a.b.example.com"));
        assert!(rule.matches("example.com")); // bare domain matches too
        assert!(!rule.matches("example.org"));
    }

    #[test]
    fn test_tls_policy_version_check() {
        let policy = TlsPolicy::default(); // min = TLS 1.2
        assert!(!policy.is_version_allowed(TlsVersion::Ssl30));
        assert!(!policy.is_version_allowed(TlsVersion::Tls10));
        assert!(!policy.is_version_allowed(TlsVersion::Tls11));
        assert!(policy.is_version_allowed(TlsVersion::Tls12));
        assert!(policy.is_version_allowed(TlsVersion::Tls13));
    }

    #[test]
    fn test_tls_policy_cert_validation() {
        let policy = TlsPolicy::default();

        let valid_cert = CertInfo {
            subject: "CN=example.com".to_string(),
            issuer: "CN=Let's Encrypt".to_string(),
            serial: "abc123".to_string(),
            not_before: Utc::now() - chrono::Duration::days(30),
            not_after: Utc::now() + chrono::Duration::days(60),
            san: vec!["example.com".to_string()],
            is_self_signed: false,
            key_bits: 2048,
        };
        assert!(policy.validate_cert(&valid_cert).is_empty());

        let expired = CertInfo {
            not_after: Utc::now() - chrono::Duration::days(1),
            ..valid_cert.clone()
        };
        let violations = policy.validate_cert(&expired);
        assert!(violations.iter().any(|v| v.contains("expired")));

        let weak = CertInfo {
            key_bits: 1024,
            ..valid_cert.clone()
        };
        let violations = policy.validate_cert(&weak);
        assert!(violations.iter().any(|v| v.contains("weak")));
    }

    #[test]
    fn test_mitm_proxy_pf_rules() {
        let config = MitmProxyConfig {
            enabled: true,
            listen_port: 8443,
            interface: Interface("em0".to_string()),
            intercept_ports: vec![443, 8443],
            ..Default::default()
        };
        let rules = config.to_pf_rdr_rules();
        assert_eq!(rules.len(), 2);
        assert!(rules[0].contains("rdr on em0"));
        assert!(rules[0].contains("port 443"));
        assert!(rules[0].contains("-> 127.0.0.1 port 8443"));
    }

    #[test]
    fn test_mitm_disabled_no_rules() {
        let config = MitmProxyConfig::default(); // enabled = false
        assert!(config.to_pf_rdr_rules().is_empty());
    }

    #[test]
    fn test_ja3_blocklist_in_policy() {
        let mut policy = TlsPolicy::default();
        policy.blocked_ja3.push("abc123def456".to_string());
        assert!(policy.is_ja3_blocked("abc123def456"));
        assert!(!policy.is_ja3_blocked("other_hash"));
    }

    // --- HA / Clustering tests ---

    #[test]
    fn test_carp_vip_creation() {
        let vip = CarpVip::new(
            1,
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 100)),
            24,
            Interface("em0".to_string()),
            "s3cret".to_string(),
        );
        assert_eq!(vip.vhid, 1);
        assert_eq!(vip.status, CarpStatus::Init);
    }

    #[test]
    fn test_carp_pf_rules() {
        let vip = CarpVip::new(
            1,
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            24,
            Interface("em0".to_string()),
            "pw".to_string(),
        );
        let rules = vip.to_pf_rules();
        assert_eq!(rules.len(), 1);
        assert!(rules[0].contains("proto carp"));
        assert!(rules[0].contains("carp-vhid-1"));
    }

    #[test]
    fn test_pfsync_disabled() {
        let mut config = PfsyncConfig::new(Interface("em1".to_string()));
        config.enabled = false;
        assert!(config.to_pf_rules().is_empty());
    }

    #[test]
    fn test_pfsync_pf_rules() {
        let mut config = PfsyncConfig::new(Interface("em1".to_string()));
        config.sync_peer = Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)));
        let rules = config.to_pf_rules();
        assert_eq!(rules.len(), 2);
        assert!(rules[0].contains("proto pfsync"));
        assert!(rules[1].contains("from 10.0.0.2"));
    }

    #[test]
    fn test_cluster_role_parse() {
        assert_eq!(ClusterRole::parse("primary").unwrap(), ClusterRole::Primary);
        assert_eq!(
            ClusterRole::parse("secondary").unwrap(),
            ClusterRole::Secondary
        );
        assert_eq!(ClusterRole::parse("master").unwrap(), ClusterRole::Primary);
        assert_eq!(
            ClusterRole::parse("backup").unwrap(),
            ClusterRole::Secondary
        );
        assert!(ClusterRole::parse("bogus").is_err());
    }

    #[test]
    fn test_cluster_node() {
        let node = ClusterNode::new(
            "fw1".to_string(),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            ClusterRole::Primary,
        );
        assert_eq!(node.health, NodeHealth::Unknown);
        assert!(!node.is_reachable());
    }

    #[test]
    fn test_health_check_type_parse() {
        assert_eq!(
            HealthCheckType::parse("ping").unwrap(),
            HealthCheckType::Ping
        );
        assert_eq!(
            HealthCheckType::parse("tcp").unwrap(),
            HealthCheckType::TcpPort
        );
        assert_eq!(
            HealthCheckType::parse("http").unwrap(),
            HealthCheckType::HttpGet
        );
        assert_eq!(
            HealthCheckType::parse("pf").unwrap(),
            HealthCheckType::PfStatus
        );
        assert!(HealthCheckType::parse("bogus").is_err());
    }

    #[test]
    fn carp_advskew_renders_per_role() {
        use crate::{CarpLatencyProfile, ClusterRole};

        let primary = CarpLatencyProfile::Conservative.timing_for(ClusterRole::Primary);
        let secondary = CarpLatencyProfile::Conservative.timing_for(ClusterRole::Secondary);
        assert_eq!(primary.advskew, 0);
        assert_eq!(secondary.advskew, 100); // Conservative profile's secondary skew
        assert_eq!(primary.advbase, 1);
    }

    #[test]
    fn profile_timing_tight_secondary() {
        use crate::{CarpLatencyProfile, ClusterRole};

        let t = CarpLatencyProfile::Tight.timing_for(ClusterRole::Secondary);
        assert_eq!(t.advbase, 1);
        assert_eq!(t.advskew, 20); // Tight secondary skew
    }

    #[test]
    fn pfsync_pass_rule_is_quick() {
        use crate::{Interface, PfsyncConfig};
        // The base pf.conf ends in `block in log all`; a non-quick pass in
        // the aifw-ha anchor would be overridden by it (#712).
        let rules = PfsyncConfig::new(Interface("em2".into())).to_pf_rules();
        assert!(
            rules.iter().all(|r| r.starts_with("pass quick ")),
            "{rules:?}"
        );
    }

    #[test]
    fn test_config_snapshot_diff() {
        let a = ConfigSnapshot::new(
            1,
            uuid::Uuid::new_v4(),
            "hash1".into(),
            "nat1".into(),
            "{}".into(),
        );
        let b = ConfigSnapshot::new(
            2,
            uuid::Uuid::new_v4(),
            "hash1".into(),
            "nat1".into(),
            "{}".into(),
        );
        let c = ConfigSnapshot::new(
            2,
            uuid::Uuid::new_v4(),
            "hash2".into(),
            "nat1".into(),
            "{}".into(),
        );

        assert!(!a.differs_from(&b)); // same hashes
        assert!(a.differs_from(&c)); // different rules_hash
    }

    #[test]
    fn carp_latency_profiles_render_distinct_skews() {
        use crate::CarpLatencyProfile;
        let c = CarpLatencyProfile::Conservative.skews();
        let t = CarpLatencyProfile::Tight.skews();
        let a = CarpLatencyProfile::Aggressive.skews();
        // (advbase, primary_skew, secondary_skew)
        assert_eq!(c, (1, 0, 100));
        assert_eq!(t, (1, 0, 20));
        assert_eq!(a, (1, 0, 10));
    }
}
