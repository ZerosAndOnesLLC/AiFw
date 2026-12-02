#[cfg(test)]
mod tests {
    use crate::backend::PfBackend;
    use crate::mock::PfMock;
    use std::net::{IpAddr, Ipv4Addr};

    #[tokio::test]
    async fn test_mock_add_get_rules() {
        let mock = PfMock::new();
        mock.add_rule("aifw", "block in quick proto tcp to any port 22")
            .await
            .unwrap();
        mock.add_rule("aifw", "pass in quick proto tcp to any port 443")
            .await
            .unwrap();

        let rules = mock.get_rules("aifw").await.unwrap();
        assert_eq!(rules.len(), 2);
        assert!(rules[0].contains("port 22"));
        assert!(rules[1].contains("port 443"));
    }

    #[tokio::test]
    async fn test_mock_flush_rules() {
        let mock = PfMock::new();
        mock.add_rule("aifw", "block in quick").await.unwrap();
        mock.flush_rules("aifw").await.unwrap();
        let rules = mock.get_rules("aifw").await.unwrap();
        assert!(rules.is_empty());
    }

    #[tokio::test]
    async fn test_mock_load_rules() {
        let mock = PfMock::new();
        mock.add_rule("aifw", "old rule").await.unwrap();
        mock.load_rules(
            "aifw",
            &[
                "pass in quick proto tcp to any port 80".to_string(),
                "block in quick".to_string(),
            ],
        )
        .await
        .unwrap();

        let rules = mock.get_rules("aifw").await.unwrap();
        assert_eq!(rules.len(), 2);
        assert!(rules[0].contains("port 80"));
    }

    #[tokio::test]
    async fn test_mock_table_operations() {
        let mock = PfMock::new();
        let ip1 = IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4));
        let ip2 = IpAddr::V4(Ipv4Addr::new(5, 6, 7, 8));

        mock.add_table_entry("blocklist", ip1).await.unwrap();
        mock.add_table_entry("blocklist", ip2).await.unwrap();
        // duplicate should be ignored
        mock.add_table_entry("blocklist", ip1).await.unwrap();

        let entries = mock.get_table_entries("blocklist").await.unwrap();
        assert_eq!(entries.len(), 2);

        mock.remove_table_entry("blocklist", ip1).await.unwrap();
        let entries = mock.get_table_entries("blocklist").await.unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].addr, ip2);

        mock.flush_table("blocklist").await.unwrap();
        let entries = mock.get_table_entries("blocklist").await.unwrap();
        assert!(entries.is_empty());
    }

    #[tokio::test]
    async fn test_mock_stats() {
        let mock = PfMock::new();
        mock.add_rule("aifw", "rule1").await.unwrap();
        mock.add_rule("aifw", "rule2").await.unwrap();
        mock.add_rule("other", "rule3").await.unwrap();

        let stats = mock.get_stats().await.unwrap();
        assert_eq!(stats.rules_count, 3);
        assert!(stats.running);
    }

    #[tokio::test]
    async fn test_mock_is_running() {
        let mock = PfMock::new();
        assert!(mock.is_running().await.unwrap());
        mock.set_running(false).await;
        assert!(!mock.is_running().await.unwrap());
    }

    #[tokio::test]
    async fn test_mock_separate_anchors() {
        let mock = PfMock::new();
        mock.add_rule("aifw", "rule1").await.unwrap();
        mock.add_rule("other", "rule2").await.unwrap();

        assert_eq!(mock.get_rules("aifw").await.unwrap().len(), 1);
        assert_eq!(mock.get_rules("other").await.unwrap().len(), 1);
        assert_eq!(mock.get_rules("nonexistent").await.unwrap().len(), 0);
    }

    #[test]
    fn label_counters_parse_and_sum_shared_labels() {
        // Real FreeBSD 15 output (test appliance, #735) plus ALTQ chatter.
        let out = "No ALTQ support in kernel\nALTQ related functions disabled\n\
                   geoip-block-in 7 3 180 3 180 0 0 0\n\
                   geoip-block-in 2 1 60 1 60 0 0 0\n\
                   geoip-allowlist 10 0 0 0 0 0 0 0\n";
        let c = crate::ioctl::parse_label_counters(out);
        assert_eq!(c.len(), 2);
        assert_eq!(c[0].label, "geoip-block-in");
        assert_eq!((c[0].evaluations, c[0].packets, c[0].bytes), (9, 4, 240));
        assert_eq!(c[1].packets, 0);
    }

    #[tokio::test]
    async fn mock_kill_states_between_removes_only_that_pair() {
        use crate::types::PfState;
        let st = |src: &str, dst: &str| PfState {
            id: 0,
            protocol: "tcp".into(),
            src_addr: src.parse().unwrap(),
            src_port: 1,
            dst_addr: dst.parse().unwrap(),
            dst_port: 443,
            state: "ESTABLISHED:ESTABLISHED".into(),
            packets_in: 0,
            packets_out: 0,
            bytes_in: 0,
            bytes_out: 0,
            age_secs: 0,
            iface: None,
            rtable: None,
            direction: None,
        };
        let mock = PfMock::new();
        mock.inject_states(vec![st("5.0.0.1", "10.0.0.1"), st("8.8.8.8", "10.0.0.1")])
            .await;
        let killed = mock
            .kill_states_between("5.0.0.1".parse().unwrap(), "10.0.0.1".parse().unwrap())
            .await
            .unwrap();
        assert_eq!(killed, 1);
        assert_eq!(mock.get_states().await.unwrap().len(), 1);
    }

    #[test]
    fn parse_states_vv_reads_state_ids() {
        let out = "all tcp 172.29.69.1:8080 <- 172.29.69.10:51515       ESTABLISHED:ESTABLISHED
   [1234 + 65535] wscale 7  [5678 + 65535] wscale 7
   age 00:01:02, expires in 23:59:58, 10:12 pkts, 1000:2000 bytes, rule 3
   id: 4823e84500000003 creatorid: 2c0bf8b1
vtnet0 tcp 203.0.113.5:61212 (172.29.11.20:51515) -> 1.1.1.1:443       ESTABLISHED:ESTABLISHED
   age 00:00:05, expires in 24:00:00, 3:4 pkts, 300:400 bytes, rule 7
   id: 00000000000000ff creatorid: 2c0bf8b1
";
        let states = crate::ioctl::parse_states_vv(out);
        assert_eq!(states.len(), 2);
        assert_eq!(states[0].id, 0x4823e84500000003);
        assert_eq!(states[0].src_addr.to_string(), "172.29.69.10");
        assert_eq!(states[0].dst_port, 8080);
        assert_eq!(states[0].age_secs, 62);
        assert_eq!(states[1].id, 0xff);
        assert_eq!(states[1].iface.as_deref(), Some("vtnet0"));
        assert_eq!(states[1].dst_addr.to_string(), "1.1.1.1");
    }
}
