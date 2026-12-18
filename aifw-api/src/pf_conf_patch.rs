//! Upgrade-time healing of `pf.conf.aifw`. aifw-setup only writes the
//! anchor hooks into newly generated files, so hooks added — or reordered
//! (#735) — in later releases must be patched into existing appliances. The text transform
//! is pure (tested here); `ensure_pf_hooks` in main.rs validates and
//! commits the result.

use aifw_common::anchors;

/// ICMPv6 neighbor discovery pass (#601). Must precede the first filter
/// anchor, whose `block quick` rules would otherwise eat ND.
pub const ND_RULE: &str =
    "pass quick inet6 proto icmp6 icmp6-type { routersol, routeradv, neighbrsol, neighbradv }";

fn hook(anchor: &str) -> String {
    format!("anchor \"{anchor}\"")
}

/// Insert every missing AiFw hook into `content` and put the filter hooks
/// in [`anchors::FILTER_HOOKS`] order. Returns `None` when nothing needs to
/// change.
///
/// - `rdr-anchor "aifw-nat"` after `nat-anchor "aifw-nat"`
/// - the ND pass rule, then `anchor "aifw-plugins"`, before the first
///   filter anchor (plugin `block quick` rules must run before the
///   multi-WAN `pass quick` policy routes)
/// - the multi-WAN anchors before `anchor "aifw"`
/// - the filter-class `anchor "aifw-nat"` after `anchor "aifw"` (#531)
/// - then every known filter hook is put back in `FILTER_HOOKS` order
///   ([`reorder_filter_hooks`]); appliances set up before #735 hook
///   `aifw-geoip` after `aifw`, where it never matches
pub fn patch_pf_conf(content: &str) -> Option<String> {
    let lines: Vec<&str> = content.lines().collect();
    let has = |wanted: &str| lines.iter().any(|l| l.trim() == wanted);

    let has_rdr = has("rdr-anchor \"aifw-nat\"");
    let has_nat_filter = has(&hook(anchors::NAT));
    let has_nd = has(ND_RULE);
    let has_plugins = has(&hook(anchors::PLUGINS));
    let mwan_anchors = [anchors::PBR, anchors::MWAN_LEAK, anchors::MWAN_REPLY];
    let has_mwan: Vec<bool> = mwan_anchors.iter().map(|a| has(&hook(a))).collect();
    let filter_hooks: Vec<String> = anchors::FILTER_HOOKS
        .iter()
        .filter(|a| **a != anchors::PLUGINS)
        .map(|a| hook(a))
        .collect();

    let mut out: Vec<String> = Vec::with_capacity(lines.len() + 8);
    let mut changed = false;
    let mut first_filter_seen = false;
    let mut mwan_inserted = false;

    for line in &lines {
        let t = line.trim();

        if t == "nat-anchor \"aifw-nat\"" {
            out.push((*line).to_string());
            if !has_rdr {
                out.push("rdr-anchor \"aifw-nat\"".to_string());
                changed = true;
            }
            continue;
        }

        // Exact match on the trimmed line — never nat-anchor / rdr-anchor.
        if !first_filter_seen && filter_hooks.iter().any(|h| t == h) {
            first_filter_seen = true;
            if !has_nd {
                out.push(ND_RULE.to_string());
                changed = true;
            }
            if !has_plugins {
                out.push(hook(anchors::PLUGINS));
                changed = true;
            }
        }

        if !mwan_inserted && t == hook(anchors::FILTER) {
            for (i, a) in mwan_anchors.iter().enumerate() {
                if !has_mwan[i] {
                    out.push(hook(a));
                    changed = true;
                }
            }
            mwan_inserted = true;
            out.push((*line).to_string());
            if !has_nat_filter {
                out.push(hook(anchors::NAT));
                changed = true;
            }
            continue;
        }

        out.push((*line).to_string());
    }

    changed |= reorder_filter_hooks(&mut out);
    changed |= place_overload_blocks(&mut out);

    changed.then(|| out.join("\n") + "\n")
}

/// Put the root `<bruteforce>` / `<ai_blocked>` blocks
/// ([`anchors::ROOT_OVERLOAD_BLOCKS`]) directly after the
/// [`anchors::OVERLOAD_BLOCKS_AFTER`] (HA) hook, or before the first filter
/// hook when there is none (#736, #776 review). Files written before #736
/// have them after every anchor, where the anchors' `quick` rules have
/// already decided the packet. Runs after the hooks are reordered.
/// Returns whether anything moved.
fn place_overload_blocks(lines: &mut Vec<String>) -> bool {
    let is_block = |l: &str| anchors::ROOT_OVERLOAD_BLOCKS.contains(&l.trim());
    if !lines.iter().any(|l| is_block(l)) {
        return false;
    }
    let before = lines.clone();
    let blocks: Vec<String> = anchors::ROOT_OVERLOAD_BLOCKS
        .iter()
        .filter(|b| lines.iter().any(|l| l.trim() == **b))
        .map(|b| (*b).to_string())
        .collect();
    lines.retain(|l| !is_block(l));

    let after_ha = lines
        .iter()
        .position(|l| l.trim() == hook(anchors::OVERLOAD_BLOCKS_AFTER))
        .map(|i| i + 1);
    let first_filter_hook = || {
        lines
            .iter()
            .position(|l| anchors::FILTER_HOOKS.iter().any(|a| l.trim() == hook(a)))
    };
    let Some(at) = after_ha.or_else(first_filter_hook) else {
        *lines = before;
        return false;
    };
    for (k, rule) in blocks.into_iter().enumerate() {
        lines.insert(at + k, rule);
    }
    *lines != before
}

/// Put the known AiFw filter hooks in `lines` into [`anchors::FILTER_HOOKS`]
/// order, in place. Hooks keep the line slots they occupy, so anything else
/// (comments, user rules, hooks AiFw doesn't know) stays exactly where it
/// is — only which hook sits in which slot changes. Returns whether
/// anything moved.
fn reorder_filter_hooks(lines: &mut [String]) -> bool {
    let rank = |line: &str| {
        let t = line.trim();
        anchors::FILTER_HOOKS.iter().position(|a| t == hook(a))
    };
    let slots: Vec<(usize, usize)> = lines
        .iter()
        .enumerate()
        .filter_map(|(i, l)| rank(l).map(|r| (i, r)))
        .collect();
    if slots.windows(2).all(|w| w[0].1 <= w[1].1) {
        return false;
    }
    let mut ordered: Vec<(usize, String)> =
        slots.iter().map(|(i, r)| (*r, lines[*i].clone())).collect();
    // Stable: a duplicated hook keeps its relative order.
    ordered.sort_by_key(|(r, _)| *r);
    for ((slot, _), (_, line)) in slots.iter().zip(ordered) {
        lines[*slot] = line;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A pf.conf as current aifw-setup writes it.
    fn current() -> String {
        let mut s =
            String::from("nat-anchor \"aifw\"\nnat-anchor \"aifw-nat\"\nrdr-anchor \"aifw-nat\"\n");
        s.push_str(ND_RULE);
        s.push('\n');
        for a in anchors::FILTER_HOOKS {
            s.push_str(&hook(a));
            s.push('\n');
        }
        s.push_str("block in log all\n");
        s
    }

    #[test]
    fn current_file_is_left_alone() {
        assert_eq!(patch_pf_conf(&current()), None);
    }

    #[test]
    fn plugins_hook_added_before_first_filter_anchor() {
        let old = current().replace("anchor \"aifw-plugins\"\n", "");
        let patched = patch_pf_conf(&old).expect("must patch");
        let pos = |needle: &str| patched.find(needle).unwrap();
        assert!(pos(ND_RULE) < pos("anchor \"aifw-plugins\""));
        assert!(pos("anchor \"aifw-plugins\"") < pos("anchor \"aifw-pbr\""));
        assert_eq!(patched.matches("anchor \"aifw-plugins\"").count(), 1);
        // Idempotent.
        assert_eq!(patch_pf_conf(&patched), None);
    }

    #[test]
    fn very_old_file_gets_every_hook() {
        let old = "nat-anchor \"aifw\"\nnat-anchor \"aifw-nat\"\n\
                   anchor \"aifw\"\nanchor \"aifw-vpn\"\nblock in log all\n";
        let patched = patch_pf_conf(old).expect("must patch");
        let order = [
            "rdr-anchor \"aifw-nat\"",
            ND_RULE,
            "anchor \"aifw-plugins\"",
            "anchor \"aifw-pbr\"",
            "anchor \"aifw-mwan-leak\"",
            "anchor \"aifw-mwan-reply\"",
            "anchor \"aifw\"\n",
            "anchor \"aifw-nat\"\n",
        ];
        let mut last = 0;
        for needle in order {
            let p = patched[last..]
                .find(needle)
                .unwrap_or_else(|| panic!("{needle} missing or out of order"))
                + last;
            last = p;
        }
        assert_eq!(patch_pf_conf(&patched), None);
    }

    /// The hook block of a pf.conf.aifw written before #735 (taken from
    /// the test appliance): `aifw-geoip` after `aifw`.
    fn pre_735() -> String {
        let mut s = String::from(
            "nat-anchor \"aifw\"\nnat-anchor \"aifw-nat\"\nrdr-anchor \"aifw-nat\"\n\
             nat-anchor \"aifw-vpn\"\n\n# AiFw filter anchors\n",
        );
        s.push_str(ND_RULE);
        s.push('\n');
        for a in [
            "aifw-plugins",
            "aifw-pbr",
            "aifw-mwan-leak",
            "aifw-mwan-reply",
            "aifw",
            "aifw-nat",
            "aifw-ratelimit",
            "aifw-vpn",
            "aifw-geoip",
            "aifw-tls",
            "aifw-ha",
        ] {
            s.push_str(&hook(a));
            s.push('\n');
        }
        s.push_str("\n# Default policy\nblock in log all\npass out all keep state\n");
        s
    }

    /// Filter hooks in the order they appear in `conf`.
    fn hook_order(conf: &str) -> Vec<String> {
        conf.lines()
            .map(str::trim)
            .filter(|l| l.starts_with("anchor \""))
            .map(str::to_string)
            .collect()
    }

    #[test]
    fn pre_735_file_gets_geoip_moved_ahead_of_filter() {
        let patched = patch_pf_conf(&pre_735()).expect("must reorder");
        let want: Vec<String> = anchors::FILTER_HOOKS.iter().map(|a| hook(a)).collect();
        assert_eq!(hook_order(&patched), want);
        // Only the hook slots changed: same line count, ND rule and
        // everything outside the hook block untouched.
        assert_eq!(patched.lines().count(), pre_735().lines().count());
        assert!(patched.find(ND_RULE).unwrap() < patched.find("anchor \"aifw-plugins\"").unwrap());
        assert!(patched.ends_with("block in log all\npass out all keep state\n"));
        // Idempotent.
        assert_eq!(patch_pf_conf(&patched), None);
    }

    /// #736/#737: a pre-#736 file has the overload blocks after every
    /// anchor and `aifw-ha` behind `aifw`. Both get fixed in place.
    #[test]
    fn pre_736_file_gets_overload_blocks_and_ha_ahead_of_filter() {
        let old = pre_735()
            + "\n# Anti-spoofing\nantispoof quick for $wan_if\n\n# Overload block rules\n\
               block in quick from <bruteforce>\nblock in quick from <ai_blocked>\n";
        let patched = patch_pf_conf(&old).expect("must patch");
        let want: Vec<String> = anchors::FILTER_HOOKS.iter().map(|a| hook(a)).collect();
        assert_eq!(hook_order(&patched), want);
        let pos = |needle: &str| patched.find(needle).unwrap();
        for rule in anchors::ROOT_OVERLOAD_BLOCKS {
            assert!(
                pos("anchor \"aifw-ha\"") < pos(rule) && pos(rule) < pos("anchor \"aifw-pbr\""),
                "{rule} must sit between the HA hook and multi-WAN"
            );
            assert_eq!(patched.matches(rule).count(), 1, "{rule} duplicated");
        }
        assert!(pos("anchor \"aifw-ha\"") < pos("\nanchor \"aifw\"\n"));
        assert!(pos(ND_RULE) < pos("block in quick from <bruteforce>"));
        assert_eq!(patched.lines().count(), old.lines().count());
        // Idempotent.
        assert_eq!(patch_pf_conf(&patched), None);
    }

    /// A file already laid out as aifw-setup writes it, blocks included,
    /// is left alone.
    #[test]
    fn current_file_with_overload_blocks_is_left_alone() {
        let mut s = current();
        let ha = hook(anchors::OVERLOAD_BLOCKS_AFTER);
        let blocks = anchors::ROOT_OVERLOAD_BLOCKS.join("\n");
        s = s.replace(&format!("{ha}\n"), &format!("{ha}\n{blocks}\n"));
        assert!(s.contains("block in quick from <ai_blocked>"));
        assert_eq!(patch_pf_conf(&s), None);
    }

    #[test]
    fn reorder_leaves_interleaved_lines_in_place() {
        let old = "anchor \"aifw\"\n# keep me\nanchor \"my-own\"\nanchor \"aifw-geoip\"\n\
                   pass in quick on em0 proto tcp to port 22\n";
        let mut lines: Vec<String> = old.lines().map(str::to_string).collect();
        assert!(reorder_filter_hooks(&mut lines));
        assert_eq!(
            lines,
            [
                "anchor \"aifw-geoip\"",
                "# keep me",
                "anchor \"my-own\"",
                "anchor \"aifw\"",
                "pass in quick on em0 proto tcp to port 22",
            ]
        );
        assert!(!reorder_filter_hooks(&mut lines));
    }

    #[test]
    fn nat_and_rdr_hooks_are_never_reordered() {
        let mut lines: Vec<String> = [
            "rdr-anchor \"aifw-nat\"",
            "nat-anchor \"aifw\"",
            "anchor \"aifw-plugins\"",
            "anchor \"aifw-geoip\"",
        ]
        .map(str::to_string)
        .to_vec();
        assert!(!reorder_filter_hooks(&mut lines));
    }

    #[test]
    fn nat_anchor_lines_are_not_filter_anchors() {
        // A file with no filter anchors at all must not get the plugin hook
        // stuffed next to the nat-anchor lines.
        let only_nat = "nat-anchor \"aifw\"\nnat-anchor \"aifw-nat\"\nrdr-anchor \"aifw-nat\"\n";
        assert_eq!(patch_pf_conf(only_nat), None);
    }
}
