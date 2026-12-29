// SPDX-License-Identifier: MIT

// Linux can report legacy controllers (e.g. net_cls) alongside systemd's
// unified hierarchy. Require exactly one v2 record and the exact service path.
pub(super) fn matches(records: &str, expected: &str) -> bool {
    let mut unified = records.lines().filter(|line| line.starts_with("0:"));
    expected.starts_with('/')
        && unified.next().and_then(|line| line.strip_prefix("0::")) == Some(expected)
        && unified.next().is_none()
}

#[cfg(test)]
mod tests {
    #[test]
    fn exact_unified_hierarchy() {
        let check = |text| super::matches(text, "/user/kwin.service");
        assert!(check("0::/user/kwin.service\n"));
        assert!(check("1:net_cls:/\n0::/user/kwin.service\n"));
        assert!(!check("1:net_cls:/user/kwin.service\n"));
        assert!(!check("1:net_cls:/user/kwin.service\n0::/other\n"));
        assert!(!check("0::/user/kwin.service/child\n"));
        assert!(!check("0::/user/kwin.service\n0::/other\n"));
        assert!(!check("0::/user/kwin.service\n0::/user/kwin.service\n"));
    }
}
