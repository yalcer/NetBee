// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Y.A.C. (yalcer)
// Project: NetBee OS (https://github.com/yalcer/NetBee)

//! 100% local SafeSearch CNAME enforcement covering all 7 engines exposed in
//! Hive (`google`, `youtube`, `bing`, `duckduckgo`, `yandex`, `pixabay`,
//! `ecosia`) with zero external cloud calls.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SafeSearchFlags {
    pub enabled: bool,
    pub bing: bool,
    pub duckduckgo: bool,
    pub ecosia: bool,
    pub google: bool,
    pub pixabay: bool,
    pub yandex: bool,
    pub youtube: bool,
}

/// Returns `(target_cname, synthetic_rule_label)` when `qname_lower` should be
/// forced to a search provider's official SafeSearch VIP/CNAME.
pub fn match_safesearch(
    qname_lower: &str,
    flags: SafeSearchFlags,
) -> Option<(&'static str, &'static str)> {
    if !flags.enabled {
        return None;
    }
    let qname_lower = qname_lower.trim_end_matches('.');
    if qname_lower.is_empty() {
        return None;
    }

    if flags.google && is_google_search_host(qname_lower) {
        return Some(("forcesafesearch.google.com", "SafeSearch: Google"));
    }
    if flags.youtube
        && matches!(
            qname_lower,
            "www.youtube.com"
                | "m.youtube.com"
                | "youtubei.googleapis.com"
                | "youtube.googleapis.com"
                | "www.youtube-nocookie.com"
        )
    {
        return Some(("restrict.youtube.com", "SafeSearch: YouTube"));
    }
    if flags.bing && matches!(qname_lower, "bing.com" | "www.bing.com") {
        return Some(("strict.bing.com", "SafeSearch: Bing"));
    }
    if flags.duckduckgo
        && matches!(
            qname_lower,
            "duckduckgo.com" | "www.duckduckgo.com" | "start.duckduckgo.com"
        )
    {
        return Some(("safe.duckduckgo.com", "SafeSearch: DuckDuckGo"));
    }
    if flags.yandex && is_yandex_host(qname_lower) {
        return Some(("familysearch.yandex.ru", "SafeSearch: Yandex"));
    }
    if flags.pixabay && matches!(qname_lower, "pixabay.com" | "www.pixabay.com") {
        return Some(("safesearch.pixabay.com", "SafeSearch: Pixabay"));
    }
    if flags.ecosia && matches!(qname_lower, "ecosia.org" | "www.ecosia.org") {
        return Some(("safe.ecosia.org", "SafeSearch: Ecosia"));
    }
    None
}

fn is_google_search_host(host: &str) -> bool {
    let bare = host.strip_prefix("www.").unwrap_or(host);
    let Some(tld) = bare.strip_prefix("google.") else {
        return false;
    };
    matches!(
        tld,
        "com"
            | "com.tr"
            | "co.uk"
            | "de"
            | "fr"
            | "it"
            | "es"
            | "nl"
            | "pl"
            | "ca"
            | "com.au"
            | "co.jp"
            | "com.br"
            | "co.in"
            | "ru"
            | "se"
            | "ch"
            | "at"
            | "be"
            | "pt"
            | "gr"
            | "cz"
            | "ro"
            | "hu"
            | "dk"
            | "no"
            | "fi"
            | "ie"
            | "co.nz"
            | "com.mx"
            | "com.ar"
            | "co.kr"
            | "com.sg"
            | "com.hk"
            | "com.tw"
            | "co.za"
            | "ae"
            | "com.sa"
    )
}

fn is_yandex_host(host: &str) -> bool {
    let bare = host.strip_prefix("www.").unwrap_or(host);
    matches!(
        bare,
        "yandex.ru" | "yandex.com" | "yandex.com.tr" | "yandex.by" | "yandex.kz" | "ya.ru"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_local_safesearch_cnames() {
        let all = SafeSearchFlags {
            enabled: true,
            bing: true,
            duckduckgo: true,
            ecosia: true,
            google: true,
            pixabay: true,
            yandex: true,
            youtube: true,
        };
        assert_eq!(
            match_safesearch("www.google.com.tr", all).map(|x| x.0),
            Some("forcesafesearch.google.com")
        );
        assert_eq!(
            match_safesearch("www.youtube.com", all).map(|x| x.0),
            Some("restrict.youtube.com")
        );
        assert_eq!(
            match_safesearch("duckduckgo.com", all).map(|x| x.0),
            Some("safe.duckduckgo.com")
        );
        assert_eq!(match_safesearch("mail.google.com", all), None);
    }
}
