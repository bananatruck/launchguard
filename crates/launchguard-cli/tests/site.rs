//! Checks the landing page in `site/`: it loads nothing from another host, runs
//! no script and so can set no cookie, and its local links resolve.

use std::{
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
};

const BASE: &str = "https://bananatruck.github.io/launchguard/";

fn site() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../site")
}

fn pages() -> Vec<(String, String)> {
    let mut pages: Vec<_> = fs::read_dir(site())
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "html"))
        .map(|path| {
            let name = path.file_name().unwrap().to_str().unwrap().to_owned();
            (name, fs::read_to_string(&path).unwrap())
        })
        .collect();
    pages.sort();
    assert!(!pages.is_empty());
    pages
}

/// Every `<name ...>` tag in the page.
fn tags<'a>(html: &'a str, name: &str) -> Vec<&'a str> {
    let open = format!("<{name}");
    html.match_indices(&open)
        .map(|(at, _)| &html[at..at + html[at..].find('>').unwrap()])
        .filter(|tag| !tag[open.len()..].starts_with(|c: char| c.is_alphanumeric()))
        .collect()
}

fn attr<'a>(tag: &'a str, name: &str) -> Option<&'a str> {
    let start = tag.find(&format!(" {name}=\""))? + name.len() + 3;
    Some(&tag[start..start + tag[start..].find('"')?])
}

fn exists(target: &str) -> bool {
    let file = target.split('#').next().unwrap();
    file.is_empty() || file == "./" || site().join(file).is_file()
}

#[test]
fn pages_load_nothing_from_other_hosts_and_run_no_script() {
    for (name, html) in pages() {
        assert!(
            html.contains(
                "content=\"default-src 'none'; style-src 'self'; img-src 'self'; font-src 'self'; base-uri 'none'; form-action 'none'\""
            ),
            "{name} has no content security policy"
        );
        for tag in tags(&html, "script") {
            assert_eq!(attr(tag, "type"), Some("application/ld+json"), "{name}");
        }
        for tag in tags(&html, "img").into_iter().chain(tags(&html, "source")) {
            for source in [attr(tag, "src"), attr(tag, "srcset")]
                .into_iter()
                .flatten()
            {
                assert!(exists(source), "{name}: {source}");
            }
        }
        for tag in tags(&html, "link") {
            let href = attr(tag, "href").unwrap();
            let canonical = attr(tag, "rel") == Some("canonical");
            assert!(canonical || exists(href), "{name}: {href}");
        }
        for blocked in ["<iframe", "<form", " style=\"", " onclick="] {
            assert!(!html.contains(blocked), "{name} contains {blocked}");
        }
    }
    let css = fs::read_to_string(site().join("styles.css")).unwrap();
    assert!(!css.contains("@import"));
    for part in css.split("url(").skip(1) {
        let target = part.split(')').next().unwrap().trim_matches('"');
        assert!(exists(target), "styles.css: {target}");
    }
}

#[test]
fn links_resolve_and_every_page_is_described_and_in_the_sitemap() {
    let sitemap = fs::read_to_string(site().join("sitemap.xml")).unwrap();
    let mut titles = BTreeSet::new();
    for (name, html) in pages() {
        let url = format!("{BASE}{}", if name == "index.html" { "" } else { &name });
        assert!(
            html.contains(&format!("<link rel=\"canonical\" href=\"{url}\">")),
            "{name}"
        );
        assert!(sitemap.contains(&format!("<loc>{url}</loc>")), "{name}");
        assert_eq!(tags(&html, "h1").len(), 1, "{name}");
        let title = html
            .split("<title>")
            .nth(1)
            .unwrap()
            .split('<')
            .next()
            .unwrap();
        assert!(titles.insert(title.to_owned()), "{name} repeats a title");
        for tag in tags(&html, "a") {
            let href = attr(tag, "href").unwrap();
            if let Some(id) = href.strip_prefix('#') {
                assert!(html.contains(&format!("id=\"{id}\"")), "{name}: #{id}");
            } else {
                assert!(
                    href.starts_with("https://") || exists(href),
                    "{name}: {href}"
                );
            }
        }
        for tag in tags(&html, "img") {
            assert!(
                attr(tag, "alt").is_some_and(|alt| !alt.is_empty()),
                "{name}: {tag}"
            );
        }
    }
}
