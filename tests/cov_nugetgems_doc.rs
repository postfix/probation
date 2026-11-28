//! Coverage of `nuget::doc`: the service-index, flat, registration, search and autocomplete documents
//! the NuGet family reads and renders. Every case asserts the document or error the caller sees.

use std::cmp::Ordering;

use probation::nuget::doc::{
    self, DocError, Links, PageView, ResourceKind, compare, entry_of, parse_flat,
    parse_service_index,
};
use serde_json::{Value, json};
use url::Url;

fn links() -> (Url, Url, Url) {
    (
        Url::parse("https://fw.invalid/v3/registration/").unwrap(),
        Url::parse("https://fw.invalid/v3-flatcontainer/").unwrap(),
        Url::parse("https://up.invalid/").unwrap(),
    )
}

fn leaf(version: &str) -> Value {
    json!({
        "@id": format!("https://up.invalid/reg/pkg/{version}.json"),
        "catalogEntry": {
            "id": "pkg",
            "version": version,
            "published": "2025-01-01T00:00:00+00:00",
            "dependencyGroups": [{
                "dependencies": [
                    "not an object",
                    {"id": "Other.Dep", "registration": "https://up.invalid/reg/other.dep/index.json"},
                    {"id": "not a valid id!", "registration": "https://up.invalid/x"}
                ]
            }]
        },
        "packageContent": "https://up.invalid/flat/pkg.nupkg"
    })
}

#[test]
fn service_index_reads_array_types_and_skips_other_type_shapes() {
    let body = json!({
        "version": "3.0.0",
        "resources": [
            {"@id": "https://up.invalid/flat/", "@type": ["PackageBaseAddress/3.0.0", "Other"]},
            {"@id": "https://up.invalid/numeric", "@type": 5},
            {"@id": "https://up.invalid/typeless"}
        ]
    })
    .to_string();
    let resources = parse_service_index(body.as_bytes(), 8, &|_, _| true).unwrap();
    assert_eq!(
        resources.flat.as_ref().map(Url::as_str),
        Some("https://up.invalid/flat/")
    );
    assert!(resources.registration.is_none() && resources.search.is_none());
    // A resource on a refused origin is never used.
    let refused = parse_service_index(body.as_bytes(), 8, &|kind, _| kind != ResourceKind::Flat);
    assert_eq!(refused.unwrap_err(), DocError::NoFlatContainer);
}

#[test]
fn flat_index_keeps_each_version_once_and_refuses_more_than_the_bound() {
    let body = br#"{"versions":["1.0.0","1.0.0.0","not a version","2.0.0"]}"#;
    assert_eq!(parse_flat(body, 10).unwrap(), ["1.0.0", "2.0.0"]);
    assert_eq!(parse_flat(body, 1).unwrap_err(), DocError::TooMany);
    assert_eq!(parse_flat(b"[]", 1).unwrap_err(), DocError::Shape);
}

#[test]
fn registration_drops_pages_with_nothing_left_and_scrubs_dependency_links() {
    let (registration, flat, upstream) = links();
    let links = Links {
        registration: &registration,
        flat: &flat,
        upstream: &upstream,
    };
    let inline = [leaf("1.0.0"), leaf("2.0.0")];
    let versions = vec!["3.0.0".to_owned(), "4.0.0".to_owned()];
    let pages = [
        PageView {
            inline: Some(&inline),
            bounds: None,
            versions: &[],
        },
        // Every leaf of this inline page is refused: the page is dropped.
        PageView {
            inline: Some(&inline[..1]),
            bounds: None,
            versions: &[],
        },
        // A linked page with no kept version is dropped, one with a kept version is linked here.
        PageView {
            inline: None,
            bounds: Some(("3.0.0", "4.0.0")),
            versions: &versions,
        },
        PageView {
            inline: None,
            bounds: Some(("5.0.0", "6.0.0")),
            versions: &["5.0.0".to_owned()],
        },
        // Neither inline nor bounded: nothing to render.
        PageView {
            inline: None,
            bounds: None,
            versions: &[],
        },
    ];
    let rendered = doc::render_registration(
        &json!({"@id": "x", "count": 9}),
        &pages,
        &links,
        "pkg",
        &|version| version == "2.0.0" || version == "4.0.0",
    );
    // Page 0 keeps 2.0.0; page 1 (1.0.0 only) is gone; page 2 keeps 4.0.0; page 3 (5.0.0) is gone.
    assert_eq!(rendered["count"], 2);
    let items = rendered["items"].as_array().unwrap();
    assert_eq!(items.len(), 2);
    assert_eq!(items[0]["count"], 1);
    assert_eq!(
        (&items[0]["lower"], &items[0]["upper"]),
        (&json!("2.0.0"), &json!("2.0.0"))
    );
    assert_eq!(items[1]["lower"], "4.0.0");
    assert!(items[1].get("items").is_none());
    assert_eq!(
        items[1]["@id"],
        "https://fw.invalid/v3/registration/pkg/page/3.0.0/4.0.0.json"
    );
    // Dependency links name this firewall's registration; a dependency with no valid id loses its link.
    let dependencies = &items[0]["items"][0]["catalogEntry"]["dependencyGroups"][0]["dependencies"];
    assert_eq!(dependencies[0], "not an object");
    assert_eq!(
        dependencies[1]["registration"],
        "https://fw.invalid/v3/registration/other.dep/index.json"
    );
    assert!(dependencies[2].get("registration").is_none());
}

#[test]
fn page_of_leaves_is_none_when_the_policy_keeps_none() {
    let (registration, flat, upstream) = links();
    let links = Links {
        registration: &registration,
        flat: &flat,
        upstream: &upstream,
    };
    let leaves = [leaf("1.0.0")];
    assert!(doc::render_page(&leaves, &links, "pkg", ("1.0.0", "1.0.0"), &|_| false).is_none());
    // A leaf with no version of its own is skipped, not rendered.
    let with_stray = [json!({"x": 1}), leaf("1.0.0")];
    let page = doc::render_page(&with_stray, &links, "pkg", ("1.0.0", "1.0.0"), &|_| true).unwrap();
    assert_eq!(page["count"], 1);
    let page = doc::render_page(&leaves, &links, "pkg", ("1.0.0", "1.0.0"), &|_| true).unwrap();
    assert_eq!(page["count"], 1);
    assert_eq!(page["upper"], "1.0.0");
    // A leaf with no version of its own is no entry at all.
    assert!(entry_of(&json!({"listed": true})).is_none());
    assert!(entry_of(&json!("leaf")).is_none());
}

#[test]
fn version_comparison_follows_nuget_ordering() {
    // A release sorts after the same numbers with a label.
    assert_eq!(compare("1.0.0", "1.0.0-beta"), Ordering::Greater);
    assert_eq!(compare("1.0.0-beta", "1.0.0"), Ordering::Less);
    assert_eq!(compare("1.0.0", "1.0.0"), Ordering::Equal);
    assert_eq!(compare("1.2.0", "1.10.0"), Ordering::Less);
    // Labels: numbers by value, before words; words case-insensitively; a longer label after its prefix.
    assert_eq!(compare("1.0.0-beta.2", "1.0.0-beta.10"), Ordering::Less);
    assert_eq!(compare("1.0.0-1", "1.0.0-alpha"), Ordering::Less);
    assert_eq!(compare("1.0.0-alpha", "1.0.0-1"), Ordering::Greater);
    assert_eq!(compare("1.0.0-Alpha", "1.0.0-alpha"), Ordering::Equal);
    assert_eq!(compare("1.0.0-alpha", "1.0.0-beta"), Ordering::Less);
    assert_eq!(compare("1.0.0-beta", "1.0.0-beta.1"), Ordering::Less);
}

fn search_doc() -> Value {
    json!({
        "totalHits": 4,
        "data": [
            {"id": "Alpha", "version": "9.0.0", "iconUrl": "https://up.invalid/flat/alpha/9.0.0/icon",
             "versions": [{"version": "1.0.0", "@id": "u1"}, {"version": "2.0.0-rc", "@id": "u2"},
                          {"version": "9.0.0", "@id": "u9"}, {"version": "bogus!", "@id": "ub"}]},
            {"id": "beta", "version": "1.0.0", "versions": [{"version": "1.0.0"}]},
            {"id": "gamma", "version": "1.0.0", "versions": [{"version": "1.0.0"}]},
            {"id": "delta"},
            {"id": "bad id!", "versions": []},
            "not an object"
        ]
    })
}

#[test]
fn search_keeps_allowed_versions_and_names_the_best_allowed_headline() {
    let (registration, flat, upstream) = links();
    let links = Links {
        registration: &registration,
        flat: &flat,
        upstream: &upstream,
    };
    let rendered = doc::render_search(search_doc(), &links, &|id| match id {
        "alpha" => Some(vec!["1.0.0".into(), "2.0.0-rc".into()]),
        // Allowed but listed by the result: its headline stays.
        "beta" => Some(vec!["1.0.0".into()]),
        // No version allowed: dropped. Unjudgeable (None): dropped.
        "gamma" => Some(vec![]),
        _ => None,
    })
    .unwrap();
    let data = rendered["data"].as_array().unwrap();
    let ids: Vec<&str> = data.iter().map(|r| r["id"].as_str().unwrap()).collect();
    assert_eq!(ids, ["Alpha", "beta"]);
    // 9.0.0 is refused: the best allowed release (1.0.0 over the prerelease 2.0.0-rc) is the headline.
    assert_eq!(data[0]["version"], "1.0.0");
    assert_eq!(data[0]["versions"].as_array().unwrap().len(), 2);
    assert_eq!(
        data[0]["versions"][0]["@id"],
        "https://fw.invalid/v3/registration/alpha/1.0.0.json"
    );
    assert_eq!(data[1]["version"], "1.0.0");
    // A document with no `data` is not a search document.
    assert_eq!(
        doc::render_search(json!({}), &links, &|_| None).unwrap_err(),
        DocError::Shape
    );
    // When every allowed version is a prerelease the best of all is the headline.
    let only_pre = doc::render_search(search_doc(), &links, &|id| {
        (id == "alpha").then(|| vec!["2.0.0-rc".to_owned(), "2.0.0-beta".to_owned()])
    })
    .unwrap();
    assert_eq!(only_pre["data"][0]["version"], "2.0.0-rc");
}

#[test]
fn search_ids_are_lowercased_valid_and_bounded() {
    let found = doc::search_ids(&search_doc(), 3).unwrap();
    assert_eq!(found, ["alpha", "beta", "gamma"]);
    assert_eq!(doc::search_ids(&search_doc(), 1).unwrap(), ["alpha"]);
    assert_eq!(doc::search_ids(&json!({}), 1).unwrap_err(), DocError::Shape);
}

#[test]
fn autocomplete_removes_what_the_policy_refuses() {
    let versions = doc::render_autocomplete_versions(
        json!({"data": ["1.0.0", "2.0.0", "nope", 3]}),
        &["1.0.0".to_owned()],
    )
    .unwrap();
    assert_eq!(versions["data"], json!(["1.0.0"]));
    let ids =
        doc::render_autocomplete_ids(json!({"data": ["Keep", "Blocked", "bad id!", 7]}), &|id| {
            id == "blocked"
        })
        .unwrap();
    assert_eq!(ids["data"], json!(["Keep"]));
    assert_eq!(
        doc::render_autocomplete_ids(json!([]), &|_| false).unwrap_err(),
        DocError::Shape
    );
}

#[test]
fn vulnerability_and_signature_indexes_are_filtered_and_pointed_at_the_firewall() {
    let root = Url::parse("https://fw.invalid/").unwrap();
    let index = json!([
        {"@name": "base", "@id": "https://up.invalid/vuln/base.json"},
        {"@name": "other", "@id": "https://up.invalid/vuln/other.json"},
        {"@name": "update", "@id": "https://user:pw@up.invalid/vuln/update.json"},
        {"@name": "update"}
    ])
    .to_string();
    let parsed = doc::parse_vulnerability_index(index.as_bytes()).unwrap();
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed[0].0, "base");
    let rendered: Value =
        serde_json::from_slice(&doc::render_vulnerability_index(index.as_bytes(), &root).unwrap())
            .unwrap();
    assert_eq!(
        rendered,
        json!([{"@name": "base", "@id": "https://fw.invalid/v3/vulnerabilities/base.json"}])
    );
    assert_eq!(
        doc::render_vulnerability_index(b"{}", &root).unwrap_err(),
        DocError::Shape
    );

    let fingerprint = "ab".repeat(32);
    let signatures = json!({"signingCertificates": [
        {"fingerprints": {"2.16.840.1.101.3.4.2.1": fingerprint},
         "contentUrl": "https://up.invalid/cert.crt"},
        {"fingerprints": {"2.16.840.1.101.3.4.2.1": "short"}, "contentUrl": "https://up.invalid/x"},
        {"fingerprints": {"2.16.840.1.101.3.4.2.1": fingerprint}}
    ]})
    .to_string();
    let parsed = doc::parse_signature_index(signatures.as_bytes()).unwrap();
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed[0].0, fingerprint);
    let rendered: Value =
        serde_json::from_slice(&doc::render_signature_index(signatures.as_bytes(), &root).unwrap())
            .unwrap();
    assert_eq!(
        rendered["signingCertificates"][0]["contentUrl"],
        format!("https://fw.invalid/v3/repository-signatures/certificates/{fingerprint}.crt")
    );
    assert_eq!(rendered["signingCertificates"].as_array().unwrap().len(), 1);
    assert_eq!(
        doc::parse_signature_index(b"{}").unwrap_err(),
        DocError::Shape
    );
}
