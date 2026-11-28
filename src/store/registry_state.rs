//! The selected registry identity is the namespace of every persisted project read.

use crate::policy::Ecosystem;
use crate::store::rows::{ProjectRow, ReferenceRow};
use crate::store::{StoreError, StoreHandle, StoreResult};

struct RegistryIdentity<'a> {
    registry: u64,
    ecosystem: Ecosystem,
    package: &'a str,
}

fn check_selected_registry_identity<'a>(
    registry: u64,
    package: &'a str,
    reference: Option<&ReferenceRow>,
) -> StoreResult<RegistryIdentity<'a>> {
    if registry > i64::MAX as u64 || package.is_empty() {
        return Err(StoreError::Corrupt(
            "invalid selected registry identity".to_owned(),
        ));
    }
    if let Some(reference) = reference {
        if reference.registry_id != registry
            || reference.reference.name != package
            || reference.id
                != crate::artifacts::reference::ReferenceId::compute_in_registry(
                    registry,
                    &reference.reference,
                )
        {
            return Err(StoreError::Corrupt(
                "reference belongs to another registry".to_owned(),
            ));
        }
        return Ok(RegistryIdentity {
            registry,
            ecosystem: reference.reference.ecosystem,
            package,
        });
    }
    Ok(RegistryIdentity {
        registry,
        ecosystem: Ecosystem::Npm,
        package,
    })
}

async fn use_registry_persisted_state(
    store: &StoreHandle,
    identity: RegistryIdentity<'_>,
) -> StoreResult<Option<ProjectRow>> {
    let row = store
        .get_project_in(identity.registry, identity.ecosystem, identity.package)
        .await?;
    if row
        .as_ref()
        .is_some_and(|row| row.ecosystem != identity.ecosystem || row.name != identity.package)
    {
        return Err(StoreError::Corrupt(
            "project row does not match selected registry".to_owned(),
        ));
    }
    Ok(row)
}

/// Ordered source obligation plus a live, exact namespace check before the read.
pub async fn apply_registry_state(
    store: &StoreHandle,
    registry: u64,
    package: &str,
    reference: Option<&ReferenceRow>,
) -> StoreResult<Option<ProjectRow>> {
    let identity = check_selected_registry_identity(registry, package, reference)?;
    use_registry_persisted_state(store, identity).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::artifacts::reference::{ArtifactReference, ReferenceId};
    use url::Url;

    fn row(registry: u64) -> ReferenceRow {
        let reference = ArtifactReference {
            ecosystem: Ecosystem::Npm,
            name: "left-pad".to_owned(),
            version: "1.3.0".to_owned(),
            filename: "left-pad-1.3.0.tgz".to_owned(),
            upstream_url: Url::parse("https://npm.invalid/left-pad/-/left-pad-1.3.0.tgz").unwrap(),
            expected: vec![],
        };
        ReferenceRow {
            id: ReferenceId::compute_in_registry(registry, &reference),
            registry_id: registry,
            reference,
            publication_micros: None,
            first_seen_micros: None,
            pinned_sha256: None,
            pinned_sha512: None,
            pinned_size: None,
            content_key: None,
        }
    }

    fn corrupt(result: StoreResult<RegistryIdentity<'_>>) -> String {
        format!("{:?}", result.err().expect("a refusal"))
    }

    #[test]
    fn a_reference_of_the_selected_registry_names_its_own_ecosystem() {
        let row = row(3);
        let identity = check_selected_registry_identity(3, "left-pad", Some(&row)).unwrap();
        assert_eq!(
            (identity.registry, identity.ecosystem, identity.package),
            (3, Ecosystem::Npm, "left-pad")
        );
    }

    #[test]
    fn a_read_without_a_reference_is_an_npm_read_of_the_registry() {
        let identity = check_selected_registry_identity(9, "left-pad", None).unwrap();
        assert_eq!((identity.registry, identity.ecosystem), (9, Ecosystem::Npm));
    }

    #[test]
    fn an_unusable_registry_or_empty_package_is_corrupt() {
        assert_eq!(
            corrupt(check_selected_registry_identity(
                i64::MAX as u64 + 1,
                "x",
                None
            )),
            r#"Corrupt("invalid selected registry identity")"#
        );
        assert_eq!(
            corrupt(check_selected_registry_identity(3, "", None)),
            r#"Corrupt("invalid selected registry identity")"#
        );
    }

    #[test]
    fn a_reference_of_another_registry_package_or_id_is_corrupt() {
        let foreign = r#"Corrupt("reference belongs to another registry")"#;
        assert_eq!(
            corrupt(check_selected_registry_identity(
                4,
                "left-pad",
                Some(&row(3))
            )),
            foreign
        );
        assert_eq!(
            corrupt(check_selected_registry_identity(
                3,
                "right-pad",
                Some(&row(3))
            )),
            foreign
        );
        let mut forged = row(3);
        forged.id = row(4).id;
        assert_eq!(
            corrupt(check_selected_registry_identity(
                3,
                "left-pad",
                Some(&forged)
            )),
            foreign
        );
    }
}
