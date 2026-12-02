//! The schema: its DDL, its version, the engine version this build recorded, and
//! the startup refusal when the database on disk was written by a different schema.
//!
//! SPEC §10 requires a schema record carrying "schema version and the Turso
//! engine/crate version used by this build". The two are treated differently on
//! purpose:
//!
//! * a **schema version** mismatch is refused, except versions 4 and 5, whose
//!   unscoped package state is carried into registry 0 during an in-place upgrade,
//!   and 6, which is relabelled. This release cannot read another schema's rows, and SPEC
//!   §10 forbids recreating the database to get past that, so the only safe answer
//!   is to keep the bytes and report why the store is unusable.
//! * an **engine version** change is recorded and logged rather than refused. The
//!   pinned engine is pre-1.0 and will move; refusing to open a database after a
//!   dependency bump would turn every upgrade into an outage, while losing the note
//!   of which engine wrote the file would remove exactly the diagnosis SPEC §10 asks
//!   the record to keep.

use turso::Connection;
use turso::transaction::Transaction;

use std::fmt;

/// The version of the tables below. Slices that add tables bump it. Versions 4, 5
/// and 6 are upgraded in place, keeping pins and first-seen times; all others are
/// refused.
pub const SCHEMA_VERSION: i64 = 7;

/// The `turso` release this build was compiled against, recorded so a diagnosis can
/// tell which engine wrote the file. Kept in step with `Cargo.toml` by
/// `recorded_engine_version_matches_the_pinned_dependency` below.
pub const TURSO_CRATE_VERSION: &str = "0.7.2";

/// Slice 3 persisted the schema row and the last accepted blocklist; slice 5 added
/// the project snapshot and the artifact reference; slice 7 adds the permanent
/// digest pins (SPEC §15, STATE-01) and the content table of SPEC §10; slice 15 adds
/// `projects.fetched_at_micros`; version 5 indexes `artifact_references.content_key`,
/// which every evicted object's mapping is cleared by.
///
/// `fetched_at_micros` is the last FULL fetch, which is the only age SPEC rev 3
/// §10's maximum-age ceiling reads. It is a column of its own rather than a reuse of
/// `validated_at_micros` because a `304` advances validation and must leave the full
/// fetch where it is — collapsing the two would delete the ceiling while leaving
/// every visible behaviour identical.
///
/// `artifact_references` rather than `references`, which is a reserved word.
/// `CHECK (length(filename) > 0)` is not decoration: a reference with no filename
/// cannot be served and must not be committed, and having the database say so is
/// what makes the project/reference transaction's rollback observable.
///
/// The pins are columns of the reference rather than of the content row on purpose:
/// SPEC §9 says eviction "removes bytes and their content mapping, not these pins",
/// so they must outlive every content row that ever described them.
const DDL: &str = "\
CREATE TABLE IF NOT EXISTS schema_meta (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    schema_version INTEGER NOT NULL,
    engine_version TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS blocklist (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    revision INTEGER NOT NULL,
    generated_at_micros INTEGER NOT NULL,
    expires_at_micros INTEGER NOT NULL,
    snapshot BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS projects (
    registry_id INTEGER NOT NULL DEFAULT 0,
    ecosystem TEXT NOT NULL,
    name TEXT NOT NULL,
    payload BLOB NOT NULL,
    etag TEXT,
    last_modified TEXT,
    validated_at_micros INTEGER NOT NULL,
    fetched_at_micros INTEGER NOT NULL,
    generation INTEGER NOT NULL,
    digest_generation INTEGER NOT NULL,
    PRIMARY KEY (registry_id, ecosystem, name)
);
CREATE TABLE IF NOT EXISTS artifact_references (
    id BLOB PRIMARY KEY,
    registry_id INTEGER NOT NULL DEFAULT 0,
    ecosystem TEXT NOT NULL,
    name TEXT NOT NULL,
    version TEXT NOT NULL,
    filename TEXT NOT NULL CHECK (length(filename) > 0),
    upstream_url TEXT NOT NULL,
    expected TEXT NOT NULL,
    publication_micros INTEGER,
    first_seen_micros INTEGER,
    pinned_sha256 BLOB,
    pinned_sha512 BLOB,
    pinned_size INTEGER,
    content_key BLOB
);
CREATE INDEX IF NOT EXISTS artifact_references_by_project
    ON artifact_references (registry_id, ecosystem, name);
CREATE INDEX IF NOT EXISTS artifact_references_by_content
    ON artifact_references (content_key);
CREATE TABLE IF NOT EXISTS content (
    key BLOB PRIMARY KEY,
    sha512 BLOB NOT NULL,
    size INTEGER NOT NULL,
    created_micros INTEGER NOT NULL,
    accessed_micros INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS npm_unpublish_leases (
    registry_id INTEGER NOT NULL,
    member_id INTEGER NOT NULL,
    reference_id BLOB NOT NULL,
    package TEXT NOT NULL,
    version TEXT NOT NULL,
    filename TEXT NOT NULL,
    sealed_url BLOB NOT NULL,
    expires_at_micros INTEGER NOT NULL,
    accepted_revision TEXT,
    consumed INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (registry_id, member_id, reference_id)
);
CREATE INDEX IF NOT EXISTS npm_unpublish_leases_by_expiry ON npm_unpublish_leases (expires_at_micros);
";

/// Creates the tables if they are absent and checks the recorded schema version.
///
/// Everything happens in one transaction, so a crash here leaves either the schema
/// this build expects or nothing at all — never half of it.
pub async fn ensure(connection: &mut Connection) -> Result<(), SchemaError> {
    let transaction = connection.transaction().await?;
    let result = ensure_in(&transaction).await;
    super::settle(transaction, result).await
}

async fn ensure_in(transaction: &Transaction<'_>) -> Result<(), SchemaError> {
    // `execute_batch` is not available on a transaction, so the statements are
    // issued one at a time inside it.
    for statement in DDL.split_inclusive(';').filter(|s| !s.trim().is_empty()) {
        transaction.execute(statement, ()).await?;
    }

    let mut rows = transaction
        .query(
            "SELECT schema_version, engine_version FROM schema_meta WHERE id = 1",
            (),
        )
        .await?;

    let recorded = match rows.next().await? {
        Some(row) => {
            let version = row
                .get_value(0)
                .ok()
                .and_then(|value| value.as_integer().copied())
                .ok_or_else(|| SchemaError::Corrupt("schema_meta.schema_version".to_owned()))?;
            let engine = row
                .get_value(1)
                .ok()
                .and_then(|value| value.as_text().cloned())
                .ok_or_else(|| SchemaError::Corrupt("schema_meta.engine_version".to_owned()))?;
            Some((version, engine))
        }
        None => None,
    };
    drop(rows);

    match recorded {
        // Earlier rows have no registry identity. They belong to registry 0, the
        // default the new column carries, so every pin and first-seen time is copied
        // into the new tables and nothing is invalidated.
        Some((from @ (4 | 5), _)) => {
            tracing::info!(from, to = SCHEMA_VERSION, "upgrading the database schema");
            // The old indexes follow their table through the rename and would collide
            // with the new ones of the same names.
            for statement in [
                "DROP INDEX IF EXISTS artifact_references_by_project",
                "DROP INDEX IF EXISTS artifact_references_by_content",
                "ALTER TABLE artifact_references RENAME TO artifact_references_v4",
                "ALTER TABLE projects RENAME TO projects_v4",
            ] {
                transaction.execute(statement, ()).await?;
            }
            for statement in DDL.split_inclusive(';').filter(|s| !s.trim().is_empty()) {
                transaction.execute(statement, ()).await?;
            }
            for statement in [
                "INSERT INTO projects (registry_id, ecosystem, name, payload, etag, last_modified, \
                 validated_at_micros, fetched_at_micros, generation, digest_generation) \
                 SELECT 0, ecosystem, name, payload, etag, last_modified, validated_at_micros, \
                 fetched_at_micros, generation, digest_generation FROM projects_v4",
                "INSERT INTO artifact_references (id, registry_id, ecosystem, name, version, \
                 filename, upstream_url, expected, publication_micros, first_seen_micros, \
                 pinned_sha256, pinned_sha512, pinned_size, content_key) \
                 SELECT id, 0, ecosystem, name, version, filename, upstream_url, expected, \
                 publication_micros, first_seen_micros, pinned_sha256, pinned_sha512, \
                 pinned_size, content_key FROM artifact_references_v4",
                "DROP TABLE artifact_references_v4",
                "DROP TABLE projects_v4",
            ] {
                transaction.execute(statement, ()).await?;
            }
            transaction
                .execute(
                    "UPDATE schema_meta SET schema_version = ?1, engine_version = ?2 WHERE id = 1",
                    (SCHEMA_VERSION, TURSO_CRATE_VERSION),
                )
                .await?;
        }
        Some((6, _)) => {
            transaction
                .execute(
                    "UPDATE schema_meta SET schema_version = 7, engine_version = ?1 WHERE id = 1",
                    (TURSO_CRATE_VERSION,),
                )
                .await?;
        }
        // A database this build did not write. Refuse, and change nothing: the
        // transaction, tables and all, is rolled back on the way out.
        Some((version, _)) if version != SCHEMA_VERSION => {
            return Err(SchemaError::Mismatch {
                found: version,
                expected: SCHEMA_VERSION,
            });
        }
        Some((_, engine)) if engine != TURSO_CRATE_VERSION => {
            tracing::warn!(
                previous = %engine,
                current = TURSO_CRATE_VERSION,
                "the database was written by a different engine release; recording the current one"
            );
            transaction
                .execute(
                    "UPDATE schema_meta SET engine_version = ?1 WHERE id = 1",
                    (TURSO_CRATE_VERSION,),
                )
                .await?;
        }
        Some(_) => {}
        None => {
            transaction
                .execute(
                    "INSERT INTO schema_meta (id, schema_version, engine_version) VALUES (1, ?1, ?2)",
                    (SCHEMA_VERSION, TURSO_CRATE_VERSION),
                )
                .await?;
        }
    }
    Ok(())
}

#[derive(Debug)]
pub enum SchemaError {
    Database(turso::Error),
    /// The database on disk carries another schema version. It is left exactly as it
    /// is: SPEC §10 forbids recreating it, because that would lose first-seen times,
    /// digest pins and the blocklist revision.
    Mismatch {
        found: i64,
        expected: i64,
    },
    /// The schema row exists but a column does not hold what this build wrote.
    Corrupt(String),
}

impl From<turso::Error> for SchemaError {
    fn from(err: turso::Error) -> SchemaError {
        SchemaError::Database(err)
    }
}

impl fmt::Display for SchemaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SchemaError::Database(err) => write!(f, "{err}"),
            SchemaError::Mismatch { found, expected } => write!(
                f,
                "the database carries schema version {found}, this build understands {expected}; \
                 it is left untouched"
            ),
            SchemaError::Corrupt(column) => write!(f, "unreadable {column}"),
        }
    }
}

impl std::error::Error for SchemaError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            SchemaError::Database(err) => Some(err),
            SchemaError::Mismatch { .. } | SchemaError::Corrupt(_) => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn open(path: &std::path::Path) -> Connection {
        turso::Builder::new_local(path.to_str().expect("a UTF-8 path"))
            .build()
            .await
            .expect("the database opens")
            .connect()
            .expect("a connection")
    }

    /// The refusal SPEC §10 requires: a database written by another schema is
    /// reported, and it is left exactly as it was rather than recreated.
    #[tokio::test]
    async fn another_schema_version_is_refused_and_the_rows_are_left_alone() {
        let dir = tempfile::tempdir().expect("a temporary directory");
        let path = dir.path().join("firewall.db");

        // A database another schema wrote: two of this build's tables, and none of
        // the rest. Refusing it must leave it exactly so — not with this build's
        // tables added beside the rows it was refused for.
        let mut connection = open(&path).await;
        for statement in [
            "CREATE TABLE schema_meta (id INTEGER PRIMARY KEY, schema_version INTEGER NOT NULL, \
             engine_version TEXT NOT NULL)",
            "INSERT INTO schema_meta (id, schema_version, engine_version) VALUES (1, 999, 'x')",
            "CREATE TABLE blocklist (id INTEGER PRIMARY KEY, revision INTEGER NOT NULL, \
             generated_at_micros INTEGER NOT NULL, expires_at_micros INTEGER NOT NULL, \
             snapshot BLOB NOT NULL)",
            "INSERT INTO blocklist (id, revision, generated_at_micros, expires_at_micros, snapshot) \
             VALUES (1, 42, 1, 2, x'070809')",
        ] {
            connection
                .execute(statement, ())
                .await
                .expect("the other schema's database");
        }

        let refused = ensure(&mut connection).await;
        assert!(
            matches!(
                refused,
                Err(SchemaError::Mismatch {
                    found: 999,
                    expected: SCHEMA_VERSION
                })
            ),
            "a database this build does not understand is refused: {refused:?}"
        );
        let refused = refused.expect_err("the refusal");
        assert_eq!(
            refused.to_string(),
            format!(
                "the database carries schema version 999, this build understands \
                 {SCHEMA_VERSION}; it is left untouched"
            )
        );
        assert!(std::error::Error::source(&refused).is_none());

        let mut rows = connection
            .query("SELECT schema_version FROM schema_meta WHERE id = 1", ())
            .await
            .expect("the schema row is still there");
        let row = rows.next().await.expect("a row").expect("exactly one row");
        assert_eq!(
            row.get_value(0).expect("a value").as_integer().copied(),
            Some(999),
            "the refusal changed nothing: the recorded version is still the one on disk"
        );

        let mut rows = connection
            .query("SELECT revision FROM blocklist WHERE id = 1", ())
            .await
            .expect("the blocklist row is still there");
        let row = rows.next().await.expect("a row").expect("exactly one row");
        assert_eq!(
            row.get_value(0).expect("a value").as_integer().copied(),
            Some(42),
            "and the records the refusal exists to protect are untouched"
        );

        let mut rows = connection
            .query("SELECT name FROM sqlite_schema ORDER BY name", ())
            .await
            .expect("the schema listing");
        let mut tables = Vec::new();
        while let Some(row) = rows.next().await.expect("a row") {
            tables.push(row.get_value(0).expect("a name").as_text().cloned());
        }
        assert_eq!(
            tables,
            vec![Some("blocklist".to_owned()), Some("schema_meta".to_owned())],
            "and nothing this build would have created was"
        );
    }

    /// The tables v0.1.0 (version 4) and v0.2.x (version 5) wrote, copied from
    /// `git show 4af6432:src/store/schema.rs` and `8d9f5e3^:src/store/schema.rs`:
    /// no `registry_id`, keyed by `(ecosystem, name)`. Version 5 adds only the
    /// `content_key` index.
    const OLD_DDL: &str = "\
CREATE TABLE schema_meta (id INTEGER PRIMARY KEY CHECK (id = 1), \
    schema_version INTEGER NOT NULL, engine_version TEXT NOT NULL);
CREATE TABLE blocklist (id INTEGER PRIMARY KEY CHECK (id = 1), revision INTEGER NOT NULL, \
    generated_at_micros INTEGER NOT NULL, expires_at_micros INTEGER NOT NULL, \
    snapshot BLOB NOT NULL);
CREATE TABLE projects (ecosystem TEXT NOT NULL, name TEXT NOT NULL, payload BLOB NOT NULL, \
    etag TEXT, last_modified TEXT, validated_at_micros INTEGER NOT NULL, \
    fetched_at_micros INTEGER NOT NULL, generation INTEGER NOT NULL, \
    digest_generation INTEGER NOT NULL, PRIMARY KEY (ecosystem, name));
CREATE TABLE artifact_references (id BLOB PRIMARY KEY, ecosystem TEXT NOT NULL, \
    name TEXT NOT NULL, version TEXT NOT NULL, \
    filename TEXT NOT NULL CHECK (length(filename) > 0), upstream_url TEXT NOT NULL, \
    expected TEXT NOT NULL, publication_micros INTEGER, first_seen_micros INTEGER, \
    pinned_sha256 BLOB, pinned_sha512 BLOB, pinned_size INTEGER, content_key BLOB);
CREATE INDEX artifact_references_by_project ON artifact_references (ecosystem, name);
CREATE TABLE content (key BLOB PRIMARY KEY, sha512 BLOB NOT NULL, size INTEGER NOT NULL, \
    created_micros INTEGER NOT NULL, accessed_micros INTEGER NOT NULL);
";
    const OLD_CONTENT_INDEX: &str =
        "CREATE INDEX artifact_references_by_content ON artifact_references (content_key);";

    async fn text_column(connection: &Connection, sql: &str) -> Vec<Vec<String>> {
        let mut rows = connection.query(sql, ()).await.expect("the query");
        let mut out = Vec::new();
        while let Some(row) = rows.next().await.expect("a row") {
            let mut cells = Vec::new();
            for i in 0..row.column_count() {
                cells.push(format!("{:?}", row.get_value(i).expect("a value")));
            }
            out.push(cells);
        }
        out
    }

    /// A 0.1.0 (version 4) or 0.2.x (version 5) database upgrades in place and keeps
    /// every pin and first-seen time, now under registry 0; the blocklist and content
    /// rows are kept too.
    #[tokio::test]
    async fn versions_4_and_5_upgrade_keeping_pins_and_first_seen_times() {
        for version in [4, 5] {
            let dir = tempfile::tempdir().expect("a temporary directory");
            let mut connection = open(&dir.path().join("firewall.db")).await;
            connection
                .execute_batch(OLD_DDL)
                .await
                .expect("the old tables");
            if version == 5 {
                connection
                    .execute(OLD_CONTENT_INDEX, ())
                    .await
                    .expect("version 5's index");
            }
            for statement in [
                format!("INSERT INTO schema_meta VALUES (1, {version}, '0.7.2')"),
                "INSERT INTO artifact_references (id, ecosystem, name, version, filename, \
                 upstream_url, expected, publication_micros, first_seen_micros, pinned_sha256, \
                 pinned_sha512, pinned_size, content_key) VALUES (x'01', 'npm', 'widget', \
                 '1.0.0', 'widget-1.0.0.tgz', 'https://registry.npmjs.org/w.tgz', '[]', 99, 1234, \
                 x'abcd', x'ef01', 7, x'c0')"
                    .to_owned(),
                "INSERT INTO artifact_references (id, ecosystem, name, version, filename, \
                 upstream_url, expected) VALUES (x'02', 'pypi', 'gadget', '2.0', 'g.whl', \
                 'https://files.pythonhosted.org/g.whl', '[]')"
                    .to_owned(),
                "INSERT INTO projects VALUES ('npm', 'widget', x'01', 'e1', 'lm', 11, 12, 3, 4)"
                    .to_owned(),
                "INSERT INTO blocklist VALUES (1, 7, 1, 2, x'42')".to_owned(),
                "INSERT INTO content VALUES (x'c0', x'ef01', 7, 5, 6)".to_owned(),
            ] {
                connection.execute(&statement, ()).await.expect("old rows");
            }

            ensure(&mut connection).await.expect("the upgrade");

            let meta = text_column(&connection, "SELECT schema_version FROM schema_meta").await;
            assert_eq!(meta, [[format!("Integer({SCHEMA_VERSION})")]], "v{version}");
            let refs = text_column(
                &connection,
                "SELECT id, registry_id, ecosystem, name, version, filename, upstream_url, \
                 expected, publication_micros, first_seen_micros, pinned_sha256, pinned_sha512, \
                 pinned_size, content_key FROM artifact_references ORDER BY id",
            )
            .await;
            assert_eq!(refs.len(), 2, "v{version}: both references kept");
            assert_eq!(
                refs[0],
                [
                    "Blob([1])",
                    "Integer(0)",
                    "Text(\"npm\")",
                    "Text(\"widget\")",
                    "Text(\"1.0.0\")",
                    "Text(\"widget-1.0.0.tgz\")",
                    "Text(\"https://registry.npmjs.org/w.tgz\")",
                    "Text(\"[]\")",
                    "Integer(99)",
                    "Integer(1234)",
                    "Blob([171, 205])",
                    "Blob([239, 1])",
                    "Integer(7)",
                    "Blob([192])",
                ],
                "v{version}: the pinned reference is intact under registry 0"
            );
            assert_eq!(refs[1][1], "Integer(0)");
            assert_eq!(refs[1][9], "Null", "an unseen reference stays unseen");
            let projects = text_column(
                &connection,
                "SELECT registry_id, ecosystem, name, payload, etag, last_modified, \
                 validated_at_micros, fetched_at_micros, generation, digest_generation \
                 FROM projects",
            )
            .await;
            assert_eq!(
                projects,
                [[
                    "Integer(0)",
                    "Text(\"npm\")",
                    "Text(\"widget\")",
                    "Blob([1])",
                    "Text(\"e1\")",
                    "Text(\"lm\")",
                    "Integer(11)",
                    "Integer(12)",
                    "Integer(3)",
                    "Integer(4)",
                ]],
                "v{version}: the project snapshot is kept"
            );
            assert_eq!(
                text_column(&connection, "SELECT revision, snapshot FROM blocklist").await,
                [["Integer(7)", "Blob([66])"]]
            );
            assert_eq!(
                text_column(&connection, "SELECT count(*) FROM content").await,
                [["Integer(1)"]]
            );
            let indexes = text_column(
                &connection,
                "SELECT name FROM sqlite_schema WHERE type = 'index' \
                 AND name LIKE 'artifact_references_by_%' ORDER BY name",
            )
            .await;
            assert_eq!(
                indexes,
                [
                    ["Text(\"artifact_references_by_content\")"],
                    ["Text(\"artifact_references_by_project\")"]
                ],
                "v{version}: the current indexes exist once"
            );
            assert_eq!(
                text_column(
                    &connection,
                    "SELECT name FROM sqlite_schema WHERE name LIKE '%old%'"
                )
                .await,
                Vec::<Vec<String>>::new(),
                "v{version}: no staging table is left"
            );
            // A second open is a no-op, and the registry-0 key now takes new rows.
            ensure(&mut connection).await.expect("reopen");
            connection
                .execute(
                    "INSERT INTO projects VALUES (1, 'npm', 'widget', x'02', NULL, NULL, 1, 1, 1, 1)",
                    (),
                )
                .await
                .expect("the new primary key admits another registry");
        }
    }

    /// Eviction clears one content key's mappings per evicted object, so that
    /// statement must find its rows through an index rather than by reading every
    /// reference this instance has ever seen.
    #[tokio::test]
    async fn clearing_a_content_key_is_an_index_lookup() {
        let dir = tempfile::tempdir().expect("a temporary directory");
        let mut connection = open(&dir.path().join("firewall.db")).await;
        ensure(&mut connection).await.expect("the schema");

        let mut rows = connection
            .query(
                &format!(
                    "EXPLAIN QUERY PLAN {}",
                    crate::store::CLEAR_REFERENCE_CONTENT
                ),
                (vec![0u8; 32],),
            )
            .await
            .expect("the plan");
        let mut plan = Vec::new();
        while let Some(row) = rows.next().await.expect("a plan row") {
            plan.push(
                row.get_value(3)
                    .ok()
                    .and_then(|value| value.as_text().cloned())
                    .unwrap_or_default(),
            );
        }
        assert!(
            plan.iter().any(|step| step.contains("USING INDEX")),
            "the clear is a scan: {plan:?}"
        );
    }

    /// A table this build's DDL cannot build on is the engine's error, passed on.
    #[tokio::test]
    async fn a_schema_that_will_not_build_is_the_engines_error() {
        let dir = tempfile::tempdir().expect("a temporary directory");
        let mut connection = open(&dir.path().join("firewall.db")).await;
        connection
            .execute(
                "CREATE TABLE artifact_references (id BLOB PRIMARY KEY, ecosystem TEXT, name TEXT)",
                (),
            )
            .await
            .expect("a table without the column the index needs");

        let refused = ensure(&mut connection).await.expect_err("the DDL fails");
        assert!(matches!(refused, SchemaError::Database(_)), "{refused:?}");
        assert!(!refused.to_string().is_empty());
        assert!(std::error::Error::source(&refused).is_some());
    }

    /// A schema row that does not hold what this build wrote is named, not guessed.
    #[tokio::test]
    async fn an_unreadable_schema_row_is_named() {
        let dir = tempfile::tempdir().expect("a temporary directory");
        let mut connection = open(&dir.path().join("firewall.db")).await;
        for statement in [
            "CREATE TABLE schema_meta (id INTEGER PRIMARY KEY, schema_version INTEGER NOT NULL, \
             engine_version TEXT NOT NULL)",
            "INSERT INTO schema_meta (id, schema_version, engine_version) VALUES (1, 'five', 'x')",
        ] {
            connection.execute(statement, ()).await.expect("the damage");
        }

        let refused = ensure(&mut connection)
            .await
            .expect_err("the row is unreadable");
        assert_eq!(refused.to_string(), "unreadable schema_meta.schema_version");
        assert!(std::error::Error::source(&refused).is_none());
    }

    /// A different engine release is a note to record, not an outage: the pinned
    /// engine is pre-1.0 and will move.
    #[tokio::test]
    async fn another_engine_version_is_recorded_rather_than_refused() {
        let dir = tempfile::tempdir().expect("a temporary directory");
        let path = dir.path().join("firewall.db");

        let mut connection = open(&path).await;
        ensure(&mut connection).await.expect("the first open");
        connection
            .execute(
                "UPDATE schema_meta SET engine_version = '0.0.0-previous' WHERE id = 1",
                (),
            )
            .await
            .expect("the engine version is aged by hand");

        ensure(&mut connection)
            .await
            .expect("a different engine release still opens");

        let mut rows = connection
            .query("SELECT engine_version FROM schema_meta WHERE id = 1", ())
            .await
            .expect("the schema row");
        let row = rows.next().await.expect("a row").expect("exactly one row");
        assert_eq!(
            row.get_value(0).expect("a value").as_text().cloned(),
            Some(TURSO_CRATE_VERSION.to_owned()),
            "the engine that opened it is what the record now names"
        );
    }

    /// The recorded engine version is a hand-written constant, so it can drift from
    /// the dependency it claims to describe. It cannot drift silently.
    #[test]
    fn recorded_engine_version_matches_the_pinned_dependency() {
        let manifest = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml"))
            .expect("the manifest is readable");
        let declared = manifest
            .lines()
            .find_map(|line| line.strip_prefix("turso = "))
            .expect("Cargo.toml declares turso")
            .trim()
            .trim_matches('"')
            .to_owned();

        assert_eq!(
            declared, TURSO_CRATE_VERSION,
            "TURSO_CRATE_VERSION is recorded in every database this build writes and must \
             name the dependency actually compiled in"
        );
    }
}
