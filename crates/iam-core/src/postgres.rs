//! Internal persistence adapter; not an authorization boundary.
use crate::realm::RealmSlug;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};
use sqlx::PgPool;
use std::time::Duration;
use uuid::Uuid;

pub struct RealmRepository {
    pool: PgPool,
}

impl RealmRepository {
    pub async fn connect(options: PgConnectOptions) -> Result<Self, sqlx::Error> {
        let pool = PgPoolOptions::new()
            .max_connections(10)
            .acquire_timeout(Duration::from_secs(5))
            .connect_with(options.ssl_mode(PgSslMode::VerifyFull))
            .await?;
        Ok(Self { pool })
    }

    /// Requires platform authorization at the calling application boundary.
    pub async fn create(&self, id: Uuid, slug: &RealmSlug) -> Result<(), sqlx::Error> {
        sqlx::query("INSERT INTO realms (id, slug) VALUES ($1, $2)")
            .bind(id)
            .bind(slug.as_str())
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Internal lookup only; does not grant authorization.
    pub async fn resolve_active(&self, slug: &RealmSlug) -> Result<Option<Uuid>, sqlx::Error> {
        sqlx::query_scalar("SELECT id FROM realms WHERE slug = $1 AND state = 'active'")
            .bind(slug.as_str())
            .fetch_optional(&self.pool)
            .await
    }
}
