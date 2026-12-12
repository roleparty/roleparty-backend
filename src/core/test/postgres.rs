use sqlx::PgPool;
use testcontainers_modules::postgres::Postgres;
use testcontainers_modules::testcontainers::ContainerAsync;
use testcontainers_modules::testcontainers::ImageExt;
use testcontainers_modules::testcontainers::runners::AsyncRunner;

const POSTGRES_PORT: u16 = 5432;

pub struct TestDatabase {
    pub pool: PgPool,
    _container: ContainerAsync<Postgres>,
}

impl TestDatabase {
    pub async fn start() -> Self {
        let container = Postgres::default().with_tag("18").start().await.expect("failed to start Postgres");
        let host = container.get_host().await.expect("failed to read the Postgres host");
        let port = container.get_host_port_ipv4(POSTGRES_PORT).await.expect("failed to read the Postgres port");
        let pool = PgPool::connect(&format!("postgres://postgres:postgres@{host}:{port}/postgres")).await.expect("failed to connect to Postgres");
        sqlx::migrate!().run(&pool).await.expect("failed to migrate the database");

        Self { pool, _container: container }
    }
}
