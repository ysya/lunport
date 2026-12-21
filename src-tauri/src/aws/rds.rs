//! Database discovery, short-lived logins and regional RDS trust anchors.
use super::{
    binding, caller, config, run, validate_rds_endpoint, verified_config, Identity, INVALID_DATA,
    REQUEST_LIMIT,
};
use aws_sdk_rds::auth_token::{AuthTokenGenerator, Config};
use rustls::pki_types::{pem::PemObject, CertificateDer};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex, OnceLock},
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

#[derive(Clone, Debug)]
pub struct RdsInstance {
    pub id: String,
    pub engine: String,
    pub version: String,
    pub status: String,
    pub endpoint: String,
    pub reader: Option<String>,
    pub port: u16,
    pub database: String,
    pub iam: bool,
    pub public: Option<bool>,
}

impl RdsInstance {
    fn checked(
        self,
        owner: &str,
        region: &str,
        kind: &str,
        arn: Option<&str>,
    ) -> Result<Self, String> {
        let arn = arn.ok_or(INVALID_DATA)?;
        let suffix = format!(":rds:{region}:{owner}:{kind}:{}", self.id);
        if !arn.starts_with("arn:")
            || !arn.ends_with(&suffix)
            || self.id.is_empty()
            || self.port == 0
        {
            return Err(INVALID_DATA.into());
        }
        validate_rds_endpoint(region, &self.endpoint)?;
        if let Some(host) = &self.reader {
            validate_rds_endpoint(region, host)?;
        }
        Ok(self)
    }
}

pub fn rds(profile: &str, region: &str) -> Result<(Identity, Vec<RdsInstance>), String> {
    run(REQUEST_LIMIT * 2, async {
        let config = config(profile, region, crate::secrets::get).await?;
        let owner = caller(&config).await?;
        let client = aws_sdk_rds::Client::new(&config);
        let mut rows = vec![];
        let mut members = HashMap::new();
        let mut pages = client.describe_db_instances().into_paginator().send();
        while let Some(page) = pages.next().await {
            let page = page.map_err(|_| {
                "Could not list RDS instances. Check rds:DescribeDBInstances and the region."
            })?;
            for db in page.db_instances() {
                // Members of a cluster are represented once by the stable cluster endpoints.
                if let (Some(cluster), Some(id), Some(public)) = (
                    db.db_cluster_identifier(),
                    db.db_instance_identifier(),
                    db.publicly_accessible(),
                ) {
                    if db.engine() == Some("aurora-postgresql") {
                        members.insert(id.to_owned(), (cluster.to_owned(), public));
                    }
                }
                if db.engine() != Some("postgres") || db.db_cluster_identifier().is_some() {
                    continue;
                }
                let Some(endpoint) = db.endpoint() else {
                    continue;
                };
                let Some(host) = endpoint.address() else {
                    continue;
                };
                rows.push(
                    RdsInstance {
                        id: db.db_instance_identifier().unwrap_or_default().into(),
                        engine: "postgres".into(),
                        version: db.engine_version().unwrap_or_default().into(),
                        status: db.db_instance_status().unwrap_or_default().into(),
                        endpoint: host.into(),
                        reader: None,
                        port: port(endpoint.port())?,
                        database: db.db_name().unwrap_or_default().into(),
                        iam: db.iam_database_authentication_enabled().unwrap_or_default(),
                        public: db.publicly_accessible(),
                    }
                    .checked(
                        &owner.account_id,
                        region,
                        "db",
                        db.db_instance_arn(),
                    )?,
                );
            }
        }
        let mut pages = client.describe_db_clusters().into_paginator().send();
        while let Some(page) = pages.next().await {
            let page = page.map_err(|_| {
                "Could not list RDS clusters. Check rds:DescribeDBClusters and the region."
            })?;
            for db in page.db_clusters() {
                let Some(engine @ ("aurora-postgresql" | "postgres")) = db.engine() else {
                    continue;
                };
                let Some(host) = db.endpoint() else { continue };
                let id = db.db_cluster_identifier().ok_or(INVALID_DATA)?;
                // Aurora exposes network access per member, not on DBCluster.
                // Incomplete or mixed membership must remain unknown.
                let public = if engine == "aurora-postgresql" {
                    let mut access = db.db_cluster_members().iter().map(|member| {
                        let (cluster, public) = members.get(member.db_instance_identifier()?)?;
                        (cluster == id).then_some(*public)
                    });
                    access
                        .next()
                        .flatten()
                        .filter(|first| access.all(|v| v == Some(*first)))
                } else {
                    db.publicly_accessible()
                };
                rows.push(
                    RdsInstance {
                        id: id.to_owned(),
                        engine: engine.into(),
                        version: db.engine_version().unwrap_or_default().into(),
                        status: db.status().unwrap_or_default().into(),
                        endpoint: host.into(),
                        reader: db
                            .reader_endpoint()
                            .filter(|s| !s.is_empty() && *s != host)
                            .map(str::to_owned),
                        port: port(db.port())?,
                        database: db.database_name().unwrap_or_default().into(),
                        iam: db.iam_database_authentication_enabled().unwrap_or_default(),
                        public,
                    }
                    .checked(
                        &owner.account_id,
                        region,
                        "cluster",
                        db.db_cluster_arn(),
                    )?,
                );
            }
        }
        rows.sort_by(|a, b| a.id.cmp(&b.id));
        Ok((owner, rows))
    })
}

fn port(value: Option<i32>) -> Result<u16, String> {
    value
        .and_then(|p| u16::try_from(p).ok())
        .filter(|p| *p != 0)
        .ok_or_else(|| INVALID_DATA.into())
}

// Always sign the remote database address, even if the actual socket is a forward.
pub(crate) async fn rds_password(
    profile: &str,
    account: &str,
    region: &str,
    host: &str,
    port: u16,
    user: &str,
) -> Result<Zeroizing<String>, String> {
    validate_rds_endpoint(region, host)?;
    let (config, _) = verified_config(profile, region, account).await?;
    let mut config = config.into_builder();
    config.set_time_source(Some(Default::default()));
    let params = Config::builder()
        .hostname(host)
        .port(port.into())
        .username(user)
        .build()
        .map_err(|_| "Check the RDS endpoint, port and database user.")?;
    let token = AuthTokenGenerator::new(params)
        .auth_token(&config.build())
        .await
        .map_err(|_| "Could not generate an RDS IAM login. Check the AWS profile and sign-in.")?;
    Ok(Zeroizing::new(token.as_str().to_owned()))
}

const CA_ERROR: &str =
    "Could not load the AWS regional RDS CA bundle. Check the region and network access.";
const CA_LIMIT: usize = 128 * 1024;
type Bundles = Mutex<HashMap<String, (Instant, Arc<str>)>>;

pub(crate) async fn rds_ca(region: &str) -> Result<Arc<str>, String> {
    binding::validate_region(region)?;
    static CACHE: OnceLock<Bundles> = OnceLock::new();
    let cache = CACHE.get_or_init(Default::default);
    if let Some((_, pem)) = cache
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(region)
        .filter(|(at, _)| at.elapsed() < Duration::from_secs(6 * 3600))
    {
        return Ok(pem.clone());
    }
    let url = if region.starts_with("us-gov-") {
        format!(
            "https://truststore.pki.us-gov-west-1.rds.amazonaws.com/{region}/{region}-bundle.pem"
        )
    } else if region.starts_with("cn-") {
        "https://rds-truststore.s3.cn-north-1.amazonaws.com.cn/global/global-bundle.pem".to_owned()
    } else {
        format!("https://truststore.pki.rds.amazonaws.com/{region}/{region}-bundle.pem")
    };
    let mut res = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(12))
        .build()
        .map_err(|_| CA_ERROR)?
        .get(url)
        .send()
        .await
        .map_err(|_| CA_ERROR)?;
    if !res.status().is_success() {
        return Err(CA_ERROR.into());
    }
    let mut bytes = vec![];
    while let Some(chunk) = res.chunk().await.map_err(|_| CA_ERROR)? {
        if bytes.len() + chunk.len() > CA_LIMIT {
            return Err(CA_ERROR.into());
        }
        bytes.extend_from_slice(&chunk);
    }
    let pem = checked_bundle(&bytes)?;
    cache
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(region.to_owned(), (Instant::now(), pem.clone()));
    Ok(pem)
}

fn checked_bundle(bytes: &[u8]) -> Result<Arc<str>, String> {
    let mut roots = rustls::RootCertStore::empty();
    for cert in CertificateDer::pem_slice_iter(bytes) {
        roots
            .add(cert.map_err(|_| CA_ERROR)?)
            .map_err(|_| CA_ERROR)?;
    }
    if roots.is_empty() {
        return Err(CA_ERROR.into());
    }
    Ok(std::str::from_utf8(bytes).map_err(|_| CA_ERROR)?.into())
}
