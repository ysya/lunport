//! The database identity always names the RDS endpoint. A local SSH forward or
//! an SSM data channel only changes where the TLS handshake is carried.
use super::{
    database_ports::BoxStream,
    database_reach::Endpoint,
    postgres_tls::{self, TlsState},
};
use crate::{
    aws,
    sync::databases::{RdsTarget, ServerTarget},
};
use std::io;
use zeroize::Zeroizing;

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct RdsConnection {
    target: RdsTarget,
    port: u16,
    profile: Option<String>,
}

impl RdsConnection {
    pub(crate) fn resolve(
        server: &ServerTarget,
        selected: Option<String>,
    ) -> Result<Option<Self>, String> {
        let Some(target) = &server.rds else {
            return Ok(None);
        };
        aws::refuse_rds_proxy(&server.host)?;
        aws::validate_rds_endpoint(&target.region, &server.host)?;
        let profile = if target.needs_profile() {
            Some(match selected {
                Some(profile) => {
                    aws::validate_profile(&profile)?;
                    profile
                }
                None => aws::bound_rds_profile(
                    &target.account_id,
                    &target.region,
                    &server.host,
                    server.port,
                )?,
            })
        } else {
            None
        };
        Ok(Some(Self {
            target: target.clone(),
            port: server.port,
            profile,
        }))
    }

    fn profile(&self) -> Result<&str, String> {
        self.profile
            .as_deref()
            .ok_or_else(|| "Choose an AWS profile for this database.".into())
    }

    pub(super) async fn iam_password(
        &self,
        server: &ServerTarget,
    ) -> Result<Option<Zeroizing<String>>, String> {
        if !self.target.iam {
            return Ok(None);
        }
        aws::rds_password(
            self.profile()?,
            &self.target.account_id,
            &self.target.region,
            &server.host,
            self.port,
            &server.user,
        )
        .await
        .map(Some)
    }

    pub(super) async fn dial(&self, endpoint: &Endpoint) -> io::Result<(BoxStream, TlsState)> {
        let target = &self.target;
        let ca = aws::rds_ca(&target.region)
            .await
            .map_err(io::Error::other)?;
        if let Some(instance) = &target.ssm_instance {
            let stream = aws::open_remote(
                self.profile().map_err(io::Error::other)?,
                &target.account_id,
                &target.region,
                instance,
                &endpoint.server_name,
                self.port,
            )
            .await
            .map_err(io::Error::other)?;
            postgres_tls::negotiate_rds(Box::new(stream), endpoint, &ca).await
        } else {
            postgres_tls::dial(
                endpoint,
                crate::sync::databases::TlsMode::VerifyFull,
                Some(&ca),
            )
            .await
        }
    }
}
