//! EC2 inventory, with optional agent status. A denied or incomplete SSM
//! inventory is unknown for the entire list, never a list of offline nodes.
use super::{validate_target, INVALID_DATA, MISMATCH};
use aws_config::SdkConfig;
use std::collections::HashSet;
use std::time::Duration;

#[derive(Clone, Debug)]
pub struct Instance {
    pub id: String,
    pub name: String,
    pub state: String,
    pub zone: String,
    pub instance_type: String,
    pub tags: Vec<String>,
    pub ssm: Option<bool>,
}

pub(super) async fn instances(
    config: &SdkConfig,
    region: &str,
    account_id: &str,
) -> Result<Vec<Instance>, String> {
    let mut pages = aws_sdk_ec2::Client::new(config)
        .describe_instances()
        .into_paginator()
        .page_size(1000)
        .send();
    let mut rows = Vec::new();
    while let Some(page) = pages.next().await {
        let page = page.map_err(|_| {
            "Could not list EC2 instances. Check the region and ec2:DescribeInstances permission."
        })?;
        for reservation in page.reservations() {
            if reservation.owner_id() != Some(account_id) {
                return Err(MISMATCH.into());
            }
            for instance in reservation.instances() {
                let id = instance.instance_id().ok_or(INVALID_DATA)?;
                validate_target(account_id, region, id)?;
                let name = instance
                    .tags()
                    .iter()
                    .find(|t| t.key() == Some("Name"))
                    .and_then(|t| t.value())
                    .filter(|v| !v.trim().is_empty())
                    .unwrap_or(id);
                let mut tags: Vec<_> = instance
                    .tags()
                    .iter()
                    .filter_map(|t| Some(format!("{}={}", t.key()?, t.value().unwrap_or_default())))
                    .collect();
                tags.sort();
                rows.push(Instance {
                    id: id.into(),
                    name: name.into(),
                    state: instance
                        .state()
                        .and_then(|s| s.name())
                        .map_or("unknown", |n| n.as_str())
                        .into(),
                    zone: instance
                        .placement()
                        .and_then(|p| p.availability_zone())
                        .unwrap_or_default()
                        .into(),
                    instance_type: instance.instance_type().map_or("", |t| t.as_str()).into(),
                    tags,
                    ssm: None,
                });
            }
        }
    }
    if !rows.is_empty() {
        if let Ok(Some(online)) =
            tokio::time::timeout(Duration::from_secs(10), online_nodes(config)).await
        {
            for row in &mut rows {
                row.ssm = Some(online.contains(&row.id));
            }
        }
    }
    rows.sort_by(|a, b| (&a.name, &a.id).cmp(&(&b.name, &b.id)));
    Ok(rows)
}

async fn online_nodes(config: &SdkConfig) -> Option<HashSet<String>> {
    let mut pages = aws_sdk_ssm::Client::new(config)
        .describe_instance_information()
        .into_paginator()
        .page_size(50)
        .send();
    let mut online = HashSet::new();
    while let Some(page) = pages.next().await {
        let page = page.ok()?;
        for node in page.instance_information_list() {
            if node.ping_status()?.as_str() == "Online" {
                online.insert(node.instance_id()?.to_owned());
            }
        }
    }
    Some(online)
}
