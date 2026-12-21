use super::*;

const HOST: &str = "web-1.abcdefghijkl.ap-northeast-1.rds.amazonaws.com";

fn page(fixture: &mut Fixture, action: &str, body: &str, next: bool) -> Mock {
    let marker = if next { ".*Marker=next" } else { "" };
    fixture
        .server
        .mock("POST", "/")
        .match_body(Matcher::Regex(format!("Action={action}{marker}")))
        .match_header(
            "authorization",
            Matcher::Regex(format!("/{REGION}/rds/aws4_request")),
        )
        .with_header("content-type", "text/xml")
        .with_body(format!(
            "<{action}Response><{action}Result>{body}</{action}Result></{action}Response>"
        ))
        .expect(1)
        .create()
}

#[test]
fn rds_paginates_and_lists_clusters_once_with_both_endpoints() {
    let mut fixture = Fixture::new();
    let writer = HOST.replace(".abcdefghijkl", ".cluster-abcdefghijkl");
    let reader = writer.replace(".cluster-", ".cluster-ro-");
    let first = page(
        &mut fixture,
        "DescribeDBInstances",
        r#"
        <DBInstances>
          <DBInstance><Engine>mysql</Engine></DBInstance>
          <DBInstance>
            <Engine>aurora-postgresql</Engine>
            <DBClusterIdentifier>web-1</DBClusterIdentifier>
            <DBInstanceIdentifier>web-1</DBInstanceIdentifier>
            <PubliclyAccessible>false</PubliclyAccessible>
          </DBInstance>
        </DBInstances><Marker>next</Marker>"#,
        false,
    );
    let second = page(
        &mut fixture,
        "DescribeDBInstances",
        &format!(
            r#"
        <DBInstances><DBInstance>
          <Engine>postgres</Engine><DBInstanceIdentifier>web-1</DBInstanceIdentifier>
          <DBInstanceArn>arn:aws:rds:{REGION}:{ACCOUNT}:db:web-1</DBInstanceArn>
          <Endpoint><Address>{HOST}</Address><Port>5433</Port></Endpoint>
          <DBName>postgres</DBName>
          <IAMDatabaseAuthenticationEnabled>true</IAMDatabaseAuthenticationEnabled>
          <PubliclyAccessible>false</PubliclyAccessible>
        </DBInstance></DBInstances>"#
        ),
        true,
    );
    let clusters = page(
        &mut fixture,
        "DescribeDBClusters",
        &format!(
            r#"
        <DBClusters><DBCluster>
          <Engine>aurora-postgresql</Engine>
          <DBClusterIdentifier>web-1</DBClusterIdentifier>
          <DBClusterArn>arn:aws:rds:{REGION}:{ACCOUNT}:cluster:web-1</DBClusterArn>
          <Endpoint>{writer}</Endpoint><ReaderEndpoint>{reader}</ReaderEndpoint>
          <Port>5432</Port>
          <DBClusterMembers><DBClusterMember>
            <DBInstanceIdentifier>web-1</DBInstanceIdentifier>
          </DBClusterMember></DBClusterMembers>
        </DBCluster></DBClusters>"#
        ),
        false,
    );
    let (owner, rows) = rds(PROFILE, REGION).unwrap();
    assert_eq!(owner.account_id, ACCOUNT);
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].port, 5433);
    assert_eq!(rows[0].database, "postgres");
    assert!(rows[0].iam && rows[0].public == Some(false));
    assert_eq!(rows[1].endpoint, writer);
    assert_eq!(rows[1].reader.as_deref(), Some(reader.as_str()));
    assert_eq!(rows[1].public, Some(false));
    fixture.identity.assert();
    for request in [first, second, clusters] {
        request.assert();
    }
}

#[test]
fn rds_rejects_a_foreign_resource() {
    let mut fixture = Fixture::new();
    let _page = page(
        &mut fixture,
        "DescribeDBInstances",
        &format!(
            r#"
        <DBInstances><DBInstance>
          <Engine>postgres</Engine><DBInstanceIdentifier>web-1</DBInstanceIdentifier>
          <DBInstanceArn>arn:aws:rds:{REGION}:111122223333:db:web-1</DBInstanceArn>
          <Endpoint><Address>{HOST}</Address><Port>5432</Port></Endpoint>
        </DBInstance></DBInstances>"#
        ),
        false,
    );
    assert_eq!(rds(PROFILE, REGION).unwrap_err(), INVALID_DATA);
}

#[test]
fn iam_checks_account_and_signs_the_rds_endpoint_and_database_user() {
    let fixture = Fixture::new();
    let login = |account| {
        run(
            REQUEST_LIMIT,
            rds_password(PROFILE, account, REGION, HOST, 5433, "frank@example.com"),
        )
    };
    assert!(matches!(login("111122223333"),Err(e) if e == MISMATCH));
    let token = login(ACCOUNT).unwrap();
    assert!(token.starts_with(&format!("{HOST}:5433/?")));
    assert!(token.contains("DBUser=frank%40example.com"));
    assert!(token.contains("X-Amz-Expires=900"));
    assert!(token.contains("X-Amz-Security-Token="));
    fixture.identity.assert();
}
