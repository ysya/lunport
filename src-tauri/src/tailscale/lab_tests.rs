//! Lunport's device against real control servers. Every test here is ignored, because each needs more than this computer.

use std::{
    io::Write,
    net::{IpAddr, SocketAddr},
    time::Duration,
};

use tailscale::{AuthState, Config, Device};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, BufReader},
    runtime::Runtime,
    time::{sleep, timeout},
};
use url::Url;

use super::tests::{device_config, device_runtime};

/// How long the network has for one step. The library itself can wait for ever.
const LIMIT: Duration = Duration::from_secs(30);
/// How long the lab's script has to sign the device in.
const SIGN_IN_LIMIT: Duration = Duration::from_secs(120);
/// The pause between two questions about the same thing.
const PAUSE: Duration = Duration::from_millis(500);

/// The lab is a Headscale server with `web-1`, a device that runs sshd and routes 10.77.0.0/24, and an sshd at 10.77.0.10 behind it.
/// It speaks plain HTTP, but the library fetches a control server's key over HTTPS only. The library's own switch for tests allows it:
/// build with `RUSTFLAGS='--cfg feature="insecure-keyfetch"'`.
#[test]
#[ignore = "needs the Headscale lab: LUNPORT_TAILSCALE_LAB is its control server's URL"]
fn a_device_signs_in_through_a_link_and_reaches_ssh_from_another_runtime() {
    let control_server = std::env::var("LUNPORT_TAILSCALE_LAB")
        .expect("LUNPORT_TAILSCALE_LAB must be the URL of the lab's control server");
    let control_server = control_server
        .parse()
        .expect("LUNPORT_TAILSCALE_LAB must be a URL");

    let device_runtime = device_runtime();
    let device = device_runtime.block_on(start(control_server));
    device_runtime.block_on(sign_in(&device));
    let web_1 = device_runtime.block_on(address_of(&device, "web-1"));

    // The device keeps to its runtime. Everything about a connection happens on this one, as in the SSH engine.
    let ssh_runtime = Runtime::new().unwrap();
    for host in [web_1, "10.77.0.10".parse().unwrap()] {
        let line = ssh_runtime.block_on(first_line(&device, (host, 22).into()));
        assert!(line.starts_with("SSH-2.0-"), "{host} said {line:?}");
    }

    device_runtime.block_on(device.force_shutdown(Some(LIMIT)));
    device_runtime.shutdown_background();
}

#[test]
#[ignore = "asks Tailscale's control server for a sign-in link; nobody signs in"]
fn tailscales_own_control_server_answers_with_a_sign_in_link() {
    let runtime = device_runtime();
    let url = runtime.block_on(async {
        let device = start(Config::default().control_server_url).await;
        let link = async {
            loop {
                if let Ok(AuthState::NotAuthorized(link)) = device.is_authorized().await {
                    return link;
                }
                sleep(PAUSE).await;
            }
        };
        let link = timeout(LIMIT, link).await.expect("a sign-in link in time");
        device.force_shutdown(Some(LIMIT)).await;
        link
    });
    runtime.shutdown_background();
    // Whoever has the link can add a device, so a failure shows no more of it than this.
    assert_eq!(url.scheme(), "https");
    assert_eq!(url.host_str(), Some("login.tailscale.com"));
}

async fn start(control_server: Url) -> Device {
    let config = device_config(control_server);
    let device = timeout(LIMIT, Device::new(&config, None)).await;
    device
        .expect("the device starts in time")
        .expect("the device starts")
}

/// Says `register <id>` for the lab's script, again whenever there is a new link, and waits until the script has registered it.
async fn sign_in(device: &Device) {
    let authorized = async {
        let mut shown = None;
        loop {
            match device.is_authorized().await {
                Ok(AuthState::Authorized) => return,
                Ok(AuthState::NotAuthorized(link)) if shown.as_ref() != Some(&link) => {
                    let id = link.path_segments().and_then(|mut path| path.next_back());
                    // Not `println!`, which the test harness holds back. The harness has begun a line of its own.
                    writeln!(std::io::stdout(), "\nregister {}", id.unwrap_or_default()).unwrap();
                    shown = Some(link);
                }
                // Nothing new, or an error: a question is lost when the library connects to control again.
                _ => {}
            }
            sleep(PAUSE).await;
        }
    };
    timeout(SIGN_IN_LIMIT, authorized)
        .await
        .expect("the lab registers the device in time");
}

/// The other devices arrive a moment after the sign-in.
async fn address_of(device: &Device, name: &str) -> IpAddr {
    let found = async {
        loop {
            if let Ok(Some(peer)) = device.peer_by_name(name).await {
                return peer.tailnet_address.ipv4.addr().into();
            }
            sleep(PAUSE).await;
        }
    };
    timeout(LIMIT, found)
        .await
        .unwrap_or_else(|_| panic!("the tailnet has no {name}"))
}

async fn first_line(device: &Device, host: SocketAddr) -> String {
    let answer = async {
        let stream = device.tcp_connect(host).await.expect("a connection");
        let mut line = String::new();
        let mut stream = BufReader::new(stream.take(256));
        stream.read_line(&mut line).await.expect("a line of text");
        line
    };
    timeout(LIMIT, answer)
        .await
        .unwrap_or_else(|_| panic!("{host} said nothing in time"))
}
