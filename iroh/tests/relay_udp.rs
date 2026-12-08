//! End-to-end integration tests for `iroh::Endpoint` over an `iroh-relay-v4` UDP-enabled relay.

use std::{net::Ipv4Addr, sync::Arc, time::Duration};

use iroh::{
    Endpoint, EndpointAddr, RelayConfig, RelayMap, RelayMode, RelayProtocolVersion, RelayUdpMode,
    RelayUrl, SecretKey, endpoint::presets,
};
use iroh_relay::{
    protos::relay::UdpEndpointHint,
    server::{
        AllowAll, CertConfig, RelayConfig as RelayServerConfig, RelayUrls, Server, ServerConfig,
        TlsConfig, UdpRelayConfig, testing::self_signed_tls_certs_and_config,
    },
    tls::CaTlsConfig,
};
use n0_error::{Result, StdResultExt};
use n0_tracing_test::traced_test;
use rand::{RngExt, SeedableRng};
use rand_chacha::ChaCha8Rng;

const TEST_ALPN: &[u8] = b"iroh/relay-udp-test/1";

async fn spawn_udp_relay_server() -> Result<(RelayMap, RelayUrl, Server)> {
    let (_certs, server_config) = self_signed_tls_certs_and_config();

    let https_listener =
        std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).std_context("bind HTTPS listener")?;
    let tls = TlsConfig::from_https_listener(https_listener, CertConfig::Manual { server_config })
        .std_context("tls config from listener")?;
    let relay_url_str = format!("https://{}", tls.https_bind_addr);
    let parsed_url: RelayUrl = relay_url_str.parse().anyerr()?;

    let mut relay = RelayServerConfig::new((Ipv4Addr::LOCALHOST, 0));
    relay.tls = Some(tls);
    relay.key_cache_capacity = Some(1024);
    relay.access = Arc::new(AllowAll);
    relay.relay_urls = Some(RelayUrls::new([parsed_url]).std_context("relay urls")?);

    let mut config = ServerConfig::default();
    config.relay = Some(relay);
    config.quic = None;
    config.udp_relay = Some(UdpRelayConfig::new(
        vec![(Ipv4Addr::LOCALHOST, 0).into()],
        UdpEndpointHint::SameHostPort(0),
    ));

    let server = Server::spawn(config).await.anyerr()?;
    let url: RelayUrl = format!("https://{}", server.https_addr().expect("https configured"))
        .parse()
        .anyerr()?;
    let relay_map: RelayMap = RelayConfig::new(url.clone(), None).into();
    Ok((relay_map, url, server))
}

async fn bind_relay_only_endpoint(
    seed: u64,
    relay_map: RelayMap,
    udp_mode: RelayUdpMode,
) -> Result<Endpoint> {
    let mut rng = ChaCha8Rng::seed_from_u64(seed);
    let secret = SecretKey::from_bytes(&rng.random());
    let ep = Endpoint::builder(presets::Minimal)
        .secret_key(secret)
        .alpns(vec![TEST_ALPN.to_vec()])
        .ca_tls_config(CaTlsConfig::insecure_skip_verify())
        .relay_mode(RelayMode::Custom(relay_map))
        .min_relay_protocol_version(RelayProtocolVersion::V4)
        .relay_udp_mode(udp_mode)
        .clear_ip_transports()
        .bind()
        .await?;
    tokio::time::timeout(Duration::from_secs(5), ep.online())
        .await
        .std_context("endpoint online timeout")?;
    Ok(ep)
}

async fn exchange_bidi(
    ep_client: &Endpoint,
    ep_server: &Endpoint,
    relay_url: RelayUrl,
    tx_payload: Vec<u8>,
    rx_payload: Vec<u8>,
) -> Result<()> {
    let server_addr = EndpointAddr::new(ep_server.id()).with_relay_url(relay_url);
    let max_len = tx_payload.len().max(rx_payload.len()) + 16;

    let server_fut = async {
        let incoming = tokio::time::timeout(Duration::from_secs(10), ep_server.accept())
            .await
            .std_context("server accept timeout")?
            .expect("endpoint closed before incoming");
        let conn = incoming.await.anyerr()?;
        let (mut send, mut recv) = conn.accept_bi().await.anyerr()?;
        let got = recv.read_to_end(max_len).await.anyerr()?;
        assert_eq!(got, tx_payload);
        send.write_all(&rx_payload).await.anyerr()?;
        send.finish().anyerr()?;
        conn.closed().await;
        Ok::<_, n0_error::AnyError>(())
    };

    let client_fut = async {
        let conn = tokio::time::timeout(Duration::from_secs(10), ep_client.connect(server_addr, TEST_ALPN))
            .await
            .std_context("client connect timeout")??;
        let (mut send, mut recv) = conn.open_bi().await.anyerr()?;
        send.write_all(&tx_payload).await.anyerr()?;
        send.finish().anyerr()?;
        let got = recv.read_to_end(max_len).await.anyerr()?;
        assert_eq!(got, rx_payload);
        conn.close(0u32.into(), b"done");
        Ok::<_, n0_error::AnyError>(())
    };

    let (srv_res, cli_res) = tokio::join!(server_fut, client_fut);
    srv_res?;
    cli_res?;
    Ok(())
}

#[tokio::test]
#[traced_test]
async fn endpoint_relay_udp_auto_bidirectional() -> Result {
    let (relay_map, relay_url, server) = spawn_udp_relay_server().await?;
    let ep_server = bind_relay_only_endpoint(10, relay_map.clone(), RelayUdpMode::Auto).await?;
    let ep_client = bind_relay_only_endpoint(11, relay_map, RelayUdpMode::Auto).await?;

    tokio::time::timeout(Duration::from_secs(5), async {
        while server.metrics().server.udp_sessions_active.get() < 2 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .std_context("timed out waiting for 2 active UDP sessions")?;
    assert_eq!(server.metrics().server.udp_sessions_active.get(), 2);

    let len: usize = 256 * 1024;
    let c2s: Vec<u8> = (0..len).map(|i| (i.wrapping_mul(31) ^ (i >> 8)) as u8).collect();
    let s2c: Vec<u8> = (0..len).map(|i| (i.wrapping_mul(17) ^ (i >> 5)) as u8).collect();

    exchange_bidi(&ep_client, &ep_server, relay_url, c2s, s2c).await?;

    assert!(
        server.metrics().server.udp_packets_sent_total.get() > 0,
        "expected udp_packets_sent_total > 0"
    );
    assert!(
        server.metrics().server.udp_packets_recv_total.get() > 0,
        "expected udp_packets_recv_total > 0"
    );

    ep_client.close().await;
    ep_server.close().await;
    server.shutdown().await.anyerr()?;
    Ok(())
}

#[tokio::test]
#[traced_test]
async fn endpoint_relay_udp_hybrid_auto_and_disabled() -> Result {
    let (relay_map, relay_url, server) = spawn_udp_relay_server().await?;
    let ep_server = bind_relay_only_endpoint(20, relay_map.clone(), RelayUdpMode::Auto).await?;
    let ep_client = bind_relay_only_endpoint(21, relay_map, RelayUdpMode::Disabled).await?;

    tokio::time::timeout(Duration::from_secs(5), async {
        while server.metrics().server.udp_sessions_active.get() < 1 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .std_context("timed out waiting for 1 active UDP session")?;
    assert_eq!(server.metrics().server.udp_sessions_active.get(), 1);

    let len: usize = 64 * 1024;
    let c2s: Vec<u8> = (0..len).map(|i| (i.wrapping_mul(13) ^ 0x5a) as u8).collect();
    let s2c: Vec<u8> = (0..len).map(|i| (i.wrapping_mul(29) ^ 0xa5) as u8).collect();

    exchange_bidi(&ep_client, &ep_server, relay_url, c2s, s2c).await?;

    assert_eq!(server.metrics().server.udp_sessions_active.get(), 1);
    assert!(
        server.metrics().server.udp_to_ws_fallback_packets_total.get() > 0,
        "expected udp_to_ws_fallback_packets_total > 0"
    );
    assert!(
        server.metrics().server.ws_to_udp_packets_total.get() > 0,
        "expected ws_to_udp_packets_total > 0"
    );

    ep_client.close().await;
    ep_server.close().await;
    server.shutdown().await.anyerr()?;
    Ok(())
}
