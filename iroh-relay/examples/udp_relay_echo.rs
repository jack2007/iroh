//! Minimal relay client example for UDP fastpath end-to-end tests.

use std::{
    io::{self, Write},
    time::{Duration, Instant},
};

use clap::{Args, Parser, Subcommand};
use iroh_base::{EndpointId, RelayUrl, SecretKey};
use iroh_dns::dns::DnsResolver;
use iroh_relay::{
    client::{Client, ClientBuilder, RelayUdpMode},
    protos::relay::{ClientToRelayMsg, Datagrams, RelayToClientMsg},
    tls::{CaTlsConfig, default_provider},
};
use n0_error::{Result, StdResultExt};
use n0_future::{SinkExt, StreamExt};
use tokio::sync::oneshot;

#[derive(Parser, Debug)]
#[command(name = "udp_relay_echo")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand, Debug)]
enum Cmd {
    /// Connect to relay and echo received datagrams back to the sender.
    Echo(EchoArgs),
    /// Send datagrams to a peer via the relay and summarize echoed replies.
    Blast(BlastArgs),
}

#[derive(Args, Debug)]
struct EchoArgs {
    #[arg(long)]
    relay_url: String,
    #[arg(long, default_value_t = 1)]
    seed: u8,
    #[arg(long)]
    force_ws: bool,
    #[arg(long)]
    prefer_ipv6: bool,
    #[arg(long, default_value_t = 0)]
    duration_secs: u64,
}

#[derive(Args, Debug)]
struct BlastArgs {
    #[arg(long)]
    relay_url: String,
    #[arg(long)]
    peer: String,
    #[arg(long, default_value_t = 2)]
    seed: u8,
    #[arg(long, default_value_t = 100)]
    count: u64,
    #[arg(long, default_value_t = 128)]
    payload_size: usize,
    #[arg(long, default_value_t = 0)]
    rate_pps: u64,
    #[arg(long)]
    force_ws: bool,
    #[arg(long)]
    prefer_ipv6: bool,
    #[arg(long)]
    one_way: bool,
    #[arg(long)]
    no_wait_udp: bool,
}

fn secret_from_seed(seed: u8) -> SecretKey {
    let mut bytes = [0u8; 32];
    bytes[0] = seed;
    bytes[31] = seed.wrapping_mul(13).wrapping_add(7);
    SecretKey::from_bytes(&bytes)
}

async fn connect_client(
    relay_url: &str,
    seed: u8,
    force_ws: bool,
    prefer_ipv6: bool,
) -> Result<(Client, EndpointId)> {
    let url: RelayUrl = relay_url.parse().anyerr()?;
    let secret = secret_from_seed(seed);
    let id = secret.public();
    let tls = CaTlsConfig::default().client_config(default_provider())?;
    let client = ClientBuilder::new(url, secret, DnsResolver::new())
        .tls_client_config(tls)
        .udp_mode(if force_ws {
            RelayUdpMode::Disabled
        } else {
            RelayUdpMode::Auto
        })
        .address_family_selector(move || prefer_ipv6)
        .connect()
        .await?;
    Ok((client, id))
}

async fn wait_for_udp(client: &mut Client, timeout_secs: u64) -> bool {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(timeout_secs);
    loop {
        if client.is_udp_active() {
            return true;
        }
        if tokio::time::Instant::now() >= deadline {
            return false;
        }
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_millis(50)) => {}
            msg = client.next() => {
                match msg {
                    Some(Ok(_)) => {}
                    Some(Err(_)) | None => return false,
                }
            }
        }
    }
}

async fn run_echo(args: EchoArgs) -> Result<()> {
    let (mut client, id) = connect_client(
        &args.relay_url,
        args.seed,
        args.force_ws,
        args.prefer_ipv6,
    )
    .await?;
    let udp_active = if args.force_ws {
        tokio::time::sleep(Duration::from_millis(300)).await;
        client.is_udp_active()
    } else {
        wait_for_udp(&mut client, 5).await
    };
    println!("READY role=echo endpoint_id={id} udp_active={udp_active}");
    let _ = io::stdout().flush();

    let (mut stream, mut sink) = client.split();
    let deadline = (args.duration_secs > 0)
        .then(|| tokio::time::Instant::now() + Duration::from_secs(args.duration_secs));
    let mut rx_pkts: u64 = 0;
    let mut rx_udp: u64 = 0;
    let mut rx_ws: u64 = 0;
    let started = Instant::now();

    loop {
        let next_msg = if let Some(dl) = deadline {
            tokio::select! {
                _ = tokio::time::sleep_until(dl) => break,
                _ = tokio::signal::ctrl_c() => break,
                m = stream.next() => m,
            }
        } else {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => break,
                m = stream.next() => m,
            }
        };

        let Some(res) = next_msg else {
            break;
        };
        match res {
            Ok(RelayToClientMsg::Datagrams {
                remote_endpoint_id,
                datagrams,
            }) => {
                rx_pkts += 1;
                if stream.last_recv_via_udp() {
                    rx_udp += 1;
                } else {
                    rx_ws += 1;
                }
                sink.send(ClientToRelayMsg::Datagrams {
                    dst_endpoint_id: remote_endpoint_id,
                    datagrams,
                })
                .await?;
            }
            Ok(_) => {}
            Err(_) => break,
        }
    }

    let elapsed = started.elapsed().as_secs_f64();
    println!(
        "SUMMARY role=echo elapsed={elapsed:.3}s rx={rx_pkts} via_udp={rx_udp} via_ws={rx_ws}"
    );
    Ok(())
}

async fn run_blast(args: BlastArgs) -> Result<()> {
    let peer_id: EndpointId = args.peer.parse().anyerr()?;
    let (mut client, id) = connect_client(
        &args.relay_url,
        args.seed,
        args.force_ws,
        args.prefer_ipv6,
    )
    .await?;
    let udp_active = if args.force_ws || args.no_wait_udp {
        tokio::time::sleep(Duration::from_millis(300)).await;
        client.is_udp_active()
    } else {
        wait_for_udp(&mut client, 5).await
    };
    println!("READY role=blast endpoint_id={id} udp_active={udp_active} target={peer_id}");
    let _ = io::stdout().flush();

    let (mut stream, mut sink) = client.split();
    let psize = args.payload_size.max(16);
    let started = Instant::now();
    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    let count = args.count;
    let rate_pps = args.rate_pps;
    let one_way = args.one_way;

    let tx_task = tokio::spawn(async move {
        let mut sent: u64 = 0;
        let start_tokio = tokio::time::Instant::now();
        while sent < count {
            if rate_pps > 0 {
                let target_elapsed = Duration::from_secs_f64((sent as f64) / (rate_pps as f64));
                let target_at = start_tokio + target_elapsed;
                if target_at > tokio::time::Instant::now() {
                    tokio::time::sleep_until(target_at).await;
                }
            }
            let mut buf = vec![0xAAu8; psize];
            buf[0..8].copy_from_slice(&sent.to_le_bytes());
            let t_ns = started.elapsed().as_nanos() as u64;
            buf[8..16].copy_from_slice(&t_ns.to_le_bytes());
            sink.send(ClientToRelayMsg::Datagrams {
                dst_endpoint_id: peer_id,
                datagrams: Datagrams::from(buf),
            })
            .await?;
            sent += 1;
        }
        tokio::time::sleep(Duration::from_millis(if one_way { 300 } else { 1500 })).await;
        let _ = stop_tx.send(());
        Ok::<u64, n0_error::AnyError>(sent)
    });

    let rx_task = tokio::spawn(async move {
        let mut rx_count: u64 = 0;
        let mut rx_via_udp: u64 = 0;
        let mut rx_via_ws: u64 = 0;
        loop {
            tokio::select! {
                _ = &mut stop_rx => break,
                msg = stream.next() => {
                    match msg {
                        Some(Ok(RelayToClientMsg::Datagrams { .. })) => {
                            rx_count += 1;
                            if stream.last_recv_via_udp() {
                                rx_via_udp += 1;
                            } else {
                                rx_via_ws += 1;
                            }
                        }
                        Some(Ok(_)) => {}
                        Some(Err(_)) | None => break,
                    }
                }
            }
        }
        (rx_count, rx_via_udp, rx_via_ws)
    });

    let sent = tx_task.await.std_context("tx join")??;
    let (rx_count, rx_via_udp, rx_via_ws) = rx_task.await.std_context("rx join")?;
    let loss_pct = if one_way || sent == 0 {
        0.0
    } else {
        (sent.saturating_sub(rx_count) as f64) * 100.0 / (sent as f64)
    };
    println!(
        "SUMMARY role=blast sent={sent} rx={rx_count} via_udp={rx_via_udp} via_ws={rx_via_ws} loss_pct={loss_pct:.2}"
    );
    if !one_way && rx_count == 0 {
        n0_error::bail_any!("no echoed datagrams received");
    }
    Ok(())
}

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Echo(args) => run_echo(args).await,
        Cmd::Blast(args) => run_blast(args).await,
    }
}
