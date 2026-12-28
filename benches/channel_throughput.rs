//! Profiling benchmark for L2 channel throughput
//!
//! Run with:
//!   cargo bench --bench channel_throughput --no-run
//!   perf record -g -F 999 target/release/deps/channel_throughput-*
//!   perf report
//!
//! Or with samply (better UI):
//!   samply record cargo bench --bench channel_throughput

use std::sync::Arc;
use std::time::{Duration, Instant};
use bytes::Bytes;
use tempfile::tempdir;
use tokio::net::{UnixListener, UnixStream};

use arcella_broker::broker_core::l2::{
    AckAction, AckCoalescer, HotBuffer, IncomingClassification, SessionState,
};
use arcella_broker::broker_core::security::{
    ClientSessionContext, HandshakeHandler, ServerSessionContext, SessionContext, 
};
use arcella_broker::broker_core::transport::{
    EndpointStateAccess, EndpointWriterExt, IPCConnector, IPCFramedStream, IPCEndpoint,
    UdsConnector,
};
use arcella_broker::protocol::{
    payloads::{
        AcknowledgePayload, AuthResponsePayload, AuthResultPayload, HelloPayload,
        ParsedDataPayload, WelcomePayload, L2_PROTOCOL_VERSION,
    },
    Frame, FrameType, Message, ServerLimits, TransferMode,
};

const MESSAGES: u64 = 500_000;
const HOT_CREDIT: u32 = 200;

fn create_test_message(address: Bytes) -> Message {
    Message::new(
        TransferMode::InOnly,
        [0u8; 32],
        [0u8; 16],
        [0u8; 4],
        0,
        64,
        Bytes::from_static(b"bench:type"),
        address,
        Bytes::new(),
        Bytes::from_static(b"benchmark payload data for profiling"),
    )
    .unwrap()
}

async fn server_responder(stream: UnixStream, limits: ServerLimits) -> u64 {
    let mut transport = IPCFramedStream::new(stream);
    let handler = HandshakeHandler::with_limits(limits.clone());

    // Handshake
    let hello_frame = transport.recv().await.unwrap().unwrap();
    let hello = HelloPayload::decode(&mut hello_frame.payload.clone()).unwrap();
    let welcome = handler.process_hello(&hello).unwrap();
    transport
        .send(Frame::new(FrameType::Welcome as u8, welcome.encode()))
        .await
        .unwrap();

    let auth_frame = transport.recv().await.unwrap().unwrap();
    let auth = AuthResponsePayload::decode(&mut auth_frame.payload.clone()).unwrap();
    let result = handler
        .process_auth_response(welcome.session_id, &auth)
        .unwrap();
    transport
        .send(Frame::new(FrameType::AuthResult as u8, result.encode()))
        .await
        .unwrap();

    let l2 = Arc::new(SessionState::new(1));
    let (hot_tx, _hot_rx) = HotBuffer::new(limits.hot_credit as usize);
    let ctx = Arc::new(ServerSessionContext::new(
        welcome.session_id,
        welcome.session_token,
        limits,
        Arc::clone(&l2),
        "bench".into(),
        Arc::new(hot_tx),
    ));

    let endpoint = IPCEndpoint::from_authenticated_transport(transport, &ctx)
        .await
        .unwrap();
    let (mut reader, mut writer) = endpoint.split();

    let mut coalescer = AckCoalescer::with_window(ctx.limits().hot_credit);
    let mut flush_interval = tokio::time::interval(coalescer.flush_interval());
    flush_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    flush_interval.tick().await;

    let mut batch: Vec<arcella_broker::broker_core::transport::ControlCommand> =
        Vec::with_capacity(8);
    let mut received = 0u64;

    while received < MESSAGES {
        tokio::select! {
            biased;

            frame = reader.recv() => {
                let Some(frame) = frame.unwrap() else { break };
                if frame.frame_type != FrameType::Data as u8 {
                    continue;
                }

                let parsed = ParsedDataPayload::decode(&mut frame.payload.clone()).unwrap();
                assert_eq!(
                    l2.classify_incoming(parsed.session_sequence),
                    IncomingClassification::New
                );
                l2.advance_last_received(parsed.session_sequence);
                received += 1;

                if coalescer.record_ack(parsed.session_sequence) == AckAction::Flush {
                    batch.clear();
                    coalescer.flush_into(&mut batch);
                    for cmd in batch.drain(..) {
                        let frame = match cmd {
                            arcella_broker::broker_core::transport::ControlCommand::Ack { sequence } => {
                                Frame::new(
                                    FrameType::Acknowledge as u8,
                                    AcknowledgePayload::single(sequence).encode(),
                                )
                            }
                            arcella_broker::broker_core::transport::ControlCommand::CumulativeAck { cumulative_sequence } => {
                                Frame::new(
                                    FrameType::Acknowledge as u8,
                                    AcknowledgePayload::cumulative(cumulative_sequence).encode(),
                                )
                            }
                            _ => unreachable!(),
                        };
                        writer.send_raw_frame(frame).await.unwrap();
                    }
                }
            }

            _ = flush_interval.tick(), if coalescer.has_pending() => {
                batch.clear();
                coalescer.flush_into(&mut batch);
                for cmd in batch.drain(..) {
                    let frame = match cmd {
                        arcella_broker::broker_core::transport::ControlCommand::Ack { sequence } => {
                            Frame::new(
                                FrameType::Acknowledge as u8,
                                AcknowledgePayload::single(sequence).encode(),
                            )
                        }
                        arcella_broker::broker_core::transport::ControlCommand::CumulativeAck { cumulative_sequence } => {
                            Frame::new(
                                FrameType::Acknowledge as u8,
                                AcknowledgePayload::cumulative(cumulative_sequence).encode(),
                            )
                        }
                        _ => unreachable!(),
                    };
                    writer.send_raw_frame(frame).await.unwrap();
                }
            }
        }
    }

    received
}

#[cfg(unix)]
#[tokio::main(flavor = "multi_thread", worker_threads = 4)]
async fn main() {
    let limits = ServerLimits {
        hot_credit: HOT_CREDIT,
        cold_credit: 0,
        session_ttl_ms: 600_000,
        ..ServerLimits::default()
    };

    let temp_dir = tempdir().unwrap();
    let socket_path = temp_dir.path().join("bench.sock");
    let listener = UnixListener::bind(&socket_path).unwrap();

    let peer_limits = limits.clone();
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        server_responder(stream, peer_limits).await
    });

    // Client
    let stream = UdsConnector::new(&socket_path).connect().await.unwrap();
    let mut transport = IPCFramedStream::new(stream);

    let hello = HelloPayload {
        protocol_version: L2_PROTOCOL_VERSION,
        client_id: Bytes::from("bench-client"),
        algorithm: 0x00,
        auth_data: Bytes::from("bench"),
        capabilities: 0,
    };
    transport
        .send(Frame::new(FrameType::Hello as u8, hello.encode()))
        .await
        .unwrap();

    let welcome_frame = transport.recv().await.unwrap().unwrap();
    let welcome = WelcomePayload::decode(&mut welcome_frame.payload.clone()).unwrap();

    let auth = AuthResponsePayload {
        session_id: welcome.session_id,
        client_nonce: [0x22; 32],
        response: Bytes::new(),
    };
    transport
        .send(Frame::new(FrameType::AuthResponse as u8, auth.encode()))
        .await
        .unwrap();

    let result_frame = transport.recv().await.unwrap().unwrap();
    let result = AuthResultPayload::decode(&mut result_frame.payload.clone()).unwrap();
    assert_eq!(result.status, 0);

    let (hot_tx, _hot_rx) = HotBuffer::new(welcome.limits.hot_credit as usize);
    let ctx = Arc::new(ClientSessionContext::new(
        welcome.session_id,
        welcome.session_token,
        welcome.limits.clone(),
        Arc::new(hot_tx),
    ));

    let endpoint = IPCEndpoint::from_authenticated_transport(transport, &ctx)
        .await
        .unwrap();

    let unacked = Arc::clone(endpoint.unacked_buffer());
    let credits = Arc::clone(endpoint.outgoing_credit_pool());
    let (mut reader, mut writer) = endpoint.split();

    let address = Bytes::from("bench:recv");
    let msg = create_test_message(address.clone());

    let cap = welcome.limits.hot_credit as usize;
    let stamps: Arc<Vec<std::sync::atomic::AtomicU64>> =
        Arc::new((0..cap).map(|_| std::sync::atomic::AtomicU64::new(0)).collect());
    let notify = Arc::new(tokio::sync::Notify::new());

    let start = Instant::now();

    // Sender
    let sender = {
        let stamps = Arc::clone(&stamps);
        let notify = Arc::clone(&notify);
        let address = address.clone();
        let msg = msg.clone();
        tokio::spawn(async move {
            let mut sent = 0u64;
            while sent < MESSAGES {
                let wait = notify.notified();
                tokio::pin!(wait);
                wait.as_mut().enable();

                match writer.send_data(address.clone(), &[msg.clone()]).await {
                    Ok(seq) => {
                        stamps[(seq % cap as u64) as usize]
                            .store(start.elapsed().as_nanos() as u64, std::sync::atomic::Ordering::Relaxed);
                        sent += 1;
                    }
                    Err(arcella_broker::broker_core::transport::TransportError::UnackedBuffer(_)) => {
                        wait.await;
                    }
                    Err(e) => panic!("send error: {e:?}"),
                }
            }
            sent
        })
    };

    // Receiver
    let receiver = {
        let stamps = Arc::clone(&stamps);
        let notify = Arc::clone(&notify);
        let unacked = Arc::clone(&unacked);
        let credits = Arc::clone(&credits);
        tokio::spawn(async move {
            let mut acked_up_to = 0u64;
            let mut acked_seqs = 0u64;

            while acked_seqs < MESSAGES {
                let frame = tokio::time::timeout(Duration::from_secs(30), reader.recv())
                    .await
                    .expect("timeout")
                    .unwrap()
                    .expect("closed");

                if frame.frame_type != FrameType::Acknowledge as u8 {
                    continue;
                }

                let ack = AcknowledgePayload::decode(&mut frame.payload.clone()).unwrap();
                let (new_up_to, cumulative) = match ack {
                    AcknowledgePayload::Single { sequence } => (sequence, false),
                    AcknowledgePayload::Cumulative { cumulative_sequence } => {
                        (cumulative_sequence, true)
                    }
                    _ => panic!("unexpected ack mode"),
                };

                if new_up_to > acked_up_to {
                    let now = start.elapsed().as_nanos() as u64;
                    for seq in (acked_up_to + 1)..=new_up_to {
                        let t0 = stamps[(seq % cap as u64) as usize]
                            .load(std::sync::atomic::Ordering::Relaxed);
                        let _latency_us = (now.saturating_sub(t0)) / 1_000;
                    }

                    let removed = if cumulative {
                        unacked.acknowledge_cumulative(new_up_to)
                    } else if unacked.acknowledge(new_up_to) {
                        1
                    } else {
                        0
                    };
                    if removed > 0 {
                        credits.replenish_multiple(removed as u32);
                    }

                    acked_seqs += new_up_to - acked_up_to;
                    acked_up_to = new_up_to;
                    notify.notify_waiters();
                }
            }
            acked_seqs
        })
    };

    let sent = sender.await.unwrap();
    let acked = receiver.await.unwrap();
    let server_received = server.await.unwrap();
    let elapsed = start.elapsed();

    assert_eq!(sent, MESSAGES);
    assert_eq!(acked, MESSAGES);
    assert_eq!(server_received, MESSAGES);

    let throughput = MESSAGES as f64 / elapsed.as_secs_f64();
    let per_frame_us = elapsed.as_micros() as f64 / MESSAGES as f64;

    println!("\n=== Profiling Benchmark Results ===");
    println!("Messages:          {}", MESSAGES);
    println!("Hot credit:        {}", HOT_CREDIT);
    println!("Total time:        {:?}", elapsed);
    println!("Throughput:        {:.0} msg/s", throughput);
    println!("Per-frame budget:  {:.2} µs", per_frame_us);
    println!("==================================\n");
}
