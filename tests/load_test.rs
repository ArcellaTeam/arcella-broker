// arcella-broker/tests/load_test.rs
//
// Copyright (c) 2026 Arcella Team
//
// Licensed under the Apache License, Version 2.0 <LICENSE-APACHE>
// or the MIT license <LICENSE-MIT>, at your option.
// This file may not be copied, modified, or distributed
// except according to those terms.

#![cfg(feature = "client")]

use std::sync::OnceLock;
use tracing_subscriber::{fmt, EnvFilter};

// ============================================================================
// Test Configuration
// ============================================================================
#[cfg(debug_assertions)]
const NUM_RECEIVERS: usize = 10;
#[cfg(debug_assertions)]
const NUM_SENDERS: usize = 10;
#[cfg(debug_assertions)]
const MESSAGES_PER_SENDER: usize = 10;

#[cfg(not(debug_assertions))]
const NUM_RECEIVERS: usize = 100;
#[cfg(not(debug_assertions))]
const NUM_SENDERS: usize = 100;
#[cfg(not(debug_assertions))]
const MESSAGES_PER_SENDER: usize = 1_000_000;

const TOTAL_MESSAGES: usize = NUM_SENDERS * MESSAGES_PER_SENDER;

static TRACING_INIT: OnceLock<()> = OnceLock::new();

pub fn init_tracing() {
    TRACING_INIT.get_or_init(|| {
        // Attempt to read the logging level from RUST_LOG,
        // if not set, default to "info"
        #[cfg(debug_assertions)]
        let env_filter = EnvFilter::try_from_default_env()
            .unwrap_or_else(|_| EnvFilter::new("warn"));
        #[cfg(not(debug_assertions))]
        let env_filter = EnvFilter::try_from_default_env()
            .unwrap_or_else(|_| EnvFilter::new("error"));

        fmt()
            .with_env_filter(env_filter)
            .with_thread_ids(true)       // Useful for multithreaded tests (shows thread ID)
            .with_target(true)           // Optional: hides the long module path for brevity
            .with_level(true)            // Shows the level (DEBUG, TRACE, INFO)
            .init();
    });
}

mod l3_channel {
    use super::{
        init_tracing,
        MESSAGES_PER_SENDER,
        NUM_RECEIVERS,
        NUM_SENDERS,
        TOTAL_MESSAGES,
    };

    use std::sync::Arc;
    use std::time::{Duration, Instant};
    use bytes::Bytes;
    use tokio::task::JoinSet;
    use tokio::time::sleep;

    use arcella_broker::{
        broker::Broker,
        config::ClientConfig,
        protocol::{Message, TransferMode},
        broker_core::registry::AddressSpec,
    };

    /// High-throughput load test for the in-memory broker routing.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn test_high_throughput_in_memory_routing() {

        init_tracing();

        // 1. Initialize config, broker and client
        let broker = Arc::new(Broker::default());
        let client_config = ClientConfig::default();
        let recv_client = broker.create_client(client_config.clone(), "load:test".into()).unwrap();

        let mut receiver_addresses = Vec::with_capacity(NUM_RECEIVERS);
        let mut message_templates = Vec::with_capacity(NUM_RECEIVERS);    
            
        for i in 0..NUM_RECEIVERS {
            let addr_str = format!("arcella:{}:receiver", i);
            let addr_bytes = Bytes::from(addr_str.clone());

            receiver_addresses.push(addr_str.clone());

            broker.create_address(addr_str, AddressSpec::exclusive(4096))
                .expect("Failed to create address via Control Plane");

            let msg = Message::new(
                TransferMode::InOnly,
                [0u8; 32], // session_token
                [0u8; 16], // message_id (will be mutated per message)
                [0u8; 4],  // sub_message_id
                0,         // priority
                64,        // ttl
                Bytes::from_static(b"perf:test"),
                addr_bytes,
                Bytes::new(),
                Bytes::from_static(b"performance test payload data"),
            ).expect("Message creation should not fail");

            message_templates.push(msg);
        }

        let mut receiver_task_handles = JoinSet::new();
        let mut subscriber_handles = Vec::new();

        for i in 0..NUM_RECEIVERS {

            let addr = receiver_addresses[i].clone(); 

            let (mut subscriber, handle) = recv_client
                .subscribe(addr.clone())
                .expect("Failed to subscribe");
            subscriber_handles.push(handle);

            // Spawn a dedicated task for each receiver to consume messages
            receiver_task_handles.spawn(async move {
                tracing::trace!("Test receiver: start task on {}", addr.clone());

                let mut count = 0;
                // The loop will terminate when the channel is closed (all senders dropped)
                while let Ok(_msg) = subscriber.recv().await {
                    count += 1;
                }
                tracing::trace!("Test receiver: stop task on {}", addr.clone());
                count
            });
        }

        // 5. Main Load Test: Spawn Sender tasks and measure dispatch time
        let start_time = Instant::now();
        let mut sender_task_handles = JoinSet::new();
        
        for sender_id in 0..NUM_SENDERS {
            let target_idx = (sender_id + 50) % NUM_RECEIVERS;
            let addr_str = format!("arcella:{}:receiver", target_idx);

            let broker = Arc::clone(&broker);
            let client_config = client_config.clone();
            let base_msg = message_templates[target_idx].clone();        

            sender_task_handles.spawn(async move {
                let sender_addr = format!("arcella:{}:sender", sender_id);
                tracing::trace!("Test sender: start task on {}", sender_addr);
                let client = broker.create_client(client_config.clone(), sender_addr.clone()).unwrap();
                let client = Arc::new(client);

                // The Publisher is created ONCE per task, which activates and tests its internal cache
                let publisher = client.publisher(addr_str.clone());
                    
                for seq in 0..MESSAGES_PER_SENDER {

                    let mut msg = base_msg.clone();
                    msg.header.message_id[0] = (sender_id % 256) as u8;
                    msg.header.message_id[1] = ((seq >> 16) & 0xFF) as u8;
                    msg.header.message_id[2] = ((seq >> 8) & 0xFF) as u8;
                    msg.header.message_id[3] = (seq & 0xFF) as u8;
                    
                    publisher.send(msg).await.expect("Send should succeed");
                }
                tracing::trace!("Test sender: stop task on {}", sender_addr);
            });
        }

        // 6. Wait for all senders to finish dispatching
        tracing::trace!("Wait for sender's tasks");
        while let Some(res) = sender_task_handles.join_next().await {
            res.expect("Sender task panicked");
        }
        let dispatch_duration = start_time.elapsed();

        sleep(Duration::from_millis(5)).await;

        // 7. Unbind receivers to close their channels and signal them to terminate
        tracing::trace!("Unbind receiver");
        drop(subscriber_handles);
        drop(recv_client);

        // 8. Wait for all receivers to finish processing and sum up received messages
        tracing::trace!("Wait for receiver's tasks");
        let mut total_received = 0;
        while let Some(res) = receiver_task_handles.join_next().await {
            total_received += res.expect("Receiver task panicked");
        }
        let total_duration = start_time.elapsed();

        // 9. Assertions and Performance Metrics
        assert_eq!(
            total_received, TOTAL_MESSAGES,
            "All messages must be delivered without loss"
        );
        
        let throughput = (TOTAL_MESSAGES as f64) / total_duration.as_secs_f64();
        
        println!("\n==================================================");
        println!("       Arcella Broker Load Test Results           ");
        println!("==================================================");
        println!("Total Messages:      {}", TOTAL_MESSAGES);
        println!("Senders (Tasks):     {}", NUM_SENDERS);
        println!("Receivers (Tasks):   {}", NUM_RECEIVERS);
        println!("--------------------------------------------------");
        println!("Time to dispatch:    {:?}", dispatch_duration);
        println!("Total delivery time: {:?}", total_duration);
        println!("Throughput:          {:.0} msg/sec", throughput);
        println!("==================================================\n");
    }

}

// ============================================================================
// L2 channel load test (UDS, hot-only, no L3 routing)
// ============================================================================

#[cfg(all(feature = "client", feature = "server", feature = "ipc", unix))]
mod l2_channel {
    use super::init_tracing;

    use bytes::Bytes;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Arc;
    use std::time::{Duration, Instant};
    use tokio::net::{UnixListener, UnixStream};
    use tokio::sync::Notify;
    use tokio::time::{interval, timeout, MissedTickBehavior};

    use arcella_broker::broker_core::l2::{
        AckAction, AckCoalescer, HotBuffer, IncomingClassification, SessionState,
    };
    use arcella_broker::broker_core::security::{
        ClientSessionContext, HandshakeHandler, ServerSessionContext,
    };
    use arcella_broker::broker_core::transport::{
        ControlCommand, EndpointStateAccess, EndpointWriterExt, IPCConnector,
        IPCFramedStream, IPCEndpoint, TransportError, UdsConnector,
    };
    use arcella_broker::protocol::{
        payloads::{
            AcknowledgePayload, AuthResponsePayload, AuthResultPayload, DataPayload,
            HelloPayload, ParsedDataPayload, WelcomePayload, L2_PROTOCOL_VERSION,
        },
        Frame, FrameType, Message, ServerLimits, TransferMode,
    };

    #[cfg(debug_assertions)]
    const MESSAGES: u64 = 2_000;
    #[cfg(not(debug_assertions))]
    const MESSAGES: u64 = 200_000;

    /// Equal to the stress test's window: the only changed variable versus that
    /// run is the removal of the 1 ms retry sleep.
    const HOT_CREDIT: u32 = 100;

    /// Builds the Ack wire frame straight from the payload codec, so the test
    /// does not depend on `create_*_frame` being re-exported.
    fn ack_wire(cmd: ControlCommand) -> Frame {
        let payload = match cmd {
            ControlCommand::Ack { sequence } => AcknowledgePayload::single(sequence),
            ControlCommand::CumulativeAck { cumulative_sequence } => {
                AcknowledgePayload::cumulative(cumulative_sequence)
            }
            other => panic!("unexpected control command in load responder: {other:?}"),
        };
        Frame::new(FrameType::Acknowledge as u8, payload.encode())
    }

    /// Minimal L2 peer: handshake, adjacency check, coalesced Ack.
    /// No Hot Buffer staging, no Ingress dispatcher, no registry — this isolates
    /// the channel from L3 so the delta against the stress test quantifies the
    /// dispatcher hop.
    async fn responder(stream: UnixStream, limits: ServerLimits, expected: u64) -> u64 {
        let mut transport = IPCFramedStream::new(stream);
        let handler = HandshakeHandler::with_limits(limits.clone());

        let hello_frame = transport.recv().await.unwrap().expect("Hello expected");
        let hello = HelloPayload::decode(&mut hello_frame.payload.clone()).unwrap();
        let welcome = handler.process_hello(&hello).unwrap();
        transport
            .send(Frame::new(FrameType::Welcome as u8, welcome.encode()))
            .await
            .unwrap();

        let auth_frame = transport.recv().await.unwrap().expect("AuthResponse expected");
        let auth = AuthResponsePayload::decode(&mut auth_frame.payload.clone()).unwrap();
        let result = handler.process_auth_response(welcome.session_id, &auth).unwrap();
        transport
            .send(Frame::new(FrameType::AuthResult as u8, result.encode()))
            .await
            .unwrap();

        let l2 = Arc::new(SessionState::new(1));
        let (hot_tx, _hot_rx) = HotBuffer::new(limits.hot_credit as usize);
        let ctx = Arc::new(ServerSessionContext::new(
            welcome.session_id,
            welcome.session_token,
            limits.clone(),
            Arc::clone(&l2),
            "bench".into(),
            Arc::new(hot_tx),
        ));

        let endpoint = IPCEndpoint::from_authenticated_transport(transport, &ctx)
            .await
            .unwrap();
        let (mut reader, mut writer) = endpoint.split();

        let mut coalescer = AckCoalescer::with_window(limits.hot_credit);
        let mut flush_timer = interval(coalescer.flush_interval());
        flush_timer.set_missed_tick_behavior(MissedTickBehavior::Delay);
        flush_timer.tick().await;
        let mut batch: Vec<ControlCommand> = Vec::with_capacity(8);

        let mut received = 0u64;
        while received < expected {
            tokio::select! {
                biased;

                frame = reader.recv() => {
                    let Some(frame) = frame.unwrap() else { break };
                    if frame.frame_type != FrameType::Data as u8 {
                        continue; // CreditGrant snapshots do not gate anything
                    }
                    let parsed = ParsedDataPayload::decode(&mut frame.payload.clone()).unwrap();
                    // The load driver never retransmits: only New is legal.
                    assert_eq!(
                        l2.classify_incoming(parsed.session_sequence),
                        IncomingClassification::New,
                        "load driver must produce a contiguous sequence space"
                    );
                    l2.advance_last_received(parsed.session_sequence);
                    received += 1;

                    if coalescer.record_ack(parsed.session_sequence) == AckAction::Flush {
                        batch.clear();
                        coalescer.flush_into(&mut batch);
                        for cmd in batch.drain(..) {
                            writer.send_raw_frame(ack_wire(cmd)).await.unwrap();
                        }
                    }
                }

                _ = flush_timer.tick(), if coalescer.has_pending() => {
                    batch.clear();
                    coalescer.flush_into(&mut batch);
                    for cmd in batch.drain(..) {
                        writer.send_raw_frame(ack_wire(cmd)).await.unwrap();
                    }
                }
            }
        }

        batch.clear();
        coalescer.flush_into(&mut batch);
        for cmd in batch.drain(..) {
            writer.send_raw_frame(ack_wire(cmd)).await.unwrap();
        }
        received
    }

    /// Channel throughput and per-frame latency over UDS.
    ///
    /// Differences from `test_backpressure_stress_and_recovery` (which stays a
    /// correctness test): no artificial bridge delay, no `sleep` in the retry
    /// path, no per-frame logging, no L3 routing on the peer.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn test_l2_channel_throughput_uds() {
        init_tracing();

        let limits = ServerLimits {
            hot_credit: HOT_CREDIT,
            cold_credit: 0, // cold path is Stage 10; hot-only keeps the model exact
            session_ttl_ms: 600_000,
            ..ServerLimits::default()
        };

        let temp_dir = tempfile::tempdir().unwrap();
        let socket_path = temp_dir.path().join("l2_load.sock");
        let listener = UnixListener::bind(&socket_path).unwrap();

        let peer_limits = limits.clone();
        let peer = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            responder(stream, peer_limits, MESSAGES).await
        });

        // === Client handshake ===
        let stream = UdsConnector::new(&socket_path).connect().await.unwrap();
        let mut transport = IPCFramedStream::new(stream);

        let hello = HelloPayload {
            protocol_version: L2_PROTOCOL_VERSION,
            client_id: Bytes::from("l2-load"),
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
            client_nonce: [0x11; 32],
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
        let msg = Message::new(
            TransferMode::InOnly,
            [0u8; 32],
            [0u8; 16],
            [0u8; 4],
            0,
            64,
            Bytes::from_static(b"perf:test"),
            address.clone(),
            Bytes::new(),
            Bytes::from_static(b"payload"),
        )
        .unwrap();

        let wire_len = DataPayload::new(1, address.clone(), &[msg.clone()])
            .encode()
            .unwrap()
            .len()
            + 8; // header + CRC

        // Per-sequence send timestamps, lock-free. Indexing by `seq % hot_credit`
        // is collision-free here: the peer resolves in FIFO order and there is no
        // cold custody, so in-flight sequences form a contiguous range <= window.
        let cap = welcome.limits.hot_credit as usize;
        let stamps: Arc<Vec<AtomicU64>> =
            Arc::new((0..cap).map(|_| AtomicU64::new(0)).collect());
        let credit_notify = Arc::new(Notify::new());

        let start = Instant::now();

        // === Sender: fail-fast send_data, Notify-based wait (never sleep) ===
        let sender = {
            let stamps = Arc::clone(&stamps);
            let notify = Arc::clone(&credit_notify);
            let address = address.clone();
            let msg = msg.clone();
            tokio::spawn(async move {
                let mut sent = 0u64;
                while sent < MESSAGES {
                    // Register interest BEFORE the authoritative check inside
                    // send_data, so a wake between check and await is not lost.
                    let wait = notify.notified();
                    tokio::pin!(wait);
                    wait.as_mut().enable();

                    // send_data is NOT cancel-safe (L2 13.3): never select!/timeout it.
                    match writer.send_data(address.clone(), &[msg.clone()]).await {
                        Ok(seq) => {
                            stamps[(seq % cap as u64) as usize]
                                .store(start.elapsed().as_nanos() as u64, Ordering::Relaxed);
                            sent += 1;
                        }
                        Err(TransportError::UnackedBuffer(_)) => wait.await,
                        Err(e) => panic!("unexpected send error: {e:?}"),
                    }
                }
                sent
            })
        };

        // === Receiver: mode-aware Ack accounting, per-frame latency ===
        let receiver = {
            let stamps = Arc::clone(&stamps);
            let notify = Arc::clone(&credit_notify);
            let unacked = Arc::clone(&unacked);
            let credits = Arc::clone(&credits);
            tokio::spawn(async move {
                let mut acked_up_to = 0u64;
                let mut acked_seqs = 0u64;
                let mut ack_frames = 0u64;
                let mut grants = 0u64;
                let mut latencies_us: Vec<u32> = Vec::with_capacity(MESSAGES as usize);

                while acked_seqs < MESSAGES {
                    let frame = timeout(Duration::from_secs(30), reader.recv())
                        .await
                        .expect("peer stalled: no frame for 30s")
                        .unwrap()
                        .expect("connection closed before all acks");

                    if frame.frame_type == FrameType::CreditGrant as u8 {
                        grants += 1;
                        continue;
                    }
                    if frame.frame_type != FrameType::Acknowledge as u8 {
                        continue;
                    }
                    ack_frames += 1;

                    let ack = AcknowledgePayload::decode(&mut frame.payload.clone()).unwrap();
                    let (new_up_to, cumulative) = match ack {
                        AcknowledgePayload::Single { sequence } => (sequence, false),
                        AcknowledgePayload::Cumulative { cumulative_sequence } => {
                            (cumulative_sequence, true)
                        }
                        other => panic!("unsupported ack mode in load test: {other:?}"),
                    };

                    if new_up_to > acked_up_to {
                        // Read timestamps BEFORE freeing slots: once a slot is
                        // free the sender may overwrite the same modulo index.
                        let now = start.elapsed().as_nanos() as u64;
                        for seq in (acked_up_to + 1)..=new_up_to {
                            let t0 = stamps[(seq % cap as u64) as usize].load(Ordering::Relaxed);
                            latencies_us.push((now.saturating_sub(t0) / 1_000) as u32);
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
                (acked_seqs, ack_frames, grants, latencies_us)
            })
        };

        let sent = sender.await.unwrap();
        let dispatch_duration = start.elapsed();
        let (acked_seqs, ack_frames, grants, mut latencies_us) = receiver.await.unwrap();
        let total_duration = start.elapsed();
        let peer_received = peer.await.unwrap();

        assert_eq!(sent, MESSAGES);
        assert_eq!(acked_seqs, MESSAGES);
        assert_eq!(peer_received, MESSAGES);
        assert_eq!(unacked.len(), 0, "no slot may leak");

        latencies_us.sort_unstable();
        let pct = |p: f64| -> u32 {
            let idx = ((latencies_us.len() as f64 - 1.0) * p).round() as usize;
            latencies_us[idx]
        };
        let throughput = MESSAGES as f64 / total_duration.as_secs_f64();

        println!("\n==================================================");
        println!("        L2 Channel Load Test (UDS, hot-only)      ");
        println!("==================================================");
        println!("Messages:            {}", MESSAGES);
        println!("hot_credit:          {}", HOT_CREDIT);
        println!("Wire frame size:     {} B", wire_len);
        println!("--------------------------------------------------");
        println!("Dispatch time:       {:?}", dispatch_duration);
        println!("Total (all acked):   {:?}", total_duration);
        println!("Throughput:          {:.0} frames/sec", throughput);
        println!("Per-frame budget:    {:.2} us", 1e6 / throughput);
        println!("Wire rate:           {:.2} MB/s", throughput * wire_len as f64 / 1e6);
        println!("--------------------------------------------------");
        println!("Ack frames:          {}", ack_frames);
        println!("Ack compression:     {:.1}x", acked_seqs as f64 / ack_frames as f64);
        println!("CreditGrant frames:  {}", grants);
        println!("--------------------------------------------------");
        println!("Latency p50:         {} us", pct(0.50));
        println!("Latency p90:         {} us", pct(0.90));
        println!("Latency p99:         {} us", pct(0.99));
        println!("Latency p99.9:       {} us", pct(0.999));
        println!("Latency max:         {} us", latencies_us.last().unwrap());
        println!("==================================================\n");
    }
}
