// arcella-broker/src/server/integration_test.rs
//
// Copyright (c) 2026 Arcella Team
//
// Licensed under the Apache License, Version 2.0 <LICENSE-APACHE>
// or the MIT license <LICENSE-MIT>, at your option.
// This file may not be copied, modified, or distributed
// except according to those terms.

#[cfg(test)]
mod tests {
    use bytes::{Buf, BufMut, Bytes, BytesMut};
    use std::path::Path;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};
    use tempfile::tempdir;
    use tokio::net::UnixStream;
    use tokio::task::JoinHandle;
    use tokio::time::{Duration, Instant, sleep, timeout, timeout_at};

    use crate::broker_core::{
        IngressBridge,
        l2::{HotBuffer, HotBufferReceiver},
        registry::LocalRegistry,
        security::{HandshakeHandler, SessionManager, ClientSessionContext},
        transport::{
            EndpointStateAccess,
            EndpointStateExt,
            EndpointWriterExt,
            IPCConnector, 
            IPCFramedStream, 
            IPCEndpoint, 
            UdsConnector, 
            TransportError
        },
    };
    use crate::config::ServerConfig;
    use crate::protocol::{
        payloads::{
            HelloPayload,
            WelcomePayload,
            AcknowledgePayload,
            AuthResponsePayload,
            AuthResultPayload,
            CreditGrantPayload,
            DataPayload,
            L2_PROTOCOL_VERSION,
        },
        Frame, 
        FrameType, 
        ServerLimits,
    };

    use crate::test_utils::{StubIngressBridge, init_tracing, dummy_in_only_message};
    
    use super::super::{BrokerServer};

    /// Creates a `ServerConfig` with short timeouts to speed up tests.
    fn fast_test_config(socket_path: std::path::PathBuf) -> Arc<ServerConfig> {
        let config = ServerConfig {
            socket_path,
            limits: ServerLimits {
                hot_credit: 5, // Hot limit for testing backpressure
                cold_credit: 2,
                session_ttl_ms: 60_000,
                ..ServerLimits::default()
            },
            session_timeout_ms: 2000, // 2000ms for the timeout test
            gc_interval_ms: 50,      // GC every 50ms
            ..Default::default()
        };
        Arc::new(config)
    }

    /// Starts `BrokerServer` in a background tokio task.
    ///
    /// Returns `Arc<BrokerServer> (for calling `shutdown()` and accessing
    /// `session_manager`) and the server task's `JoinHandle`.
    async fn spawn_test_server(
        config: Arc<ServerConfig>,
    ) -> (Arc<BrokerServer<StubIngressBridge>>, JoinHandle<anyhow::Result<()>>) {

        let ingress_bridge = Arc::new(StubIngressBridge::new());
        let (server, handle) = spawn_test_server_with_bridge(config, ingress_bridge).await;

        (server, handle)
    }

    /// Starts `BrokerServer` with a custom IngressBridge in a background tokio task.
    async fn spawn_test_server_with_bridge<B>(
        config: Arc<ServerConfig>,
        ingress_bridge: Arc<B>,
    ) -> (Arc<BrokerServer<B>>, JoinHandle<anyhow::Result<()>>)
    where
        B: IngressBridge + 'static,
    {
        let session_manager = Arc::new(SessionManager::new());
        let handshake_handler = Arc::new(HandshakeHandler::with_limits(config.limits.clone()));
        let local_registry = Arc::new(LocalRegistry::new());


        let server = Arc::new(BrokerServer::new_with_bridge(
            config,
            session_manager,
            handshake_handler,
            local_registry,
            ingress_bridge,
        ));

        let server_clone = Arc::clone(&server);
        let handle = tokio::spawn(async move { server_clone.run().await });

        sleep(Duration::from_millis(50)).await;

        (server, handle)
    }    

    /// Performs the client side of the full handshake:
    /// `Hello -> Welcome -> AuthResponse -> AuthResult -> CreditGrant (client) -> CreditGrant (server)`.
    ///
    /// Returns `IPCEndpoint` and the received `WelcomePayload` (with `session_id` and `limits`).
    async fn client_handshake(
        socket_path: &Path,
    ) -> anyhow::Result<(IPCEndpoint<UnixStream>, WelcomePayload, HotBufferReceiver)> {
        let connector = UdsConnector::new(socket_path);
        let stream = connector.connect().await?;

        // Phase 1: use the bare transport for the handshake
        let mut transport = IPCFramedStream::new(stream);
        tracing::info!("Connected to server");

        // 1. Send Hello
        let hello = HelloPayload {
            protocol_version: L2_PROTOCOL_VERSION,
            client_id: Bytes::from("test-client"),
            algorithm: 0x00,
            auth_data: Bytes::from("test"),
            capabilities: 0,
        };
        transport.send(Frame::new(FrameType::Hello as u8, hello.encode())).await?;
        tracing::debug!("Sent Hello to server");        

        // 2. Receive Welcome
        let welcome_frame = transport.recv().await?
            .ok_or_else(|| anyhow::anyhow!("Connection closed before Welcome"))?;
        assert_eq!(welcome_frame.frame_type, FrameType::Welcome as u8);
        let welcome = WelcomePayload::decode(&mut welcome_frame.payload.clone())?;
        tracing::debug!(
            session_id = welcome.session_id,
            "Received Welcome from server"
        );        

        // 3. Send AuthResponse
        let auth_response = AuthResponsePayload {
            session_id: welcome.session_id,
            client_nonce: [0xAA; 32],
            response: Bytes::new(), // algorithm None
        };
        transport.send(Frame::new(FrameType::AuthResponse as u8, auth_response.encode())).await?;
        tracing::debug!(
            session_id = welcome.session_id,
            "Sent AuthResponse to server"
        );        

        // 4. Receive AuthResult
        let auth_result_frame = transport.recv().await?
            .ok_or_else(|| anyhow::anyhow!("Connection closed before AuthResult"))?;
        assert_eq!(auth_result_frame.frame_type, FrameType::AuthResult as u8);
        let auth_result = AuthResultPayload::decode(&mut auth_result_frame.payload.clone())?;
        assert_eq!(auth_result.status, 0, "Authentication must succeed");
        tracing::debug!(
            session_id = welcome.session_id,
            "Received AuthResult from server"
        );        

        // Phase 2: create the endpoint AFTER successful authentication
        let (hot_tx, hot_rx) = HotBuffer::new(welcome.limits.hot_credit as usize);
        let client_ctx: Arc<ClientSessionContext> = Arc::new(ClientSessionContext::new(
            welcome.session_id,
            welcome.session_token,
            welcome.limits.clone(),
            Arc::new(hot_tx),
        ));


        let endpoint = IPCEndpoint::from_authenticated_transport(
            transport,
            &client_ctx,
        ).await.expect("Credit synchronization error");

        Ok((endpoint, welcome, hot_rx))
    }

    // =========================================================================
    // Tests
    // =========================================================================

    /// **Test 1:** Full handshake + session registration.
    ///
    /// Verifies that:
    /// - After the handshake `active_sessions_count() == 1`and `get_session(id)` returns `Some`.
    /// - After the client closes the connection, the session is removed from `SessionManager`.
    #[tokio::test]
    async fn test_full_handshake_session_registered() {
        init_tracing("info");

        let temp_dir = tempdir().unwrap();
        let socket_path = temp_dir.path().join("test.sock.1");
        let config = fast_test_config(socket_path.clone());

        let (server, server_handle) = spawn_test_server(config).await;
        let session_manager = server.session_manager();

        // Initially there are no active sessions
        assert_eq!(session_manager.active_sessions_count(), 0);

        // The client connects and completes the handshake
        let (endpoint, welcome, _hot_rx) = client_handshake(&socket_path).await.unwrap();
        tracing::info!(
            session_id = welcome.session_id,
            "Client handshake completed"
        );          

        let session_id = welcome.session_id;

        // Give the server time to register the session in the main loop
        sleep(Duration::from_millis(50)).await;

        // The session must be registered
        assert_eq!(
            session_manager.active_sessions_count(),
            1,
            "Session must be registered after handshake"
        );
        assert!(
            session_manager.get_session(session_id).is_some(),
            "Session must be retrievable by id"
        );

        // The client closes the connection gracefully
        drop(endpoint);
        tracing::info!(
            session_id = welcome.session_id,
            "Droped endpoint"
        );         

        // Waiting for session removal with polling
        for _ in 0..10 {
            sleep(Duration::from_millis(50)).await;
            if server.session_manager().active_sessions_count() == 0 {
                break;
            }
        }

        // The session must be removed
        assert_eq!(
            session_manager.active_sessions_count(),
            0,
            "Session must be removed after client disconnect"
        );

        server.shutdown();
        let _ = server_handle.await;
    }

    /// **Test 2:** Data before handshake -> Error -> disconnect
    #[tokio::test]
    async fn test_data_before_handshake_rejected() {
        let temp_dir = tempdir().unwrap();
        let socket_path = temp_dir.path().join("test.sock.2");
        let config = fast_test_config(socket_path.clone());

        let (server, server_handle) = spawn_test_server(config).await;
        let connector = UdsConnector::new(&socket_path);
        let stream = connector.connect().await.unwrap();
        let mut transport = IPCFramedStream::new(stream);

        // Send Data WITHOUT Hello
        let msg = dummy_in_only_message(
            Bytes::from("test"),
            Bytes::from("arcella:unknown:address"),
            Bytes::from("")
        );
        let messages = &[msg];
        let payload = DataPayload::new(1, Bytes::from("test"), messages);
        transport.send(Frame::new(FrameType::Data as u8, payload.encode().unwrap())).await.unwrap();

        // Expect an Error frame
        let err_frame = transport.recv().await.unwrap().unwrap();
        assert_eq!(err_frame.frame_type, FrameType::Error as u8);

        // Check the contents of the Error payload
        let mut err_payload = err_frame.payload.clone();
        let error_code = err_payload.get_u16_le();
        let msg_len = err_payload.get_u16_le() as usize;
        let err_split = err_payload.split_to(msg_len);
        let error_msg = String::from_utf8_lossy(&err_split);

        assert_eq!(error_code, 400); // Bad Protocol
        assert!(error_msg.contains("Hello") || error_msg.contains("handshake"));                

        // The connection must be closed
        assert!(transport.recv().await.unwrap().is_none());

        server.shutdown();
        let _ = server_handle.await;
    }    

    /// **Test 3:** Session timeout -> forced disconnect
    #[tokio::test]
    async fn test_session_timeout_force_close() {
        let temp_dir = tempdir().unwrap();
        let socket_path = temp_dir.path().join("test.sock.3");
        let config = fast_test_config(socket_path.clone());

        let (server, server_handle) = spawn_test_server(config).await;
        let (mut endpoint, welcome, _hot_rx) = client_handshake(&socket_path).await.unwrap();
        let session_id = welcome.session_id;

        // The session is active
        assert_eq!(server.session_manager().active_sessions_count(), 1);

        // Wait for the session timeout to definitely expire
        // session_timeout_ms = 2000, add a 500ms margin
        sleep(Duration::from_millis(2500)).await;

        // Waiting for session removal with polling
        for _ in 0..10 {
            sleep(Duration::from_millis(50)).await;
            if server.session_manager().active_sessions_count() == 0 {
                break;
            }
        }

        // GC should have removed the session
        assert_eq!(server.session_manager().active_sessions_count(), 0);
        assert!(server.session_manager().get_session(session_id).is_none());

        // The connection must be closed by the server
        assert!(endpoint.recv().await.unwrap().is_none());

        server.shutdown();
        let _ = server_handle.await;
    }

    /// **Test 4:** Reconnect -> new session_id
    #[tokio::test]
    async fn test_reconnect_creates_new_session() {
        let temp_dir = tempdir().unwrap();
        let socket_path = temp_dir.path().join("test.sock.4");
        let config = fast_test_config(socket_path.clone());

        let (server, server_handle) = spawn_test_server(config).await;

        // First connection
        let (endpoint1, welcome1, _hot_rx1) = client_handshake(&socket_path).await.unwrap();
        let session_id_1 = welcome1.session_id;

        // Explicitly close the first connection
        drop(endpoint1);

        sleep(Duration::from_millis(150)).await;

        // Second connection
        let (_, welcome2, _hot_rx2) = client_handshake(&socket_path).await.unwrap();
        let session_id_2 = welcome2.session_id;

        // session_ids must be different and monotonically increasing
        assert_ne!(session_id_1, session_id_2);
        assert!(session_id_2 > session_id_1);

        server.shutdown();
        let _ = server_handle.await;
    }

    /// **Test 5:** Bidirectional backpressure stress test (Backpressure O(1) guarantee).
    ///
    /// Verifies that:
    /// - When attempting to send more frames than hot_credit allows,
    /// the client receives a TransportError::UnackedBuffer error.
    /// - The error occurs BEFORE network I/O (natural backpressure).
    /// - The buffer size is strictly bounded by the limit (O(1) memory consumption guarantee).
    #[tokio::test]
    async fn test_backpressure_o1_guarantee_client_server() {
        init_tracing("info");

        let temp_dir = tempdir().unwrap();
        let socket_path = temp_dir.path().join("test.sock.5");
        
        // Set an extremely low hot_credit to quickly test backpressure
        let config = ServerConfig {
            socket_path: socket_path.clone(),
            limits: ServerLimits {
                hot_credit: 2, // Hot limit for testing backpressure
                cold_credit: 1,
                session_ttl_ms: 60_000,
                ..ServerLimits::default()
            },
            session_timeout_ms: 5000,
            gc_interval_ms: 1000,
            ..Default::default()
        };

        let (server, server_handle) = spawn_test_server(Arc::new(config)).await;

        // 1. The client connects and completes the handshake
        let (mut endpoint, welcome, _hot_rx) = client_handshake(&socket_path).await.unwrap();
        
        // Verify that the client received the correct limit from the server
        assert_eq!(welcome.limits.hot_credit, 2);
        assert_eq!(endpoint.unacked_buffer().capacity(), 2);

        let address = Bytes::from("test:backpressure");
        let msg = crate::protocol::test_utils::dummy_in_only_message(
            Bytes::from("test.type"),
            address.clone(),
            Bytes::from("payload"),
        );

        // 2. Send the 1st frame (should succeed, buffer len = 1)
        let seq1 = endpoint.send_data(address.clone(), &[msg.clone()]).await.unwrap();
        assert_eq!(endpoint.in_flight_count(), 1);

        // 3. Send the 2nd frame (should succeed, buffer len = 2, limit reached)
        let seq2 = endpoint.send_data(address.clone(), &[msg.clone()]).await.unwrap();
        assert_eq!(endpoint.in_flight_count(), 2);

        // 4. Send the 3rd frame (must FAIL with a backpressure error)
        // The server intentionally does NOT send an Ack, so the buffer is not freed.
        let result = endpoint.send_data(address.clone(), &[msg.clone()]).await;
        
        // Verify that the returned error is specifically a buffer overflow error
        assert!(matches!(
            result,
            Err(crate::broker_core::transport::TransportError::UnackedBuffer(
                crate::broker_core::l2::UnackedBufferError::SlotOccupied { .. }
            ))
        ), "Expected UnackedBuffer::SlotOccupied error, got: {:?}", result);

        // 5. CRITICAL CHECK: O(1) guarantee.
        // Despite 3 send attempts, the buffer must contain exactly 2 elements.
        // No additional allocations beyond the limit occurred
        assert_eq!(
            endpoint.in_flight_count(), 
            2, 
            "UnackedBuffer size must strictly equal hot_credit limit (O(1) guarantee violated)"
        );

        // 6. Cleanup: free the client's local buffer (do NOT send an Ack to the server).
        // This is needed so the endpoint drops correctly and there are no memory leaks.
        endpoint.acknowledge(seq1);
        endpoint.acknowledge(seq2);
        
        server.shutdown();
        let _ = server_handle.await;
    }

    /// **Test 6:** Server-side credit enforcement.
    ///
    /// Verifies that:
    /// - Server sends initial CreditGrant with hot_credit = 2 after handshake.
    /// - Client sends 2 Data frames (consuming all credits).
    /// - Server processes both and sends Ack (replenishing credits).
    /// - Client receives Ack (frees buffer slot) and CreditGrant (replenishes send credits).
    /// - Client can send 3rd frame successfully.
    #[tokio::test]
    async fn test_server_credit_enforcement() {
        init_tracing("info");

        let temp_dir = tempdir().unwrap();
        let socket_path = temp_dir.path().join("test.sock.6");
        
        let config = ServerConfig {
            socket_path: socket_path.clone(),
            limits: ServerLimits {
                hot_credit: 2,  // Very low limit for testing
                cold_credit: 1,
                session_ttl_ms: 60_000,
                ..ServerLimits::default()
            },
            session_timeout_ms: 5000,
            gc_interval_ms: 1000,
            ..Default::default()
        };

        let (server, server_handle) = spawn_test_server(Arc::new(config)).await;
        let (mut endpoint, welcome, _hot_rx) = client_handshake(&socket_path).await.unwrap();
        
        assert_eq!(welcome.limits.hot_credit, 2);
        assert_eq!(endpoint.unacked_buffer().capacity(), 2);

        let address = Bytes::from("test:credit");
        let msg = dummy_in_only_message(
            Bytes::from("test.type"),
            address.clone(),
            Bytes::from("payload"),
        );

        // === Phase 1: Send 2 frames (within credit limit) ===
        let seq1 = endpoint.send_data(address.clone(), &[msg.clone()]).await.unwrap();
        let seq2 = endpoint.send_data(address.clone(), &[msg.clone()]).await.unwrap();
        
        // Client buffer is now full (2 frames in-flight)
        assert_eq!(endpoint.in_flight_count(), 2);

        // === Phase 2: Server processes and returns credits ===
        // With CreditCoalescer, server sends:
        //   1. Ack for seq1 (non-sequenced)
        //   2. Ack for seq2 (non-sequenced)  
        //   3. CreditGrant(hot=2) (sequenced, coalesced)
        // IPCEndpoint auto-consumes CreditGrant internally to replenish outgoing pool.
        // We must receive exactly 2 Acks. CreditGrant may or may not surface depending
        // on whether IPCEndpoint filters it completely.
        
        let mut acks_received = 0u32;
        let deadline = Instant::now() + Duration::from_secs(5);
        
        while acks_received < 2 {
            let frame = timeout_at(deadline, endpoint.recv())
                .await
                .expect("Timed out waiting for Acks/CreditGrants")
                .expect("Connection closed")
                .expect("No frame received");
            
            match frame.frame_type {
                t if t == FrameType::Acknowledge as u8 => {
                    let mut p = frame.payload.clone();
                    let ack = AcknowledgePayload::decode(&mut p)
                        .expect("Failed to decode Acknowledge payload");
                    
                    let ack_seq = match ack {
                        AcknowledgePayload::Single { sequence } => sequence,
                        AcknowledgePayload::Cumulative { cumulative_sequence } => cumulative_sequence,
                        _ => panic!("Unexpected ack mode in test"),
                    };

                    if ack_seq == seq1 || ack_seq == seq2 {
                        endpoint.acknowledge(ack_seq);
                        acks_received += 1;
                    } else {
                        panic!("Received Ack for unknown sequence: {}", ack_seq);
                    }
                }
                t if t == FrameType::CreditGrant as u8 => {
                    // IPCEndpoint should auto-process this, but if it surfaces here,
                    // just log and continue — it means our outgoing credits are replenished.
                    tracing::debug!("Received explicit CreditGrant (auto-processed by endpoint)");
                }
                other => {
                    panic!("Unexpected frame type during credit enforcement test: 0x{:02x}", other);
                }
            }
        }
        
        assert_eq!(endpoint.in_flight_count(), 0, "All slots must be freed after Acks");

        // === Phase 3: Send 3rd frame (credits replenished via coalesced CreditGrant) ===
        // If coalescer failed to return credits, this will hang or error.
        let seq3_result = timeout(
            Duration::from_secs(2),
            endpoint.send_data(address.clone(), &[msg.clone()])
        ).await;
        
        let seq3 = seq3_result
            .expect("Timed out on 3rd send — likely missing CreditGrant from coalescer")
            .expect("3rd send failed");

        // Receive final Ack for seq3.
        // The coalescer may have left a CreditGrant in the socket buffer from Phase 2,
        // or it may send a new one asynchronously. We must skip all grants and wait
        // strictly for the Acknowledge of seq3.
        loop {
            let final_frame = timeout(Duration::from_secs(2), endpoint.recv())
                .await
                .expect("Timed out waiting for final Ack")
                .expect("Connection closed")
                .expect("No frame");
                
            if final_frame.frame_type == FrameType::CreditGrant as u8 {
                tracing::debug!("Skipping leftover/intermediate CreditGrant in Phase 3");
                continue;
            }
            
            assert_eq!(final_frame.frame_type, FrameType::Acknowledge as u8);
            let mut p = final_frame.payload.clone();
            let final_ack = AcknowledgePayload::decode(&mut p)
                .expect("Failed to decode final Acknowledge payload");
                
            let final_seq = match final_ack {
                AcknowledgePayload::Single { sequence } => sequence,
                AcknowledgePayload::Cumulative { cumulative_sequence } => cumulative_sequence,
                _ => panic!("Unexpected ack mode in test"),
            };
            
            assert_eq!(final_seq, seq3);
            break;
        }
        
        endpoint.acknowledge(seq3);           
        assert_eq!(endpoint.in_flight_count(), 0, "All slots must be freed after final Ack");

        tracing::info!("Server credit enforcement test passed");

        server.shutdown();
        let _ = server_handle.await;
    }

    /// **Test 7:** A blocked address produces an explicit Drop, not a silent hold.
    ///
    /// Stage 5.3 originally asserted credit exhaustion after a burst of frames.
    /// That only worked because `AddressBlocked` held the hot credit forever,
    /// which stalls the whole connection and, on retransmission, Acknowledges an
    /// undelivered frame (L2 §13.2). Until the cold pool lands (Stage 10) the
    /// receiver must Drop the frame explicitly and keep the session alive.
    ///
    /// Verifies that:
    /// - Frames accepted by L3 are Acknowledged.
    /// - Frames for a blocked address are Dropped with reason 1 (buffer_overflow).
    /// - Credits are returned on Drop: a later frame is still Accepted.
    /// - The connection survives (address isolation, L2 §9.3, §12, §17.7).
    ///
    /// Real window-violation detection requires the cold pool (Stage 10).
    #[tokio::test]
    async fn test_blocked_address_drops_frame_and_keeps_session() {
        init_tracing("info");

        let temp_dir = tempdir().unwrap();
        let socket_path = temp_dir.path().join("test.sock.7");

        // hot_credit also sizes the reliable control lane (L2 §13.5.4):
        // a burst of 5 frames yields at most 5 commands, so the lane cannot
        // overflow and the outcome is deterministic.
        let config = ServerConfig {
            socket_path: socket_path.clone(),
            limits: ServerLimits {
                hot_credit: 5,
                cold_credit: 1,
                session_ttl_ms: 60_000,
                ..ServerLimits::default()
            },
            session_timeout_ms: 5_000,
            gc_interval_ms: 1000,
            ..Default::default()
        };

        let ingress_bridge = Arc::new(StubIngressBridge::new().with_blocked_after(2));
        let bridge_clone = Arc::clone(&ingress_bridge);

        let (server, server_handle) =
            spawn_test_server_with_bridge(Arc::new(config), ingress_bridge).await;

        // Raw transport: the test drives sequence numbers manually.
        let connector = UdsConnector::new(&socket_path);
        let stream = connector.connect().await.unwrap();
        let mut transport = IPCFramedStream::new(stream);

        // === Handshake ===
        let hello = HelloPayload {
            protocol_version: L2_PROTOCOL_VERSION,
            client_id: Bytes::from("test-client"),
            algorithm: 0x00,
            auth_data: Bytes::from("test"),
            capabilities: 0,
        };
        transport.send(Frame::new(FrameType::Hello as u8, hello.encode())).await.unwrap();

        let welcome_frame = transport.recv().await.unwrap().unwrap();
        let welcome = WelcomePayload::decode(&mut welcome_frame.payload.clone()).unwrap();

        let auth_response = AuthResponsePayload {
            session_id: welcome.session_id,
            client_nonce: [0xCC; 32],
            response: Bytes::new(),
        };
        transport.send(Frame::new(FrameType::AuthResponse as u8, auth_response.encode()))
            .await.unwrap();

        let auth_result_frame = transport.recv().await.unwrap().unwrap();
        let auth_result =
            AuthResultPayload::decode(&mut auth_result_frame.payload.clone()).unwrap();
        assert_eq!(auth_result.status, 0);

        let cg = CreditGrantPayload::hot(1, 1, Bytes::new());
        transport.send(Frame::new(FrameType::CreditGrant as u8, cg.encode().unwrap()))
            .await.unwrap();

        let server_cg_frame = transport.recv().await.unwrap().unwrap();
        assert_eq!(server_cg_frame.frame_type, FrameType::CreditGrant as u8);

        // === 5 Data frames: first 2 Accepted, remaining 3 blocked ===
        let address = Bytes::from("test:violation");
        let msg = dummy_in_only_message(
            Bytes::from("test.type"),
            address.clone(),
            Bytes::from("payload"),
        );

        for seq in 1..=5 {
            let messages = [msg.clone()];
            let payload = DataPayload::new(seq, address.clone(), &messages);
            transport.send(Frame::new(FrameType::Data as u8, payload.encode().unwrap()))
                .await.unwrap();
        }

        // === Collect exactly 2 Acks and 3 Drops (reliable lane is FIFO) ===
        let mut acked: Vec<u64> = Vec::new();
        let mut dropped: Vec<u64> = Vec::new();

        while acked.len() + dropped.len() < 5 {
            let frame = transport.recv().await.unwrap()
                .expect("connection must stay alive: a blocked address is not fatal");

            match frame.frame_type {
                t if t == FrameType::Acknowledge as u8 => {
                    // Parse using the new AcknowledgePayload format
                    let mut p = frame.payload.clone();
                    let ack_payload = AcknowledgePayload::decode(&mut p)
                        .expect("Failed to decode Acknowledge payload");

                    match ack_payload {
                        AcknowledgePayload::Single { sequence } => {
                            if sequence <= 5 && !acked.contains(&sequence) {
                                acked.push(sequence);
                            }
                        }   
                        AcknowledgePayload::Cumulative { cumulative_sequence } => {
                            // Cumulative ack confirms ALL sequences up to cumulative_sequence.
                            // This is valid per L2 spec and coalescer behavior.
                            // Expand it into individual acks for our tracking set.
                            for seq in 1..=cumulative_sequence {
                                if seq <= 5 && !acked.contains(&seq) {
                                    acked.push(seq);
                                }
                            }
                            // Sort to maintain deterministic assertion order
                            acked.sort();
                        }
                        _ => panic!("Unexpected ack mode"),
                    }
                }
                t if t == FrameType::Drop as u8 => {
                    let mut p = frame.payload.clone();
                    let seq = p.get_u64_le();
                    let reason = p.get_u8();
                    assert_eq!(reason, 1, "Reason should be 1 (buffer_overflow)");
                    dropped.push(seq);
                }
                t if t == FrameType::CreditGrant as u8 => {
                    // Expected: coalescer returns credits for processed/blocked frames.
                    // Raw transport doesn't track these, just log and continue.
                    tracing::debug!("Received CreditGrant (expected with coalescer)");
                }                
                _ => panic!("Unexpected frame type: 0x{:02x}", frame.frame_type),
            }
        }

        assert_eq!(acked, vec![1, 2], "Only the first two frames reach L3");
        assert_eq!(dropped, vec![3, 4, 5], "Blocked frames must be Dropped explicitly");

        // === Credits were returned on Drop: the session is still usable ===
        bridge_clone.switch_to_accept();

        let messages = [msg.clone()];
        let payload = DataPayload::new(6, address.clone(), &messages);
        transport.send(Frame::new(FrameType::Data as u8, payload.encode().unwrap()))
            .await.unwrap();

        // Receive Ack or CreditGrant until we get the Ack for seq 7
        loop {
            let frame = transport.recv().await.unwrap()
                .expect("session must survive a blocked address");
            
            if frame.frame_type == FrameType::Acknowledge as u8 {
                let mut p = frame.payload.clone();
                let ack_payload = AcknowledgePayload::decode(&mut p)
                    .expect("Failed to decode Acknowledge payload");
                match ack_payload {
                    AcknowledgePayload::Single { sequence } if sequence == 6 => {
                        break;
                    }
                    _ => {
                        // Ignore other acks (e.g. Cumulative or for different sequences)
                        continue;
                    }
                }

            } else if frame.frame_type == FrameType::CreditGrant as u8 {
                // Skip intermediate grants
                continue;
            } else {
                panic!("Expected Ack for seq 7 or CreditGrant, got 0x{:02x}", frame.frame_type);
            }
        }        

        assert_eq!(server.session_manager().active_sessions_count(), 1);

        tracing::info!("Blocked-address Drop test passed");

        server.shutdown();
        let _ = server_handle.await;
    }        

    /// **Test 8:** End-to-End Stress Test & Recovery
    ///
    /// Verifies deterministic backpressure and recovery without memory leaks:
    /// 1. Server is configured with extremely low limits (hot_credit = 5).
    /// 2. Server intentionally delays processing (simulating slow L3 / blocked queue).
    /// 3. Client aggressively tries to send 10,000 frames.
    /// 4. Phase 1 (Backpressure): Client hits O(1) limit, stops allocating, gets backpressure errors.
    /// 5. Phase 2 (Recovery): Server "unfreezes", starts processing and sending Acks.
    /// 6. Phase 3 (Resume): Client receives Acks, frees slots, completes all 10,000 sends.
    /// 7. Final check: No frames left in-flight (all session_sequences acknowledged).
    #[tokio::test]
    async fn test_backpressure_stress_and_recovery() {
        init_tracing("info");

        // Phase 0: Setup
        let phase_start = Instant::now();
        let total_messages: u64 = 10_000;
        let hot_credit = 5;

        let temp_dir = tempdir().unwrap();
        let socket_path = temp_dir.path().join("test.sock.8");
        
        let config = ServerConfig {
            socket_path: socket_path.clone(),
            limits: ServerLimits {
                hot_credit: hot_credit,
                cold_credit: 2,
                session_ttl_ms: 60_000,
                ..ServerLimits::default()
            },
            session_timeout_ms: 30_000,
            gc_interval_ms: 1000,
            ..Default::default()
        };

        // Phase 1 setup: Server processes very slowly (500ms per frame) -> no Acks sent quickly
        let ingress_bridge = Arc::new(StubIngressBridge::new().with_delay(500));
        let bridge_clone = Arc::clone(&ingress_bridge);
        
        let (server, server_handle) = spawn_test_server_with_bridge(Arc::new(config), ingress_bridge).await;
        let (endpoint, welcome, _hot_rx) = client_handshake(&socket_path).await.unwrap();

        let unacked = Arc::clone(endpoint.unacked_buffer());
        let (mut reader, mut writer) = endpoint.split();
        
        assert_eq!(welcome.limits.hot_credit, hot_credit);
        assert_eq!(unacked.capacity(), hot_credit as usize);

        // Wrap endpoint in Arc<Mutex> to share between sender and receiver tasks
        //let endpoint = Arc::new(Mutex::new(endpoint));
        let address = Bytes::from("test:stress");
        let msg = dummy_in_only_message(
            Bytes::from("test.type"),
            address.clone(),
            Bytes::from("payload"),
        );

        let sent_count = Arc::new(AtomicU64::new(0));
        let ack_count = Arc::new(AtomicU64::new(0));
        
        let sent_count_clone = Arc::clone(&sent_count);
        let ack_count_clone = Arc::clone(&ack_count);

        tracing::info!(
            phase = "setup",
            elapsed_ms = phase_start.elapsed().as_millis(),
            "Phase 0 completed: server and client ready"
        );

        // Phase 1: Backpressure
        let phase_start = Instant::now();

        // Sender task: aggressively tries to send 10,000 frames
        let sender_task = tokio::spawn(async move {
            let mut current_seq = 0;
            while current_seq < total_messages {
                match writer.send_data(address.clone(), &[msg.clone()]).await {
                    Ok(_) => { 
                        current_seq += 1; 
                        sent_count_clone.store(current_seq, Ordering::SeqCst);
                    }
                    Err(TransportError::UnackedBuffer(_)) | Err(TransportError::Protocol(_)) => {
                        sleep(Duration::from_millis(1)).await;
                    }
                    Err(e) => panic!("Unexpected error during send: {:?}", e),
                }
            }
            writer // вернуть для финальных проверок
        });
        
        // Receiver task: reads Acks and frees slots in UnackedBuffer
        let receiver_task = tokio::spawn(async move {
            let mut local_acks = 0;
            let mut credit_grants = 0;

            loop {
                let frame_result = timeout(Duration::from_secs(30), reader.recv()).await;

                match frame_result {
                    Ok(Ok(Some(frame))) => {
                        if frame.frame_type == FrameType::Acknowledge as u8 {
                            let mut p = frame.payload.clone();
                            let ack = AcknowledgePayload::decode(&mut p)
                                .expect("Failed to decode Acknowledge payload");
                            
                            // Free slots through the buffer directly: a CumulativeAck resolves
                            // a whole prefix, not a single sequence.
                            let removed = match ack {
                                AcknowledgePayload::Single { sequence } => {
                                    if reader.unacked_buffer().acknowledge(sequence) { 1 } else { 0 }
                                }
                                AcknowledgePayload::Cumulative { cumulative_sequence } => {
                                    reader.unacked_buffer().acknowledge_cumulative(cumulative_sequence)
                                }
                                _ => panic!("Unexpected ack mode in test"),
                            };
                                                    
                            if removed > 0 {
                                reader.outgoing_credit_pool().replenish_multiple(removed as u32);
                                local_acks += removed as u64;
                                ack_count_clone.store(local_acks, Ordering::SeqCst);
                            }
                            
                            if local_acks == total_messages {
                                tracing::info!(
                                    credit_grants_received = credit_grants,
                                    "All acks received"
                                );
                                break;
                            }
                        } else if frame.frame_type == FrameType::CreditGrant as u8 {
                            // Логируем CreditGrant для наблюдаемости
                            credit_grants += 1;
                            if credit_grants <= 5 || credit_grants % 100 == 0 {
                                tracing::debug!(
                                    credit_grants_received = credit_grants,
                                    "Received CreditGrant"
                                );
                            }
                        } else {
                            tracing::warn!(
                                frame_type = frame.frame_type,
                                "Unexpected frame type in receiver"
                            );
                        }
                    }
                    Ok(Ok(None)) => {
                        tracing::error!("Connection closed unexpectedly");
                        break;
                    }
                    Ok(Err(e)) => {
                        tracing::error!("Error receiving frame: {:?}", e);
                        break;
                    }
                    Err(_) => {
                        tracing::error!("Timeout waiting for frames");
                        panic!("Timeout waiting for frames after 30 seconds");
                    }
                }
            }
            reader // возвращаем reader из задачи
        });        

        // Give client time to hit the backpressure limit
        sleep(Duration::from_millis(200)).await;
        
        let sent_so_far = sent_count.load(Ordering::SeqCst);
        // Client should be blocked by hot_credit limit (5), server is too slow to send Acks
        assert!(sent_so_far <= hot_credit as u64, "Client should be blocked by hot_credit limit (5), but sent {}", sent_so_far);
        
        // Check in-flight accross saved Arc<UnackedBuffer>
        let in_flight = unacked.len();
        assert_eq!(in_flight, sent_so_far as usize, "All sent frames should be in-flight");

        tracing::info!(
            phase = "backpressure",
            elapsed_ms = phase_start.elapsed().as_millis(),
            sent_so_far = sent_so_far,
            "Phase 1 completed: client blocked by hot_credit limit"
        );        

        // Phase 2: Recovery - server "unfreezes"
        let phase_start = Instant::now();
        bridge_clone.switch_to_accept();

        // Phase 3: Wait for completion
        let (res_sender, res_receiver) = tokio::join!(sender_task, receiver_task);
        let _writer = res_sender.expect("Sender task panicked");
        let _reader = res_receiver.expect("Receiver task panicked");

        tracing::info!(
            phase = "recovery",
            elapsed_ms = phase_start.elapsed().as_millis(),
            "Phase 2 completed: all frames sent and acknowledged"
        );        

        // Phase 2: Final checks
        let phase_start = Instant::now();
        let final_sent = sent_count.load(Ordering::SeqCst);
        let final_acked = ack_count.load(Ordering::SeqCst);

        assert_eq!(final_sent, total_messages, "All 10,000 frames must be sent");
        assert_eq!(final_acked, total_messages, "All 10,000 frames must be acknowledged");
        assert_eq!(unacked.len(), 0, "No frames should be left in-flight (O(1) guarantee)");

        tracing::info!(
            phase = "validation",
            elapsed_ms = phase_start.elapsed().as_millis(),
            final_sent = final_sent,
            final_acked = final_acked,
            "Phase 3 completed: all assertions passed"
        );        

        // Cleanup
        let phase_start = Instant::now();
        server.shutdown();
        let _ = server_handle.await;
    
        tracing::info!(
            phase = "cleanup",
            elapsed_ms = phase_start.elapsed().as_millis(),
            "Test completed successfully"
        );
    }

    /// **Test 9:** Ping before Hello is answered with a spec-compliant Pong.
    ///
    /// L2 §7.12: Pong = original_timestamp + response_timestamp + opaque_data
    /// (24 bytes). Echoing the raw 16-byte Ping payload would be malformed.
    #[tokio::test]
    async fn test_ping_before_handshake_gets_valid_pong() {
        init_tracing("info");

        let temp_dir = tempdir().unwrap();
        let socket_path = temp_dir.path().join("test.sock.9");
        let config = fast_test_config(socket_path.clone());
        let (server, server_handle) = spawn_test_server(config).await;

        let connector = UdsConnector::new(&socket_path);
        let stream = connector.connect().await.unwrap();
        let mut transport = IPCFramedStream::new(stream);

        let mut ping = BytesMut::with_capacity(16);
        ping.put_u64_le(1234);
        ping.put_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
        transport.send(Frame::new(FrameType::Ping as u8, ping.freeze())).await.unwrap();

        let pong = transport.recv().await.unwrap().unwrap();
        assert_eq!(pong.frame_type, FrameType::Pong as u8);
        assert_eq!(pong.payload.len(), 24, "Pong payload must be 24 bytes (L2 §7.12)");

        let mut p = pong.payload.clone();
        assert_eq!(p.get_u64_le(), 1234, "original_timestamp must be echoed verbatim");
        let _response_ts = p.get_u64_le();
        let mut opaque = [0u8; 8];
        p.copy_to_slice(&mut opaque);
        assert_eq!(opaque, [1, 2, 3, 4, 5, 6, 7, 8], "opaque_data must be echoed");

        // The connection must remain usable for the handshake afterwards.
        let hello = HelloPayload {
            protocol_version: L2_PROTOCOL_VERSION,
            client_id: Bytes::from("test-client"),
            algorithm: 0x00,
            auth_data: Bytes::from("test"),
            capabilities: 0,
        };
        transport.send(Frame::new(FrameType::Hello as u8, hello.encode())).await.unwrap();
        let welcome_frame = transport.recv().await.unwrap().unwrap();
        assert_eq!(welcome_frame.frame_type, FrameType::Welcome as u8);

        server.shutdown();
        let _ = server_handle.await;
    }

    /// **Test 10:** An unknown frame type in the data phase is ignored.
    ///
    /// `FrameType::from_u8` returns `None` for reserved codes: an older build
    /// must coexist with a newer peer instead of tearing the connection down.
    #[tokio::test]
    async fn test_unknown_frame_type_is_ignored() {
        init_tracing("info");

        let temp_dir = tempdir().unwrap();
        let socket_path = temp_dir.path().join("test.sock.10");
        let config = fast_test_config(socket_path.clone());
        let (server, server_handle) = spawn_test_server(config).await;

        let (mut endpoint, _welcome, _hot_rx) = client_handshake(&socket_path).await.unwrap();

        // 0x55 is not a known FrameType discriminant.
        endpoint.send_raw_frame(Frame::new(0x55, Bytes::from("future"))).await.unwrap();

        // The session must survive and still deliver Data.
        let address = Bytes::from("test:forward");
        let msg = dummy_in_only_message(
            Bytes::from("test.type"),
            address.clone(),
            Bytes::from("payload"),
        );
        let seq = endpoint.send_data(address, &[msg]).await.unwrap();

        // Wait for the Ack, skipping any intermediate CreditGrant frames.
        // Per L2 §13.5, control commands have priority over egress data,
        // and CreditGrant may arrive before or after Ack depending on
        // dispatcher timing. Both orderings are spec-compliant.
        let ack_seq = loop {
            let frame = endpoint.recv().await.unwrap().unwrap();
            
            if frame.frame_type == FrameType::CreditGrant as u8 {
                tracing::debug!("Skipping CreditGrant while waiting for Ack");
                continue;
            }
            
            assert_eq!(
                frame.frame_type, 
                FrameType::Acknowledge as u8,
                "Expected Ack or CreditGrant, got 0x{:02x}", 
                frame.frame_type
            );
            
            let mut ack_payload = frame.payload.clone();
            let parsed_ack = AcknowledgePayload::decode(&mut ack_payload)
                .expect("Failed to decode Acknowledge payload");
                
            match parsed_ack {
                AcknowledgePayload::Single { sequence } => break sequence,
                AcknowledgePayload::Cumulative { cumulative_sequence } => break cumulative_sequence,
                _ => panic!("Unexpected ack mode in test"),
            }
        };        

        assert_eq!(ack_seq, seq);

        server.shutdown();
        let _ = server_handle.await;
    }
}
