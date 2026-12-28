workspace "Arcella Broker" "Architecture of arcella-broker process" {

    model {
        
        # ========================================
        # SOFTWARE SYSTEM
        # ========================================
        broker = softwareSystem "arcella-broker Process" "Isolated message routing process" {
            
            # ========================================
            # CONTAINER: broker-core
            # ========================================
            brokerCore = container "broker-core" "Core broker logic" "Rust library" {
                
                # --- L2: Logical Transport ---
                group "L2 - Logical Transport" {
                    creditManager = component "CreditManager" "Hot/Cold credit tracking" "struct"
                    creditPool = component "CreditPool" "Per-direction credit counter" "Atomic counter"
                    unackedBuffer = component "UnackedBuffer" "Frames awaiting Ack (O(1))" "Ring buffer"
                    hotBuffer = component "HotBuffer" "Incoming in-flying buffer on receiver side" "VecDeque"
                    sessionState = component "SessionState" "Monotonic sequence tracking per session" "Atomic counters"
                }

                # --- L3: Message Transport ---
                group "L3 - Message Transport" {
                    ingressBridgeImpl = component "RegistryIngressBridge" "IngressBridge impl: deserialize + authz + route" "struct"
                }
                
                # --- Security ---
                group "Security" {
                    sessionCtx = component "SessionContext" "Authenticated session state" "trait + impl"
                    clientSessionCtx = component "ClientSessionContext" "Client-side session impl" "struct"
                    serverSessionCtx = component "ServerSessionContext" "Server-side session impl" "struct"
                    sessionManager = component "SessionManager" "Active sessions + GC" "HashMap + RwLock"
                    handshakeHandler = component "HandshakeHandler" "Hello/Welcome/Auth protocol" "struct"
                }
                
                # --- Registry ---
                registry = component "LocalRegistry" "Routing registry (exact + wildcard)" "Radix Tree"
                
                # --- Transport ---
                group "Transport" {
                    resolvedEndpoint = component "ResolvedEndpoint" "Cached resolved delivery point" "Arc<InMemoryEndpoint> wrapper"
                    inMemoryEndpoint = component "InMemoryEndpoint" "Cached delivery point via RouteTarget" "struct"
                    ipcConnector = component "IPCConnector" "Abstract byte-stream factory" "trait"
                    udsConnector = component "UdsConnector" "Unix Domain Socket impl" "struct"
                    inMemory = component "InMemoryTransport" "In-process via tokio mpsc" "struct"
                    ipc = component "IPCFramedStream + IPCEndpoint" "Cross-process via UDS/Named Pipes" "struct"
                }

                ingressBridgeTrait = component "IngressBridge" "L2 → L3 adapter contract" "trait"
            }
            
            # ========================================
            # CONTAINER: Protocol
            # ========================================
            protocol = container "Protocol" "L2 binary: Frame, FrameCodec (FSM), CRC32C, payloads" "Rust library" {
                frame = component "Frame" "Frame header + binary structure" "struct"
                message = component "Message" "L3 message (opaque for L2)" "struct"
                codec = component "Codec" "FrameCodec FSM parser/serializer" "struct"
                payload = component "Payload" "Typed payloads (Data, Hello, Welcome, etc.)" "module"
            }
            
            # ========================================
            # CONTAINER: Server
            # ========================================
            server = container "Server" "Broker server process" "Rust" {
                brokerServer = component "BrokerServer" "Top-level server coordinator" "struct"
                listener = component "Listener" "Accepts IPC connections" "accept loop"
                connectionHandler = component "connection_handler" "Per-connection lifecycle" "module"
            }
            
            # ========================================
            # CONTAINER: Client API
            # ========================================
            clientApi = container "Client API" "Public client interface" "Rust library" {
                brokerFactory = component "Broker" "Factory + shared LocalRegistry" "struct"
                brokerClient = component "BrokerClient" "Main client facade" "struct"
                publisher = component "Publisher" "Cached endpoint sender (hot path)" "struct"
                subscriber = component "Subscriber" "Push/Pull message receiver" "struct"
                replyDispatcher = component "ReplyDispatcher" "InOut correlation by message_id" "struct"
                subscriptionHandle = component "SubscriptionHandle" "Auto-unregister on drop" "RAII guard"
            }
            
            # ========================================
            # CONTAINER: Configuration
            # ========================================
            config = container "Configuration" "Runtime configuration" "Rust structs" {
                brokerConfig = component "BrokerConfig" "request_timeout, default_ttl" "struct"
                clientConfig = component "ClientConfig" "reply_channel_capacity" "struct"
                subscriberConfig = component "SubscriberConfig" "channel_capacity, routing_policy" "struct"
                serverConfig = component "ServerConfig" "socket_path, limits, session_ttl" "struct"
            }
            
            # ========================================
            # CONTAINER: Broker Modes
            # ========================================
            brokerModes = container "Broker Modes" "Operating mode abstraction" "Rust enums" {
                brokerMode = component "BrokerMode" "Client or Server mode" "enum"
                clientMode = component "ClientMode" "Client mode state (future: remote connection)" "struct"
                serverMode = component "ServerMode" "Server mode state (server + shutdown)" "struct"
            }
        }
        
        # ========================================
        # EXTERNAL ACTORS
        # ========================================
        worker = softwareSystem "arcella-worker" "Wasm component host process"
        externalClient = softwareSystem "External Client" "Go/Python/Java client"
        
        # ========================================
        # RELATIONSHIPS
        # ========================================
        
        # --- Broker Modes ---
        brokerFactory -> brokerMode "contains" "enum field"
        brokerFactory -> clientMode "creates" "Broker::as_client()"
        brokerFactory -> serverMode "creates" "Broker::as_server()"
        brokerMode -> clientMode "variant" "Client mode"
        brokerMode -> serverMode "variant" "Server mode"
        
        # --- Server internals ---
        brokerServer -> listener "spawns" "accept loop"
        brokerServer -> sessionManager "owns" "Arc<SessionManager>"
        brokerServer -> handshakeHandler "owns" "Arc<HandshakeHandler>"
        brokerServer -> ingressBridgeImpl "owns" "Arc<IngressBridge>"
        listener -> connectionHandler "spawns per connection" "handle_connection()"
        
        connectionHandler -> handshakeHandler "performs" "Hello/Welcome/Auth"
        connectionHandler -> sessionManager "registers/removes" "session lifecycle"
        connectionHandler -> ipc "reads/writes frames" "IPCFramedStream"
        connectionHandler -> ingressBridgeImpl "delegates Data frames" "process()"
        connectionHandler -> serverSessionCtx "accesses" "session context"
        
        ingressBridgeImpl -> ingressBridgeTrait "implements" "trait impl"
        ingressBridgeImpl -> registry "lookup route" "has_route()"
        ingressBridgeImpl -> protocol "deserializes" "Message::decode"
        
        # --- Session Context ---
        clientSessionCtx -> sessionCtx "implements" "trait"
        serverSessionCtx -> sessionCtx "implements" "trait"
        
        serverSessionCtx -> sessionState "holds" "Arc<SessionState>"
        serverSessionCtx -> creditManager "holds" "incoming credits"
        serverSessionCtx -> creditPool "holds" "outgoing credits"
        serverSessionCtx -> hotBuffer "holds" "incoming hot buffer"
        
        clientSessionCtx -> sessionState "holds" "Arc<SessionState>"
        clientSessionCtx -> unackedBuffer "holds" "outgoing buffer"
        clientSessionCtx -> creditPool "holds" "outgoing credits"
        
        creditManager -> creditPool "manages" "hot_pool + cold_pool (2 instances)"
        
        # --- Transport ---
        ipc -> protocol "encodes/decodes" "FrameCodec"
        ipc -> sessionState "uses" "next_sequence()"
        ipc -> unackedBuffer "buffers" "in-flight frames"
        ipc -> creditPool "consumes" "outgoing credits"
        udsConnector -> ipcConnector "implements" "trait"
        udsConnector -> ipc "creates stream" "UnixStream"
        
        inMemory -> registry "resolves via" "lookup()"
        inMemory -> resolvedEndpoint "produces" "ResolvedEndpoint"
        inMemory -> inMemoryEndpoint "creates" "on resolve()"
        resolvedEndpoint -> inMemoryEndpoint "wraps" "Arc<InMemoryEndpoint>"
        
        # --- Client API ---
        brokerFactory -> brokerClient "creates" "create_client()"
        brokerFactory -> registry "owns" "Arc<LocalRegistry>"
        brokerClient -> publisher "creates" "publisher(address)"
        brokerClient -> subscriber "creates" "subscribe(address)"
        brokerClient -> replyDispatcher "owns" "InOut correlation"
        brokerClient -> inMemory "uses" "InMemoryTransport"
        brokerClient -> registry "registers" "client_address for replies"
        publisher -> inMemory "sends via" "resolve() + send_to()"
        publisher -> resolvedEndpoint "caches" "double-checked locking"
        subscriber -> registry "registers" "subscription slot"
        subscriptionHandle -> registry "unregisters" "on Drop"
        replyDispatcher -> subscriber "receives" "responses via Subscriber"
        
        # --- Mode-specific ---
        serverMode -> brokerServer "holds" "Arc<BrokerServer>"
        
        # --- Configuration ---
        brokerServer -> serverConfig "configured by"
        brokerClient -> clientConfig "configured by"
        subscriber -> subscriberConfig "configured by"
        brokerFactory -> brokerConfig "configured by"
        
        # --- External ---
        worker -> broker "connects via IPC" "UDS / Named Pipes"
        externalClient -> broker "connects via IPC" "TCP / TLS"
    }
    
    # ========================================
    # VIEWS
    # ========================================
    views {
        
        # --- System Context ---
        systemContext broker "SystemContext" "Broker in its environment" {
            include *
            autoLayout
        }
        
        # --- Container View ---
        container broker "ContainerView" "Internal containers of the broker" {
            include *
            autoLayout
        }
        
        # --- Component Views (по контейнерам) ---
        component brokerCore "BrokerCore-Components" "broker-core internals" {
            include *
            autoLayout
        }
        
        component protocol "Protocol-Components" "Protocol crate internals" {
            include *
            autoLayout
        }
        
        component server "Server-Components" "Server internals" {
            include *
            autoLayout
        }
        
        component clientApi "ClientAPI-Components" "Client API internals" {
            include *
            autoLayout
        }
        
        component brokerModes "BrokerModes-Components" "Operating mode internals" {
            include *
            autoLayout
        }
        
        # --- Стили ---
        styles {
            element "Software System" {
                background #1168bd
                color #ffffff
            }
            element "Container" {
                background #438DD5
                color #ffffff
            }
            element "Component" {
                background #85BBF0
                color #000000
            }
            element "trait" {
                #shape Dashed
                #stroke #d6550c
            }
            element "struct" {
                #shape RoundedBox
            }
            element "module" {
                #shape RoundedBox
                #stroke #68843d
            }
            element "enum" {
                #shape Hexagon
                #stroke #8b4513
            }
        }
    }
}