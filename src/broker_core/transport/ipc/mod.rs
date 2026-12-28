// arcella-broker/src/broker_core/transport/ipc/mod.rs
//
// Copyright (c) 2026 Arcella Team
//
// Licensed under the Apache License, Version 2.0 <LICENSE-APACHE>
// or the MIT license <LICENSE-MIT>, at your option.
// This file may not be copied, modified, or distributed
// except according to those terms.

mod connector;
mod control;
mod egress;
mod endpoint;
mod transport;
mod uds;
mod writer;

pub use connector::IPCConnector;
pub use control::{
    create_control_channel,
    ControlCommand,
    ControlRx,
    ControlTx,
    PongEcho,
};
pub use egress::{
    create_egress_channel,
    CreditCoalescer,
    EgressRx,
    EgressTx,
    EgressCommand,
};
pub use endpoint::{
    EndpointStateAccess,
    EndpointStateExt,
    EndpointWriter,
    EndpointWriterExt,
    IPCEndpoint,
    IPCEndpointReader,
    IPCEndpointWriter,
    FrameSender,
    payload_ceiling,
    build_pong_frame,
};
pub use transport::IPCFramedStream;
pub use uds::UdsConnector;
pub use writer::writer_actor;

#[cfg(test)]
mod integration_test;
