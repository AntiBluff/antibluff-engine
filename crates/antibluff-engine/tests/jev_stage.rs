//! Stage 4 in `jev` mode, end to end against local stand-ins for the two model APIs.
//!
//! The stand-in for Jev answers from markers in the code it is shown; the stand-in for the
//! generative auditor always returns one benign verdict and one malicious verdict.

#[path = "jev_stage/escalation_and_corroboration.rs"]
mod escalation_and_corroboration;
#[path = "jev_stage/harness.rs"]
mod harness;
#[path = "jev_stage/mock_server.rs"]
mod mock_server;
#[path = "jev_stage/overruling.rs"]
mod overruling;
#[path = "jev_stage/resilience_and_trust.rs"]
mod resilience_and_trust;
#[path = "jev_stage/sweep_and_protocol.rs"]
mod sweep_and_protocol;
