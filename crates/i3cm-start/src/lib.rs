//! `i3cm-start`: one static program for every role in the container. As PID 1 it prepares
//! directories, starts the socket proxy and the controller and passes signals on; `proxyd`
//! and `controld` are the two processes it starts; every other name is a command run
//! through `exec`.

pub mod admin;
pub mod cli;
pub mod commands;
pub mod exit;
pub mod handover;
pub mod layout;
pub mod output;
pub mod pid1;
pub mod pidstate;
pub mod roles;
pub mod supervisor;
pub mod sys;
