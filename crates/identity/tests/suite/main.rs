//! The tests that need a store, in one program: every test of every module runs at once.
//!
//! A new file is declared here and its `cases` are added to the list. `unit::layout` fails
//! when a file is forgotten.

#[path = "../common/mod.rs"]
mod common;

mod access;
mod account;
mod admin_factor;
mod api;
mod attribute;
mod authorize;
mod backup;
mod bootstrap;
mod brand;
mod cleanup;
mod client;
mod cluster;
mod consent;
#[cfg(feature = "console")]
mod console;
mod contract;
mod delegate;
mod device;
mod document;
mod event;
mod exchange;
mod factor;
mod factors;
mod forgot;
mod grant;
mod introspect;
mod key;
mod limiter;
mod link;
mod login;
mod logout;
mod logout_notice;
mod mail;
mod mailbox;
mod management;
mod metric;
mod oauth;
mod passkey;
mod passkey_login;
mod provider;
mod refresh;
mod reseal;
mod resource;
mod rotation;
mod rust_client;
mod second_factor;
mod security;
mod server;
mod session;
mod sign_up;
mod store;
mod throttle;
mod token;
mod totp;
mod user;
mod userinfo;
mod webhook;

fn main() -> std::process::ExitCode {
    // SAFETY: no other thread exists yet, so none can read the environment meanwhile.
    //
    // Hiqlite waits five seconds at every start of a cluster node, to catch a node of an old
    // version during an upgrade. Its own tests turn that off with the same variable.
    unsafe { std::env::set_var("HQL_DISABLE_COLD_RESTART_GUARD", "true") };

    let cases = [
        access::cases(),
        account::cases(),
        admin_factor::cases(),
        api::cases(),
        attribute::cases(),
        authorize::cases(),
        backup::cases(),
        bootstrap::cases(),
        brand::cases(),
        cleanup::cases(),
        client::cases(),
        consent::cases(),
        #[cfg(feature = "console")]
        console::cases(),
        contract::cases(),
        delegate::cases(),
        device::cases(),
        document::cases(),
        event::cases(),
        exchange::cases(),
        factor::cases(),
        factors::cases(),
        forgot::cases(),
        grant::cases(),
        introspect::cases(),
        key::cases(),
        limiter::cases(),
        link::cases(),
        login::cases(),
        logout::cases(),
        logout_notice::cases(),
        mail::cases(),
        mailbox::cases(),
        management::cases(),
        metric::cases(),
        oauth::cases(),
        passkey::cases(),
        passkey_login::cases(),
        provider::cases(),
        refresh::cases(),
        reseal::cases(),
        resource::cases(),
        rotation::cases(),
        rust_client::cases(),
        second_factor::cases(),
        security::cases(),
        server::cases(),
        session::cases(),
        sign_up::cases(),
        store::cases(),
        throttle::cases(),
        token::cases(),
        totp::cases(),
        user::cases(),
        userinfo::cases(),
        webhook::cases(),
    ];

    let clusters = [cluster::trials(), backup::trials(), reseal::trials()];

    common::run(
        cases.into_iter().flatten().collect(),
        clusters.into_iter().flatten().collect(),
    )
}
