//! Start tokens in S7 and S9: an abort at any point never leaves a valid token without a
//! record that leads to its revocation.

mod common;

use common::*;
use controld::run::Ctl;
use controld::state::Issued;
use std::time::Duration;

fn issued(f: &Fakes) -> Issued {
    Issued::read(&f.ctl("secrets/issued.json")).unwrap()
}

/// The tokens of the first person that still work in the fake kernel.
fn live_admin_tokens(f: &Fakes) -> Vec<String> {
    f.w()
        .tokens
        .iter()
        .filter(|t| t.account == admin_account("dev") && !t.revoked)
        .map(|t| t.token.clone())
        .collect()
}

#[test]
fn the_mark_is_written_before_the_token_file() {
    let f = Fakes::new("tok-mark");
    // The token file cannot be written (a directory where its temporary name goes): the
    // run ends right after `init-tenant` printed the token.
    let path = f.ctl("secrets/bootstrap-dev.token");
    let tmp = f.ctl(&format!(
        "secrets/.bootstrap-dev.token.tmp-{}",
        std::process::id()
    ));
    std::fs::create_dir_all(tmp.join("x")).unwrap();
    let e = Ctl::new(f.config()).run().unwrap_err();
    assert_eq!(e.code(), "state.bad_permissions", "{e}");
    let marks = issued(&f);
    assert_eq!(marks.tokens.len(), 1, "the mark is there: {marks:?}");
    assert_eq!(marks.tokens[0].file, "bootstrap-dev.token");
    // The next run issues a new token for the tenant that exists, and S9 revokes it.
    std::fs::remove_dir_all(&tmp).unwrap();
    Ctl::new(f.config())
        .run()
        .unwrap_or_else(|e| panic!("{e}\n{:#?}", f.lines()));
    assert!(issued(&f).tokens.is_empty());
    assert!(!path.exists());
    let w = f.w();
    let cli: Vec<&str> = w
        .kernel_cli
        .iter()
        .map(|c| c[0].as_str())
        .filter(|c| *c != "module")
        .collect();
    assert_eq!(cli[..3], ["init-tenant", "init-tenant", "create-token"]);
    drop(w);
    // The token printed by the first run never reached its file; the second run found it
    // through its mark and revoked it with the new token.
    assert!(
        live_admin_tokens(&f).is_empty(),
        "{:?}",
        live_admin_tokens(&f)
    );
    assert!(f
        .lines()
        .iter()
        .any(|l| l.starts_with("i3cm-start: notice tenant.token_revoked")));
}

#[test]
fn an_expired_start_token_is_replaced() {
    let f = Fakes::new("tok-expired");
    // The run ends after the token file was written: the tenant does not finish syncing.
    f.w().syncing = u32::MAX;
    let mut cfg = f.config();
    cfg.times.healthy = Duration::from_millis(50);
    let e = Ctl::new(cfg).run().unwrap_err();
    assert_eq!(e.code(), "tenant.syncing", "{e}");
    let path = f.ctl("secrets/bootstrap-dev.token");
    let first = std::fs::read_to_string(&path).unwrap();
    assert_eq!(issued(&f).tokens.len(), 1);
    // A long pause: the kernel refuses the token now.
    {
        let mut w = f.w();
        w.syncing = 0;
        for t in w.tokens.iter_mut().filter(|t| t.token == first) {
            t.revoked = true;
        }
    }
    Ctl::new(f.config())
        .run()
        .unwrap_or_else(|e| panic!("{e}\n{:#?}", f.lines()));
    assert!(f
        .lines()
        .iter()
        .any(|l| l.contains("notice tenant.token_replaced")));
    assert!(issued(&f).tokens.is_empty());
    assert!(live_admin_tokens(&f).is_empty(), "{:?}", f.w().tokens);
    let w = f.w();
    assert_eq!(
        w.kernel_cli
            .iter()
            .filter(|c| c[0] == "create-token")
            .count(),
        1
    );
}

#[test]
fn a_token_file_that_is_not_a_token_is_replaced() {
    let f = Fakes::new("tok-garbage");
    f.w().syncing = u32::MAX;
    let mut cfg = f.config();
    cfg.times.healthy = Duration::from_millis(50);
    assert!(Ctl::new(cfg).run().is_err());
    let path = f.ctl("secrets/bootstrap-dev.token");
    let first = std::fs::read_to_string(&path).unwrap();
    std::fs::write(&path, "not a token\n").unwrap();
    f.w().syncing = 0;
    Ctl::new(f.config())
        .run()
        .unwrap_or_else(|e| panic!("{e}\n{:#?}", f.lines()));
    // The lost token is the only one left alive.
    assert_eq!(live_admin_tokens(&f), [first]);
}

#[test]
fn s7_waits_while_the_tenant_syncs() {
    let f = Fakes::new("tok-sync");
    f.w().syncing = 3;
    Ctl::new(f.config())
        .run()
        .unwrap_or_else(|e| panic!("{e}\n{:#?}", f.lines()));
    assert!(live_admin_tokens(&f).is_empty());
}
