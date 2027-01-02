#![allow(dead_code, unused_imports)]
//! Startup cleanup of residual spill directories (spec 52.3 §3.2 item 5).

#![cfg(unix)]

use crate::support;

use support::{config, paths, temp_root};

#[tokio::test]
async fn prepare_clears_residual_spill_directories() {
    let temp = temp_root();
    let layout = paths(&temp);
    let base = layout.root.join("tmp").join("spill");
    let old_turn = base.join("old-turn");
    std::fs::create_dir_all(&old_turn).expect("residual turn dir");
    std::fs::write(old_turn.join("x.log"), b"x").expect("residual spill file");
    std::fs::write(base.join("stray.txt"), b"s").expect("stray residual file");
    let config = config(&temp, layout.socket.clone());

    let _prepared = rsia_daemon::prepare(&config)
        .await
        .expect("prepare succeeds");

    assert!(!old_turn.exists(), "a residual turn dir is removed");
    assert!(
        !base.join("stray.txt").exists(),
        "a stray residual entry is removed"
    );
    assert!(base.is_dir(), "the spill base itself stays");
    assert!(
        std::fs::read_dir(&base)
            .expect("read the spill base")
            .next()
            .is_none(),
        "the spill base is empty after startup"
    );
    let log = std::fs::read_to_string(config.paths.logs.join("daemon.log"))
        .expect("the daemon log is readable");
    assert!(log.contains("spill.cleanup removed=2"), "{log}");
}
