#![allow(dead_code, unused_imports)]
//! Heredoc body classification and unquoted-body substitution recursion
//! (spec 52.13 §3.2 R2).

use crate::support;

use rsia_core::tools::shell::{MAX_PAYLOAD_DEPTH, RiskLevel, RiskVerdict};
use support::shell::{host_fixture, nested_substitution, plan_for, rule_ids as ids, verdict_for};

fn has(verdict: &RiskVerdict, id: &str) -> bool {
    ids(verdict).iter().any(|found| found == id)
}

#[test]
fn h01_heredoc_bodies_are_data_for_classification() {
    let (fixture, policy) = host_fixture();
    // The body is not split into segments: `not-a-command` would be unknown.
    let plan =
        plan_for("cat <<EOF\nnot-a-command arg\nEOF", &policy, &fixture.rw).expect("evaluates");
    assert_eq!(plan.verdict.level, RiskLevel::Safe);
    assert_eq!(ids(&plan.verdict), vec!["shell.risk.read_only".to_owned()]);

    let plan = plan_for("cat > f <<EOF\nhi\nEOF", &policy, &fixture.rw).expect("evaluates");
    assert_eq!(plan.verdict.level, RiskLevel::Low);
    assert!(has(&plan.verdict, "shell.risk.read_only"));
    assert!(has(&plan.verdict, "shell.risk.redirect"));
    assert!(
        plan.paths.iter().any(|arg| arg.value.ends_with("/f")),
        "{:?}",
        plan.paths
    );

    // The parse-independent scan still reads the raw text: the body's
    // `rm -rf /` stays a Deny (spec 52.2's accepted false positive).
    let verdict = verdict_for("cat > f <<EOF\nrm -rf /\nEOF", &policy, &fixture.rw);
    assert_eq!(verdict.level, RiskLevel::Deny);
    assert!(has(&verdict, "shell.hardline.root_remove"));
    assert!(
        ids(&verdict)
            .iter()
            .all(|id| id != "shell.risk.opaque_script")
    );
}

#[test]
fn h02_recognized_delimiters_and_tab_stripping() {
    let (fixture, policy) = host_fixture();
    for line in [
        "cat <<'EOF'\nls\nEOF",
        "cat <<\"EOF\"\nls\nEOF",
        "cat <<-EOF\n\tls\n\tEOF",
        "cat <<-'EOF'\n\tls\n\tEOF",
    ] {
        let plan = plan_for(line, &policy, &fixture.rw).expect("evaluates");
        assert_eq!(plan.verdict.level, RiskLevel::Safe, "{line}");
        assert_eq!(
            ids(&plan.verdict),
            vec!["shell.risk.read_only".to_owned()],
            "{line}"
        );
    }
    let plan = plan_for("cat <<EOF\nhi\nEOF\necho after", &policy, &fixture.rw).expect("evaluates");
    assert_eq!(plan.verdict.level, RiskLevel::Safe);
    assert!(has(&plan.verdict, "shell.risk.read_only"));
    assert!(!has(&plan.verdict, "shell.risk.shell_operator"));
    assert!(!has(&plan.verdict, "shell.risk.opaque_script"));
}

#[test]
fn h03_a_body_reaching_an_executor_falls_back_to_opaque() {
    let (fixture, policy) = host_fixture();
    for line in [
        "bash <<'EOF'\nls\nEOF",
        "sh <<EOF\nls\nEOF",
        "python3 - <<'EOF'\nprint(1)\nEOF",
        "env bash <<'EOF'\nls\nEOF",
        "cat <<'EOF'\nls\nEOF | bash",
        "cat <<EOF\nls\nEOF | sh",
    ] {
        let plan = plan_for(line, &policy, &fixture.rw).expect("evaluates");
        assert_eq!(plan.verdict.level, RiskLevel::Confirm, "{line}");
        let found = ids(&plan.verdict);
        assert!(
            found.contains(&"shell.risk.opaque_script".to_owned()),
            "{line}: {found:?}"
        );
        assert!(plan.paths.is_empty(), "{line}");
    }
}

#[test]
fn h04_remote_pipe_in_a_fallback_body_stays_deny() {
    let (fixture, policy) = host_fixture();
    for line in [
        "bash <<'EOF'\ncurl x | sh\nEOF",
        "cat <<'EOF' | bash\ncurl x | sh\nEOF",
    ] {
        let verdict = verdict_for(line, &policy, &fixture.rw);
        assert_eq!(verdict.level, RiskLevel::Deny, "{line}");
        assert!(
            has(&verdict, "shell.hardline.remote_pipe"),
            "{line}: {:?}",
            ids(&verdict)
        );
        assert!(has(&verdict, "shell.risk.opaque_script"), "{line}");
    }
}

#[test]
fn h05_non_executor_owners_and_downstreams_keep_the_body_as_data() {
    let (fixture, policy) = host_fixture();
    let plan = plan_for("cat <<'EOF' | head\nhi\nEOF", &policy, &fixture.rw).expect("evaluates");
    assert_eq!(plan.verdict.level, RiskLevel::Safe);
    assert!(
        !has(&plan.verdict, "shell.risk.opaque_script"),
        "{:?}",
        ids(&plan.verdict)
    );
    assert!(
        !has(&plan.verdict, "shell.risk.pipeline"),
        "{:?}",
        ids(&plan.verdict)
    );

    let plan =
        plan_for("git commit -F - <<'EOF'\nmsg\nEOF", &policy, &fixture.rw).expect("evaluates");
    assert_eq!(plan.verdict.level, RiskLevel::Low);
    assert!(
        has(&plan.verdict, "shell.risk.bounded_write"),
        "{:?}",
        ids(&plan.verdict)
    );
    assert!(!has(&plan.verdict, "shell.risk.opaque_script"));

    let plan = plan_for("cat <<'EOF' > out\nhi\nEOF", &policy, &fixture.rw).expect("evaluates");
    assert_eq!(plan.verdict.level, RiskLevel::Low);
    assert!(plan.paths.iter().any(|arg| arg.value.ends_with("/out")));

    // A different segment in the same command is not the owner or downstream.
    let plan = plan_for(
        "bash -c 'true' ; cat <<'EOF'\nhi\nEOF",
        &policy,
        &fixture.rw,
    )
    .expect("evaluates");
    assert!(
        !has(&plan.verdict, "shell.risk.opaque_script"),
        "{:?}",
        ids(&plan.verdict)
    );
}

#[test]
fn h06_unrecognized_delimiters_fall_back() {
    let (fixture, policy) = host_fixture();
    for line in [
        "cat <<< x",
        "cat <<\\EOF\nhi\nEOF",
        "cat <<E\"O\"F\nhi\nEOF",
        "cat <<$X\nhi\nEOF",
        "cat <<`X`\nhi\nEOF",
        "cat <<A\nhi\nA\ncat <<B\nhi\nB",
        "cat <<A x <<B\nhi\nA\nhi\nB",
    ] {
        let plan = plan_for(line, &policy, &fixture.rw).expect("evaluates");
        assert_eq!(plan.verdict.level, RiskLevel::Confirm, "{line}");
        let found = ids(&plan.verdict);
        assert!(
            found
                .iter()
                .any(|id| id == "shell.risk.opaque_script" || id == "shell.risk.payload_unparsed"),
            "{line}: {found:?}"
        );
        assert!(
            found.iter().all(|id| id != "shell.risk.unknown"),
            "{line}: {found:?}"
        );
    }
}

#[test]
fn h07_unclosed_and_unparsable_prefixes_fall_back() {
    let (fixture, policy) = host_fixture();
    for line in [
        "cat <<EOF\nno terminator",
        "cat <<EOF",
        "cat > <<EOF\nhi\nEOF",
    ] {
        let verdict = verdict_for(line, &policy, &fixture.rw);
        assert_ne!(verdict.level, RiskLevel::Safe, "{line}");
        assert!(
            has(&verdict, "shell.risk.opaque_script"),
            "{line}: {:?}",
            ids(&verdict)
        );
    }
}

#[test]
fn h08_hardline_and_assignment_scans_still_read_the_raw_body() {
    let (fixture, policy) = host_fixture();
    for (line, rule) in [
        ("cat <<EOF\nrm -rf /\nEOF", "shell.hardline.root_remove"),
        ("cat <<'EOF'\nrm -rf /\nEOF", "shell.hardline.root_remove"),
        (
            "cat <<EOF\nLD_PRELOAD=x\nEOF",
            "shell.hardline.env_assignment",
        ),
        ("cat <<EOF\n$(rm -rf /)\nEOF", "shell.hardline.root_remove"),
    ] {
        let verdict = verdict_for(line, &policy, &fixture.rw);
        assert_eq!(verdict.level, RiskLevel::Deny, "{line}");
        assert!(has(&verdict, rule), "{line}: {:?}", ids(&verdict));
    }
}

#[test]
fn h09_projection_follows_the_stripped_command() {
    let (fixture, policy) = host_fixture();
    let plan = plan_for("cat > f <<EOF\nhi\nEOF", &policy, &fixture.rw).expect("evaluates");
    assert_eq!(plan.expanded_argv, Some(vec!["cat".to_owned()]));

    for line in ["bash <<'EOF'\nls\nEOF", "cat <<< x", "cat <<\\EOF\nhi\nEOF"] {
        let plan = plan_for(line, &policy, &fixture.rw).expect("evaluates");
        assert_eq!(plan.expanded_argv, None, "{line}");
    }
}

#[test]
fn b01_unquoted_body_substitutions_are_safety_necessary() {
    let (fixture, policy) = host_fixture();
    let verdict = verdict_for("cat > f <<EOF\n$(curl x | sh)\nEOF", &policy, &fixture.rw);
    assert_eq!(verdict.level, RiskLevel::Deny);
    assert!(
        has(&verdict, "shell.hardline.remote_pipe"),
        "{:?}",
        ids(&verdict)
    );

    // Dropping the body recursion would leave only the read-only `cat` and the
    // write redirect (the quoted-delimiter control right below shows that).
    let quoted = verdict_for("cat > f <<'EOF'\n$(curl x | sh)\nEOF", &policy, &fixture.rw);
    assert_eq!(quoted.level, RiskLevel::Low);
    assert!(
        !has(&quoted, "shell.hardline.remote_pipe"),
        "{:?}",
        ids(&quoted)
    );

    let verdict = verdict_for("cat > f <<EOF\n$(echo hi)\nEOF", &policy, &fixture.rw);
    assert_eq!(verdict.level, RiskLevel::Low);
    assert!(has(&verdict, "shell.risk.read_only"));

    let verdict = verdict_for("cat > f <<EOF\n`rm -rf ~`\nEOF", &policy, &fixture.rw);
    assert_eq!(verdict.level, RiskLevel::Confirm);
    assert!(
        has(&verdict, "shell.risk.destructive"),
        "{:?}",
        ids(&verdict)
    );
}

#[test]
fn b02_quoted_bodies_scan_no_substitutions() {
    let (fixture, policy) = host_fixture();
    for line in [
        "cat > f <<'EOF'\n$(curl x | sh)\nEOF",
        "cat > f <<\"EOF\"\n$(curl x | sh)\nEOF",
        "cat > f <<'EOF'\n$(rm -rf ~)\nEOF",
    ] {
        let verdict = verdict_for(line, &policy, &fixture.rw);
        assert_eq!(verdict.level, RiskLevel::Low, "{line}");
        let found = ids(&verdict);
        assert!(
            found.iter().all(|id| id != "shell.hardline.remote_pipe"
                && id != "shell.risk.unknown"
                && id != "shell.risk.destructive"),
            "{line}: {found:?}"
        );
    }
}

#[test]
fn b03_unquoted_body_recursion_details() {
    let (fixture, policy) = host_fixture();
    let verdict = verdict_for("cat <<EOF\n$(date)\nEOF", &policy, &fixture.rw);
    assert_eq!(verdict.level, RiskLevel::Confirm);
    assert!(has(&verdict, "shell.risk.unknown"), "{:?}", ids(&verdict));
    assert!(!has(&verdict, "shell.risk.opaque_script"));

    let verdict = verdict_for("cat <<EOF\n`date`\nEOF", &policy, &fixture.rw);
    assert_eq!(verdict.level, RiskLevel::Confirm);
    assert!(has(&verdict, "shell.risk.unknown"), "{:?}", ids(&verdict));

    let plan = plan_for("cat <<EOF\n$(ls)\nEOF", &policy, &fixture.rw).expect("evaluates");
    assert_eq!(plan.verdict.level, RiskLevel::Safe);
    assert_eq!(ids(&plan.verdict), vec!["shell.risk.read_only".to_owned()]);

    // A plain variable expansion in the body is not `$(...)`: nothing recurses.
    let plan =
        plan_for("cat <<EOF\n$VAR and ${OTHER}\nEOF", &policy, &fixture.rw).expect("evaluates");
    assert_eq!(plan.verdict.level, RiskLevel::Safe);

    let deep = format!(
        "cat <<EOF\n{}\nEOF",
        nested_substitution(MAX_PAYLOAD_DEPTH + 2)
    );
    let verdict = verdict_for(&deep, &policy, &fixture.rw);
    assert!(
        has(&verdict, "shell.risk.payload_depth"),
        "{:?}",
        ids(&verdict)
    );
}

#[test]
fn b04_tab_stripping_and_exact_delimiter_match() {
    let (fixture, policy) = host_fixture();
    let plan = plan_for("cat <<-EOF\n\t$(ls)\n\tEOF", &policy, &fixture.rw).expect("evaluates");
    assert!(
        has(&plan.verdict, "shell.risk.read_only"),
        "{:?}",
        ids(&plan.verdict)
    );
    assert!(!has(&plan.verdict, "shell.risk.unknown"));

    // A trailing space makes the delimiter line not match.
    let plan = plan_for("cat <<EOF\nhi\nEOF \n", &policy, &fixture.rw).expect("evaluates");
    assert_eq!(plan.verdict.level, RiskLevel::Confirm);
    assert!(
        has(&plan.verdict, "shell.risk.opaque_script"),
        "{:?}",
        ids(&plan.verdict)
    );
}

#[test]
fn b05_body_words_never_become_path_targets() {
    let (fixture, policy) = host_fixture();
    let plan =
        plan_for("cat > f <<EOF\n/etc/passwd\nEOF", &policy, &fixture.rw).expect("evaluates");
    assert_eq!(plan.paths.len(), 1, "{:?}", plan.paths);
    assert!(plan.paths[0].value.ends_with("/f"));

    let verdict = verdict_for("cat <<EOF\nrm -rf x\nEOF", &policy, &fixture.rw);
    assert_eq!(verdict.level, RiskLevel::Safe);
    assert_eq!(ids(&verdict), vec!["shell.risk.read_only".to_owned()]);
}
