use flux_policy_tester::fuzzer::{FuzzConfig, PolicyFuzzer};
use flux_policy_tester::suite::parse_suite_str;
use flux_policy_tester::*;
use std::path::Path;

fn violates_and_returns_zero() -> Vec<u8> {
    assemble("MOVI R1, 1\nMOVI R0, 8\nSYSCALL\nMOVI R0, 0\nHALT").unwrap()
}

fn input_passes(policy: &[u8]) -> bool {
    PolicyTester::new(policy, 1000)
        .test_input("x", 0, "", "", "")
        .passed
}

#[test]
fn a_violation_that_returns_allow_fails() {
    let p = violates_and_returns_zero();
    let mut t = PolicyTester::new(&p, 1000);
    assert!(!t.test_input("x", 0, "", "", "").passed);
    assert!(!t.test_adversarial("x", "", "").passed);
    assert!(!t.test_conservation_bounds(&["x"], 1000, 1000).passed);
    let s = PolicyFuzzer::new(&p, FuzzConfig::default()).fuzz(5);
    assert_eq!((s.allows, s.violations), (0, 5));
}

#[test]
fn a_policy_that_never_reaches_halt_is_not_a_pass() {
    // empty, falls off the end, truncated MOVI, jump past the end
    for p in [
        vec![],
        vec![0x00],
        vec![0x2B, 0],
        vec![0x04, 0, 99, 0, 0x80],
    ] {
        assert!(!input_passes(&p), "{p:?}");
    }
}

#[test]
fn what_the_vm_does_not_implement_is_an_error() {
    let bad_syscall = assemble("MOVI R0, 9\nSYSCALL\nMOVI R0, 0\nHALT").unwrap();
    assert!(!input_passes(&bad_syscall));
    for p in [
        vec![0x21, 1, 0x80],                         // POP on an empty stack
        vec![0x22, 0x80],                            // DUP on an empty stack
        vec![0x28, 0x80],                            // RET with no call
        vec![0x01, 0, 99, 0x80],                     // register 99
        vec![0x2B, 1, 0xFF, 0xFF, 0x03, 0, 1, 0x80], // STORE past memory
    ] {
        assert!(!input_passes(&p), "{p:?}");
    }
}

#[test]
fn no_inputs_is_not_within_bounds() {
    let p = assemble("HALT").unwrap();
    assert!(
        !PolicyTester::new(&p, 1)
            .test_conservation_bounds(&[], 1, 10)
            .passed
    );
}

#[test]
fn a_suite_with_no_cases_does_not_pass() {
    let c = parse_suite_str("suite: empty\n", Path::new("e.yaml")).unwrap();
    let r = run_suite(&c, &assemble("HALT").unwrap());
    assert!(r.failed > 0);
    assert!(!r.conservation_passed);
}

#[test]
fn a_suite_the_parser_does_not_understand_is_rejected() {
    for y in [
        "tets:\n  - input: a\n",
        "tests: nope\n",
        "tests:\n  - input: a\n    expect: {action: 1}\n",
        "adversarial:\n  - input: a\n    expected: block\n",
        "adversarial:\n  - input: a\n    expected: {action: 1, reason: x}\n",
        "tests:\n  - input: a\n    expected: 4294967296\n",
        "conservation:\n  max_steps: -1\n",
    ] {
        assert!(parse_suite_str(y, Path::new("s.yaml")).is_err(), "{y}");
    }
}

#[test]
fn the_assembler_rejects_immediates_it_cannot_encode() {
    for src in [
        "MOVI R0, -1",
        "MOVI R0, 70000",
        "MOVI R0",
        "x:\nMOVI R0, x",
        "JZ R0, 40000",
    ] {
        assert!(assemble(src).is_err(), "{src}");
    }
    let far = format!("JMP end\n{}end:\nHALT", "NOP\n".repeat(40_000));
    assert!(assemble(&far).is_err());
    assert!(assemble("MOVI R0, 65535\nHALT").is_ok());
}

#[test]
fn coverage_counts_only_executed_opcodes() {
    // HALT runs; the INC after it never does, and 0x01 is only an operand.
    let p = vec![0x2B, 1, 0, 0, 0x80, 0x0E, 1];
    let s = PolicyFuzzer::new(&p, FuzzConfig::default()).fuzz(3);
    assert_eq!(s.opcodes_seen, vec![0x2B, 0x80]);
}

#[test]
fn long_multibyte_vocabulary_does_not_panic() {
    let config = FuzzConfig {
        output_vocab: vec!["€".repeat(40)],
        output_text_length: (100, 100),
        seed: Some(1),
        ..Default::default()
    };
    let p = assemble("HALT").unwrap();
    assert_eq!(PolicyFuzzer::new(&p, config).fuzz(2).total_runs, 2);
}
