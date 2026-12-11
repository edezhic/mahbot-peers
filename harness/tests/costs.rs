//! The measurement the split between the two runs was made from: what each case the standard run
//! holds costs on its own, most expensive first, and which capabilities only a slow case witnesses.

use mahbot_peers_harness::inventory::{CASE_BOUND, Witness, capabilities, serial_costs};
use mahbot_peers_harness::witnesses;
use std::collections::BTreeSet;

#[test]
#[ignore = "a measurement, not a check: started on purpose"]
fn the_serial_cost_of_every_standard_case() {
    let mut costs = serial_costs(&witnesses::standard(), CASE_BOUND);
    costs.sort_by_key(|(_, took)| std::cmp::Reverse(*took));
    for (id, took) in &costs {
        println!("{:>8.3} s  {id}", took.as_secs_f64());
    }
    let unanswered: Vec<&str> = costs
        .iter()
        .filter(|(_, took)| *took >= CASE_BOUND)
        .map(|(id, _)| *id)
        .collect();
    assert!(
        unanswered.is_empty(),
        "these cases did not answer within the bound: {unanswered:?}"
    );
}

#[test]
#[ignore = "a listing, not a check: started on purpose"]
fn the_capabilities_only_a_slow_case_witnesses() {
    let standard = capabilities_of(&witnesses::standard());
    let slow_only: Vec<&str> = capabilities_of(&witnesses::slow())
        .difference(&standard)
        .copied()
        .collect();
    let inventory = capabilities();
    println!(
        "{} capability ids, {} with no case on this host, {} witnessed only by a slow case:",
        inventory.len(),
        inventory
            .iter()
            .filter(|entry| entry.unproducible.is_some())
            .count(),
        slow_only.len()
    );
    for capability in &slow_only {
        println!("  {capability}");
    }
}

fn capabilities_of(witnesses: &[Witness]) -> BTreeSet<&'static str> {
    witnesses
        .iter()
        .flat_map(|witness| witness.capabilities.iter().copied())
        .collect()
}
