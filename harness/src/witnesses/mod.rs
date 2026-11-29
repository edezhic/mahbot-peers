//! The recorded cases.
//!
//! Each case is a plain function returning `Result<(), String>`, and the tables
//! below are the one place a case is listed. The summary check in
//! `tests/summary.rs` runs the whole table through the inventory check, so a
//! failure names the case that failed; there are no per-case `#[test]` wrappers
//! to keep in step with it.
//!
//! Cases that need the transport drive it on a current-thread runtime with no
//! timer or I/O driver, and the harness's `tokio` has no `time` feature, so a
//! timer sleep does not compile and a wall-clock wait cannot pass quietly.
//!
//! The cases are grouped by the seam they exercise. Each is `pub(crate)` and
//! reached only through the tables below, so a case that is not in one of them is
//! an unused function and fails the lint gate.
//!
//! Some cases are per platform: a case about unix mode bits or a macOS extended
//! access entry cannot run on a host that has neither, and the inventory then
//! records the capability as unproducible with the procedure that produces it. The
//! tables are composed for the host rather than silently shortened, so what this
//! host cannot produce is named as unreachable, with what to do about it.

use crate::inventory::Witness;

mod actions;
mod beacon;
mod binding;
mod checks;
mod clock;
mod connection;
mod identity;
mod link;
mod machines;
mod messages;
mod peer;
mod presence;
mod rights;
mod server;
mod support;
mod transfers;
mod transport;
mod traverse;

/// Every recorded case this host can run, and the capability it speaks for.
#[must_use]
pub fn witnesses() -> Vec<Witness> {
    let mut all = WITNESSES.to_vec();
    all.extend_from_slice(UNIX_WITNESSES);
    all.extend_from_slice(MACOS_WITNESSES);
    all
}

/// The cases that need unix modes, links and ownership.
#[cfg(unix)]
pub const UNIX_WITNESSES: &[Witness] = &[
    Witness {
        id: "key_file_refuses_other_readers",
        capabilities: &["library.identity.key_file.insecure_file"],
        case: identity::key_file_refuses_other_readers,
    },
    Witness {
        id: "the_audit_is_written_before_the_record_changes",
        capabilities: &["library.peer.audit.before_effect"],
        case: rights::the_audit_is_written_before_the_record_changes,
    },
    Witness {
        id: "unix_account_names_are_exact",
        capabilities: &["library.identity.access.unix_account_names"],
        case: identity::unix_account_names_are_exact,
    },
    Witness {
        id: "peer_record_refuses_other_readers",
        capabilities: &["library.peer.record.insecure_file"],
        case: peer::peer_record_refuses_other_readers,
    },
    Witness {
        id: "peer_record_refuses_other_writers",
        capabilities: &["library.peer.record.insecure_directory"],
        case: peer::peer_record_refuses_other_writers,
    },
    Witness {
        id: "peer_record_creates_a_private_directory",
        capabilities: &["library.peer.record.private_directory"],
        case: peer::peer_record_creates_a_private_directory,
    },
    Witness {
        id: "peer_record_opens_a_read_only_directory",
        capabilities: &["library.peer.record.opens_read_only"],
        case: peer::peer_record_opens_a_read_only_directory,
    },
    Witness {
        id: "peer_record_refuses_a_symlinked_directory",
        capabilities: &["library.peer.record.symlinked_directory"],
        case: peer::peer_record_refuses_a_symlinked_directory,
    },
    Witness {
        id: "a_missing_records_directory_is_a_fault_not_a_decision",
        capabilities: &["library.peer.record.missing_directory"],
        case: peer::a_missing_records_directory_is_a_fault_not_a_decision,
    },
    Witness {
        id: "a_fault_of_the_moment_is_retried_inside_the_service",
        capabilities: &["library.peer.inbox.deferrable_fault_retried"],
        case: messages::a_fault_of_the_moment_is_retried_inside_the_service,
    },
    Witness {
        id: "a_decision_outlives_its_round",
        capabilities: &["library.peer.inbox.decision_outlives_its_round"],
        case: transfers::a_decision_outlives_its_round,
    },
    Witness {
        id: "the_audit_is_private_to_the_account",
        capabilities: &["library.peer.audit.private"],
        case: rights::the_audit_is_private_to_the_account,
    },
    Witness {
        id: "the_audit_rechecks_privacy_on_every_append",
        capabilities: &["library.peer.audit.private_on_write"],
        case: rights::the_audit_rechecks_privacy_on_every_append,
    },
    Witness {
        id: "an_unreadable_record_is_not_an_unpaired_machine",
        capabilities: &["library.peer.connect.unreadable_record"],
        case: connection::an_unreadable_record_is_not_an_unpaired_machine,
    },
    Witness {
        id: "a_message_file_is_private_to_the_account",
        capabilities: &["library.peer.messages.private"],
        case: messages::a_message_file_is_private_to_the_account,
    },
    Witness {
        id: "a_queue_that_cannot_be_written_is_retried_and_a_record_that_cannot_be_read_ends",
        capabilities: &[
            "library.peer.inbox.deferrable_fault_retried",
            "library.peer.messages.service_reports_a_broken_queue",
        ],
        case: messages::a_queue_that_cannot_be_written_is_retried_and_a_record_that_cannot_be_read_ends,
    },
    Witness {
        id: "an_action_file_is_private_to_the_account",
        capabilities: &["library.peer.actions.private"],
        case: actions::memory::an_action_file_is_private_to_the_account,
    },
    Witness {
        id: "an_untraceable_unknown_names_both_outcomes",
        capabilities: &["library.peer.actions.untraced"],
        case: actions::memory::an_untraceable_unknown_names_both_outcomes,
    },
    // The record fault these three need is an operating-system refusal of a record's path, which
    // a unix host answers as an I/O fault. Whether a Windows host does the same is unverified —
    // this workspace has no Windows host — so the deferral is not claimed there, and
    // `platform_capabilities` records that, with the procedure that produces the fault.
    Witness {
        id: "a_transient_record_fault_defers_the_dial",
        capabilities: &["library.peer.connect.transient_record"],
        case: connection::a_transient_record_fault_defers_the_dial,
    },
    Witness {
        id: "a_transient_record_fault_keeps_the_connection",
        capabilities: &["library.peer.connect.transient_record_live"],
        case: connection::a_transient_record_fault_keeps_the_connection,
    },
    Witness {
        id: "a_transient_record_fault_defers_an_action",
        capabilities: &["library.peer.actions.deferred_record"],
        case: actions::link::a_transient_record_fault_defers_an_action,
    },
];

/// Nothing on a host without unix modes; `platform_capabilities` records the case
/// as unproducible here, with the procedure that produces the file states.
#[cfg(not(unix))]
pub const UNIX_WITNESSES: &[Witness] = &[];

/// The cases that need an extended access list.
#[cfg(target_os = "macos")]
pub const MACOS_WITNESSES: &[Witness] = &[
    Witness {
        id: "key_file_refuses_an_extended_entry",
        capabilities: &["library.identity.key_file.extended_acl"],
        case: identity::key_file_refuses_an_extended_entry,
    },
    Witness {
        id: "key_file_refuses_a_sharing_root",
        capabilities: &["library.identity.key_file.root_access_list"],
        case: identity::key_file_refuses_a_sharing_root,
    },
];

/// Nothing on a host without extended access lists; `platform_capabilities` records
/// the case as unproducible here, with the procedure that produces the file state.
#[cfg(not(target_os = "macos"))]
pub const MACOS_WITNESSES: &[Witness] = &[];

/// Every recorded case every host runs, and the capability it speaks for.
const WITNESSES: &[Witness] = &[
    Witness {
        id: "identity_fingerprint_is_spki",
        capabilities: &["library.identity.spki_fingerprint"],
        case: identity::identity_fingerprint_is_spki,
    },
    Witness {
        id: "identities_are_distinct",
        capabilities: &["library.identity.distinct"],
        case: identity::identities_are_distinct,
    },
    Witness {
        id: "pinned_handshake",
        capabilities: &["library.tls.pinned_handshake"],
        case: transport::pinned_handshake,
    },
    Witness {
        id: "untrusted_peer_is_refused",
        capabilities: &["library.tls.untrusted_peer_refused"],
        case: transport::untrusted_peer_is_refused,
    },
    Witness {
        id: "beacon_alpn_is_its_own",
        capabilities: &["library.beacon.alpn"],
        case: beacon::beacon_alpn_is_its_own,
    },
    Witness {
        id: "two_clients_find_each_other",
        capabilities: &["library.beacon.lookup"],
        case: beacon::two_clients_find_each_other,
    },
    Witness {
        id: "observed_address_is_the_peer_path",
        capabilities: &["library.beacon.address"],
        case: beacon::observed_address_is_the_peer_path,
    },
    Witness {
        id: "beacon_restart_forgets_and_recovers",
        capabilities: &["library.beacon.state_volatile"],
        case: beacon::beacon_restart_forgets_and_recovers,
    },
    Witness {
        id: "registration_is_bound_to_the_caller_key",
        capabilities: &["library.beacon.register_identity"],
        case: beacon::registration_is_bound_to_the_caller_key,
    },
    Witness {
        id: "registration_ttl_is_the_beacons_housekeeping",
        capabilities: &["library.beacon.register_ttl"],
        case: beacon::registration_ttl_is_the_beacons_housekeeping,
    },
    Witness {
        id: "introduction_is_signed_by_its_sender",
        capabilities: &["library.beacon.introduction_authenticated"],
        case: beacon::introduction_is_signed_by_its_sender,
    },
    Witness {
        id: "beacon_relays_introductions_live_only",
        capabilities: &["library.beacon.introduction_live_only"],
        case: beacon::beacon_relays_introductions_live_only,
    },
    Witness {
        id: "introduction_payload_is_opaque_to_the_beacon",
        capabilities: &["library.beacon.introduction_opaque"],
        case: beacon::introduction_payload_is_opaque_to_the_beacon,
    },
    Witness {
        id: "introduction_size_limit",
        capabilities: &["library.beacon.payload_limit"],
        case: beacon::introduction_size_limit,
    },
    Witness {
        id: "closed_message_set_refuses_unknown_kinds",
        capabilities: &["library.beacon.wire_closed"],
        case: beacon::closed_message_set_refuses_unknown_kinds,
    },
    Witness {
        id: "version_mismatch_is_explicit",
        capabilities: &["library.beacon.wire_version"],
        case: beacon::version_mismatch_is_explicit,
    },
    Witness {
        id: "impostor_beacon_gives_no_answers",
        capabilities: &["library.beacon.pin"],
        case: beacon::impostor_beacon_gives_no_answers,
    },
    Witness {
        id: "unauthenticated_caller_gets_nothing",
        capabilities: &["library.beacon.auth"],
        case: beacon::unauthenticated_caller_gets_nothing,
    },
    Witness {
        id: "beacon_starts_and_stops",
        capabilities: &["harness.beacon.in_process_server"],
        case: beacon::beacon_starts_and_stops,
    },
    Witness {
        id: "addresses_round_trip",
        capabilities: &["library.beacon.address_codec"],
        case: beacon::addresses_round_trip,
    },
    Witness {
        id: "a_dead_beacon_is_noticed",
        capabilities: &["library.beacon.session_liveness"],
        case: beacon::a_dead_beacon_is_noticed,
    },
    Witness {
        id: "a_stalled_stream_is_refused",
        capabilities: &["library.beacon.exchange_bounded"],
        case: beacon::a_stalled_stream_is_refused,
    },
    Witness {
        id: "deadlines_are_ordered",
        capabilities: &["library.beacon.deadline_ordering"],
        case: beacon::deadlines_are_ordered,
    },
    Witness {
        id: "a_stalled_handshake_gives_its_place_back",
        capabilities: &["library.beacon.handshake_bounded"],
        case: beacon::a_stalled_handshake_gives_its_place_back,
    },
    Witness {
        id: "the_beacon_advertises_only_what_it_serves",
        capabilities: &["server.transport_advertisement"],
        case: server::the_beacon_advertises_only_what_it_serves,
    },
    Witness {
        id: "a_recipient_that_never_reads_does_not_stall_the_sender",
        capabilities: &["library.beacon.relay_bounded"],
        case: beacon::a_recipient_that_never_reads_does_not_stall_the_sender,
    },
    Witness {
        id: "server_config_parse",
        capabilities: &["server.config"],
        case: server::config_parse,
    },
    Witness {
        id: "server_connection_cap",
        capabilities: &["server.connection_cap"],
        case: server::connection_cap,
    },
    Witness {
        id: "endpoint_from_injected_seams",
        capabilities: &["library.net.injected_seams"],
        case: transport::endpoint_from_injected_seams,
    },
    Witness {
        id: "idle_timeout_bounds",
        capabilities: &["library.net.idle_timeout_bounds"],
        case: transport::idle_timeout_bounds,
    },
    Witness {
        id: "default_idle_timeout_applies",
        capabilities: &["library.net.default_idle_timeout"],
        case: transport::default_idle_timeout_applies,
    },
    Witness {
        id: "keep_alive_holds_a_quiet_connection",
        capabilities: &["library.net.keep_alive"],
        case: transport::keep_alive_holds_a_quiet_connection,
    },
    Witness {
        id: "alpn_mismatch_is_refused",
        capabilities: &["library.tls.alpn"],
        case: transport::alpn_mismatch_is_refused,
    },
    Witness {
        id: "inventory_check_is_two_way",
        capabilities: &["harness.check.inventory_two_way"],
        case: checks::inventory_check_is_two_way,
    },
    Witness {
        id: "procedures_are_runnable",
        capabilities: &["harness.inventory.procedures_are_runnable"],
        case: checks::procedures_are_runnable,
    },
    Witness {
        id: "invariant_check_is_two_way",
        capabilities: &["harness.check.invariant_two_way"],
        case: checks::invariant_check_is_two_way,
    },
    Witness {
        id: "ambient_forms_are_caught",
        capabilities: &["harness.invariant.ambient_forms"],
        case: checks::ambient_forms_are_caught,
    },
    Witness {
        id: "global_state_forms_are_caught",
        capabilities: &["harness.invariant.global_state_forms"],
        case: checks::global_state_forms_are_caught,
    },
    Witness {
        id: "the_transfer_invariants_are_two_way",
        capabilities: &[
            "harness.invariant.transfer_permission",
            "harness.invariant.transfer_name",
        ],
        case: checks::the_transfer_invariants_are_two_way,
    },
    Witness {
        id: "machines_are_distinct",
        capabilities: &["harness.machine.disjoint_roots_and_identities"],
        case: machines::machines_are_distinct,
    },
    Witness {
        id: "foreign_root_is_refused",
        capabilities: &["harness.machine.root_isolation"],
        case: machines::foreign_root_is_refused,
    },
    Witness {
        id: "machines_are_disposed_independently",
        capabilities: &["harness.machine.independent_disposal"],
        case: machines::machines_are_disposed_independently,
    },
    Witness {
        id: "dead_root_is_refused",
        capabilities: &["harness.machine.dead_root_refused"],
        case: machines::dead_root_is_refused,
    },
    Witness {
        id: "machine_handle_names_no_path",
        capabilities: &["harness.machine.no_path_on_handle"],
        case: machines::machine_handle_names_no_path,
    },
    Witness {
        id: "addresses_are_exclusive",
        capabilities: &["harness.link.address_exclusivity"],
        case: link::addresses_are_exclusive,
    },
    Witness {
        id: "link_applies_scripted_faults",
        capabilities: &["harness.link.scripted_faults"],
        case: link::link_applies_scripted_faults,
    },
    Witness {
        id: "clock_never_goes_back",
        capabilities: &["harness.clock.monotonic"],
        case: clock::clock_never_goes_back,
    },
    Witness {
        id: "clock_fires_each_deadline_at_its_instant",
        capabilities: &["harness.clock.deadline_order"],
        case: clock::clock_fires_each_deadline_at_its_instant,
    },
    Witness {
        id: "a_spinning_case_is_stopped",
        capabilities: &["harness.clock.poll_budget"],
        case: clock::a_spinning_case_is_stopped,
    },
    Witness {
        id: "a_runaway_walk_is_stopped",
        capabilities: &["harness.clock.walk_is_bounded"],
        case: clock::a_runaway_walk_is_stopped,
    },
    Witness {
        id: "drive_bounds_a_parked_await",
        capabilities: &["harness.clock.drive_bounds_await"],
        case: clock::drive_bounds_a_parked_await,
    },
    Witness {
        id: "concurrent_dialers_pair_correctly",
        capabilities: &["harness.connect.concurrent_dialers"],
        case: transport::concurrent_dialers_pair_correctly,
    },
    Witness {
        id: "retry_after_an_abandoned_attempt",
        capabilities: &["harness.connect.retry_after_abandoned"],
        case: transport::retry_after_an_abandoned_attempt,
    },
    Witness {
        id: "retry_after_a_timeout",
        capabilities: &["harness.connect.retry_after_timeout"],
        case: transport::retry_after_a_timeout,
    },
    Witness {
        id: "closed_custom_endpoint_is_reported",
        capabilities: &["harness.connect.custom_endpoint"],
        case: transport::closed_custom_endpoint_is_reported,
    },
    Witness {
        id: "oversized_datagram_is_dropped",
        capabilities: &["harness.link.oversized_datagram_dropped"],
        case: link::oversized_datagram_is_dropped,
    },
    Witness {
        id: "link_trace_is_reproducible",
        capabilities: &["harness.link.seeded_reproducibility"],
        case: link::link_trace_is_reproducible,
    },
    Witness {
        id: "machine_address_can_change",
        capabilities: &["harness.link.address_change"],
        case: transport::machine_address_can_change,
    },
    Witness {
        id: "connect_times_out_on_a_dead_link",
        capabilities: &["harness.connect.dead_link_times_out"],
        case: transport::connect_times_out_on_a_dead_link,
    },
    Witness {
        id: "transport_timer_follows_clock",
        capabilities: &["harness.clock.drives_transport_timers"],
        case: transport::transport_timer_follows_clock,
    },
    Witness {
        id: "simulations_share_no_state",
        capabilities: &["harness.sim.no_shared_state"],
        case: machines::simulations_share_no_state,
    },
    Witness {
        id: "key_file_is_one_identity_per_root",
        capabilities: &["library.identity.key_file.one_identity_per_root"],
        case: identity::key_file_is_one_identity_per_root,
    },
    Witness {
        id: "key_file_is_created_once_under_race",
        capabilities: &["library.identity.key_file.created_once"],
        case: identity::key_file_is_created_once_under_race,
    },
    Witness {
        id: "key_file_refuses_a_broken_key",
        capabilities: &["library.identity.key_file.malformed"],
        case: identity::key_file_refuses_a_broken_key,
    },
    Witness {
        id: "unix_rule_is_exact",
        capabilities: &["library.identity.access.unix_rule"],
        case: identity::unix_rule_is_exact,
    },
    Witness {
        id: "extended_access_rule_is_exact",
        capabilities: &["library.identity.access.extended_rule"],
        case: identity::extended_access_rule_is_exact,
    },
    Witness {
        id: "windows_dacl_rule_is_exact",
        capabilities: &["library.identity.access.dacl_rule"],
        case: identity::windows_dacl_rule_is_exact,
    },
    Witness {
        id: "one_rendering_round_trips",
        capabilities: &["library.identity.one_rendering"],
        case: identity::one_rendering_round_trips,
    },
    Witness {
        id: "no_key_rotation_is_proven",
        capabilities: &["harness.invariant.no_key_rotation"],
        case: identity::no_key_rotation_is_proven,
    },
    Witness {
        id: "own_identity_is_refused",
        capabilities: &["library.tls.own_identity_refused"],
        case: transport::own_identity_is_refused,
    },
    Witness {
        id: "handshake_value_is_the_pinned_bytes",
        capabilities: &["library.tls.pinned_value"],
        case: transport::handshake_value_is_the_pinned_bytes,
    },
    Witness {
        id: "peer_record_round_trips",
        capabilities: &["library.peer.record.round_trip"],
        case: peer::peer_record_round_trips,
    },
    Witness {
        id: "peer_record_requires_its_root",
        capabilities: &["library.peer.record.root_required"],
        case: peer::peer_record_requires_its_root,
    },
    Witness {
        id: "peer_record_drops_expired_attempts",
        capabilities: &["library.peer.record.drops_expired_attempts"],
        case: peer::peer_record_drops_expired_attempts,
    },
    Witness {
        id: "peer_record_refuses_garbage",
        capabilities: &["library.peer.record.malformed"],
        case: peer::peer_record_refuses_garbage,
    },
    Witness {
        id: "peer_record_reads_unknown_fields",
        capabilities: &["library.peer.record.additive"],
        case: peer::peer_record_reads_unknown_fields,
    },
    Witness {
        id: "peer_record_never_unpairs",
        capabilities: &["library.peer.record.never_unpairs"],
        case: peer::peer_record_never_unpairs,
    },
    Witness {
        id: "peer_record_survives_restart",
        capabilities: &["library.peer.record.survives_restart"],
        case: peer::peer_record_survives_restart,
    },
    Witness {
        id: "peer_record_reload_sees_another_process",
        capabilities: &["library.peer.record.self_update_reload"],
        case: peer::peer_record_reload_sees_another_process,
    },
    Witness {
        id: "a_held_record_lock_is_a_fault_not_a_decision",
        capabilities: &["library.peer.record.lock"],
        case: peer::a_held_record_lock_is_a_fault_not_a_decision,
    },
    Witness {
        id: "a_person_write_that_cannot_have_the_lock_writes_nothing",
        capabilities: &["library.peer.record.person_write_locked_writes_nothing"],
        case: rights::a_person_write_that_cannot_have_the_lock_writes_nothing,
    },
    Witness {
        id: "a_record_keeps_which_address_answered_with_another_key",
        capabilities: &["library.peer.record.disproved"],
        case: peer::a_record_keeps_which_address_answered_with_another_key,
    },
    Witness {
        id: "a_proof_beats_an_older_disproof",
        capabilities: &["library.peer.record.proof_beats_a_disproof"],
        case: peer::a_proof_beats_an_older_disproof,
    },
    Witness {
        id: "a_fact_beyond_the_held_bound_is_dropped",
        capabilities: &["library.peer.record.held_facts_bounded"],
        case: peer::a_fact_beyond_the_held_bound_is_dropped,
    },
    Witness {
        id: "a_disproved_address_a_record_holds_twice_is_not_dialled",
        capabilities: &["library.peer.record.disproved_is_disjoint_at_read"],
        case: peer::a_disproved_address_a_record_holds_twice_is_not_dialled,
    },
    Witness {
        id: "a_remembered_address_carries_its_moment",
        capabilities: &["library.peer.record.address_moment"],
        case: peer::a_remembered_address_carries_its_moment,
    },
    Witness {
        id: "an_ending_without_a_term_is_not_a_record",
        capabilities: &["library.peer.record.ending_without_term"],
        case: peer::an_ending_without_a_term_is_not_a_record,
    },
    Witness {
        id: "peer_record_refuses_an_oversized_write",
        capabilities: &["library.peer.record.oversized_write"],
        case: peer::peer_record_refuses_an_oversized_write,
    },
    Witness {
        id: "the_record_holds_many_pairs_at_their_largest",
        capabilities: &["library.peer.record.cap"],
        case: peer::the_record_holds_many_pairs_at_their_largest,
    },
    Witness {
        id: "peer_record_drops_an_empty_attempt",
        capabilities: &["library.peer.record.empty_attempt"],
        case: peer::peer_record_drops_an_empty_attempt,
    },
    Witness {
        id: "pairing_computes_one_string",
        capabilities: &["library.peer.pairing.same_string"],
        case: peer::pairing_computes_one_string,
    },
    Witness {
        id: "pairing_records_only_after_both_confirm",
        capabilities: &["library.peer.pairing.both_confirm"],
        case: peer::pairing_records_only_after_both_confirm,
    },
    Witness {
        id: "pairing_is_repeatable_until_both_hold",
        capabilities: &["library.peer.pairing.one_sided"],
        case: peer::pairing_is_repeatable_until_both_hold,
    },
    Witness {
        id: "pairing_refuses_own_identity",
        capabilities: &["library.peer.pairing.own_identity"],
        case: peer::pairing_refuses_own_identity,
    },
    Witness {
        id: "pairing_closes_after_three_rejections",
        capabilities: &["library.peer.pairing.attempt_limit"],
        case: peer::pairing_closes_after_three_rejections,
    },
    Witness {
        id: "pairing_attempt_expires",
        capabilities: &["library.peer.pairing.attempt_expiry"],
        case: peer::pairing_attempt_expires,
    },
    Witness {
        id: "pairing_failure_leaves_no_attempt",
        capabilities: &["library.peer.pairing.failure_leaves_no_attempt"],
        case: peer::pairing_failure_leaves_no_attempt,
    },
    Witness {
        id: "pairing_payload_never_carries_the_string",
        capabilities: &["library.peer.pairing.string_not_carried"],
        case: peer::pairing_payload_never_carries_the_string,
    },
    Witness {
        id: "pairing_ignores_a_foreign_opening",
        capabilities: &["library.peer.pairing.foreign_opening"],
        case: peer::pairing_ignores_a_foreign_opening,
    },
    Witness {
        id: "pairing_respond_waits_for_its_peer",
        capabilities: &["library.peer.pairing.respond_waits"],
        case: peer::pairing_respond_waits_for_its_peer,
    },
    Witness {
        id: "pairing_mediator_yields_different_strings",
        capabilities: &["library.peer.pairing.mediator", "harness.pair.mediator"],
        case: peer::pairing_mediator_yields_different_strings,
    },
    Witness {
        id: "pairing_simultaneous_start_keeps_one",
        capabilities: &["library.peer.pairing.simultaneous"],
        case: peer::pairing_simultaneous_start_keeps_one,
    },
    Witness {
        id: "pairing_tolerates_a_reordered_opening",
        capabilities: &["library.peer.pairing.reordered_opening"],
        case: peer::pairing_tolerates_a_reordered_opening,
    },
    Witness {
        id: "pairing_rejects_a_replayed_flight",
        capabilities: &["library.peer.pairing.bound_flights"],
        case: peer::pairing_rejects_a_replayed_flight,
    },
    Witness {
        id: "pairing_respond_ignores_a_foreign_payload",
        capabilities: &["library.peer.pairing.respond_ignores_strangers"],
        case: peer::pairing_respond_ignores_a_foreign_payload,
    },
    Witness {
        id: "pairing_flight_timeout_is_not_a_beacon_outage",
        capabilities: &["library.peer.pairing.flight_timeout"],
        case: peer::pairing_flight_timeout_is_not_a_beacon_outage,
    },
    Witness {
        id: "pairing_attempt_expiry_is_its_own_failure",
        capabilities: &["library.peer.pairing.attempt_expired"],
        case: peer::pairing_attempt_expiry_is_its_own_failure,
    },
    Witness {
        id: "pairing_abandoned_comparison_expires",
        capabilities: &["library.peer.pairing.person_wait"],
        case: peer::pairing_abandoned_comparison_expires,
    },
    Witness {
        id: "pairing_then_direct_connection",
        capabilities: &["library.peer.connect.direct"],
        case: connection::pairing_then_direct_connection,
    },
    Witness {
        id: "reconnect_uses_remembered_address_first",
        capabilities: &["library.peer.connect.remembered_first"],
        case: connection::reconnect_uses_remembered_address_first,
    },
    Witness {
        id: "connect_with_tries_the_hint_first",
        capabilities: &["library.peer.connect.hint_first"],
        case: connection::connect_with_tries_the_hint_first,
    },
    Witness {
        id: "reconnect_falls_back_to_the_beacon",
        capabilities: &["library.peer.connect.beacon_second"],
        case: connection::reconnect_falls_back_to_the_beacon,
    },
    Witness {
        id: "one_connect_call_makes_one_dial",
        capabilities: &["library.peer.connect.stops"],
        case: connection::reconnect_stops_after_both_fail,
    },
    Witness {
        id: "failures_are_distinct",
        capabilities: &["library.peer.connect.failures"],
        case: connection::failures_are_distinct,
    },
    Witness {
        id: "manager_refuses_an_unwatchable_transport",
        capabilities: &["library.peer.connect.unwatchable_transport"],
        case: connection::manager_refuses_an_unwatchable_transport,
    },
    Witness {
        id: "a_slow_keep_alive_raises_the_bound",
        capabilities: &["library.peer.connect.slow_keep_alive_raises_the_bound"],
        case: connection::a_slow_keep_alive_raises_the_bound,
    },
    Witness {
        id: "one_connection_per_pair",
        capabilities: &["library.peer.connect.one_per_pair"],
        case: connection::one_connection_per_pair,
    },
    Witness {
        id: "asymmetric_liveness_does_not_split_the_pair",
        capabilities: &["library.peer.connect.asymmetric_liveness"],
        case: connection::asymmetric_liveness_does_not_split_the_pair,
    },
    Witness {
        id: "closed_pair_is_not_trusted",
        capabilities: &["library.peer.connect.closed_not_trusted"],
        case: connection::closed_pair_is_not_trusted,
    },
    Witness {
        id: "same_starter_tie_break_keeps_one",
        capabilities: &["library.peer.connect.same_starter"],
        case: connection::same_starter_tie_break_keeps_one,
    },
    Witness {
        id: "tie_break_closes_the_dropped_connection",
        capabilities: &["library.peer.connect.tie_break_closes"],
        case: connection::tie_break_closes_the_dropped_connection,
    },
    Witness {
        id: "tie_break_drop_records_no_address",
        capabilities: &["library.peer.connect.tie_break_teaches_no_address"],
        case: connection::tie_break_drop_records_no_address,
    },
    Witness {
        id: "closed_connection_is_not_live",
        capabilities: &["library.peer.connect.closed_not_live"],
        case: connection::closed_connection_is_not_live,
    },
    Witness {
        id: "reconnect_cause_names_the_remembered_address",
        capabilities: &["library.peer.connect.remembered_cause"],
        case: connection::reconnect_cause_names_the_remembered_address,
    },
    Witness {
        id: "pairing_then_reconnect_after_restart",
        capabilities: &["library.peer.connect.reconnect_after_restart"],
        case: connection::pairing_then_reconnect_after_restart,
    },
    Witness {
        id: "keeper_reconnects_without_a_caller",
        capabilities: &["library.peer.connect.keep_connected"],
        case: connection::keeper_reconnects_without_a_caller,
    },
    Witness {
        id: "keeper_bounds_a_peer_that_keeps_closing",
        capabilities: &["library.peer.connect.keeper_bound"],
        case: connection::keeper_bounds_a_peer_that_keeps_closing,
    },
    Witness {
        id: "keeper_retries_a_failed_dial",
        capabilities: &["library.peer.connect.keeper_failed"],
        case: connection::keeper_retries_a_failed_dial,
    },
    Witness {
        id: "keeper_survives_a_failed_dial_while_the_pair_connects",
        capabilities: &["library.peer.connect.transient_adoption"],
        case: connection::keeper_survives_a_failed_dial_while_the_pair_connects,
    },
    Witness {
        id: "keeper_resets_after_a_settled_connection",
        capabilities: &["library.peer.connect.keeper_settle"],
        case: connection::keeper_resets_after_a_settled_connection,
    },
    Witness {
        id: "a_cancelled_dial_is_given_back",
        capabilities: &["library.peer.connect.cancelled_dial"],
        case: connection::a_cancelled_dial_is_given_back,
    },
    Witness {
        id: "a_keeper_that_stops_is_not_a_retry",
        capabilities: &["library.peer.connect.watched"],
        case: connection::a_keeper_that_stops_is_not_a_retry,
    },
    Witness {
        id: "a_peer_dialling_in_does_not_restart_a_used_up_episode",
        capabilities: &["library.peer.connect.inbound_keeps_the_episode"],
        case: connection::a_peer_dialling_in_does_not_restart_a_used_up_episode,
    },
    Witness {
        id: "a_second_keeper_does_not_restart_the_episode",
        capabilities: &["library.peer.connect.one_episode_per_pair"],
        case: connection::a_second_keeper_does_not_restart_the_episode,
    },
    Witness {
        id: "keeper_survives_a_supersession",
        capabilities: &["library.peer.connect.keeper_supersession"],
        case: connection::keeper_survives_a_supersession,
    },
    Witness {
        id: "keeper_redials_a_link_failure",
        capabilities: &["library.peer.connect.keeper_link_failure"],
        case: connection::keeper_redials_a_link_failure,
    },
    Witness {
        id: "keeper_redials_a_used_connection",
        capabilities: &["library.peer.connect.keeper_carried"],
        case: connection::keeper_redials_a_used_connection,
    },
    Witness {
        id: "pairing_restart_then_keeper_reconnects",
        capabilities: &["library.peer.connect.keeper_after_restart"],
        case: connection::pairing_restart_then_keeper_reconnects,
    },
    Witness {
        id: "the_recovery_state_is_readable",
        capabilities: &["library.peer.connect.recovery_state"],
        case: connection::the_recovery_state_is_readable,
    },
    Witness {
        id: "nowhere_to_dial_stops_the_keeper",
        capabilities: &[
            "library.peer.connect.nowhere",
            "library.peer.connect.nowhere_failure",
        ],
        case: connection::nowhere_to_dial_stops_the_keeper,
    },
    Witness {
        id: "a_learned_address_reopens_a_stop",
        capabilities: &["library.peer.connect.a_stop_reopens_when_its_cause_goes"],
        case: connection::a_learned_address_reopens_a_stop,
    },
    Witness {
        id: "a_withdrawn_pair_is_never_retried",
        capabilities: &["library.peer.connect.not_trusted_never_retried"],
        case: connection::a_withdrawn_pair_is_never_retried,
    },
    Witness {
        id: "a_restored_trust_is_dialled_again",
        capabilities: &["library.peer.connect.ensure_stops_and_reopens"],
        case: connection::a_restored_trust_is_dialled_again,
    },
    Witness {
        id: "pair_recovers_after_the_beacon_returns",
        capabilities: &["library.peer.connect.beacon_restart"],
        case: connection::pair_recovers_after_the_beacon_returns,
    },
    Witness {
        id: "pair_recovers_after_the_peer_moves",
        capabilities: &["library.peer.connect.moved_address"],
        case: connection::pair_recovers_after_the_peer_moves,
    },
    Witness {
        id: "presence_returns_after_the_beacon_restarts",
        capabilities: &["library.peer.presence.rearms"],
        case: connection::presence_returns_after_the_beacon_restarts,
    },
    Witness {
        id: "a_vanished_peer_is_noticed_within_the_bound",
        capabilities: &["library.peer.connect.vanish_bound"],
        case: connection::a_vanished_peer_is_noticed_within_the_bound,
    },
    Witness {
        id: "a_shorter_peer_timeout_is_not_a_strike",
        capabilities: &["library.peer.connect.shorter_timeout"],
        case: connection::a_shorter_peer_timeout_is_not_a_strike,
    },
    Witness {
        id: "a_silent_pair_without_a_keep_alive_is_noticed_within_the_bound",
        capabilities: &["library.peer.connect.vanish_bound_without_keep_alive"],
        case: connection::a_silent_pair_without_a_keep_alive_is_noticed_within_the_bound,
    },
    Witness {
        id: "a_stale_connection_does_not_outrank_a_fresh_one",
        capabilities: &["library.peer.connect.fresh_wins"],
        case: connection::a_stale_connection_does_not_outrank_a_fresh_one,
    },
    Witness {
        id: "a_burst_of_stalled_handshakes_is_accepted",
        capabilities: &["library.peer.connect.accept_burst"],
        case: connection::a_burst_of_stalled_handshakes_is_accepted,
    },
    Witness {
        id: "quiet_pair_stays_connected",
        capabilities: &["library.net.quiet_pair_default"],
        case: connection::quiet_pair_stays_connected,
    },
    Witness {
        id: "a_quiet_pair_outlives_the_vanish_bound",
        capabilities: &["library.peer.connect.quiet_pair_outlives_the_bound"],
        case: connection::a_quiet_pair_outlives_the_vanish_bound,
    },
    Witness {
        id: "an_unmeasured_silence_is_not_concluded",
        capabilities: &["library.peer.connect.unmeasured_silence"],
        case: connection::an_unmeasured_silence_is_not_concluded,
    },
    Witness {
        id: "a_recheck_is_spread_by_the_machine",
        capabilities: &["library.peer.connect.recheck_spread"],
        case: connection::a_recheck_is_spread_by_the_machine,
    },
    Witness {
        id: "connection_binding_is_decided_by_one_machine",
        capabilities: &[
            "library.peer.access.binding",
            "library.peer.access.claim_not_authority",
        ],
        case: rights::connection_binding_is_decided_by_one_machine,
    },
    Witness {
        id: "default_issues_write_to_me_and_nothing_else",
        capabilities: &["library.peer.rights.default_write"],
        case: rights::default_issues_write_to_me_and_nothing_else,
    },
    Witness {
        id: "the_two_file_permissions_are_distinct",
        capabilities: &["library.peer.rights.put_files"],
        case: rights::the_two_file_permissions_are_distinct,
    },
    Witness {
        id: "the_default_never_acts_again",
        capabilities: &["library.peer.rights.default_once"],
        case: rights::the_default_never_acts_again,
    },
    Witness {
        id: "a_guest_assistant_gets_the_default_and_a_person_may_widen_it",
        capabilities: &["library.peer.rights.guest_widened"],
        case: rights::a_guest_assistant_gets_the_default_and_a_person_may_widen_it,
    },
    Witness {
        id: "a_right_withdrawn_refuses_the_next_question",
        capabilities: &["library.peer.rights.withdrawn"],
        case: rights::a_right_withdrawn_refuses_the_next_question,
    },
    Witness {
        id: "a_right_that_ends_refuses_and_is_recorded_once",
        capabilities: &["library.peer.rights.ended"],
        case: rights::a_right_that_ends_refuses_and_is_recorded_once,
    },
    Witness {
        id: "the_hosts_floor_refuses_a_granted_right_and_the_grant_stays",
        capabilities: &["library.peer.rights.floor"],
        case: rights::the_hosts_floor_refuses_a_granted_right_and_the_grant_stays,
    },
    Witness {
        id: "a_peer_attributed_write_is_refused_and_recorded",
        capabilities: &["library.peer.rights.remote_write"],
        case: rights::a_peer_attributed_write_is_refused_and_recorded,
    },
    Witness {
        id: "an_untrusted_machine_is_refused_before_any_right",
        capabilities: &["library.peer.rights.untrusted"],
        case: rights::an_untrusted_machine_is_refused_before_any_right,
    },
    Witness {
        id: "an_unauthenticated_question_is_refused",
        capabilities: &["library.peer.rights.unauthenticated"],
        case: rights::an_unauthenticated_question_is_refused,
    },
    Witness {
        id: "rights_survive_a_restart_of_both_machines",
        capabilities: &["library.peer.rights.survive_restart"],
        case: rights::rights_survive_a_restart_of_both_machines,
    },
    Witness {
        id: "withdrawing_trust_removes_the_rights",
        capabilities: &["library.peer.rights.trust_withdrawn"],
        case: rights::withdrawing_trust_removes_the_rights,
    },
    Witness {
        id: "restoring_trust_reissues_only_the_default",
        capabilities: &["library.peer.rights.trust_restored"],
        case: rights::restoring_trust_reissues_only_the_default,
    },
    Witness {
        id: "a_withdrawal_removes_the_file_grant_and_a_return_does_not_reissue_it",
        capabilities: &["library.peer.rights.file_grant_withdrawn"],
        case: rights::a_withdrawal_removes_the_file_grant_and_a_return_does_not_reissue_it,
    },
    Witness {
        id: "restoring_trust_issues_the_default_for_the_binding_pair",
        capabilities: &["library.peer.rights.restore_binding"],
        case: rights::restoring_trust_issues_the_default_for_the_binding_pair,
    },
    Witness {
        id: "a_moved_machine_starts_from_the_new_pairs_default",
        capabilities: &["library.peer.rights.moved_pair"],
        case: rights::a_moved_machine_starts_from_the_new_pairs_default,
    },
    Witness {
        id: "a_question_for_a_pair_the_machine_left_is_refused",
        capabilities: &["library.peer.rights.bound_pair_only"],
        case: rights::a_question_for_a_pair_the_machine_left_is_refused,
    },
    Witness {
        id: "clearing_the_attempt_lock_is_recorded",
        capabilities: &["library.peer.rights.attempt_lock"],
        case: rights::clearing_the_attempt_lock_is_recorded,
    },
    Witness {
        id: "clearing_an_open_lock_records_nothing",
        capabilities: &["library.peer.rights.attempt_lock_open"],
        case: rights::clearing_an_open_lock_records_nothing,
    },
    Witness {
        id: "a_return_finishes_what_it_started",
        capabilities: &["library.peer.rights.return_idempotent"],
        case: rights::a_return_finishes_what_it_started,
    },
    Witness {
        id: "a_return_reports_a_still_closed_pair",
        capabilities: &["library.peer.rights.return_closed"],
        case: rights::a_return_reports_a_still_closed_pair,
    },
    Witness {
        id: "the_audit_discards_a_torn_tail",
        capabilities: &["library.peer.audit.torn_tail"],
        case: rights::the_audit_discards_a_torn_tail,
    },
    Witness {
        id: "an_append_cuts_a_torn_tail_left_by_another_process",
        capabilities: &["library.peer.audit.torn_tail_on_append"],
        case: rights::an_append_cuts_a_torn_tail_left_by_another_process,
    },
    Witness {
        id: "a_torn_tail_past_the_cap_is_cut_before_the_cap_is_judged",
        capabilities: &["library.peer.audit.torn_tail_past_cap"],
        case: rights::a_torn_tail_past_the_cap_is_cut_before_the_cap_is_judged,
    },
    Witness {
        id: "a_full_log_keeps_room_for_a_person",
        capabilities: &["library.peer.audit.person_room"],
        case: rights::a_full_log_keeps_room_for_a_person,
    },
    Witness {
        id: "an_ending_with_no_room_is_answered_without_marking_the_row",
        capabilities: &["library.peer.audit.ending_room"],
        case: rights::an_ending_with_no_room_is_answered_without_marking_the_row,
    },
    Witness {
        id: "the_audit_repairs_a_torn_header",
        capabilities: &["library.peer.audit.torn_header"],
        case: rights::the_audit_repairs_a_torn_header,
    },
    Witness {
        id: "an_audit_field_with_bytes_after_its_label_keeps_its_code",
        capabilities: &["library.peer.audit.label_rule"],
        case: rights::an_audit_field_with_bytes_after_its_label_keeps_its_code,
    },
    Witness {
        id: "every_refusal_names_its_own_step",
        capabilities: &["library.peer.rights.steps"],
        case: rights::every_refusal_names_its_own_step,
    },
    Witness {
        id: "the_audit_records_every_act",
        capabilities: &["library.peer.audit.every_act"],
        case: rights::the_audit_records_every_act,
    },
    Witness {
        id: "the_defaults_already_held_entry_names_the_person",
        capabilities: &["library.peer.audit.already_held"],
        case: rights::the_defaults_already_held_entry_names_the_person,
    },
    Witness {
        id: "a_right_for_an_unknown_capability_is_never_satisfied",
        capabilities: &["library.peer.record.unknown_capability"],
        case: rights::a_right_for_an_unknown_capability_is_never_satisfied,
    },
    Witness {
        id: "a_claim_keeps_the_newer_decision",
        capabilities: &["library.peer.access.claim_newest"],
        case: binding::a_claim_keeps_the_newer_decision,
    },
    Witness {
        id: "a_fact_of_a_newer_version_is_read_as_this_versions_prefix",
        capabilities: &["library.peer.access.fact_version"],
        case: binding::a_fact_of_a_newer_version_is_read_as_this_versions_prefix,
    },
    Witness {
        id: "a_label_is_a_name_a_person_can_be_shown",
        capabilities: &["library.peer.access.label_rules"],
        case: binding::a_label_is_a_name_a_person_can_be_shown,
    },
    Witness {
        id: "a_malformed_fact_changes_nothing",
        capabilities: &["library.peer.access.fact_malformed"],
        case: binding::a_malformed_fact_changes_nothing,
    },
    Witness {
        id: "a_peer_without_a_binding_leaves_no_claim",
        capabilities: &["library.peer.binding.no_fact"],
        case: binding::a_peer_without_a_binding_leaves_no_claim,
    },
    Witness {
        id: "a_binding_only_connection_carried_nothing",
        capabilities: &["library.peer.connect.binding_not_traffic"],
        case: binding::a_binding_only_connection_carried_nothing,
    },
    Witness {
        id: "a_withdrawn_machine_is_not_reached",
        capabilities: &["library.peer.connect.withdrawn_stops"],
        case: binding::a_withdrawn_machine_is_not_reached,
    },
    Witness {
        id: "a_withdrawal_is_seen_by_another_store",
        capabilities: &["library.peer.connect.withdrawn_any_store"],
        case: binding::a_withdrawal_is_seen_by_another_store,
    },
    Witness {
        id: "the_tls_configurations_offer_no_resumption",
        capabilities: &["library.tls.resumption_off"],
        case: transport::the_tls_configurations_offer_no_resumption,
    },
    Witness {
        id: "a_rebind_takes_effect_at_the_next_connection",
        capabilities: &["library.peer.access.rebind"],
        case: binding::a_rebind_takes_effect_at_the_next_connection,
    },
    Witness {
        id: "a_right_withdrawn_or_ended_while_connected_refuses",
        capabilities: &[
            "library.peer.rights.withdrawn_while_connected",
            "library.peer.rights.ended_while_connected",
        ],
        case: binding::a_right_withdrawn_or_ended_while_connected_refuses,
    },
    Witness {
        id: "a_withdrawal_by_another_store_refuses_the_next_question",
        capabilities: &["library.peer.rights.fresh_view"],
        case: binding::a_withdrawal_by_another_store_refuses_the_next_question,
    },
    Witness {
        id: "presence_keeps_registration_alive",
        capabilities: &["library.peer.presence.refresh"],
        case: connection::presence_keeps_registration_alive,
    },
    Witness {
        id: "machine_restarts_over_the_same_root",
        capabilities: &["harness.machine.restart"],
        case: connection::machine_restarts_over_the_same_root,
    },
    Witness {
        id: "a_message_is_queued_and_stored_as_written",
        capabilities: &[
            "library.peer.messages.compose",
            "library.peer.messages.body_stored_as_written",
        ],
        case: messages::a_message_is_queued_and_stored_as_written,
    },
    Witness {
        id: "a_full_queue_is_refused",
        capabilities: &["library.peer.messages.queue_bounded"],
        case: messages::a_full_queue_is_refused,
    },
    Witness {
        id: "a_queue_that_cannot_grow_is_refused",
        capabilities: &["library.peer.messages.too_large"],
        case: messages::a_queue_that_cannot_grow_is_refused,
    },
    Witness {
        id: "a_body_longer_than_the_cap_is_refused",
        capabilities: &["library.peer.messages.body_bounded"],
        case: messages::a_body_longer_than_the_cap_is_refused,
    },
    Witness {
        id: "the_composed_moment_is_only_a_remark",
        capabilities: &["library.peer.messages.composed_moment"],
        case: messages::the_composed_moment_is_only_a_remark,
    },
    Witness {
        id: "a_message_for_a_closed_pair_is_refused",
        capabilities: &["library.peer.messages.closed_pair"],
        case: messages::a_message_for_a_closed_pair_is_refused,
    },
    Witness {
        id: "the_queue_survives_the_senders_restart",
        capabilities: &["library.peer.messages.queue_survives_restart"],
        case: messages::the_queue_survives_the_senders_restart,
    },
    Witness {
        id: "an_untaken_message_is_dropped_after_retention_and_recorded",
        capabilities: &["library.peer.messages.retention"],
        case: messages::an_untaken_message_is_dropped_after_retention_and_recorded,
    },
    Witness {
        id: "a_withdrawn_trust_drops_the_queue_and_records_it",
        capabilities: &["library.peer.messages.trust_withdrawn"],
        case: messages::a_withdrawn_trust_drops_the_queue_and_records_it,
    },
    Witness {
        id: "the_same_envelope_reaches_the_caller_once",
        capabilities: &["library.peer.messages.taken_once"],
        case: messages::the_same_envelope_reaches_the_caller_once,
    },
    Witness {
        id: "the_receivers_memory_survives_its_restart",
        capabilities: &["library.peer.messages.dedup_survives_restart"],
        case: messages::the_receivers_memory_survives_its_restart,
    },
    Witness {
        id: "a_taken_identifier_is_forgotten_after_a_week",
        capabilities: &["library.peer.messages.taken_retention"],
        case: messages::a_taken_identifier_is_forgotten_after_a_week,
    },
    Witness {
        id: "a_declined_delivery_is_offered_again",
        capabilities: &["library.peer.messages.delivery_declined"],
        case: messages::a_declined_delivery_is_offered_again,
    },
    Witness {
        id: "a_rewound_count_is_declared_and_the_message_is_delivered",
        capabilities: &["library.peer.messages.rewind"],
        case: messages::a_rewound_count_is_declared_and_the_message_is_delivered,
    },
    Witness {
        id: "the_queue_waits_for_the_binding_and_a_message_composed_while_away_arrives",
        capabilities: &[
            "library.peer.messages.waiting_for_binding",
            "library.peer.messages.offered_when_connected",
        ],
        case: messages::the_queue_waits_for_the_binding_and_a_message_composed_while_away_arrives,
    },
    Witness {
        id: "order_is_kept_within_a_pair_and_two_peers_do_not_share_it",
        capabilities: &["library.peer.messages.order"],
        case: messages::order_is_kept_within_a_pair_and_two_peers_do_not_share_it,
    },
    Witness {
        id: "a_dropped_message_is_declared_as_a_gap",
        capabilities: &["library.peer.messages.gap"],
        case: messages::a_dropped_message_is_declared_as_a_gap,
    },
    Witness {
        id: "a_body_claiming_another_author_is_handed_over_with_the_transport_sender",
        capabilities: &["library.peer.messages.authorship"],
        case: messages::a_body_claiming_another_author_is_handed_over_with_the_transport_sender,
    },
    Witness {
        id: "a_queue_that_cannot_be_read_ends_the_service",
        capabilities: &["library.peer.messages.service_reports_a_broken_queue"],
        case: messages::a_queue_that_cannot_be_read_ends_the_service,
    },
    Witness {
        id: "a_replaced_connection_still_carries_messages",
        capabilities: &["library.peer.messages.reconnect"],
        case: messages::a_replaced_connection_still_carries_messages,
    },
    Witness {
        id: "no_write_right_means_no_offer_and_service_resumes",
        capabilities: &["library.peer.messages.right"],
        case: messages::no_write_right_means_no_offer_and_service_resumes,
    },
    Witness {
        id: "the_hosts_floor_refuses_a_message_and_its_words_stay_local",
        capabilities: &["library.peer.messages.floor"],
        case: messages::the_hosts_floor_refuses_a_message_and_its_words_stay_local,
    },
    Witness {
        id: "a_refusal_is_final_and_the_queue_moves_on",
        capabilities: &["library.peer.messages.refusal_is_final"],
        case: messages::a_refusal_is_final_and_the_queue_moves_on,
    },
    Witness {
        id: "a_peer_cannot_fill_the_log_with_refusals",
        capabilities: &["library.peer.messages.peer_cannot_fill_the_log"],
        case: messages::a_peer_cannot_fill_the_log_with_refusals,
    },
    Witness {
        id: "a_flood_is_throttled_and_the_sender_is_told",
        capabilities: &["library.peer.messages.throttle"],
        case: messages::a_flood_is_throttled_and_the_sender_is_told,
    },
    Witness {
        id: "the_beacon_never_carries_a_message",
        capabilities: &["library.peer.messages.not_on_the_beacon"],
        case: messages::the_beacon_never_carries_a_message,
    },
    Witness {
        id: "offering_a_message_is_not_the_pairs_traffic",
        capabilities: &["library.peer.messages.offering_is_not_traffic"],
        case: messages::offering_a_message_is_not_the_pairs_traffic,
    },
    Witness {
        id: "a_queued_message_causes_a_dial",
        capabilities: &["library.peer.messages.queued_causes_dial"],
        case: messages::a_queued_message_causes_a_dial,
    },
    Witness {
        id: "an_already_taken_answer_is_traffic",
        capabilities: &["library.peer.messages.already_taken_is_traffic"],
        case: messages::an_already_taken_answer_is_traffic,
    },
    Witness {
        id: "a_standing_message_does_not_let_a_closing_peer_escape_the_bound",
        capabilities: &["library.peer.messages.queued_capped_by_the_episode"],
        case: messages::a_standing_message_does_not_let_a_closing_peer_escape_the_bound,
    },
    Witness {
        id: "a_taken_message_is_the_pairs_traffic",
        capabilities: &["library.peer.messages.offering_is_not_traffic"],
        case: messages::a_taken_message_is_the_pairs_traffic,
    },
    Witness {
        id: "a_queue_another_writer_holds_is_busy",
        capabilities: &["library.peer.messages.busy"],
        case: messages::a_queue_another_writer_holds_is_busy,
    },
    Witness {
        id: "the_service_sweeps_its_own_queue",
        capabilities: &["library.peer.messages.service_sweeps"],
        case: messages::the_service_sweeps_its_own_queue,
    },
    Witness {
        id: "a_receivers_fault_ends_the_service",
        capabilities: &["library.peer.messages.service_reports_a_broken_queue"],
        case: messages::a_receivers_fault_ends_the_service,
    },
    Witness {
        id: "an_unreadable_frame_is_answered",
        capabilities: &["library.peer.messages.unreadable_answered"],
        case: messages::an_unreadable_frame_is_answered,
    },
    Witness {
        id: "a_held_queue_does_not_stop_the_service",
        capabilities: &["library.peer.messages.held_queue"],
        case: messages::a_held_queue_does_not_stop_the_service,
    },
    Witness {
        id: "a_panicking_delivery_ends_the_service",
        capabilities: &["library.peer.messages.delivery_panic"],
        case: messages::a_panicking_delivery_ends_the_service,
    },
    Witness {
        id: "an_unanswered_offer_costs_one_round",
        capabilities: &["library.peer.messages.unanswered_offer"],
        case: messages::an_unanswered_offer_costs_one_round,
    },
    Witness {
        id: "a_peer_that_will_not_take_the_answer_does_not_park_the_pair",
        capabilities: &["library.peer.messages.answer_write_bounded"],
        case: messages::a_peer_that_will_not_take_the_answer_does_not_park_the_pair,
    },
    Witness {
        id: "a_message_the_receiver_took_is_never_recorded_as_a_drop",
        capabilities: &["library.peer.messages.taken_is_not_a_drop"],
        case: messages::a_message_the_receiver_took_is_never_recorded_as_a_drop,
    },
    Witness {
        id: "a_body_cannot_reach_a_capability",
        capabilities: &["library.peer.messages.body_cannot_reach_a_capability"],
        case: messages::a_body_cannot_reach_a_capability,
    },
    Witness {
        id: "a_message_file_is_additive_and_refuses_garbage",
        capabilities: &[
            "library.peer.messages.format",
            "library.peer.messages.malformed",
        ],
        case: messages::a_message_file_is_additive_and_refuses_garbage,
    },
    Witness {
        id: "an_action_runs_once_when_the_operation_is_offered_three_times",
        capabilities: &[
            "library.peer.actions.at_most_once",
            "library.peer.actions.identifier_from_caller",
        ],
        case: actions::memory::an_action_runs_once_when_the_operation_is_offered_three_times,
    },
    Witness {
        id: "a_reused_identifier_is_a_repeat_whatever_the_body",
        capabilities: &["library.peer.actions.identifier_is_one_operation"],
        case: actions::memory::a_reused_identifier_is_a_repeat_whatever_the_body,
    },
    Witness {
        id: "an_action_remembers_across_the_receivers_restart",
        capabilities: &["library.peer.actions.memory_survives_restart"],
        case: actions::memory::an_action_remembers_across_the_receivers_restart,
    },
    Witness {
        id: "a_repeat_after_the_week_runs_again",
        capabilities: &["library.peer.actions.memory_retention"],
        case: actions::memory::a_repeat_after_the_week_runs_again,
    },
    Witness {
        id: "an_unanswered_action_is_unknown_and_never_offered_again",
        capabilities: &[
            "library.peer.actions.unknown_mark",
            "library.peer.actions.unknown_survives_restart",
            "library.peer.actions.never_retried",
        ],
        case: actions::memory::an_unanswered_action_is_unknown_and_never_offered_again,
    },
    Witness {
        id: "a_repeat_while_the_first_runs_is_already_executed",
        capabilities: &["library.peer.actions.in_flight_repeat"],
        case: actions::memory::a_repeat_while_the_first_runs_is_already_executed,
    },
    Witness {
        id: "a_withdrawn_trust_clears_the_action_memory",
        capabilities: &["library.peer.actions.trust_withdrawal_clears"],
        case: actions::memory::a_withdrawn_trust_clears_the_action_memory,
    },
    Witness {
        id: "a_full_memory_refuses_rather_than_forgetting",
        capabilities: &[
            "library.peer.actions.memory_full",
            "library.peer.actions.expired_cleared_first",
        ],
        case: actions::memory::a_full_memory_refuses_rather_than_forgetting,
    },
    Witness {
        id: "a_result_too_large_to_carry_is_answered_and_remembered",
        capabilities: &["library.peer.actions.result_bounded"],
        case: actions::memory::a_result_too_large_to_carry_is_answered_and_remembered,
    },
    Witness {
        id: "a_body_is_handed_over_as_written",
        capabilities: &[
            "library.peer.actions.body_stored_as_written",
            "library.peer.actions.body_bounded",
        ],
        case: actions::memory::a_body_is_handed_over_as_written,
    },
    Witness {
        id: "an_action_file_is_additive_and_refuses_garbage",
        capabilities: &[
            "library.peer.actions.format",
            "library.peer.actions.malformed",
        ],
        case: actions::memory::an_action_file_is_additive_and_refuses_garbage,
    },
    Witness {
        id: "a_refused_action_names_its_step_and_runs_once_the_right_is_given",
        capabilities: &[
            "library.peer.actions.right",
            "library.peer.actions.refusal_not_remembered",
        ],
        case: actions::rights::a_refused_action_names_its_step_and_runs_once_the_right_is_given,
    },
    Witness {
        id: "a_declined_action_is_not_remembered_and_answered_as_not_run",
        capabilities: &["library.peer.actions.declined"],
        case: actions::rights::a_declined_action_is_not_remembered_and_answered_as_not_run,
    },
    Witness {
        id: "a_decline_is_answered_before_a_memory_fault_ends_the_service",
        capabilities: &["library.peer.actions.declined"],
        case: actions::rights::a_decline_is_answered_before_a_memory_fault_ends_the_service,
    },
    Witness {
        id: "an_unbound_pair_is_not_ready_and_runs_once_bound",
        capabilities: &["library.peer.actions.not_ready"],
        case: actions::rights::an_unbound_pair_is_not_ready_and_runs_once_bound,
    },
    Witness {
        id: "a_closed_pair_is_refused_before_the_dial",
        capabilities: &["library.peer.actions.closed_pair"],
        case: actions::rights::a_closed_pair_is_refused_before_the_dial,
    },
    Witness {
        id: "an_action_body_cannot_choose_a_right",
        capabilities: &["library.peer.actions.body_cannot_reach_a_capability"],
        case: actions::rights::an_action_body_cannot_choose_a_right,
    },
    Witness {
        id: "an_action_body_cannot_reach_a_capability_by_source",
        capabilities: &["library.peer.actions.source_has_no_capability"],
        case: checks::an_action_body_cannot_reach_a_capability_by_source,
    },
    Witness {
        id: "an_unknown_kind_is_refused",
        capabilities: &["library.peer.actions.kind_closed"],
        case: actions::rights::an_unknown_kind_is_refused,
    },
    Witness {
        id: "an_action_that_cannot_be_recorded_does_not_run",
        capabilities: &[
            "library.peer.actions.audit_first",
            "library.peer.actions.audit_full_stops",
            "library.peer.actions.audit_cap_stops",
            "library.peer.actions.audit_entry",
            "library.peer.actions.audit_no_body",
        ],
        case: actions::rights::an_action_that_cannot_be_recorded_does_not_run,
    },
    Witness {
        id: "a_log_that_cannot_be_written_is_a_fault_the_sender_hears",
        capabilities: &["library.peer.actions.audit_fault"],
        case: actions::rights::a_log_that_cannot_be_written_is_a_fault_the_sender_hears,
    },
    Witness {
        id: "a_second_process_on_the_root_is_busy",
        capabilities: &["library.peer.actions.busy"],
        case: actions::rights::a_second_process_on_the_root_is_busy,
    },
    Witness {
        id: "a_sweep_of_a_held_memory_is_busy",
        capabilities: &["library.peer.actions.sweep_busy"],
        case: actions::rights::a_sweep_of_a_held_memory_is_busy,
    },
    Witness {
        id: "a_message_and_an_action_share_one_connection",
        capabilities: &[
            "library.peer.inbox.dispatch",
            "library.peer.actions.shared_connection",
            "library.peer.messages.shared_connection",
        ],
        case: actions::link::a_message_and_an_action_share_one_connection,
    },
    Witness {
        id: "the_pair_has_one_stream_acceptor",
        capabilities: &["library.peer.inbox.one_reader"],
        case: checks::the_pair_has_one_stream_acceptor,
    },
    Witness {
        id: "a_decision_ends_the_service_and_is_not_retried",
        capabilities: &["library.peer.inbox.decision_ends_the_service"],
        case: messages::a_decision_ends_the_service_and_is_not_retried,
    },
    Witness {
        id: "a_malformed_action_is_answered_unreadable",
        capabilities: &["library.peer.actions.unreadable_answered"],
        case: actions::link::a_malformed_action_is_answered_unreadable,
    },
    Witness {
        id: "a_flood_of_actions_is_throttled_and_messages_are_unaffected",
        capabilities: &[
            "library.peer.actions.throttle",
            "library.peer.actions.separate_window",
            "library.peer.actions.slow_down_not_traffic",
        ],
        case: actions::link::a_flood_of_actions_is_throttled_and_messages_are_unaffected,
    },
    Witness {
        id: "a_retry_after_is_clamped_to_one_window",
        capabilities: &["library.peer.actions.retry_after_bounded"],
        case: actions::link::a_retry_after_is_clamped_to_one_window,
    },
    Witness {
        id: "the_beacon_never_carries_an_action",
        capabilities: &["library.peer.actions.not_on_the_beacon"],
        case: actions::link::the_beacon_never_carries_an_action,
    },
    Witness {
        id: "an_action_asked_while_the_pair_is_away_waits_for_the_dial",
        capabilities: &["library.peer.actions.dial_on_demand"],
        case: actions::link::an_action_asked_while_the_pair_is_away_waits_for_the_dial,
    },
    Witness {
        id: "a_failed_dial_holds_nothing",
        capabilities: &["library.peer.actions.no_queue"],
        case: actions::link::a_failed_dial_holds_nothing,
    },
    Witness {
        id: "a_slow_execution_is_unknown_and_another_pair_is_unaffected",
        capabilities: &[
            "library.peer.actions.execution_bounded",
            "library.peer.actions.one_pair_at_a_time",
        ],
        case: actions::link::a_slow_execution_is_unknown_and_another_pair_is_unaffected,
    },
    Witness {
        id: "an_action_memory_that_cannot_be_read_ends_the_service",
        capabilities: &["library.peer.actions.service_reports_a_broken_memory"],
        case: actions::link::an_action_memory_that_cannot_be_read_ends_the_service,
    },
    Witness {
        id: "an_action_in_flight_is_not_the_pairs_traffic",
        capabilities: &["library.peer.actions.offering_is_not_traffic"],
        case: actions::link::an_action_in_flight_is_not_the_pairs_traffic,
    },
    Witness {
        id: "an_answered_action_is_the_pairs_traffic",
        capabilities: &["library.peer.actions.answered_is_traffic"],
        case: actions::link::an_answered_action_is_the_pairs_traffic,
    },
    Witness {
        id: "a_panicking_executor_ends_the_service",
        capabilities: &["library.peer.actions.execution_panic"],
        case: actions::link::a_panicking_executor_ends_the_service,
    },
    Witness {
        id: "an_eagerly_panicking_executor_ends_the_service",
        capabilities: &["library.peer.actions.execution_panic_eager"],
        case: actions::link::an_eagerly_panicking_executor_ends_the_service,
    },
    Witness {
        id: "an_identifier_round_trips_through_its_hex",
        capabilities: &["library.peer.actions.identifier_hex"],
        case: actions::memory::an_identifier_round_trips_through_its_hex,
    },
    Witness {
        id: "a_request_that_never_left_is_not_spent",
        capabilities: &["library.peer.actions.not_sent_not_spent"],
        case: actions::link::a_request_that_never_left_is_not_spent,
    },
    Witness {
        id: "one_request_has_one_total_budget",
        capabilities: &["library.peer.actions.one_budget"],
        case: actions::link::one_request_has_one_total_budget,
    },
    Witness {
        id: "an_action_to_a_peer_that_is_not_there_names_the_failure",
        capabilities: &["library.peer.actions.connect_failure"],
        case: actions::link::an_action_to_a_peer_that_is_not_there_names_the_failure,
    },
    // One registration per machine, one reader, and where a ceremony's flights go.
    Witness {
        id: "a_ceremony_leaves_the_registration_where_it_was",
        capabilities: &["library.peer.presence.one_registration"],
        case: presence::a_ceremony_leaves_the_registration_where_it_was,
    },
    Witness {
        id: "a_refresh_during_a_comparison_keeps_the_flight",
        capabilities: &["library.peer.presence.refresh_during_a_ceremony"],
        case: presence::a_refresh_during_a_comparison_keeps_the_flight,
    },
    Witness {
        id: "a_comparison_outlives_the_registration_lifetime",
        capabilities: &["library.peer.presence.outlives_the_lifetime"],
        case: presence::a_comparison_outlives_the_registration_lifetime,
    },
    Witness {
        id: "a_confirmation_is_not_aged_by_the_flight_timeout",
        capabilities: &["library.peer.presence.confirmation_not_aged"],
        case: presence::a_confirmation_is_not_aged_by_the_flight_timeout,
    },
    Witness {
        id: "a_confirmation_is_not_held_for_a_later_ceremony",
        capabilities: &["library.peer.presence.confirmation_not_held"],
        case: presence::a_confirmation_is_not_held_for_a_later_ceremony,
    },
    Witness {
        id: "a_refused_frame_does_not_stall_the_reader",
        capabilities: &["library.peer.presence.reader_not_stalled"],
        case: presence::a_refused_frame_does_not_stall_the_reader,
    },
    Witness {
        id: "a_flight_that_arrives_before_the_person_starts_is_held",
        capabilities: &["library.peer.presence.flight_held"],
        case: presence::a_flight_that_arrives_before_the_person_starts_is_held,
    },
    Witness {
        id: "an_undelivered_flight_is_not_an_unregistered_peer",
        capabilities: &["library.peer.presence.delivery_and_lookup_told_apart"],
        case: presence::an_undelivered_flight_is_not_an_unregistered_peer,
    },
    Witness {
        id: "two_peers_pair_with_one_machine_at_once",
        capabilities: &["library.peer.presence.two_ceremonies"],
        case: presence::two_peers_pair_with_one_machine_at_once,
    },
    Witness {
        id: "a_cancelled_ceremony_takes_its_waiting_slot",
        capabilities: &["library.peer.presence.claim_released"],
        case: presence::a_cancelled_ceremony_takes_its_waiting_slot,
    },
    Witness {
        id: "a_hold_is_bounded_and_keeps_the_newest",
        capabilities: &["library.peer.presence.hold_bounded"],
        case: presence::a_hold_is_bounded_and_keeps_the_newest,
    },
    Witness {
        id: "a_hold_keeps_one_opening_per_peer",
        capabilities: &["library.peer.presence.hold_one_per_peer"],
        case: presence::a_hold_keeps_one_opening_per_peer,
    },
    Witness {
        id: "a_claim_takes_in_the_opening_held_for_its_peer",
        capabilities: &["library.peer.presence.claim_takes_the_held_opening"],
        case: presence::a_claim_takes_in_the_opening_held_for_its_peer,
    },
    Witness {
        id: "a_peers_flights_reach_its_ceremony_in_the_order_they_were_sent",
        capabilities: &["library.peer.presence.flights_in_order"],
        case: presence::a_peers_flights_reach_its_ceremony_in_the_order_they_were_sent,
    },
    Witness {
        id: "a_peers_pending_flights_are_bounded",
        capabilities: &["library.peer.presence.pending_bounded"],
        case: presence::a_peers_pending_flights_are_bounded,
    },
    Witness {
        id: "a_flight_wakes_every_handle_waiting_on_the_peer",
        capabilities: &["library.peer.presence.every_waiter_woken"],
        case: presence::a_flight_wakes_every_handle_waiting_on_the_peer,
    },
    Witness {
        id: "one_session_releases_every_waiting_request",
        capabilities: &["library.peer.presence.concurrent_waiters"],
        case: presence::one_session_releases_every_waiting_request,
    },
    Witness {
        id: "a_dropped_handle_takes_its_waiting_with_it",
        capabilities: &["library.peer.presence.waiter_dropped"],
        case: presence::a_dropped_handle_takes_its_waiting_with_it,
    },
    Witness {
        id: "a_second_handle_keeps_the_flight_when_the_first_is_dropped",
        capabilities: &["library.peer.presence.handles_share_the_slot"],
        case: presence::a_second_handle_keeps_the_flight_when_the_first_is_dropped,
    },
    Witness {
        id: "a_held_opening_older_than_the_flight_timeout_is_not_delivered",
        capabilities: &["library.peer.presence.stale_opening_dropped"],
        case: presence::a_held_opening_older_than_the_flight_timeout_is_not_delivered,
    },
    Witness {
        id: "a_request_never_dials_the_beacon",
        capabilities: &["library.peer.presence.requests_never_dial"],
        case: presence::a_request_never_dials_the_beacon,
    },
    Witness {
        id: "a_dropped_presence_ends_the_slow_recheck",
        capabilities: &["library.peer.presence.drop_ends_the_wait"],
        case: presence::a_dropped_presence_ends_the_slow_recheck,
    },
    Witness {
        id: "a_stale_confirmation_is_not_obeyed_in_a_claimed_slot",
        capabilities: &["library.peer.presence.stale_confirmation_refused"],
        case: presence::a_stale_confirmation_is_not_obeyed_in_a_claimed_slot,
    },
    Witness {
        id: "a_file_arrives_byte_exact",
        capabilities: &["library.peer.transfer.arrives"],
        case: transfers::a_file_arrives_byte_exact,
    },
    Witness {
        id: "a_transfer_is_not_a_message",
        capabilities: &["library.peer.transfer.not_a_message"],
        case: transfers::a_transfer_is_not_a_message,
    },
    Witness {
        id: "an_older_peer_answers_in_the_message_vocabulary",
        capabilities: &["library.peer.transfer.older_peer"],
        case: transfers::an_older_peer_answers_in_the_message_vocabulary,
    },
    Witness {
        id: "a_transfer_resumes_after_a_reconnect",
        capabilities: &["library.peer.transfer.resume"],
        case: transfers::a_transfer_resumes_after_a_reconnect,
    },
    Witness {
        id: "a_transfer_that_ran_past_the_wait_bound_still_resumes",
        capabilities: &["library.peer.transfer.wait_anchor"],
        case: transfers::a_transfer_that_ran_past_the_wait_bound_still_resumes,
    },
    Witness {
        id: "a_waiting_transfer_that_never_resumes_ends",
        capabilities: &["library.peer.transfer.wait_ends"],
        case: transfers::a_waiting_transfer_that_never_resumes_ends,
    },
    Witness {
        id: "a_record_that_cannot_be_read_ends_the_transfer",
        capabilities: &["library.peer.transfer.record_unreadable"],
        case: transfers::a_record_that_cannot_be_read_ends_the_transfer,
    },
    Witness {
        id: "a_retry_never_reports_its_own_transfer_as_running",
        capabilities: &["library.peer.transfer.retry_not_running"],
        case: transfers::a_retry_never_reports_its_own_transfer_as_running,
    },
    Witness {
        id: "a_sink_that_cannot_answer_the_digest_is_a_store_failure",
        capabilities: &["library.peer.transfer.digest_unanswerable"],
        case: transfers::a_sink_that_cannot_answer_the_digest_is_a_store_failure,
    },
    Witness {
        id: "an_offer_to_an_unbound_pair_is_answered_nothing",
        capabilities: &["library.peer.transfer.unbound"],
        case: transfers::an_offer_to_an_unbound_pair_is_answered_nothing,
    },
    Witness {
        id: "a_sink_that_refuses_is_its_own_answer",
        capabilities: &["library.peer.transfer.store_failed"],
        case: transfers::a_sink_that_refuses_is_its_own_answer,
    },
    Witness {
        id: "the_hosts_floor_can_allow_messages_and_refuse_files",
        capabilities: &["library.peer.floor.by_permission"],
        case: transfers::the_hosts_floor_can_allow_messages_and_refuse_files,
    },
    Witness {
        id: "a_restart_forgets_the_transfer_and_the_product_offers_again",
        capabilities: &["library.peer.transfer.restart"],
        case: transfers::a_restart_forgets_the_transfer_and_the_product_offers_again,
    },
    Witness {
        id: "a_stalled_transfer_is_abandoned",
        capabilities: &["library.peer.transfer.stall"],
        case: transfers::a_stalled_transfer_is_abandoned,
    },
    Witness {
        id: "a_transfer_without_a_pair_ends",
        capabilities: &["library.peer.transfer.no_pair"],
        case: transfers::a_transfer_without_a_pair_ends,
    },
    Witness {
        id: "an_already_complete_transfer_is_not_sent_again",
        capabilities: &["library.peer.transfer.already_complete"],
        case: transfers::an_already_complete_transfer_is_not_sent_again,
    },
    Witness {
        id: "a_name_held_with_different_content_is_a_conflict",
        capabilities: &["library.peer.transfer.conflict"],
        case: transfers::a_name_held_with_different_content_is_a_conflict,
    },
    Witness {
        id: "a_second_offer_of_a_running_name_is_answered_running",
        capabilities: &["library.peer.transfer.running_name"],
        case: transfers::a_second_offer_of_a_running_name_is_answered_running,
    },
    Witness {
        id: "a_digest_mismatch_is_never_complete",
        capabilities: &["library.peer.transfer.digest_mismatch"],
        case: transfers::a_digest_mismatch_is_never_complete,
    },
    Witness {
        id: "the_receiver_states_its_offset_only_after_the_right",
        capabilities: &["library.peer.transfer.offset_after_right"],
        case: transfers::the_receiver_states_its_offset_only_after_the_right,
    },
    Witness {
        id: "a_withdrawn_right_does_not_stop_a_running_transfer",
        capabilities: &["library.peer.transfer.right_withdrawn"],
        case: transfers::a_withdrawn_right_does_not_stop_a_running_transfer,
    },
    Witness {
        id: "a_moved_machine_refuses_the_resume",
        capabilities: &["library.peer.transfer.binding_recheck"],
        case: transfers::a_moved_machine_refuses_the_resume,
    },
    Witness {
        id: "a_withdrawn_trust_ends_the_transfer",
        capabilities: &["library.peer.transfer.trust_withdrawn"],
        case: transfers::a_withdrawn_trust_ends_the_transfer,
    },
    Witness {
        id: "a_product_stops_its_own_transfer",
        capabilities: &["library.peer.transfer.stopped"],
        case: transfers::a_product_stops_its_own_transfer,
    },
    Witness {
        id: "a_stop_during_a_stalled_write_is_stopped",
        capabilities: &["library.peer.transfer.stop_final"],
        case: transfers::a_stop_during_a_stalled_write_is_stopped,
    },
    Witness {
        id: "a_receiver_learns_the_senders_stop_while_its_sink_says_not_now",
        capabilities: &["library.peer.transfer.stop_through_a_stalled_sink"],
        case: transfers::a_receiver_learns_the_senders_stop_while_its_sink_says_not_now,
    },
    Witness {
        id: "a_dead_receiving_transfer_stays_visible_as_failed",
        capabilities: &["library.peer.transfer.dead_visible"],
        case: transfers::a_dead_receiving_transfer_stays_visible_as_failed,
    },
    Witness {
        id: "a_zero_length_file_and_an_empty_name_are_refused_locally",
        capabilities: &["library.peer.transfer.local_refusals"],
        case: transfers::a_zero_length_file_and_an_empty_name_are_refused_locally,
    },
    Witness {
        id: "a_malformed_offer_is_answered_malformed",
        capabilities: &["library.peer.transfer.malformed_offer"],
        case: transfers::a_malformed_offer_is_answered_malformed,
    },
    Witness {
        id: "an_unknown_answer_status_is_not_understood",
        capabilities: &["library.peer.transfer.unknown_answer"],
        case: transfers::an_unknown_answer_status_is_not_understood,
    },
    Witness {
        id: "a_peer_with_no_sink_is_refused_at_the_floor",
        capabilities: &["library.peer.transfer.no_sink"],
        case: transfers::a_peer_with_no_sink_is_refused_at_the_floor,
    },
    Witness {
        id: "a_product_that_only_wants_messages_still_works",
        capabilities: &["library.peer.transfer.product_without_sink"],
        case: transfers::a_product_that_only_wants_messages_still_works,
    },
    Witness {
        id: "a_source_that_ends_early_is_its_own_answer",
        capabilities: &["library.peer.transfer.source_unreadable"],
        case: transfers::a_source_that_ends_early_is_its_own_answer,
    },
    Witness {
        id: "a_slow_sink_slows_the_sender",
        capabilities: &["library.peer.transfer.backpressure"],
        case: transfers::a_slow_sink_slows_the_sender,
    },
    Witness {
        id: "a_transfer_that_makes_progress_is_never_abandoned",
        capabilities: &["library.peer.transfer.progress"],
        case: transfers::a_transfer_that_makes_progress_is_never_abandoned,
    },
    Witness {
        id: "the_transfer_state_is_visible",
        capabilities: &["library.peer.transfer.state"],
        case: transfers::the_transfer_state_is_visible,
    },
    Witness {
        id: "a_transfer_frame_is_not_an_action",
        capabilities: &["library.peer.transfer.not_an_action"],
        case: transfers::a_transfer_frame_is_not_an_action,
    },
    Witness {
        id: "a_hundred_mebibytes_arrive_within_thirty_round_trips",
        capabilities: &["library.peer.transfer.round_trips"],
        case: transfers::a_hundred_mebibytes_arrive_within_thirty_round_trips,
    },
    Witness {
        id: "a_file_beyond_every_window_arrives_in_one_transfer",
        capabilities: &["library.peer.transfer.one_go"],
        case: transfers::a_file_beyond_every_window_arrives_in_one_transfer,
    },
    Witness {
        id: "the_transport_bounds_what_a_peer_can_buffer",
        capabilities: &["library.net.buffer_bound"],
        case: transfers::the_transport_bounds_what_a_peer_can_buffer,
    },
    Witness {
        id: "the_peer_connection_advertises_only_what_it_serves",
        capabilities: &["library.net.streams_only"],
        case: transfers::the_peer_connection_advertises_only_what_it_serves,
    },
    Witness {
        id: "a_third_transfer_to_one_peer_is_refused",
        capabilities: &["library.peer.transfer.two_running"],
        case: transfers::a_third_transfer_to_one_peer_is_refused,
    },
    Witness {
        id: "the_start_limit_is_checked_before_the_decision",
        capabilities: &["library.peer.transfer.start_limit"],
        case: transfers::the_start_limit_is_checked_before_the_decision,
    },
    Witness {
        id: "a_resume_does_not_count_against_the_start_limit",
        capabilities: &["library.peer.transfer.resume_not_counted"],
        case: transfers::a_resume_does_not_count_against_the_start_limit,
    },
    Witness {
        id: "an_allowed_transfer_is_recorded_before_it_starts",
        capabilities: &["library.peer.transfer.audit"],
        case: transfers::an_allowed_transfer_is_recorded_before_it_starts,
    },
    Witness {
        id: "a_transfer_that_cannot_be_recorded_is_not_run",
        capabilities: &["library.peer.transfer.not_recorded"],
        case: transfers::a_transfer_that_cannot_be_recorded_is_not_run,
    },
    Witness {
        id: "a_transfer_counts_as_carried_only_once_it_moved",
        capabilities: &["library.peer.transfer.carried"],
        case: transfers::a_transfer_counts_as_carried_only_once_it_moved,
    },
    Witness {
        id: "a_transfer_causes_a_dial",
        capabilities: &["library.peer.transfer.causes_dial"],
        case: transfers::a_transfer_causes_a_dial,
    },
    Witness {
        id: "a_slow_sink_never_makes_the_sender_abandon_the_file",
        capabilities: &["library.peer.transfer.slow_sink"],
        case: transfers::a_slow_sink_never_makes_the_sender_abandon_the_file,
    },
    Witness {
        id: "a_stopped_waiting_transfer_stays_stopped",
        capabilities: &["library.peer.transfer.stopped_waiting"],
        case: transfers::a_stopped_waiting_transfer_stays_stopped,
    },
    Witness {
        id: "a_stop_is_visible_from_the_stop",
        capabilities: &["library.peer.transfer.stop_visible"],
        case: transfers::a_stop_is_visible_from_the_stop,
    },
    Witness {
        id: "a_peer_that_answers_resume_and_resets_is_abandoned",
        capabilities: &["library.peer.transfer.resume_without_progress"],
        case: transfers::a_peer_that_answers_resume_and_resets_is_abandoned,
    },
    Witness {
        id: "a_resume_past_the_end_is_not_understood",
        capabilities: &["library.peer.transfer.offset_past_the_end"],
        case: transfers::a_resume_past_the_end_is_not_understood,
    },
    Witness {
        id: "a_throttle_from_the_wire_is_bounded",
        capabilities: &["library.peer.transfer.throttle_bound"],
        case: transfers::a_throttle_from_the_wire_is_bounded,
    },
    Witness {
        id: "a_dribbled_frame_does_not_hold_a_stream",
        capabilities: &["library.peer.transfer.frame_bound"],
        case: transfers::a_dribbled_frame_does_not_hold_a_stream,
    },
    Witness {
        id: "a_partial_name_with_no_digest_is_a_conflict",
        capabilities: &["library.peer.transfer.partial_without_digest"],
        case: transfers::a_partial_name_with_no_digest_is_a_conflict,
    },
    Witness {
        id: "a_peer_that_keeps_throttling_ends_the_transfer",
        capabilities: &["library.peer.transfer.throttle_bound"],
        case: transfers::a_peer_that_keeps_throttling_ends_the_transfer,
    },
    Witness {
        id: "a_growing_offset_ends_a_throttle_streak",
        capabilities: &["library.peer.transfer.throttle_growth"],
        case: transfers::a_growing_offset_ends_a_throttle_streak,
    },
    Witness {
        id: "a_clean_stream_end_at_a_slow_sink_is_a_store_failure",
        capabilities: &["library.peer.transfer.clean_end"],
        case: transfers::a_clean_stream_end_at_a_slow_sink_is_a_store_failure,
    },
    Witness {
        id: "a_pair_that_never_binds_ends_as_the_pair",
        capabilities: &["library.peer.transfer.unbound"],
        case: transfers::a_pair_that_never_binds_ends_as_the_pair,
    },
    Witness {
        id: "a_stop_during_the_tail_is_stopped",
        capabilities: &["library.peer.transfer.stop_tail"],
        case: transfers::a_stop_during_the_tail_is_stopped,
    },
    Witness {
        id: "a_truncated_answer_is_a_lost_attempt",
        capabilities: &["library.peer.transfer.partial_answer"],
        case: transfers::a_truncated_answer_is_a_lost_attempt,
    },
    Witness {
        id: "an_answer_cut_by_a_poll_is_continued",
        capabilities: &["library.peer.transfer.split_answer"],
        case: transfers::an_answer_cut_by_a_poll_is_continued,
    },
    Witness {
        id: "a_terminal_limit_carries_no_delay",
        capabilities: &["library.peer.transfer.terminal_limit"],
        case: transfers::a_terminal_limit_carries_no_delay,
    },
    Witness {
        id: "a_growing_offset_in_answers_keeps_the_transfer_alive",
        capabilities: &["library.peer.transfer.answered_progress"],
        case: transfers::a_growing_offset_in_answers_keeps_the_transfer_alive,
    },
    Witness {
        id: "a_verdict_past_the_receivers_stall_bound_is_heard",
        capabilities: &["library.peer.transfer.verdict_margin"],
        case: transfers::a_verdict_past_the_receivers_stall_bound_is_heard,
    },
    Witness {
        id: "a_stop_during_a_throttle_is_stopped",
        capabilities: &["library.peer.transfer.stop_throttle"],
        case: transfers::a_stop_during_a_throttle_is_stopped,
    },
    Witness {
        id: "a_stop_while_waiting_for_the_answer_is_stopped",
        capabilities: &["library.peer.transfer.stop_answer"],
        case: transfers::a_stop_while_waiting_for_the_answer_is_stopped,
    },
    Witness {
        id: "a_stop_during_a_dial_is_stopped",
        capabilities: &["library.peer.transfer.stop_dial"],
        case: transfers::a_stop_during_a_dial_is_stopped,
    },
    Witness {
        id: "a_peer_that_repeats_one_offset_is_abandoned",
        capabilities: &["library.peer.transfer.repeated_offset"],
        case: transfers::a_peer_that_repeats_one_offset_is_abandoned,
    },
    Witness {
        id: "a_bound_pair_with_no_room_is_the_limit_it_met",
        capabilities: &["library.peer.transfer.limit_not_pair"],
        case: transfers::a_bound_pair_with_no_room_is_the_limit_it_met,
    },
    Witness {
        id: "a_pair_that_comes_back_and_moves_nothing_spends_the_wait",
        capabilities: &["library.peer.transfer.spent_wait"],
        case: transfers::a_pair_that_comes_back_and_moves_nothing_spends_the_wait,
    },
    Witness {
        id: "an_offer_answered_with_nothing_new_is_abandoned",
        capabilities: &["library.peer.transfer.stall_attempt"],
        case: transfers::an_offer_answered_with_nothing_new_is_abandoned,
    },
    Witness {
        id: "a_hanging_offer_spends_the_wait_bound",
        capabilities: &["library.peer.transfer.wait_attempt"],
        case: transfers::a_hanging_offer_spends_the_wait_bound,
    },
    Witness {
        id: "a_silent_pair_is_asked_again_at_a_doubling_gap",
        capabilities: &["library.peer.transfer.retry_gap"],
        case: transfers::a_silent_pair_is_asked_again_at_a_doubling_gap,
    },
    Witness {
        id: "an_answer_without_pacing_restarts_the_retry_gap",
        capabilities: &["library.peer.transfer.retry_gap"],
        case: transfers::an_answer_without_pacing_restarts_the_retry_gap,
    },
    Witness {
        id: "a_pair_that_answered_is_not_a_pair_that_was_not_there",
        capabilities: &["library.peer.transfer.answered_pair"],
        case: transfers::a_pair_that_answered_is_not_a_pair_that_was_not_there,
    },
    Witness {
        id: "a_pair_that_answered_and_then_went_silent_ends_as_the_pair",
        capabilities: &["library.peer.transfer.answered_then_silent"],
        case: transfers::a_pair_that_answered_and_then_went_silent_ends_as_the_pair,
    },
    Witness {
        id: "an_attempt_that_never_left_is_still_the_first_offer",
        capabilities: &["library.peer.transfer.first_offer"],
        case: transfers::an_attempt_that_never_left_is_still_the_first_offer,
    },
    Witness {
        id: "a_store_that_spends_its_whole_bound_is_heard",
        capabilities: &["library.peer.transfer.verdict_margin"],
        case: transfers::a_store_that_spends_its_whole_bound_is_heard,
    },
    Witness {
        id: "an_offset_stated_before_a_throttle_is_not_growth",
        capabilities: &["library.peer.transfer.progress"],
        case: transfers::an_offset_stated_before_a_throttle_is_not_growth,
    },
    Witness {
        id: "an_offset_stated_while_parked_is_not_growth",
        capabilities: &["library.peer.transfer.progress"],
        case: transfers::an_offset_stated_while_parked_is_not_growth,
    },
    Witness {
        id: "a_write_the_stream_accepts_is_not_progress",
        capabilities: &["library.peer.transfer.progress"],
        case: transfers::a_write_the_stream_accepts_is_not_progress,
    },
    Witness {
        id: "a_home_router_punch_is_the_handshake",
        capabilities: &[
            "library.peer.traverse.punch",
            "library.peer.traverse.not_audited",
        ],
        case: traverse::a_home_router_punch_is_the_handshake,
    },
    Witness {
        id: "the_outcome_table",
        capabilities: &["library.peer.traverse.outcome_table"],
        case: traverse::the_outcome_table,
    },
    Witness {
        id: "the_local_network_row",
        capabilities: &["library.peer.traverse.local_network"],
        case: traverse::the_local_network_row,
    },
    Witness {
        id: "the_hairpin_row",
        capabilities: &["library.peer.traverse.hairpin"],
        case: traverse::the_hairpin_row,
    },
    Witness {
        id: "without_a_hairpin_the_pair_does_not_connect",
        capabilities: &["library.peer.traverse.hairpin"],
        case: traverse::without_a_hairpin_the_pair_does_not_connect,
    },
    Witness {
        id: "double_translation_connects",
        capabilities: &["library.peer.traverse.double_translation"],
        case: traverse::double_translation_connects,
    },
    Witness {
        id: "udp_blocked_towards_the_peer_is_no_direct_path",
        capabilities: &["library.peer.traverse.udp_blocked_peer"],
        case: traverse::udp_blocked_towards_the_peer_is_no_direct_path,
    },
    Witness {
        id: "udp_blocked_entirely_names_the_beacon",
        capabilities: &["library.peer.traverse.udp_blocked_beacon"],
        case: traverse::udp_blocked_entirely_names_the_beacon,
    },
    Witness {
        id: "a_beacon_that_answered_is_not_unreachable",
        capabilities: &["library.peer.traverse.beacon_answered"],
        case: traverse::a_beacon_that_answered_is_not_unreachable,
    },
    Witness {
        id: "a_wrong_key_is_its_own_answer",
        capabilities: &["library.peer.traverse.wrong_key"],
        case: traverse::a_wrong_key_is_its_own_answer,
    },
    Witness {
        id: "the_wrong_key_reaches_a_pair_that_came_up_while_dialling",
        capabilities: &["library.peer.traverse.wrong_key"],
        case: traverse::the_wrong_key_reaches_a_pair_that_came_up_while_dialling,
    },
    Witness {
        id: "a_candidate_from_the_network_is_filtered",
        capabilities: &["library.peer.traverse.candidate_filter"],
        case: traverse::a_candidate_from_the_network_is_filtered,
    },
    Witness {
        id: "the_address_list_is_newest_first_and_bounded",
        capabilities: &["library.peer.record.address_list"],
        case: traverse::the_address_list_is_newest_first_and_bounded,
    },
    Witness {
        id: "a_coordination_payload_never_reaches_a_ceremony",
        capabilities: &["library.peer.presence.dispatch_by_kind"],
        case: traverse::a_coordination_payload_never_reaches_a_ceremony,
    },
    Witness {
        id: "a_coordination_payload_rearms_a_wait_at_most_once",
        capabilities: &["library.peer.connect.punch_rearm_after_an_episode"],
        case: traverse::a_coordination_payload_rearms_a_wait_at_most_once,
    },
    Witness {
        id: "several_dials_end_with_one_connection",
        capabilities: &["library.peer.traverse.one_connection"],
        case: traverse::several_dials_end_with_one_connection,
    },
    Witness {
        id: "more_than_two_completed_dials_end_with_one_connection",
        capabilities: &["library.peer.traverse.many_completed_dials"],
        case: traverse::more_than_two_completed_dials_end_with_one_connection,
    },
    Witness {
        id: "the_candidate_ceiling_is_enforced",
        capabilities: &["library.peer.traverse.candidate_ceiling"],
        case: traverse::the_candidate_ceiling_is_enforced,
    },
    Witness {
        id: "a_punch_of_many_candidates_is_one_dial",
        capabilities: &["library.peer.traverse.one_dial"],
        case: traverse::a_punch_of_many_candidates_is_one_dial,
    },
    Witness {
        id: "coordination_is_not_sent_while_a_ceremony_runs",
        capabilities: &["library.peer.presence.coordination_quiet"],
        case: traverse::coordination_is_not_sent_while_a_ceremony_runs,
    },
    Witness {
        id: "a_stale_opening_does_not_hold_the_punch_off",
        capabilities: &["library.peer.traverse.stale_opening"],
        case: traverse::a_stale_opening_does_not_hold_the_punch_off,
    },
    Witness {
        id: "a_completed_handshake_the_pair_did_not_keep_is_not_a_network_failure",
        capabilities: &["library.peer.traverse.completed_not_kept"],
        case: traverse::a_completed_handshake_the_pair_did_not_keep_is_not_a_network_failure,
    },
    Witness {
        id: "a_withdrawn_peer_s_payload_causes_no_dial",
        capabilities: &["library.peer.traverse.withdrawn_payload"],
        case: traverse::a_withdrawn_peer_s_payload_causes_no_dial,
    },
    Witness {
        id: "a_refusal_is_answered_beside_a_live_connection",
        capabilities: &["library.peer.traverse.refusal_beside_a_connection"],
        case: traverse::a_refusal_is_answered_beside_a_live_connection,
    },
    Witness {
        id: "an_empty_connection_is_paced",
        capabilities: &["library.peer.connect.empty_connection_is_paced"],
        case: connection::an_empty_connection_is_paced,
    },
    Witness {
        id: "the_last_dial_of_a_live_episode_is_not_a_recheck",
        capabilities: &["library.peer.connect.last_dial_is_not_a_recheck"],
        case: connection::the_last_dial_of_a_live_episode_is_not_a_recheck,
    },
    Witness {
        id: "a_used_up_episode_keeps_its_recheck",
        capabilities: &["library.peer.connect.used_up_episode_keeps_its_recheck"],
        case: connection::a_used_up_episode_keeps_its_recheck,
    },
    Witness {
        id: "a_network_change_does_not_refund_a_used_up_episode",
        capabilities: &["library.peer.connect.network_change_does_not_refund_an_episode"],
        case: connection::a_network_change_does_not_refund_a_used_up_episode,
    },
    Witness {
        id: "a_recheck_that_dies_unjudged_still_waits",
        capabilities: &["library.peer.connect.recheck_nobody_judges_waits"],
        case: connection::a_recheck_that_dies_unjudged_still_waits,
    },
    Witness {
        id: "a_payload_hurries_a_used_up_episode",
        capabilities: &["library.peer.connect.punch_rearm_after_an_episode"],
        case: traverse::a_payload_hurries_a_used_up_episode,
    },
    Witness {
        id: "nowhere_left_to_dial_is_its_own_answer",
        capabilities: &["library.peer.connect.disproved_addresses"],
        case: connection::nowhere_left_to_dial_is_its_own_answer,
    },
    Witness {
        id: "one_disproved_address_is_not_nowhere_to_dial",
        capabilities: &["library.peer.connect.disproved_address_names_its_own_state"],
        case: connection::one_disproved_address_is_not_nowhere_to_dial,
    },
    Witness {
        id: "a_beacon_naming_a_disproved_address_is_tried_once_more",
        capabilities: &["library.peer.connect.disproved_address_tried_once_more"],
        case: connection::a_beacon_naming_a_disproved_address_is_tried_once_more,
    },
    Witness {
        id: "a_stale_address_is_dialled_beside_the_beacon",
        capabilities: &["library.peer.connect.stale_address_beside_the_beacon"],
        case: connection::a_stale_address_is_dialled_beside_the_beacon,
    },
    Witness {
        id: "a_stale_address_is_dialled_when_the_beacon_is_down",
        capabilities: &["library.peer.connect.stale_address_without_a_beacon"],
        case: connection::a_stale_address_is_dialled_when_the_beacon_is_down,
    },
    Witness {
        id: "it_offers_the_address_the_beacon_observed",
        capabilities: &["library.peer.connect.offers_its_observed_address"],
        case: traverse::it_offers_the_address_the_beacon_observed,
    },
    Witness {
        id: "a_late_candidate_list_rearms_the_next_dial",
        capabilities: &["library.peer.connect.punch_window_covers_the_peer"],
        case: traverse::a_late_candidate_list_rearms_the_next_dial,
    },
    Witness {
        id: "network_changed",
        capabilities: &["library.peer.connect.network_changed"],
        case: connection::network_changed,
    },
    Witness {
        id: "a_pair_nothing_asks_about_is_released",
        capabilities: &["library.peer.connect.bookkeeping_released"],
        case: connection::a_pair_nothing_asks_about_is_released,
    },
];

// The host-independent part of the table, which the platform tables add to. This is
// the floor that keeps a shrinking table from looking like a pass.
const _: () = assert!(WITNESSES.len() >= 139, "the shared witness table shrank");
