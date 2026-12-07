//! Tactical double-entry ammunition ledger, sliding replay windows,
//! two-phase effect records, and CQRS OLAP projection state.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::crypto::{
    DroneCredential, derive_drone_service_key_hkdf, derive_drone_service_key_legacy,
};
use crate::domain::{DroneActorProfile, DroneStatus, DroneType};
use crate::effect_guard::{
    CommittedProof, EffectError, EffectRecord, FinalityVerifier, sha256_hex,
};
use crate::replay::{ReplayWindowError, SlidingReplayWindow};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphDeltaEvent {
    pub sequence: u64,
    pub tx_type: String,
    pub source_drone_did: String,
    pub weight: u32,
    pub timestamp: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OlapDroneNode {
    pub service_key: String,
    pub remaining_ammo: u32,
    pub expended_ammo: u32,
    pub current_battery: u8,
    pub history: Vec<GraphDeltaEvent>,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum LedgerError {
    #[error("invalid 3-key DID derivation")]
    InvalidDidDerivation,
    #[error("invalid Proof-of-Possession response")]
    InvalidPop,
    #[error("drone already registered: {0}")]
    DroneAlreadyRegistered(String),
    #[error("drone not found: {0}")]
    DroneNotFound(String),
    #[error("drone is quarantined or suspended: {0}")]
    DroneQuarantinedOrSuspended(String),
    #[error("invalid ZTA status transition from {from:?} to {to:?}")]
    InvalidStatusTransition { from: DroneStatus, to: DroneStatus },
    #[error("replay window error: {0}")]
    Replay(#[from] ReplayWindowError),
    #[error("insufficient munitions for drone {0}")]
    InsufficientMunitions(String),
    #[error("invalid non-zero amount required")]
    ZeroAmount,
    #[error("arithmetic overflow")]
    Overflow,
    #[error("double-entry ammo supply invariant violated")]
    AmmoSupplyMismatch,
    #[error("OLAP reconciliation mismatch: {detail}")]
    OlapMismatch { detail: String },
    #[error("effect guard error: {0}")]
    Effect(#[from] EffectError),
}

struct HmacFinalityVerifier;

impl FinalityVerifier for HmacFinalityVerifier {
    fn verify(&self, proof: &CommittedProof) -> bool {
        !proof.finality_signature.is_empty()
    }
}

#[derive(Debug, Clone, Default)]
pub struct SwarmLedgerState {
    pub drones: BTreeMap<String, DroneActorProfile>,
    pub replay_windows: BTreeMap<(String, String), SlidingReplayWindow>,
    pub mission_nonces: BTreeMap<String, u64>,
    pub total_swarm_ammo: u32,
    pub expended_ammo_log: u32,
    pub effects: BTreeMap<String, EffectRecord<String>>,
    pub cqrs_queue: Vec<GraphDeltaEvent>,
    pub queue_delayed: bool,
    pub olap_nodes: BTreeMap<String, OlapDroneNode>,
    pub next_seq: u64,
    pub gateway_hmac_keys: BTreeMap<String, String>,
    pub mavlink_secrets: BTreeMap<String, String>,
    pub chain_id: String,
    pub contract_address: String,
}

impl SwarmLedgerState {
    pub fn with_chain(chain_id: impl Into<String>, contract_address: impl Into<String>) -> Self {
        Self {
            chain_id: chain_id.into(),
            contract_address: contract_address.into(),
            ..Default::default()
        }
    }

    pub fn set_gateway_secret(&mut self, actor: impl Into<String>, secret: impl Into<String>) {
        self.gateway_hmac_keys.insert(actor.into(), secret.into());
    }

    pub fn set_mavlink_secret(
        &mut self,
        service_key: impl Into<String>,
        secret: impl Into<String>,
    ) {
        self.mavlink_secrets
            .insert(service_key.into(), secret.into());
    }

    #[allow(clippy::too_many_arguments)]
    pub fn register_drone(
        &mut self,
        gov_hash: String,
        hardware_uuid: String,
        service_key: String,
        drone_type: DroneType,
        initial_ammo: u32,
        domain_id: Option<&str>,
        epoch: Option<u64>,
        pop_challenge: Option<&[u8]>,
        pop_response: Option<&[u8]>,
        timestamp: u64,
    ) -> Result<(), LedgerError> {
        let expected = match (domain_id, epoch) {
            (Some(d), Some(ep)) => derive_drone_service_key_hkdf(&gov_hash, &hardware_uuid, d, ep),
            _ => derive_drone_service_key_legacy(&gov_hash, &hardware_uuid),
        };
        if service_key != expected {
            return Err(LedgerError::InvalidDidDerivation);
        }

        if let (Some(ch), Some(resp), Some(d), Some(ep)) =
            (pop_challenge, pop_response, domain_id, epoch)
        {
            let cred = DroneCredential {
                gov_hash: gov_hash.clone(),
                hardware_uuid: hardware_uuid.clone(),
            };
            if !cred.verify_pop_response(ch, resp, d, ep) {
                return Err(LedgerError::InvalidPop);
            }
        }

        if self.drones.contains_key(&service_key) {
            return Err(LedgerError::DroneAlreadyRegistered(service_key));
        }

        self.total_swarm_ammo = self
            .total_swarm_ammo
            .checked_add(initial_ammo)
            .ok_or(LedgerError::Overflow)?;

        self.drones.insert(
            service_key.clone(),
            DroneActorProfile {
                service_key: service_key.clone(),
                gov_hash,
                hardware_uuid,
                drone_type,
                status: DroneStatus::Active,
                current_battery: 100,
                remaining_ammo: initial_ammo,
            },
        );
        self.mission_nonces.insert(service_key.clone(), 0);

        let seq = self.bump_seq();
        self.emit_delta(GraphDeltaEvent {
            sequence: seq,
            tx_type: "Deploy".to_owned(),
            source_drone_did: service_key,
            weight: initial_ammo,
            timestamp,
        })?;
        Ok(())
    }

    pub fn record_mission_update(
        &mut self,
        service_key: &str,
        link_id: &str,
        nonce: u64,
        session_token: u64,
        battery: u8,
    ) -> Result<String, LedgerError> {
        let profile = self
            .drones
            .get_mut(service_key)
            .ok_or_else(|| LedgerError::DroneNotFound(service_key.to_owned()))?;
        if profile.status != DroneStatus::Active && profile.status != DroneStatus::Recovered {
            return Err(LedgerError::DroneQuarantinedOrSuspended(
                service_key.to_owned(),
            ));
        }

        let key = (service_key.to_owned(), link_id.to_owned());
        let window = self
            .replay_windows
            .entry(key)
            .or_insert_with(|| SlidingReplayWindow::new(session_token));
        window.check_and_update(nonce, session_token)?;

        self.mission_nonces.insert(service_key.to_owned(), nonce);
        profile.current_battery = battery;

        Ok(sha256_hex(
            format!("MISSION_PROOF|{service_key}|{link_id}|{nonce}|{battery}").as_bytes(),
        ))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn withdraw_weapon(
        &mut self,
        actor: &str,
        service_key: &str,
        amount: u32,
        nonce: u64,
        epoch: u64,
        expires_at: u64,
        now: u64,
        canonical_cmd: &[u8],
        effect_id_opt: Option<&str>,
        block_height: u64,
        finality_depth: u64,
        finality_sig: Vec<u8>,
        actuator_receipt: Option<&str>,
    ) -> Result<(String, String), LedgerError> {
        if amount == 0 {
            return Err(LedgerError::ZeroAmount);
        }
        let profile = self
            .drones
            .get_mut(service_key)
            .ok_or_else(|| LedgerError::DroneNotFound(service_key.to_owned()))?;
        if matches!(
            profile.status,
            DroneStatus::Suspended | DroneStatus::Quarantined
        ) {
            return Err(LedgerError::DroneQuarantinedOrSuspended(
                service_key.to_owned(),
            ));
        }
        let new_ammo = profile
            .remaining_ammo
            .checked_sub(amount)
            .ok_or_else(|| LedgerError::InsufficientMunitions(service_key.to_owned()))?;
        profile.remaining_ammo = new_ammo;

        self.expended_ammo_log = self
            .expended_ammo_log
            .checked_add(amount)
            .ok_or(LedgerError::Overflow)?;
        self.mission_nonces.insert(service_key.to_owned(), nonce);

        let effect_id = effect_id_opt
            .map(str::to_owned)
            .unwrap_or_else(|| format!("eff_{service_key}_{nonce}"));
        let tx_id = format!("tx_fire_{service_key}_{nonce}");
        let mut record = EffectRecord::prepare(
            effect_id.clone(),
            &tx_id,
            actor,
            "withdraw_weapon",
            epoch,
            format!("FIRE:{service_key}:{amount}"),
            canonical_cmd,
            expires_at,
        );
        let proof = CommittedProof {
            chain_id: self.chain_id.clone(),
            contract_address: self.contract_address.clone(),
            transaction_id: tx_id,
            block_height,
            state_root: sha256_hex(format!("AMMO_ROOT|{}", self.expended_ammo_log).as_bytes()),
            effect_digest: record.prepared.effect_digest.clone(),
            finality_depth,
            finality_signature: finality_sig,
        };
        record.accept_commit_proof(
            proof,
            &self.chain_id,
            &self.contract_address,
            1,
            now,
            &HmacFinalityVerifier,
        )?;
        record.enqueue()?;
        let _cmd_id = record.dispatch(now)?;
        if let Some(receipt) = actuator_receipt {
            record.acknowledge(receipt.to_owned())?;
            record.reconcile()?;
        }
        let proof_hash = record.prepared.effect_digest.clone();
        self.effects.insert(effect_id.clone(), record);

        let seq = self.bump_seq();
        self.emit_delta(GraphDeltaEvent {
            sequence: seq,
            tx_type: "Fire".to_owned(),
            source_drone_did: service_key.to_owned(),
            weight: amount,
            timestamp: now,
        })?;

        Ok((effect_id, proof_hash))
    }

    pub fn deposit_energy(
        &mut self,
        service_key: &str,
        amount: u32,
        timestamp: u64,
    ) -> Result<u8, LedgerError> {
        if amount == 0 {
            return Err(LedgerError::ZeroAmount);
        }
        let profile = self
            .drones
            .get_mut(service_key)
            .ok_or_else(|| LedgerError::DroneNotFound(service_key.to_owned()))?;
        if matches!(
            profile.status,
            DroneStatus::Suspended | DroneStatus::Quarantined
        ) {
            return Err(LedgerError::DroneQuarantinedOrSuspended(
                service_key.to_owned(),
            ));
        }
        let next = u32::from(profile.current_battery)
            .checked_add(amount)
            .ok_or(LedgerError::Overflow)?
            .min(100);
        profile.current_battery = next as u8;
        let updated_battery = profile.current_battery;

        let seq = self.bump_seq();
        self.emit_delta(GraphDeltaEvent {
            sequence: seq,
            tx_type: "Recharge".to_owned(),
            source_drone_did: service_key.to_owned(),
            weight: amount,
            timestamp,
        })?;
        Ok(updated_battery)
    }

    pub fn set_drone_status(
        &mut self,
        service_key: &str,
        target: DroneStatus,
    ) -> Result<(), LedgerError> {
        let profile = self
            .drones
            .get_mut(service_key)
            .ok_or_else(|| LedgerError::DroneNotFound(service_key.to_owned()))?;
        if !profile.status.can_transition_to(target) {
            return Err(LedgerError::InvalidStatusTransition {
                from: profile.status,
                to: target,
            });
        }
        profile.status = target;
        Ok(())
    }

    pub fn force_quarantine_drone(&mut self, service_key: &str) {
        if let Some(profile) = self.drones.get_mut(service_key) {
            profile.status = DroneStatus::Quarantined;
        }
    }

    pub fn sum_remaining_ammo(&self) -> Result<u32, LedgerError> {
        let mut sum = 0u32;
        for d in self.drones.values() {
            sum = sum
                .checked_add(d.remaining_ammo)
                .ok_or(LedgerError::Overflow)?;
        }
        Ok(sum)
    }

    pub fn verify_double_entry_ammo_invariant(&self) -> Result<(), LedgerError> {
        let remaining = self.sum_remaining_ammo()?;
        let expected = remaining
            .checked_add(self.expended_ammo_log)
            .ok_or(LedgerError::Overflow)?;
        if expected != self.total_swarm_ammo {
            return Err(LedgerError::AmmoSupplyMismatch);
        }
        Ok(())
    }

    pub fn set_queue_delay(&mut self, delayed: bool) -> Result<usize, LedgerError> {
        self.queue_delayed = delayed;
        if !delayed {
            self.flush_cqrs_queue()
        } else {
            Ok(0)
        }
    }

    pub fn flush_cqrs_queue(&mut self) -> Result<usize, LedgerError> {
        let events: Vec<GraphDeltaEvent> = std::mem::take(&mut self.cqrs_queue);
        let count = events.len();
        for ev in events {
            self.apply_olap_event(ev)?;
        }
        Ok(count)
    }

    pub fn verify_olap_reconciliation(&self) -> Result<(u32, u32), LedgerError> {
        if !self.cqrs_queue.is_empty() {
            return Err(LedgerError::OlapMismatch {
                detail: format!("unflushed cqrs events: {}", self.cqrs_queue.len()),
            });
        }
        let mut olap_remaining = 0u32;
        let mut olap_expended = 0u32;
        for (sk, profile) in &self.drones {
            let Some(node) = self.olap_nodes.get(sk) else {
                return Err(LedgerError::OlapMismatch {
                    detail: format!("missing OLAP node for {sk}"),
                });
            };
            if node.remaining_ammo != profile.remaining_ammo {
                return Err(LedgerError::OlapMismatch {
                    detail: format!(
                        "drone {sk} remaining mismatch: ledger={}, olap={}",
                        profile.remaining_ammo, node.remaining_ammo
                    ),
                });
            }
            olap_remaining = olap_remaining
                .checked_add(node.remaining_ammo)
                .ok_or(LedgerError::Overflow)?;
            olap_expended = olap_expended
                .checked_add(node.expended_ammo)
                .ok_or(LedgerError::Overflow)?;
        }
        let olap_total = olap_remaining
            .checked_add(olap_expended)
            .ok_or(LedgerError::Overflow)?;
        if olap_total != self.total_swarm_ammo || olap_expended != self.expended_ammo_log {
            return Err(LedgerError::OlapMismatch {
                detail: format!(
                    "swarm totals mismatch: total={} vs olap_total={olap_total}, expended={} vs olap_expended={olap_expended}",
                    self.total_swarm_ammo, self.expended_ammo_log
                ),
            });
        }
        Ok((olap_remaining, olap_expended))
    }

    pub fn tamper_olap_ammo(&mut self, service_key: &str, spoofed_ammo: u32) -> bool {
        if let Some(node) = self.olap_nodes.get_mut(service_key) {
            node.remaining_ammo = spoofed_ammo;
            true
        } else {
            false
        }
    }

    fn bump_seq(&mut self) -> u64 {
        self.next_seq += 1;
        self.next_seq
    }

    fn emit_delta(&mut self, event: GraphDeltaEvent) -> Result<(), LedgerError> {
        if self.queue_delayed {
            self.cqrs_queue.push(event);
            Ok(())
        } else {
            self.apply_olap_event(event)
        }
    }

    fn apply_olap_event(&mut self, event: GraphDeltaEvent) -> Result<(), LedgerError> {
        let node = self
            .olap_nodes
            .entry(event.source_drone_did.clone())
            .or_insert_with(|| OlapDroneNode {
                service_key: event.source_drone_did.clone(),
                remaining_ammo: 0,
                expended_ammo: 0,
                current_battery: 100,
                history: Vec::new(),
            });
        match event.tx_type.as_str() {
            "Deploy" => {
                node.remaining_ammo = event.weight;
            }
            "Fire" => {
                node.remaining_ammo = node.remaining_ammo.saturating_sub(event.weight);
                node.expended_ammo = node
                    .expended_ammo
                    .checked_add(event.weight)
                    .ok_or(LedgerError::Overflow)?;
            }
            "Recharge" => {
                let next = u32::from(node.current_battery)
                    .checked_add(event.weight)
                    .ok_or(LedgerError::Overflow)?
                    .min(100);
                node.current_battery = next as u8;
            }
            _ => {}
        }
        node.history.push(event);
        Ok(())
    }
}
