//! Double-entry banking ledger state and CQRS OLAP graph synchronization mirror.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::identity::{ActorStatus, IdentityCredential};

/// Account record tracked on the double-entry ledger.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BankAccount {
    pub account_number: String,
    pub owner_did: String,
    pub owner_name: String,
    pub balance: u128,
    pub lock_until: Option<u64>,
}

/// CQRS graph delta event streamed from OLTP ledger mutations to the OLAP mirror.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphDeltaEvent {
    pub seq: u64,
    pub tx_type: String,
    pub source_did: String,
    pub target_did: String,
    pub weight: u128,
    pub timestamp: u64,
}

/// Errors returned during direct ledger setup or double-entry state transitions.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum LedgerError {
    #[error("invalid 3-key DID derivation")]
    InvalidDidDerivation,
    #[error("actor already registered: {0}")]
    ActorAlreadyExists(String),
    #[error("actor not found: {0}")]
    ActorNotFound(String),
    #[error("account already registered: {0}")]
    AccountAlreadyExists(String),
    #[error("account not found: {0}")]
    AccountNotFound(String),
    #[error("account locked until {0}")]
    AssetLocked(u64),
    #[error("amount must be greater than zero")]
    ZeroAmount,
    #[error("insufficient funds in account {0}")]
    InsufficientFunds(String),
    #[error("arithmetic overflow")]
    Overflow,
    #[error("double-entry total supply invariant mismatch")]
    SupplyMismatch,
    #[error("OLAP ledger balance mismatch: onchain={onchain}, olap={olap}")]
    OlapMismatch { onchain: u128, olap: u128 },
}

/// Deterministic in-memory banking ledger + TigerGraph-style CQRS mirror.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BankingLedgerState {
    pub actors: BTreeMap<String, IdentityCredential>,
    pub accounts: BTreeMap<String, BankAccount>,
    pub total_supply: u128,
    pub olap_nodes: BTreeMap<String, u128>,
    pub olap_edges: Vec<GraphDeltaEvent>,
    pub cqrs_queue: Vec<GraphDeltaEvent>,
    pub queue_delay_active: bool,
    pub next_seq: u64,
}

impl BankingLedgerState {
    /// Registers an actor after verifying its 3-key DID binding.
    pub fn register_actor(&mut self, credential: IdentityCredential) -> Result<(), LedgerError> {
        if !credential.verify_integrity() {
            return Err(LedgerError::InvalidDidDerivation);
        }
        if self.actors.contains_key(&credential.service_key) {
            return Err(LedgerError::ActorAlreadyExists(credential.service_key));
        }
        self.actors
            .insert(credential.service_key.clone(), credential);
        Ok(())
    }

    /// Updates an actor's status (e.g., `Suspended` or `Quarantined`).
    pub fn set_actor_status(
        &mut self,
        service_key: &str,
        status: ActorStatus,
    ) -> Result<(), LedgerError> {
        let actor = self
            .actors
            .get_mut(service_key)
            .ok_or_else(|| LedgerError::ActorNotFound(service_key.to_owned()))?;
        actor.status = status;
        Ok(())
    }

    /// Registers an account, updates `total_supply`, and records initial OLAP mirror supply.
    pub fn register_account(
        &mut self,
        account_number: impl Into<String>,
        owner_did: impl Into<String>,
        owner_name: impl Into<String>,
        initial_balance: u128,
        lock_until: Option<u64>,
    ) -> Result<(), LedgerError> {
        let account_number = account_number.into();
        let owner_did = owner_did.into();
        if self.accounts.contains_key(&account_number) {
            return Err(LedgerError::AccountAlreadyExists(account_number));
        }
        if !self.actors.contains_key(&owner_did) {
            return Err(LedgerError::ActorNotFound(owner_did));
        }
        self.total_supply = self
            .total_supply
            .checked_add(initial_balance)
            .ok_or(LedgerError::Overflow)?;
        self.accounts.insert(
            account_number.clone(),
            BankAccount {
                account_number,
                owner_did: owner_did.clone(),
                owner_name: owner_name.into(),
                balance: initial_balance,
                lock_until,
            },
        );
        let entry = self.olap_nodes.entry(owner_did.clone()).or_insert(0);
        *entry = entry
            .checked_add(initial_balance)
            .ok_or(LedgerError::Overflow)?;
        if initial_balance > 0 {
            self.next_seq += 1;
            self.olap_edges.push(GraphDeltaEvent {
                seq: self.next_seq,
                tx_type: "Register".into(),
                source_did: "mint".into(),
                target_did: owner_did,
                weight: initial_balance,
                timestamp: 0,
            });
        }
        Ok(())
    }

    /// Executes an atomic double-entry transfer between two accounts and enqueues a CQRS event.
    pub fn transfer(
        &mut self,
        sender_account: &str,
        recipient_account: &str,
        amount: u128,
        now_sec: u64,
    ) -> Result<(), LedgerError> {
        if amount == 0 {
            return Err(LedgerError::ZeroAmount);
        }
        let sender = self
            .accounts
            .get(sender_account)
            .ok_or_else(|| LedgerError::AccountNotFound(sender_account.to_owned()))?
            .clone();
        if let Some(lock_until) = sender.lock_until
            && now_sec < lock_until
        {
            return Err(LedgerError::AssetLocked(lock_until));
        }
        if !self.accounts.contains_key(recipient_account) {
            return Err(LedgerError::AccountNotFound(recipient_account.to_owned()));
        }

        let new_sender_bal = sender
            .balance
            .checked_sub(amount)
            .ok_or_else(|| LedgerError::InsufficientFunds(sender_account.to_owned()))?;
        let recipient_did = self.accounts[recipient_account].owner_did.clone();
        let new_recipient_bal = self.accounts[recipient_account]
            .balance
            .checked_add(amount)
            .ok_or(LedgerError::Overflow)?;

        self.accounts
            .get_mut(sender_account)
            .expect("checked above")
            .balance = new_sender_bal;
        self.accounts
            .get_mut(recipient_account)
            .expect("checked above")
            .balance = new_recipient_bal;

        self.next_seq += 1;
        self.cqrs_queue.push(GraphDeltaEvent {
            seq: self.next_seq,
            tx_type: "Transfer".into(),
            source_did: sender.owner_did,
            target_did: recipient_did,
            weight: amount,
            timestamp: now_sec,
        });
        if !self.queue_delay_active {
            self.flush_cqrs_queue()?;
        }
        Ok(())
    }

    /// Burns stablecoin units from an account and reduces `total_supply` atomically.
    pub fn burn(
        &mut self,
        account_number: &str,
        amount: u128,
        now_sec: u64,
    ) -> Result<(), LedgerError> {
        if amount == 0 {
            return Err(LedgerError::ZeroAmount);
        }
        let account = self
            .accounts
            .get(account_number)
            .ok_or_else(|| LedgerError::AccountNotFound(account_number.to_owned()))?
            .clone();
        if let Some(lock_until) = account.lock_until
            && now_sec < lock_until
        {
            return Err(LedgerError::AssetLocked(lock_until));
        }
        let new_bal = account
            .balance
            .checked_sub(amount)
            .ok_or_else(|| LedgerError::InsufficientFunds(account_number.to_owned()))?;
        self.total_supply = self
            .total_supply
            .checked_sub(amount)
            .ok_or(LedgerError::SupplyMismatch)?;
        self.accounts
            .get_mut(account_number)
            .expect("checked above")
            .balance = new_bal;

        self.next_seq += 1;
        self.cqrs_queue.push(GraphDeltaEvent {
            seq: self.next_seq,
            tx_type: "Burn".into(),
            source_did: account.owner_did,
            target_did: "burn".into(),
            weight: amount,
            timestamp: now_sec,
        });
        if !self.queue_delay_active {
            self.flush_cqrs_queue()?;
        }
        Ok(())
    }

    /// Enables or disables simulated network buffering for CQRS OLAP streaming.
    pub fn set_queue_delay(&mut self, active: bool) -> Result<usize, LedgerError> {
        self.queue_delay_active = active;
        if !active {
            self.flush_cqrs_queue()
        } else {
            Ok(0)
        }
    }

    /// Applies queued CQRS events to the OLAP node/edge mirror.
    pub fn flush_cqrs_queue(&mut self) -> Result<usize, LedgerError> {
        if self.queue_delay_active {
            return Ok(0);
        }
        let drained = std::mem::take(&mut self.cqrs_queue);
        let count = drained.len();
        for ev in drained {
            match ev.tx_type.as_str() {
                "Transfer" => {
                    let src = self
                        .olap_nodes
                        .get_mut(&ev.source_did)
                        .ok_or_else(|| LedgerError::ActorNotFound(ev.source_did.clone()))?;
                    *src = src
                        .checked_sub(ev.weight)
                        .ok_or_else(|| LedgerError::InsufficientFunds(ev.source_did.clone()))?;
                    let dst = self.olap_nodes.entry(ev.target_did.clone()).or_insert(0);
                    *dst = dst.checked_add(ev.weight).ok_or(LedgerError::Overflow)?;
                }
                "Burn" => {
                    let src = self
                        .olap_nodes
                        .get_mut(&ev.source_did)
                        .ok_or_else(|| LedgerError::ActorNotFound(ev.source_did.clone()))?;
                    *src = src
                        .checked_sub(ev.weight)
                        .ok_or_else(|| LedgerError::InsufficientFunds(ev.source_did.clone()))?;
                }
                _ => {}
            }
            self.olap_edges.push(ev);
        }
        Ok(count)
    }

    /// Returns the sum of all account balances on the ledger.
    pub fn sum_account_balances(&self) -> u128 {
        self.accounts.values().map(|a| a.balance).sum()
    }

    /// Returns the sum of all node balances in the OLAP graph mirror.
    pub fn sum_olap_balances(&self) -> u128 {
        self.olap_nodes.values().sum()
    }

    /// Verifies that the sum of account balances equals `total_supply`.
    pub fn verify_double_entry_invariant(&self) -> Result<(), LedgerError> {
        if self.sum_account_balances() != self.total_supply {
            return Err(LedgerError::SupplyMismatch);
        }
        Ok(())
    }

    /// Verifies that OLTP `total_supply` equals OLAP mirror supply (when queue is empty).
    pub fn verify_olap_reconciliation(&self) -> Result<(), LedgerError> {
        self.verify_double_entry_invariant()?;
        let onchain = self.sum_account_balances();
        let olap = self.sum_olap_balances();
        if onchain != olap {
            return Err(LedgerError::OlapMismatch { onchain, olap });
        }
        Ok(())
    }

    /// Intentionally tampers with an OLAP mirror balance to test reconciliation failure detection.
    pub fn tamper_olap_balance(&mut self, owner_did: &str, amount: u128) {
        self.olap_nodes.insert(owner_did.to_owned(), amount);
    }
}
