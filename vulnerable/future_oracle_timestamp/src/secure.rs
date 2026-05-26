//! SECURE mirror: reject future publish_time before applying the staleness window.
//!
//! Two guards are applied before using the oracle price:
//!   1. `publish_time > now`  → panic "future timestamp"
//!   2. `now - publish_time >= MAX_STALENESS` → panic "price too stale"

use crate::{oracle::MockOracleClient, DataKey, MAX_STALENESS};
use soroban_sdk::{contract, contractimpl, Address, Env};

#[contract]
pub struct SecureDex;

#[contractimpl]
impl SecureDex {
    pub fn init(env: Env, oracle_id: Address) {
        if env.storage().persistent().has(&DataKey::OracleId) {
            panic!("already initialized");
        }
        env.storage()
            .persistent()
            .set(&DataKey::OracleId, &oracle_id);
    }

    pub fn open_position(env: Env, user: Address, amount: i128) {
        user.require_auth();
        let key = DataKey::Position(user);
        let current: i128 = env.storage().persistent().get(&key).unwrap_or(0);
        env.storage().persistent().set(&key, &(current + amount));
    }

    /// ✅ Rejects future timestamps AND stale prices.
    pub fn get_position_value(env: Env, user: Address) -> i128 {
        let oracle_id: Address = env
            .storage()
            .persistent()
            .get(&DataKey::OracleId)
            .expect("not initialized");
        let oracle = MockOracleClient::new(&env, &oracle_id);
        let price = oracle.get_price();
        let publish_time = oracle.publish_time();
        let now = env.ledger().timestamp();

        // ✅ Guard 1: reject future-dated prices.
        assert!(publish_time <= now, "future timestamp");

        // ✅ Guard 2: reject prices older than the staleness window.
        assert!(now - publish_time < MAX_STALENESS, "price too stale");

        let position: i128 = env
            .storage()
            .persistent()
            .get(&DataKey::Position(user))
            .unwrap_or(0);
        position * price
    }
}
