//! Mock Oracle — stores a price together with an explicit publish_time so tests
//! can inject future-dated timestamps.

use soroban_sdk::{contract, contractimpl, contracttype, Env};

#[contracttype]
pub enum OracleKey {
    Price,
    PublishTime,
}

#[contract]
pub struct MockOracle;

#[contractimpl]
impl MockOracle {
    pub fn init(_env: Env) {}

    /// Set price with an explicit publish_time (allows future timestamps).
    pub fn set_price_at(env: Env, price: i128, publish_time: u64) {
        env.storage().persistent().set(&OracleKey::Price, &price);
        env.storage()
            .persistent()
            .set(&OracleKey::PublishTime, &publish_time);
    }

    pub fn get_price(env: Env) -> i128 {
        env.storage()
            .persistent()
            .get(&OracleKey::Price)
            .unwrap_or(0)
    }

    pub fn publish_time(env: Env) -> u64 {
        env.storage()
            .persistent()
            .get(&OracleKey::PublishTime)
            .unwrap_or(0)
    }
}
