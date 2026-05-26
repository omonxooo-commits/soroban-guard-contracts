//! VULNERABLE: Future Oracle Timestamp
//!
//! A DEX pricing contract that checks freshness with:
//!
//!   `now - publish_time < MAX_STALENESS`
//!
//! Because the check only rejects *old* timestamps, a price published with a
//! *future* `publish_time` (e.g. `now + 10_000`) will remain "fresh" for far
//! longer than the intended window — an attacker who controls the oracle can
//! extend price validity indefinitely.
//!
//! VULNERABILITY: `publish_time > now` is never rejected.
//!
//! SEVERITY: High

#![no_std]
use soroban_sdk::{contract, contractimpl, contracttype, Address, Env};

pub mod oracle;
pub mod secure;

use oracle::MockOracleClient;

/// Maximum allowed age of a price in seconds.
const MAX_STALENESS: u64 = 300;

#[contracttype]
pub enum DataKey {
    OracleId,
    Position(Address),
}

// ── Vulnerable DEX Pricing Contract ──────────────────────────────────────────

#[contract]
pub struct VulnerableDex;

#[contractimpl]
impl VulnerableDex {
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

    /// ❌ Only checks `now - publish_time < MAX_STALENESS`.
    ///    A future publish_time makes the price appear fresh for too long.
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

        // BUG: does not reject publish_time > now.
        assert!(
            now.saturating_sub(publish_time) < MAX_STALENESS,
            "price too stale"
        );

        let position: i128 = env
            .storage()
            .persistent()
            .get(&DataKey::Position(user))
            .unwrap_or(0);
        position * price
    }
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use soroban_sdk::{
        testutils::{Address as _, Ledger as _},
        Address, Env,
    };

    fn setup(env: &Env) -> (MockOracleClient, Address, VulnerableDexClient) {
        let oracle_id = env.register_contract(None, oracle::MockOracle);
        let oracle = MockOracleClient::new(env, &oracle_id);
        env.mock_all_auths();
        oracle.init();

        let dex_id = env.register_contract(None, VulnerableDex);
        let dex = VulnerableDexClient::new(env, &dex_id);
        dex.init(&oracle_id);

        (oracle, oracle_id, dex)
    }

    /// Normal path: fresh price is accepted.
    #[test]
    fn test_fresh_price_accepted() {
        let env = Env::default();
        let (oracle, _oid, dex) = setup(&env);
        env.mock_all_auths();

        env.ledger().set_timestamp(1000);
        oracle.set_price_at(&200, &1000); // publish_time == now

        let user = Address::generate(&env);
        dex.open_position(&user, &10);
        assert_eq!(dex.get_position_value(&user), 2000);
    }

    /// Vulnerable path: future publish_time bypasses the staleness window.
    ///
    /// The oracle sets publish_time = now + 10_000.  After MAX_STALENESS
    /// seconds have elapsed the price should be stale, but the vulnerable
    /// contract still accepts it because `now - publish_time` underflows to 0
    /// via `saturating_sub`.
    #[test]
    fn test_future_timestamp_extends_validity() {
        let env = Env::default();
        let (oracle, _oid, dex) = setup(&env);
        env.mock_all_auths();

        // Publish price with a timestamp 10 000 s in the future.
        env.ledger().set_timestamp(1000);
        oracle.set_price_at(&500, &11_000); // publish_time = now + 10_000

        let user = Address::generate(&env);
        dex.open_position(&user, &4);

        // Advance well past MAX_STALENESS (300 s) — price should be stale.
        env.ledger().set_timestamp(1000 + MAX_STALENESS + 100);

        // Vulnerable contract still accepts the price — demonstrates the flaw.
        let value = dex.get_position_value(&user);
        assert_eq!(value, 2000); // 4 * 500, no panic
    }

    /// Boundary: publish_time exactly at now is accepted by both paths.
    #[test]
    fn test_boundary_publish_time_equals_now() {
        let env = Env::default();
        let (oracle, _oid, dex) = setup(&env);
        env.mock_all_auths();

        env.ledger().set_timestamp(500);
        oracle.set_price_at(&100, &500);

        let user = Address::generate(&env);
        dex.open_position(&user, &3);
        assert_eq!(dex.get_position_value(&user), 300);
    }

    // ── secure mirror tests ───────────────────────────────────────────────────

    /// Secure version rejects a future publish_time immediately.
    #[test]
    #[should_panic(expected = "future timestamp")]
    fn test_secure_rejects_future_timestamp() {
        use crate::secure::SecureDexClient;

        let env = Env::default();
        let oracle_id = env.register_contract(None, oracle::MockOracle);
        let oracle = MockOracleClient::new(&env, &oracle_id);
        env.mock_all_auths();
        oracle.init();

        let dex_id = env.register_contract(None, secure::SecureDex);
        let dex = SecureDexClient::new(&env, &dex_id);
        dex.init(&oracle_id);

        env.ledger().set_timestamp(1000);
        oracle.set_price_at(&500, &11_000); // future publish_time

        let user = Address::generate(&env);
        dex.open_position(&user, &4);
        dex.get_position_value(&user); // must panic
    }

    /// Secure version accepts a legitimately fresh price.
    #[test]
    fn test_secure_accepts_fresh_price() {
        use crate::secure::SecureDexClient;

        let env = Env::default();
        let oracle_id = env.register_contract(None, oracle::MockOracle);
        let oracle = MockOracleClient::new(&env, &oracle_id);
        env.mock_all_auths();
        oracle.init();

        let dex_id = env.register_contract(None, secure::SecureDex);
        let dex = SecureDexClient::new(&env, &dex_id);
        dex.init(&oracle_id);

        env.ledger().set_timestamp(1000);
        oracle.set_price_at(&200, &900); // 100 s old — within window

        let user = Address::generate(&env);
        dex.open_position(&user, &5);
        assert_eq!(dex.get_position_value(&user), 1000);
    }

    /// Secure version rejects a price that is too stale (past the window).
    #[test]
    #[should_panic(expected = "price too stale")]
    fn test_secure_rejects_stale_price() {
        use crate::secure::SecureDexClient;

        let env = Env::default();
        let oracle_id = env.register_contract(None, oracle::MockOracle);
        let oracle = MockOracleClient::new(&env, &oracle_id);
        env.mock_all_auths();
        oracle.init();

        let dex_id = env.register_contract(None, secure::SecureDex);
        let dex = SecureDexClient::new(&env, &dex_id);
        dex.init(&oracle_id);

        env.ledger().set_timestamp(1000);
        oracle.set_price_at(&200, &600); // 400 s old — beyond MAX_STALENESS

        let user = Address::generate(&env);
        dex.open_position(&user, &5);
        dex.get_position_value(&user); // must panic
    }
}
