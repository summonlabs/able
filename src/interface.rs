//! Decision interface for the ABLE layer: the ops a gate may call over the
//! AGIOS wire protocol, and the daemon entry point that serves them. The
//! authority registry and the enforcement journal live in this process.
//!
//! `execute` asks the execution gate to consume an authority for one action.
//! The gate checks the authority against the registry, consumes it, and
//! journals the decision and its liability record. The client performs the
//! action itself after a successful reply; a consumed authority is refused
//! on every later request.
//!
//! Every authority unit carries the epoch of the layer instance it is issued
//! for, inside its hash. A restarted layer has a new epoch and an empty
//! registry: it refuses every unit of the earlier instance, spent or not,
//! and every request must name the epoch it was made for. The gate issues
//! new units after a restart. Only the gate's own record can keep it from
//! issuing again an authority it has already spent.

use std::sync::Arc;

use crate::agios_wire::{self, decode, wire_struct, ToWire, Value, WireSchema};
use crate::{AuthorityManager, AuthorityUnit, DecisionTrace, ExecutionGate, LiabilityRecord};

pub const LAYER: &str = env!("CARGO_PKG_NAME");

/// The result the journal records for an authorized action: the layer
/// decides, the client executes.
const AUTHORIZED: &str = "authorized";

type Validator = Box<dyn Fn(&AuthorityUnit) -> bool + Send + Sync>;

/// Request body for the ops that name one authority.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AuthorityRef {
    pub authority_id: String,
}
wire_struct!(AuthorityRef { authority_id: String });

/// Request body for `execute`.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct ExecuteRequest {
    pub authority: AuthorityUnit,
    pub action_name: String,
    pub action_scope: String,
}
wire_struct!(ExecuteRequest { authority: AuthorityUnit, action_name: String, action_scope: String });

/// Reply to `execute`: the journaled decision and the liability it created.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct ExecuteResult {
    pub trace: DecisionTrace,
    pub liability: LiabilityRecord,
}
wire_struct!(ExecuteResult { trace: DecisionTrace, liability: LiabilityRecord });

const OPS: &[(&str, &str, &str)] = &[
    ("describe", "null", "description"),
    ("issue_authority", "AuthorityUnit", "null"),
    ("get_authority", "AuthorityRef", "Option<AuthorityUnit>"),
    ("validate_authority", "AuthorityUnit", "bool"),
    ("execute", "ExecuteRequest", "ExecuteResult"),
    ("is_consumed", "AuthorityRef", "bool"),
    ("audit_records", "null", "Vec<DecisionTrace>"),
    ("liability_records", "null", "Vec<LiabilityRecord>"),
    ("verify_audit_chain", "null", "bool"),
];

/// `execute` is the decision op: it refuses by error, so any reply approves.
/// Consumed authorities are used-once state, so every request names the epoch.
const RULES: agios_wire::Rules =
    agios_wire::Rules { verdicts: &[("execute", "", agios_wire::ANY_REPLY)], epoch_bound: true };

pub(crate) struct State {
    manager: Arc<AuthorityManager>,
    gate: ExecutionGate<Validator>,
}

impl State {
    /// The state of this layer process, bound to its instance epoch.
    pub(crate) fn new() -> Self {
        Self::in_epoch(agios_wire::instance_epoch())
    }

    pub(crate) fn in_epoch(epoch: &str) -> Self {
        let manager = Arc::new(AuthorityManager::in_epoch(epoch.to_string()));
        let registry = Arc::clone(&manager);
        let validator: Validator = Box::new(move |au| registry.validate_authority(au));
        Self { manager, gate: ExecutionGate::new(validator) }
    }
}

fn text<T, E: std::fmt::Display>(result: Result<T, E>) -> Result<T, String> {
    result.map_err(|e| e.to_string())
}

pub(crate) fn handle(state: &mut State, op: &str, request: &Value) -> Result<Value, String> {
    match op {
        "describe" => {
            decode::<()>(op, request)?;
            let mut schemas = crate::wire_impls::wire_schemas();
            schemas.push(AuthorityRef::wire_schema());
            schemas.push(ExecuteRequest::wire_schema());
            schemas.push(ExecuteResult::wire_schema());
            Ok(agios_wire::describe(LAYER, OPS, schemas))
        }
        "issue_authority" => {
            let au: AuthorityUnit = decode(op, request)?;
            text(state.manager.issue_authority(au)).map(|()| Value::Null)
        }
        "get_authority" => {
            let r: AuthorityRef = decode(op, request)?;
            Ok(state.manager.get_authority(&r.authority_id).to_wire())
        }
        "validate_authority" => {
            let au: AuthorityUnit = decode(op, request)?;
            Ok(state.manager.validate_authority(&au).to_wire())
        }
        "execute" => {
            let r: ExecuteRequest = decode(op, request)?;
            let authorize = || Ok(AUTHORIZED.to_string());
            text(state.gate.execute_with_authority(&r.authority, &authorize, &r.action_name, &r.action_scope))
                .map(|(trace, liability)| ExecuteResult { trace, liability }.to_wire())
        }
        "is_consumed" => {
            let r: AuthorityRef = decode(op, request)?;
            text(state.gate.is_consumed(&r.authority_id)).map(|b| b.to_wire())
        }
        "audit_records" => {
            decode::<()>(op, request)?;
            text(state.gate.audit_records()).map(|t| t.to_wire())
        }
        "liability_records" => {
            decode::<()>(op, request)?;
            text(state.gate.liability_records()).map(|l| l.to_wire())
        }
        "verify_audit_chain" => {
            decode::<()>(op, request)?;
            text(state.gate.verify_audit_chain()).map(|b| b.to_wire())
        }
        _ => Err(format!("unknown op `{}`", op)),
    }
}

/// Runs the layer process. With AGIOS_GATE_TOKEN set it serves decisions on
/// a loopback endpoint announced to aigosd; without it no interface starts.
pub fn run() -> ! {
    println!("{} layer running...", LAYER);
    match agios_wire::token_from_env() {
        Some(token) => {
            let mut state = State::new();
            if let Err(error) = agios_wire::serve_rules(LAYER, token, RULES, move |op, request| handle(&mut state, op, request)) {
                // serve() retries its listener; it never ends while the layer can serve.
                eprintln!("{} decision interface stopped: {}", LAYER, error);
            }
        }
        None => eprintln!(
            "{} decision interface disabled: {} must hold at least {} bytes",
            LAYER,
            agios_wire::TOKEN_ENV,
            agios_wire::MIN_TOKEN_BYTES
        ),
    }
    loop {
        std::thread::sleep(std::time::Duration::from_secs(3600));
    }
}

#[cfg(test)]
mod interface_tests {
    use super::*;
    use crate::agios_wire::{call, call_in, decide, obj, parse, serve_on, serve_on_rules, to_json, Refusal};
    use crate::current_timestamp;
    use std::net::TcpListener;

    const TOKEN: &[u8] = b"pilot-token-0123456789abcdefghijkl";

    // The enforcement journal is process-wide and shared with the other
    // tests, so every authority here has its own id. A unit is bound to this
    // process's epoch, as `State::new()` is.
    fn root(id: &str, scope: &str) -> AuthorityUnit {
        let mut au = AuthorityUnit::new(
            id.to_string(),
            scope.to_string(),
            vec!["root".to_string()],
            25,
            current_timestamp() - 1.0,
            None,
        )
        .expect("authority");
        au.epoch = agios_wire::instance_epoch().to_string();
        au
    }

    fn unit(id: &str, epoch: &str) -> AuthorityUnit {
        let mut au = root(id, "deploy");
        au.epoch = epoch.to_string();
        au
    }

    fn execute(au: &AuthorityUnit, scope: &str) -> Value {
        obj(vec![
            ("authority", au.to_wire()),
            ("action_name", Value::Str("deploy".to_string())),
            ("action_scope", Value::Str(scope.to_string())),
        ])
    }

    fn by_id(id: &str) -> Value {
        obj(vec![("authority_id", Value::Str(id.to_string()))])
    }

    #[test]
    fn authority_is_consumed_once_and_journaled() {
        let mut state = State::new();
        let au = root("iface-consume-once", "deploy");
        assert_eq!(handle(&mut state, "issue_authority", &au.to_wire()), Ok(Value::Null));
        assert!(handle(&mut state, "issue_authority", &au.to_wire()).unwrap_err().contains("already exists"));
        assert_eq!(handle(&mut state, "get_authority", &by_id(&au.id)), Ok(Some(au.clone()).to_wire()));
        assert_eq!(handle(&mut state, "validate_authority", &au.to_wire()), Ok(Value::Bool(true)));

        let result = handle(&mut state, "execute", &execute(&au, "deploy")).expect("execute");
        let trace = result.get("trace").expect("trace");
        assert_eq!(trace.get("result"), Some(&Value::Str(AUTHORIZED.to_string())));
        assert_eq!(trace.get("outcome"), Some(&Value::Str("succeeded".to_string())));
        assert_eq!(result.get("liability").and_then(|l| l.get("price")), Some(&Value::Number("25".to_string())));
        assert_eq!(handle(&mut state, "is_consumed", &by_id(&au.id)), Ok(Value::Bool(true)));

        let again = handle(&mut state, "execute", &execute(&au, "deploy")).unwrap_err();
        assert!(again.contains("already consumed"), "{}", again);
        let records = handle(&mut state, "audit_records", &Value::Null).unwrap();
        assert!(to_json(&records).contains("iface-consume-once"));
        assert_eq!(handle(&mut state, "verify_audit_chain", &Value::Null), Ok(Value::Bool(true)));
    }

    #[test]
    fn unissued_mismatched_and_out_of_scope_authorities_are_refused() {
        let mut state = State::new();
        let unissued = root("iface-unissued", "deploy");
        assert_eq!(handle(&mut state, "validate_authority", &unissued.to_wire()), Ok(Value::Bool(false)));
        assert!(handle(&mut state, "execute", &execute(&unissued, "deploy")).unwrap_err().contains("invalid authority"));

        let au = root("iface-scoped", "read");
        handle(&mut state, "issue_authority", &au.to_wire()).unwrap();
        let err = handle(&mut state, "execute", &execute(&au, "deploy")).unwrap_err();
        assert!(err.contains("cannot perform action scope"), "{}", err);
        let mut altered = au.clone();
        altered.price = 1;
        assert_eq!(handle(&mut state, "validate_authority", &altered.to_wire()), Ok(Value::Bool(false)));

        let negative = parse(&to_json(&root("iface-negative", "x").to_wire()).replace("\"price\":25", "\"price\":-5")).unwrap();
        assert!(handle(&mut state, "issue_authority", &negative).is_err());
        assert!(handle(&mut state, "forge", &Value::Null).unwrap_err().contains("unknown op"));
        let extra = parse(r#"{"authority_id":"x","sudo":true}"#).unwrap();
        assert!(handle(&mut state, "is_consumed", &extra).unwrap_err().contains("unknown field `sudo`"));
    }

    #[test]
    fn describe_lists_ops_and_wire_types() {
        let out = handle(&mut State::new(), "describe", &Value::Null).expect("describe");
        assert_eq!(out.get("layer"), Some(&Value::Str("able".to_string())));
        let text = to_json(&out);
        assert!(text.contains("struct crate::core::authority::AuthorityUnit") && text.contains("ExecuteResult"));
    }

    #[test]
    fn network_round_trip_through_the_decision_interface() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind");
        let addr = listener.local_addr().expect("addr").to_string();
        let mut state = State::new();
        std::thread::spawn(move || {
            serve_on(listener, LAYER, TOKEN.to_vec(), "test".to_string(), move |op, r| handle(&mut state, op, r))
        });
        let au = root("iface-network", "deploy");
        call(&addr, LAYER, TOKEN, "issue_authority", &au.to_wire()).expect("issue");
        let result = call(&addr, LAYER, TOKEN, "execute", &execute(&au, "deploy")).expect("execute").result;
        assert_eq!(result.get("trace").and_then(|t| t.get("authority_id")), Some(&Value::Str(au.id.clone())));
        let replay = call(&addr, LAYER, TOKEN, "execute", &execute(&au, "deploy"));
        assert!(replay.unwrap_err().contains("already consumed"));
        let forged = call(&addr, LAYER, b"wrong-token-wrong-token-wrong-token!", "is_consumed", &by_id(&au.id));
        assert!(forged.unwrap_err().contains("unauthenticated"));
    }

    #[test]
    fn a_unit_of_an_earlier_epoch_is_refused_spent_or_not() {
        let before = agios_wire::fresh_epoch().expect("epoch");
        let after = agios_wire::fresh_epoch().expect("epoch");
        assert_ne!(before, after);

        // The first layer instance: one unit is spent, one is left unspent.
        let mut first = State::in_epoch(&before);
        let spent = unit("iface-restart-spent", &before);
        let unspent = unit("iface-restart-unspent", &before);
        for au in [&spent, &unspent] {
            assert_eq!(handle(&mut first, "issue_authority", &au.to_wire()), Ok(Value::Null));
        }
        handle(&mut first, "execute", &execute(&spent, "deploy")).expect("execute");
        let again = handle(&mut first, "execute", &execute(&spent, "deploy")).unwrap_err();
        assert!(again.contains("already consumed"), "{}", again);

        // The layer restarts: a new epoch and an empty registry.
        let mut second = State::in_epoch(&after);
        for au in [&spent, &unspent] {
            // Registering the unit again as it was is refused...
            let reissued = handle(&mut second, "issue_authority", &au.to_wire()).unwrap_err();
            assert!(reissued.contains("bound to another epoch"), "{}", reissued);
            // ...so it does not validate and cannot be executed.
            assert_eq!(handle(&mut second, "validate_authority", &au.to_wire()), Ok(Value::Bool(false)));
            let replayed = handle(&mut second, "execute", &execute(au, "deploy")).unwrap_err();
            assert!(replayed.contains("invalid authority"), "{}", replayed);
        }

        // The epoch is inside the unit's hash: the old unit with the new
        // epoch attached is another unit, not the old one.
        let mut moved = spent.clone();
        moved.epoch = after.clone();
        assert_ne!(moved.hash(), spent.hash());

        // A unit issued in the new epoch works, and the earlier instance
        // would have refused it.
        let fresh = unit("iface-restart-fresh", &after);
        assert_eq!(handle(&mut second, "issue_authority", &fresh.to_wire()), Ok(Value::Null));
        handle(&mut second, "execute", &execute(&fresh, "deploy")).expect("execute in the new epoch");
        let early = handle(&mut first, "issue_authority", &fresh.to_wire()).unwrap_err();
        assert!(early.contains("bound to another epoch"), "{}", early);
    }

    #[test]
    fn the_wire_enforces_the_epoch_and_reports_the_verdict() {
        let epoch = agios_wire::fresh_epoch().expect("epoch");
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind");
        let addr = listener.local_addr().expect("addr").to_string();
        let mut state = State::in_epoch(&epoch);
        let instance = epoch.clone();
        std::thread::spawn(move || {
            serve_on_rules(listener, LAYER, TOKEN.to_vec(), instance, RULES, move |op, r| handle(&mut state, op, r))
        });
        let au = unit("iface-epoch-wire", &epoch);

        // Every op but describe must name the epoch it was made for.
        let described = call(&addr, LAYER, TOKEN, "describe", &Value::Null).expect("describe");
        assert_eq!(described.instance, epoch);
        assert_eq!(described.result.get("epoch_bound"), Some(&Value::Bool(true)));
        let unnamed = call(&addr, LAYER, TOKEN, "issue_authority", &au.to_wire()).unwrap_err();
        assert!(unnamed.starts_with("epoch required"), "{}", unnamed);
        call_in(&addr, LAYER, TOKEN, "issue_authority", &au.to_wire(), &epoch).expect("issue");

        // `execute` is the decision op: approved once, refused afterwards.
        let approval = decide(&addr, LAYER, TOKEN, "execute", &execute(&au, "deploy"), &epoch).expect("approved");
        assert_eq!((approval.op(), approval.instance()), ("execute", epoch.as_str()));
        match decide(&addr, LAYER, TOKEN, "execute", &execute(&au, "deploy"), &epoch) {
            Err(Refusal::Failed(error)) => assert!(error.contains("already consumed"), "{}", error),
            other => panic!("{:?}", other),
        }

        // A gate that still holds an earlier instance's epoch sends nothing.
        let earlier = agios_wire::fresh_epoch().expect("epoch");
        assert_eq!(
            decide(&addr, LAYER, TOKEN, "execute", &execute(&au, "deploy"), &earlier),
            Err(Refusal::Restarted { instance: epoch.clone() })
        );

        // A lookup answers without a verdict and approves nothing.
        let consumed = call_in(&addr, LAYER, TOKEN, "is_consumed", &by_id(&au.id), &epoch).expect("lookup");
        assert_eq!((consumed.result, consumed.verdict), (Value::Bool(true), None));
    }
}
