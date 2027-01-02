mod cache;
mod cost;
mod deep;
mod dispatch;
mod env;
mod eval_ctx;
pub mod explain;
mod helpers;
mod items;
mod lowered;
mod opcodes;
mod prim_coll;
mod static_types;
mod types;

pub(crate) use deep::OWN_STACK_LEVELS;
pub use dispatch::*;
pub use helpers::sigma_to_value;

/// A short, human-readable rendering of a runtime value (the form the
/// evaluator's own trace uses; long values are truncated).
pub fn render_value(v: &Value) -> String {
    helpers::serialize::trace_val(v)
}
pub use types::*;

#[cfg(test)]
mod tests;

pub use opcodes::method_call::method_cost_rows;
pub use opcodes::property_call::no_arg_cost_rows;
