use std::cmp::Ordering;

use protocol::TelemetryEvent;
use serde_json::Value;

use crate::field;
use crate::rule::{Condition, ConditionNode, Operator, Rule};

pub fn evaluate(rule: &Rule, event: &TelemetryEvent) -> bool {
    if let Some(expected) = &rule.event_type {
        if expected != field::event_type(&event.payload) {
            return false;
        }
    }
    eval_node(&rule.conditions, event)
}

fn eval_node(node: &ConditionNode, event: &TelemetryEvent) -> bool {
    match node {
        ConditionNode::All { all } => all.iter().all(|child| eval_node(child, event)),
        ConditionNode::Any { any } => any.iter().any(|child| eval_node(child, event)),
        ConditionNode::Leaf(condition) => eval_condition(condition, event),
    }
}

fn eval_condition(condition: &Condition, event: &TelemetryEvent) -> bool {
    match field::field_value(event, &condition.field) {
        Some(actual) => apply(condition.operator, &actual, &condition.value),
        None => false,
    }
}

fn apply(operator: Operator, actual: &Value, expected: &Value) -> bool {
    match operator {
        Operator::Equals => actual == expected,
        Operator::NotEquals => actual != expected,
        Operator::Contains => contains(actual, expected),
        Operator::StartsWith => starts_with(actual, expected),
        Operator::In => match expected {
            Value::Array(items) => items.iter().any(|item| item == actual),
            _ => false,
        },
        Operator::GreaterThan => matches!(compare(actual, expected), Some(Ordering::Greater)),
        Operator::LessThan => matches!(compare(actual, expected), Some(Ordering::Less)),
    }
}

fn contains(actual: &Value, expected: &Value) -> bool {
    let needle = match expected.as_str() {
        Some(needle) => needle,
        None => return false,
    };
    match actual {
        Value::String(haystack) => haystack.contains(needle),
        Value::Array(items) => items.iter().any(|item| {
            item.as_str()
                .is_some_and(|element| element.contains(needle))
        }),
        _ => false,
    }
}

fn starts_with(actual: &Value, expected: &Value) -> bool {
    let prefix = match expected.as_str() {
        Some(prefix) => prefix,
        None => return false,
    };
    match actual {
        Value::String(haystack) => haystack.starts_with(prefix),
        Value::Array(items) => items.iter().any(|item| {
            item.as_str()
                .is_some_and(|element| element.starts_with(prefix))
        }),
        _ => false,
    }
}

fn compare(actual: &Value, expected: &Value) -> Option<Ordering> {
    let actual = actual.as_f64()?;
    let expected = expected.as_f64()?;
    actual.partial_cmp(&expected)
}
