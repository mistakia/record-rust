//! FilterSpec (§3.5.7): a recursive predicate that scopes capabilities and
//! selects tracks for selective replication (§4.6.1). Shape checking tells a
//! malformed node, which rejects or refuses, from an unknown one, which fails
//! closed: a filter holding any unknown node matches nothing, even under not.

use crate::bounds::MAX_SPEC_DEPTH;
use crate::value::{as_list, as_map, as_number, as_str, has_extra_fields, is_scalar, strict_equal, IpldMap};
use ipld_core::ipld::Ipld;

/// ok, unknown (fail closed), or malformed (reject or refuse).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Shape {
    Ok,
    Unknown,
    Malformed,
}

pub fn worst_shape(shapes: impl IntoIterator<Item = Shape>) -> Shape {
    shapes.into_iter().max().unwrap_or(Shape::Ok)
}

const RANGE_BOUNDS: [&str; 4] = ["gte", "gt", "lte", "lt"];
const PREFIX_MAX_BYTES: usize = 128;

fn known(node: &IpldMap, fields: &[&str], well_formed: bool) -> Shape {
    if !well_formed {
        Shape::Malformed
    } else if has_extra_fields(node, fields) {
        Shape::Unknown
    } else {
        Shape::Ok
    }
}

fn is_string(node: &IpldMap, field: &str) -> bool {
    node.get(field).and_then(as_str).is_some()
}

pub fn filter_shape(node: Option<&Ipld>) -> Shape {
    shape_at(node, 1)
}

fn shape_at(node: Option<&Ipld>, depth: usize) -> Shape {
    let Some(node) = node.and_then(as_map).filter(|_| depth <= MAX_SPEC_DEPTH) else {
        return Shape::Malformed;
    };
    let Some(node_type) = node.get("type").and_then(as_str) else {
        return Shape::Malformed;
    };
    match node_type {
        "match" => {
            let count = node.get("fields").and_then(as_map).map_or(0, |fields| fields.len());
            let scalars = node
                .get("fields")
                .and_then(as_map)
                .is_none_or(|fields| fields.values().all(is_scalar));
            known(node, &["type", "fields"], (1..=16).contains(&count) && scalars)
        }
        "any_of" => {
            let values = node.get("values").and_then(as_list);
            let well_formed = is_string(node, "field")
                && values.is_some_and(|values| (1..=256).contains(&values.len()) && values.iter().all(is_scalar));
            known(node, &["type", "field", "values"], well_formed)
        }
        "range" => {
            let bounds: Vec<&Ipld> = RANGE_BOUNDS.iter().filter_map(|bound| node.get(*bound)).collect();
            let well_formed =
                is_string(node, "field") && !bounds.is_empty() && bounds.iter().all(|bound| as_number(bound).is_some());
            known(node, &["type", "field", "gte", "gt", "lte", "lt"], well_formed)
        }
        "prefix" => {
            let well_formed = is_string(node, "field")
                && node
                    .get("prefix")
                    .and_then(as_str)
                    .is_some_and(|prefix| !prefix.is_empty() && prefix.len() <= PREFIX_MAX_BYTES);
            known(node, &["type", "field", "prefix"], well_formed)
        }
        "and" | "or" => {
            let filters = node
                .get("filters")
                .and_then(as_list)
                .filter(|filters| (1..=64).contains(&filters.len()));
            let own = known(node, &["type", "filters"], filters.is_some());
            worst_shape(
                std::iter::once(own).chain(
                    filters
                        .into_iter()
                        .flatten()
                        .map(|filter| shape_at(Some(filter), depth + 1)),
                ),
            )
        }
        "not" => worst_shape([
            known(node, &["type", "filter"], node.contains_key("filter")),
            shape_at(node.get("filter"), depth + 1),
        ]),
        _ => Shape::Unknown,
    }
}

fn resolve_path<'a>(subject: &'a Ipld, path: &str) -> Option<&'a Ipld> {
    path.split('.')
        .try_fold(subject, |current, step| as_map(current)?.get(step))
}

/// Same type and value; an array holds a scalar when an element equals it.
fn holds(resolved: Option<&Ipld>, value: &Ipld) -> bool {
    match resolved {
        Some(Ipld::List(items)) => items.iter().any(|item| strict_equal(item, value)),
        Some(resolved) => strict_equal(resolved, value),
        None => false,
    }
}

fn starts_with(value: &Ipld, prefix: &str) -> bool {
    as_str(value).is_some_and(|text| text.starts_with(prefix))
}

/// Evaluates a node whose whole tree is known to be well formed.
fn evaluate(node: &IpldMap, subject: &Ipld) -> bool {
    let field = || node.get("field").and_then(as_str).unwrap_or_default();
    let children = || {
        node.get("filters")
            .and_then(as_list)
            .unwrap_or_default()
            .iter()
            .filter_map(as_map)
    };
    match node.get("type").and_then(as_str).unwrap_or_default() {
        "match" => node.get("fields").and_then(as_map).is_some_and(|fields| {
            fields
                .iter()
                .all(|(path, value)| holds(resolve_path(subject, path), value))
        }),
        "any_of" => node
            .get("values")
            .and_then(as_list)
            .unwrap_or_default()
            .iter()
            .any(|value| holds(resolve_path(subject, field()), value)),
        "range" => {
            let Some(value) = resolve_path(subject, field()).and_then(as_number) else {
                return false;
            };
            let bound = |name: &str| node.get(name).and_then(as_number);
            bound("gte").is_none_or(|bound| value >= bound)
                && bound("gt").is_none_or(|bound| value > bound)
                && bound("lte").is_none_or(|bound| value <= bound)
                && bound("lt").is_none_or(|bound| value < bound)
        }
        "prefix" => {
            let prefix = node.get("prefix").and_then(as_str).unwrap_or_default();
            match resolve_path(subject, field()) {
                Some(Ipld::List(items)) => items.iter().any(|item| starts_with(item, prefix)),
                Some(value) => starts_with(value, prefix),
                None => false,
            }
        }
        "and" => children().all(|child| evaluate(child, subject)),
        "or" => children().any(|child| evaluate(child, subject)),
        "not" => node
            .get("filter")
            .and_then(as_map)
            .is_some_and(|child| !evaluate(child, subject)),
        _ => false,
    }
}

/// An absent filter restricts nothing; one that is not wholly well formed
/// and known matches nothing.
pub fn filter_matches(filter: Option<&Ipld>, subject: &Ipld) -> bool {
    match filter {
        None => true,
        Some(node) => filter_shape(Some(node)) == Shape::Ok && as_map(node).is_some_and(|node| evaluate(node, subject)),
    }
}
