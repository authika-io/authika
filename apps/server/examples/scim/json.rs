//! Decode SCIM JSON into the typed core model. Nothing is dropped silently.
use super::{Problem, CORE_USER, PATCH_OP};
use axum::http::StatusCode as Status;
use iam_core::federation::scim::{Action, Error, Operation, Value};
use serde::{
    de::{Deserializer, Error as _, MapAccess, SeqAccess, Visitor},
    Deserialize,
};

pub const SYNTAX: Problem = Problem(Status::BAD_REQUEST, Some("invalidSyntax"));
const NO_TARGET: Problem = Problem(Status::BAD_REQUEST, Some("noTarget"));
const INVALID: Problem = Problem(Status::BAD_REQUEST, Some("invalidValue"));

/// Keeps every member, so that unknown ones can be refused by name.
pub enum Node {
    Null,
    Flag(bool),
    /// No supported attribute is a number.
    Number,
    Text(String),
    List(Vec<Node>),
    Object(Vec<(String, Node)>),
}

impl<'de> Deserialize<'de> for Node {
    fn deserialize<D: Deserializer<'de>>(input: D) -> Result<Self, D::Error> {
        struct Any;
        impl<'de> Visitor<'de> for Any {
            type Value = Node;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a JSON value")
            }
            fn visit_unit<E>(self) -> Result<Node, E> {
                Ok(Node::Null)
            }
            fn visit_bool<E>(self, value: bool) -> Result<Node, E> {
                Ok(Node::Flag(value))
            }
            fn visit_i64<E>(self, _: i64) -> Result<Node, E> {
                Ok(Node::Number)
            }
            fn visit_u64<E>(self, _: u64) -> Result<Node, E> {
                Ok(Node::Number)
            }
            fn visit_f64<E>(self, _: f64) -> Result<Node, E> {
                Ok(Node::Number)
            }
            fn visit_str<E>(self, value: &str) -> Result<Node, E> {
                Ok(Node::Text(value.to_owned()))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Node, A::Error> {
                let mut items = Vec::new();
                while let Some(item) = seq.next_element()? {
                    items.push(item);
                }
                Ok(Node::List(items))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Node, A::Error> {
                let mut members: Vec<(String, Node)> = Vec::new();
                while let Some((name, value)) = map.next_entry::<String, Node>()? {
                    // SCIM attribute names are case-insensitive.
                    if members.len() >= 64
                        || members.iter().any(|(n, _)| n.eq_ignore_ascii_case(&name))
                    {
                        return Err(A::Error::custom("duplicate or excess members"));
                    }
                    members.push((name, value));
                }
                Ok(Node::Object(members))
            }
        }
        input.deserialize_any(Any)
    }
}

/// Look up the named members and refuse any other.
fn fields<'a, const N: usize>(
    members: &'a [(String, Node)],
    names: [&str; N],
) -> Option<[Option<&'a Node>; N]> {
    let mut found = [None; N];
    for (name, node) in members {
        let index = names.iter().position(|n| n.eq_ignore_ascii_case(name))?;
        found[index] = Some(node);
    }
    Some(found)
}

fn declares(schemas: Option<&Node>, wanted: &str) -> bool {
    matches!(schemas, Some(Node::List(items)) if items
        .iter()
        .any(|i| matches!(i, Node::Text(urn) if urn == wanted)))
}

fn scalar(node: &Node) -> Result<Value<'_>, Problem> {
    match node {
        Node::Null => Ok(Value::Null),
        Node::Flag(value) => Ok(Value::Flag(*value)),
        Node::Text(value) => Ok(Value::Text(value)),
        _ => Err(INVALID),
    }
}

/// At most one address, which is a work address unless it says otherwise.
fn email(node: &Node) -> Result<Value<'_>, Problem> {
    let members = match node {
        Node::Null => return Ok(Value::Null),
        Node::List(items) => match items.as_slice() {
            [] => return Ok(Value::Null),
            [Node::Object(members)] => members,
            _ => return Err(INVALID),
        },
        _ => return Err(INVALID),
    };
    let [value, kind, primary] = fields(members, ["value", "type", "primary"]).ok_or(INVALID)?;
    let work = match kind {
        None => true,
        Some(Node::Text(kind)) => kind.eq_ignore_ascii_case("work"),
        _ => false,
    };
    match (value, primary) {
        (Some(Node::Text(value)), None | Some(Node::Flag(_))) if work => Ok(Value::Text(value)),
        _ => Err(INVALID),
    }
}

fn attribute<'a>(name: &'a str, node: &'a Node) -> Result<(&'a str, Value<'a>), Problem> {
    if name.eq_ignore_ascii_case("emails") {
        return Ok(("emails.value", email(node)?));
    }
    // The core ignores these server-owned members, whatever their shape.
    if ["id", "meta", "schemas"]
        .iter()
        .any(|n| n.eq_ignore_ascii_case(name))
    {
        return Ok((name, Value::Null));
    }
    Ok((name, scalar(node)?))
}

pub fn resource(node: &Node) -> Result<Vec<(&str, Value<'_>)>, Problem> {
    let Node::Object(members) = node else {
        return Err(INVALID);
    };
    let schemas = members
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("schemas"))
        .map(|(_, node)| node);
    if !declares(schemas, CORE_USER) {
        return Err(INVALID);
    }
    members
        .iter()
        .map(|(name, node)| attribute(name, node))
        .collect()
}

pub fn operations(node: &Node) -> Result<Vec<Operation<'_>>, Problem> {
    let Node::Object(members) = node else {
        return Err(INVALID);
    };
    let [schemas, list] = fields(members, ["schemas", "Operations"]).ok_or(INVALID)?;
    let Some(Node::List(list)) = list.filter(|_| declares(schemas, PATCH_OP)) else {
        return Err(INVALID);
    };
    let mut operations = Vec::new();
    for item in list {
        let Node::Object(members) = item else {
            return Err(SYNTAX);
        };
        let [op, path, value] = fields(members, ["op", "path", "value"]).ok_or(SYNTAX)?;
        let Some(Node::Text(op)) = op else {
            return Err(SYNTAX);
        };
        let action = [
            ("add", Action::Add),
            ("replace", Action::Replace),
            ("remove", Action::Remove),
        ]
        .into_iter()
        // Some clients capitalize the operation name.
        .find_map(|(name, action)| name.eq_ignore_ascii_case(op).then_some(action))
        .ok_or(SYNTAX)?;
        match (path, value) {
            (Some(Node::Text(path)), value) => {
                let (path, value) = match value {
                    Some(value) => {
                        let (path, value) = attribute(path, value)?;
                        (path, Some(value))
                    }
                    None if path.eq_ignore_ascii_case("emails") => ("emails.value", None),
                    None => (path.as_str(), None),
                };
                operations.push(Operation {
                    action,
                    path,
                    value,
                });
            }
            (Some(_), _) => return Err(SYNTAX),
            (None, _) if action == Action::Remove => return Err(NO_TARGET),
            (None, Some(Node::Object(members))) => {
                for (name, node) in members {
                    let (path, value) = attribute(name, node)?;
                    operations.push(Operation {
                        action,
                        path,
                        value: Some(value),
                    });
                }
            }
            (None, _) => return Err(Error::InvalidValue.into()),
        }
    }
    Ok(operations)
}
