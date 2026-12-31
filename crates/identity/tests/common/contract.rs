//! Reading the contract of the management API, for the tests that hold something against it.

use serde_json::Value;

/// The contract the server carries.
pub const CONTRACT: &str = include_str!("../../../../api/openapi.yaml");

/// The methods an operation can have.
pub const METHODS: [&str; 5] = ["get", "put", "post", "patch", "delete"];

/// One operation of the contract.
pub struct Operation {
    /// The path with `{}` for every parameter, whatever its name.
    pub path: String,

    /// The method, in lower case.
    pub method: &'static str,

    /// What the contract says about it.
    pub definition: Value,
}

/// Replaces the name of every parameter in a path with nothing.
pub fn anonymous(path: &str) -> String {
    let segments = path.split('/').map(|segment| {
        if segment.starts_with('{') {
            "{}"
        } else {
            segment
        }
    });

    segments.collect::<Vec<_>>().join("/")
}

/// Reads the contract.
pub fn contract() -> Value {
    yaml_serde::from_str(CONTRACT).unwrap()
}

/// Returns every operation of the contract.
pub fn operations(contract: &Value) -> Vec<Operation> {
    let mut found = Vec::new();

    for (path, item) in contract["paths"].as_object().unwrap() {
        let path = anonymous(path);

        for method in METHODS {
            if let Some(definition) = item.get(method) {
                found.push(Operation {
                    path: path.clone(),
                    method,
                    definition: definition.clone(),
                });
            }
        }
    }

    found
}

/// Follows a `$ref` to what it names.
pub fn resolve<'a>(contract: &'a Value, value: &'a Value) -> &'a Value {
    match value["$ref"].as_str() {
        Some(reference) => contract.pointer(reference.trim_start_matches('#')).unwrap(),
        None => value,
    }
}

/// Tells whether a value has one of the types a schema names.
pub fn has_type(schema: &Value, value: &Value) -> bool {
    let is = |name: &str| match name {
        "null" => value.is_null(),
        "string" => value.is_string(),
        "boolean" => value.is_boolean(),
        "integer" => value.is_i64() || value.is_u64(),
        "array" => value.is_array(),
        "object" => value.is_object(),
        other => panic!("the contract uses the type {other}, which this test does not know"),
    };

    match &schema["type"] {
        Value::String(name) => is(name),
        Value::Array(names) => names.iter().any(|name| is(name.as_str().unwrap())),
        _ => true,
    }
}

/// Holds a value against a schema: the types, the enumerations, that every required field is
/// there, and that no field is there that the schema does not name.
pub fn check(contract: &Value, schema: &Value, value: &Value, place: &str) {
    let schema = resolve(contract, schema);

    assert!(has_type(schema, value), "{place} is {value}");

    if let Some(values) = schema["enum"].as_array() {
        assert!(values.contains(value), "{place} is {value}");
    }

    if let Some(entries) = value.as_array() {
        for (index, entry) in entries.iter().enumerate() {
            check(
                contract,
                &schema["items"],
                entry,
                &format!("{place}/{index}"),
            );
        }
    }

    let Some(fields) = value.as_object() else {
        return;
    };

    for required in schema["required"].as_array().into_iter().flatten() {
        let name = required.as_str().unwrap();

        assert!(fields.contains_key(name), "{place} has no {name}");
    }

    let Some(properties) = schema["properties"].as_object() else {
        return;
    };

    for (name, field) in fields {
        let known = properties.get(name);

        check(
            contract,
            known.unwrap_or_else(|| panic!("{place} has {name}, which the contract does not")),
            field,
            &format!("{place}/{name}"),
        );
    }
}
