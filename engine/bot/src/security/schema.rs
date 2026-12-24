//! A small strict JSON-schema check for model output. Supports type, enum, properties, required,
//! items, maxLength, maxItems, minimum and maximum. Unknown properties are dropped, not trusted.
use crate::prelude::*;

/// The value with only what the schema knows, cut to its limits. `at` names the place in the text of an error.
pub fn validate(schema: &V, value: &V, at: &str) -> Result<V> {
    let fail = |message: &str| Err(Error::new(format!("{at}: {message}")));
    let options = schema.get("enum");
    if options.truthy() && !options.includes(value) {
        return fail(&format!("must be one of {}", options.join(", ")));
    }
    let kind = schema.get("type");
    match kind.s() {
        "string" => {
            let (Some(text), max) = (value.as_str(), schema.get("maxLength")) else { return fail("must be a string") };
            Ok(if max.truthy() { v(text::cut(text, max.num() as usize)) } else { value.clone() })
        }
        "integer" | "number" => {
            let Some(number) = value.as_num().filter(|n| n.is_finite() && (kind == "number" || n.fract() == 0.0)) else { return fail("must be a number") };
            if schema.get("minimum").as_num().is_some_and(|least| number < least) {
                return fail("is too small");
            }
            if schema.get("maximum").as_num().is_some_and(|most| number > most) {
                return fail("is too large");
            }
            Ok(value.clone())
        }
        "boolean" if !value.is_bool() => fail("must be true or false"),
        "array" => {
            if !value.is_arr() {
                return fail("must be a list");
            }
            let (max, items) = (schema.get("maxItems").nullish(100).num() as isize, schema.get("items"));
            value.slice(0, Some(max)).list().iter().enumerate().map(|(index, item)| validate(&items, item, &format!("{at}[{index}]"))).collect::<Result<Vec<V>>>().map(V::from_list)
        }
        "object" => {
            if !value.is_obj() {
                return fail("must be an object");
            }
            if let Some(key) = schema.get("required").list().iter().find(|key| !value.has(key.s())) {
                return fail(&format!("missing {key}"));
            }
            let out = V::obj();
            for (key, sub) in schema.get("properties").entries() {
                if value.has(&key) && !value.get(&key).is_null() {
                    out.set(&*key, validate(&sub, &value.get(&key), &format!("{at}.{key}"))?);
                }
            }
            Ok(out)
        }
        _ => Ok(value.clone()),
    }
}
