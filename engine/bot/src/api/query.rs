use crate::prelude::*;

/// `URLSearchParams` of a request: the names and values in the order of the address.
#[derive(Clone, Default)]
pub struct Query(pub Vec<(String, String)>);
impl Query {
    /// `text` is the part after the question mark.
    pub fn parse(text: &str) -> Query {
        Query(url::form_urlencoded::parse(text.as_bytes()).into_owned().collect())
    }
    /// The first value, or null.
    pub fn get(&self, name: &str) -> V {
        self.first(name).map_or(V::Null, V::from)
    }
    pub fn first(&self, name: &str) -> Option<&str> {
        self.0.iter().find(|(key, _)| key == name).map(|(_, value)| value.as_str())
    }
    pub fn has(&self, name: &str) -> bool {
        self.first(name).is_some()
    }
    /// `Object.fromEntries(searchParams)`: the last value of a name wins.
    pub fn object(&self) -> V {
        let object = V::obj();
        for (name, value) in &self.0 {
            object.set(name, value.as_str());
        }
        object
    }
}
