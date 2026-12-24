use crate::{
    api::{runtime::MonitorRuntime, store::StateStore},
    prelude::*,
    utils::deployer::Deployer,
};

pub const COMPONENTS_PATH: &str = "data/monitorbot/components.json";

pub struct ComponentService {
    store: Rc<StateStore>,
    runtime: Rc<MonitorRuntime>,
    deployer: Rc<Deployer>,
    dry_run: bool,
}
impl ComponentService {
    pub fn new(store: Rc<StateStore>, runtime: Rc<MonitorRuntime>, deployer: Rc<Deployer>, dry_run: bool) -> Rc<ComponentService> {
        Rc::new(ComponentService { store, runtime, deployer, dry_run })
    }
    /// The stored systems, or one for each name of a monitored site.
    pub fn list(&self) -> V {
        let stored = self.store.get("components");
        if stored.truthy() {
            return stored;
        }
        let mut systems: Vec<(V, V)> = Vec::new();
        for monitor in self.runtime.monitors().list() {
            let (name, category) = (monitor.dig("site.name"), monitor.dig("site.category").or("Systems"));
            let system = obj! { "name": &name, "category": category };
            // A later monitor with the same name takes the place of the first one.
            match systems.iter_mut().find(|(known, _)| *known == name) {
                Some((_, held)) => *held = system,
                None => systems.push((name, system)),
            }
        }
        systems.into_iter().map(|(_, system)| system).collect()
    }
    pub async fn sync(&self, input: &V) -> Result<V> {
        let systems = input.or_else(|| self.list());
        need!(systems.is_arr() && systems.len() <= 1000, "Supply up to 1000 components.");
        let mut names: Vec<V> = Vec::new();
        let normalized = V::arr();
        for system in systems.list() {
            if system.is_nullish() {
                return Err(Error::named("TypeError", "Cannot read properties of null (reading 'name')"));
            }
            let (name, category, link) = (system.get("name"), system.get("category").or("Systems"), system.get("link"));
            need!(name.is_str() && !text::trim(name.s()).is_empty() && name.len() <= 200 && !names.contains(&name), "Component names must be nonempty and unique.");
            names.push(name.clone());
            need!(category.is_str() && category.len() <= 200, "Invalid category.");
            let link = if link.truthy() {
                let url = url::Url::parse(&link.text()).ok().filter(|url| matches!(url.scheme(), "http" | "https"));
                need!(url.is_some(), "Use an HTTP(S) component link.");
                url.map(|url| obj! { "link": url.as_str() })
            } else {
                None
            };
            normalized.push(obj! { "name": name, "category": category, ..link });
        }
        let payload = obj! { "systems": &normalized };
        if !self.dry_run {
            self.store
                .exclusive(async {
                    self.deployer.deploy(&(payload.json_pretty() + "\n"), COMPONENTS_PATH, false).await?;
                    let previous = self.store.get("components");
                    self.store.set("components", &normalized);
                    self.store.save().inspect_err(|_| self.store.set("components", previous))
                })
                .await?;
        }
        Ok(obj! { "dryRun": self.dry_run, "filePath": COMPONENTS_PATH, ..payload })
    }
}
