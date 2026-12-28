//! The variables a script has bound.
//!
//! Every function value captures the variables bound where it is built, and
//! every call binds its argument on top of them. The reference shares one
//! immutable map between all of these. [`Env`] shares its parts the same way:
//! a clone costs a reference count however many variables there are, and
//! binding one copies only the few parts on the way to it.

use std::rc::Rc;

use super::types::Value;

const BITS: u32 = 4;
const WIDTH: usize = 1 << BITS;

/// Bindings by variable id.
#[derive(Clone, Default)]
pub struct Env {
    root: Option<Branch>,
    /// Levels of [`Inner`] above the leaves.
    height: u32,
}

#[derive(Clone)]
enum Branch {
    Inner(Rc<Inner>),
    Leaf(Rc<Leaf>),
}

#[derive(Clone, Default)]
struct Inner([Option<Branch>; WIDTH]);

struct Leaf([Option<Value>; WIDTH]);

const LEAF_BYTES: i64 = std::mem::size_of::<Leaf>() as i64;

impl Leaf {
    fn new(values: [Option<Value>; WIDTH]) -> Self {
        crate::policy::hold(LEAF_BYTES);
        Self(values)
    }
}

impl Clone for Leaf {
    fn clone(&self) -> Self {
        Self::new(self.0.clone())
    }
}

/// Releases the captured values without recursion.
impl Drop for Leaf {
    fn drop(&mut self) {
        crate::policy::hold(-LEAF_BYTES);
        let holds_function = |v: &Value| !super::items::Summary::of(v).comparable;
        if self.0.iter().flatten().any(holds_function) {
            super::items::release(self.0.iter_mut().filter_map(Option::take).collect());
        }
    }
}

fn slot(id: u32, level: u32) -> usize {
    (id >> (level * BITS)) as usize & (WIDTH - 1)
}

impl Env {
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether `id` is below every id this height can hold.
    fn reaches(&self, id: u32) -> bool {
        id.checked_shr((self.height + 1) * BITS).unwrap_or(0) == 0
    }

    pub fn get(&self, id: &u32) -> Option<&Value> {
        if !self.reaches(*id) {
            return None;
        }
        let mut branch = self.root.as_ref()?;
        let mut level = self.height;
        loop {
            match branch {
                Branch::Leaf(leaf) => return leaf.0[slot(*id, 0)].as_ref(),
                Branch::Inner(inner) => {
                    branch = inner.0[slot(*id, level)].as_ref()?;
                    level -= 1;
                }
            }
        }
    }

    /// The place of `id`, made and unshared on the way.
    fn place(&mut self, id: u32) -> &mut Option<Value> {
        while !self.reaches(id) {
            if let Some(below) = self.root.take() {
                let mut inner = Inner::default();
                inner.0[0] = Some(below);
                self.root = Some(Branch::Inner(Rc::new(inner)));
            }
            self.height += 1;
        }
        let mut branch = &mut self.root;
        let mut level = self.height;
        loop {
            let here = branch.get_or_insert_with(|| match level {
                0 => Branch::Leaf(Rc::new(Leaf::new(Default::default()))),
                _ => Branch::Inner(Rc::default()),
            });
            match here {
                Branch::Leaf(leaf) => return &mut Rc::make_mut(leaf).0[slot(id, 0)],
                Branch::Inner(inner) => {
                    branch = &mut Rc::make_mut(inner).0[slot(id, level)];
                    level -= 1;
                }
            }
        }
    }

    /// Bind `id`, returning the value it was bound to.
    pub fn insert(&mut self, id: u32, value: Value) -> Option<Value> {
        self.place(id).replace(value)
    }

    /// Unbind `id`, returning the value it was bound to.
    pub fn remove(&mut self, id: &u32) -> Option<Value> {
        self.get(id)?;
        self.place(*id).take()
    }

    /// The bindings, by id.
    pub fn iter(&self) -> impl Iterator<Item = (u32, &Value)> {
        let mut waiting: Vec<(u32, &Branch)> = self.root.iter().map(|b| (0, b)).collect();
        let mut found = Vec::new();
        while let Some((prefix, branch)) = waiting.pop() {
            match branch {
                Branch::Leaf(leaf) => {
                    let bound = leaf.0.iter().enumerate();
                    found.extend(bound.filter_map(|(i, v)| Some((prefix + i as u32, v.as_ref()?))));
                }
                Branch::Inner(inner) => {
                    let below = inner.0.iter().enumerate();
                    waiting.extend(
                        below.filter_map(|(i, b)| Some(((prefix + i as u32) << BITS, b.as_ref()?))),
                    );
                }
            }
        }
        found.sort_by_key(|(id, _)| *id);
        found.into_iter()
    }
}

/// The ids alone: a bound value can be a function with bindings of its own.
impl std::fmt::Debug for Env {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_list()
            .entries(self.iter().map(|(id, _)| id))
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn ids() -> Vec<u32> {
        vec![0, 1, 15, 16, 17, 255, 256, 5_000, 70_000, 1 << 20, u32::MAX]
    }

    #[test]
    fn binds_and_unbinds_like_a_map() {
        let mut env = Env::new();
        let mut map = BTreeMap::new();
        for (n, id) in ids().into_iter().chain([16, 0]).enumerate() {
            let value = Value::Int(n as i32);
            assert_eq!(env.get(&id), map.get(&id));
            assert_eq!(env.insert(id, value.clone()), map.insert(id, value));
        }
        let same = |env: &Env, map: &BTreeMap<u32, Value>| {
            assert!(env.iter().eq(map.iter().map(|(id, v)| (*id, v))));
            assert!(ids().iter().all(|id| env.get(id) == map.get(id)));
        };
        same(&env, &map);
        assert_eq!(env.get(&18), None);
        for id in [256, 18, u32::MAX, 256] {
            assert_eq!(env.remove(&id), map.remove(&id));
            same(&env, &map);
        }
    }

    #[test]
    fn a_clone_does_not_see_later_bindings() {
        let mut env = Env::new();
        for id in ids() {
            env.insert(id, Value::Int(1));
        }
        let before = env.clone();
        for id in ids() {
            env.insert(id, Value::Int(2));
        }
        env.remove(&0);
        assert!(before.iter().all(|(_, v)| *v == Value::Int(1)));
        assert_eq!(before.iter().count(), ids().len());
        assert_eq!(env.get(&17), Some(&Value::Int(2)));
    }
}
