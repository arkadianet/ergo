use super::*;
use std::path::Path;

/// A streaming writer for one private sorted run. The caller discards the
/// private file on any failure. Keys must already be reduced and sorted.
pub struct RunWriter {
    file: Writer,
    span: Span,
    children: Vec<Child>,
    leaf: Vec<u8>,
    last: Vec<u8>,
    records: u64,
}

impl RunWriter {
    pub fn create(path: &Path, span: Span) -> Result<Self> {
        span.check()?;
        Ok(Self {
            file: Writer::create(path)?,
            span,
            children: vec![],
            leaf: Vec::with_capacity(PAYLOAD),
            last: Vec::with_capacity(MAX_KEY),
            records: 0,
        })
    }

    pub fn push(&mut self, key: &[u8], value: Option<&[u8]>) -> Result<()> {
        if key.is_empty()
            || key.len() > MAX_KEY
            || key <= self.last.as_slice()
            || value.is_some_and(|v| v.len() > MAX_VALUE)
        {
            return Err(invalid("invalid or unordered sorted run entry"));
        }
        let code = value.map_or(0, |v| v.len() as u64 + 1);
        if self.leaf.len() + leaf_cost(&self.last, key, code) > PAYLOAD {
            self.close_leaf()?;
        }
        let prefix = if self.leaf.is_empty() {
            self.leaf.extend_from_slice(&[0; 2]);
            let page = self.file.reserve()?;
            self.children.push(Child {
                key: key.to_vec(),
                page,
                count: 0,
            });
            0
        } else {
            common(&self.last, key)
        };
        put_var(&mut self.leaf, prefix as u64);
        put_blob(&mut self.leaf, &key[prefix..]);
        put_var(&mut self.leaf, code);
        if let Some(v) = value {
            if v.len() <= INLINE {
                self.leaf.extend_from_slice(v);
            } else {
                self.leaf.extend_from_slice(&self.file.next().to_le_bytes());
                for chunk in v.chunks(PAYLOAD) {
                    self.file.append(OVERFLOW, chunk)?;
                }
            }
        }
        self.last.clear();
        self.last.extend_from_slice(key);
        self.records += 1;
        self.children.last_mut().expect("open leaf").count += 1;
        Ok(())
    }

    fn close_leaf(&mut self) -> Result<()> {
        if !self.leaf.is_empty() {
            let c = self.children.last().expect("open leaf");
            self.leaf[..2].copy_from_slice(&(c.count as u16).to_le_bytes());
            self.file.write(c.page, LEAF, &self.leaf)?;
            self.leaf.clear();
        }
        Ok(())
    }

    pub fn finish(mut self) -> Result<Descriptor> {
        self.close_leaf()?;
        let root = branches(self.children, |b| self.file.append(BRANCH, b))?;
        self.file.finish(Header {
            kind: Kind::Run,
            span: self.span,
            root,
            records: self.records,
        })
    }
}
