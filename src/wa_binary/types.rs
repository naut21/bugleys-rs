use std::collections::BTreeMap;

/// Attributes on a WhatsApp binary XML node.
/// Uses `BTreeMap` for deterministic serialization order.
pub type BinaryNodeAttrs = BTreeMap<String, String>;

/// Content payload of a [`BinaryNode`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BinaryNodeContent {
    String(String),
    Bytes(Vec<u8>),
    Nodes(Vec<BinaryNode>),
}

/// Decoded/encodable WhatsApp Web binary XML stanza node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BinaryNode {
    pub tag: String,
    pub attrs: BinaryNodeAttrs,
    pub content: Option<BinaryNodeContent>,
}

impl BinaryNode {
    pub fn new(tag: impl Into<String>) -> Self {
        Self {
            tag: tag.into(),
            attrs: BTreeMap::new(),
            content: None,
        }
    }

    pub fn with_attr(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.attrs.insert(key.into(), value.into());
        self
    }

    pub fn with_attrs(mut self, attrs: impl IntoIterator<Item = (String, String)>) -> Self {
        self.attrs.extend(attrs);
        self
    }

    pub fn with_content(mut self, content: BinaryNodeContent) -> Self {
        self.content = Some(content);
        self
    }

    pub fn with_children(mut self, children: Vec<BinaryNode>) -> Self {
        self.content = Some(BinaryNodeContent::Nodes(children));
        self
    }

    pub fn with_bytes(mut self, bytes: impl Into<Vec<u8>>) -> Self {
        self.content = Some(BinaryNodeContent::Bytes(bytes.into()));
        self
    }

    pub fn with_text(mut self, text: impl Into<String>) -> Self {
        self.content = Some(BinaryNodeContent::String(text.into()));
        self
    }

    pub fn attr(&self, key: &str) -> Option<&str> {
        self.attrs.get(key).map(String::as_str)
    }
}
