use std::fmt::Display;

pub type NodeId = u64;

/// The content of a message.
pub struct Message {
    pub content: String,
    pub role: MessageRole,
}

pub enum MessageRole {
    User,
    Assistant,
    System,
}

impl Message {
    pub fn new(content: impl Into<String>, role: MessageRole) -> Self {
        Self {
            content: content.into(),
            role,
        }
    }
}

impl Display for Message {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.content.fmt(f)
    }
}

/// A message's place in the tree.
pub struct Node {
    pub id: NodeId,
    pub parent: Option<NodeId>,
    pub message: Message,
    pub timestamp: jiff::Timestamp,
}

impl Node {
    /// Creates a new node with the given id, parent and message. The timestamp is set
    /// to the current time.
    pub fn new(id: NodeId, parent: Option<NodeId>, message: Message) -> Self {
        Self {
            id,
            parent,
            message,
            timestamp: jiff::Timestamp::now(),
        }
    }

    /// Sets the timestamp of the node.
    pub fn with_timestamp(mut self, timestamp: jiff::Timestamp) -> Self {
        self.timestamp = timestamp;
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_sets_message() {
        let node = Node::new(1, None, Message::new("Hello, world!", MessageRole::User));

        assert_eq!(node.message.content, "Hello, world!");
    }

    #[test]
    fn with_timestamp_sets_timestamp() {
        let new_timestamp =
            jiff::Timestamp::from_second(1234).expect("arbitrary i64 should be valid timestamp");
        let node =
            Node::new(1, None, Message::new("", MessageRole::User)).with_timestamp(new_timestamp);

        assert_eq!(node.timestamp, new_timestamp);
    }
}
