use std::fmt::Display;

pub type NodeId = u64;

/// The content of a message.
pub struct Message {
    pub content: String,
    pub role: MessageRole,
}

/// The role of a message.
pub enum MessageRole {
    /// The message was sent by the user.
    User,
    /// The message was sent by the assistant.
    Assistant,
    /// The message was sent by the system.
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
    ///
    /// ```
    /// use peppah_chat::message::{Message, MessageRole, Node};
    ///
    /// let new_timestamp =
    ///   jiff::Timestamp::from_second(1234).expect("arbitrary i64 should be valid timestamp");
    ///
    /// let node = Node::new(1, None, Message::new("", MessageRole::User))
    ///   .with_timestamp(new_timestamp);
    ///
    /// assert_eq!(node.timestamp, new_timestamp);
    /// ```
    pub fn with_timestamp(mut self, timestamp: jiff::Timestamp) -> Self {
        self.timestamp = timestamp;
        self
    }
}
