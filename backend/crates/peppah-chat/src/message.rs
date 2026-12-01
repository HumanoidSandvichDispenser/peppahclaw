pub type NodeId = u64;

pub struct Node {
    pub id: NodeId,
    pub parent: Option<NodeId>,
    pub timestamp: jiff::Timestamp,
}
