//! Evidence graph (Phase 9).
//!
//! Every security conclusion must be traceable: research paper -> attack
//! methodology -> implementation -> experiment -> raw result -> reproduction
//! -> conclusion. A conclusion whose chain is broken is NOT_ASSESSED.

use std::collections::BTreeSet;

/// The six axes that must never be collapsed into one score.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize)]
pub enum Axis {
    Algorithm,
    Implementation,
    Hardware,
    OperationalKeyManagement,
    BlockchainIntegration,
    MeasurementConfidence,
}

/// A rating that cannot be silently replaced by a zero.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Level {
    NotAssessed,
    Unknown,
    Observed,
    Supported,
    Contradicted,
}

impl Level {
    pub fn code(&self) -> &'static str {
        match self {
            Level::NotAssessed => "NOT_ASSESSED",
            Level::Unknown => "UNKNOWN",
            Level::Observed => "OBSERVED",
            Level::Supported => "SUPPORTED",
            Level::Contradicted => "CONTRADICTED",
        }
    }

    /// A missing measurement is never a pass.
    pub fn is_evidence_of_absence(&self) -> bool {
        matches!(self, Level::NotAssessed | Level::Unknown)
    }
}

/// Kinds of node in the graph.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize)]
pub enum NodeKind {
    Paper,
    Methodology,
    Implementation,
    Experiment,
    RawResult,
    Reproduction,
    Conclusion,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct Node {
    pub id: String,
    pub kind: NodeKind,
    pub detail: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct Edge {
    pub from: String,
    pub to: String,
    pub relation: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct Conclusion {
    pub id: String,
    pub statement: String,
    pub axis: Axis,
    pub level: Level,
    /// Every node id this conclusion relies on.
    pub evidence: Vec<String>,
}

#[derive(Debug, Default, serde::Serialize, serde::Deserialize)]
pub struct EvidenceGraph {
    pub nodes: Vec<Node>,
    pub edges: Vec<Edge>,
    pub conclusions: Vec<Conclusion>,
}

impl EvidenceGraph {
    pub fn add(&mut self, id: &str, kind: NodeKind, detail: &str) {
        if !self.nodes.iter().any(|n| n.id == id) {
            self.nodes.push(Node { id: id.to_string(), kind, detail: detail.to_string() });
        }
    }

    pub fn link(&mut self, from: &str, to: &str, relation: &str) {
        self.edges.push(Edge { from: from.to_string(), to: to.to_string(), relation: relation.to_string() });
    }

    pub fn conclude(&mut self, c: Conclusion) {
        self.conclusions.push(c);
    }

    /// A conclusion is admissible only if every cited node exists.
    pub fn is_traceable(&self, c: &Conclusion) -> bool {
        let ids: BTreeSet<&str> = self.nodes.iter().map(|n| n.id.as_str()).collect();
        !c.evidence.is_empty() && c.evidence.iter().all(|e| ids.contains(e.as_str()))
    }

    /// Conclusions that fail their own evidence requirement.
    pub fn untraceable(&self) -> Vec<&Conclusion> {
        self.conclusions.iter().filter(|c| !self.is_traceable(c)).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_conclusion_citing_absent_evidence_is_untraceable() {
        let mut g = EvidenceGraph::default();
        g.add("exp-1", NodeKind::Experiment, "timing null test");
        g.conclude(Conclusion {
            id: "c1".into(),
            statement: "no leakage".into(),
            axis: Axis::Implementation,
            level: Level::Supported,
            evidence: vec!["exp-1".into()],
        });
        g.conclude(Conclusion {
            id: "c2".into(),
            statement: "leakage".into(),
            axis: Axis::Implementation,
            level: Level::Supported,
            evidence: vec!["does-not-exist".into()],
        });
        assert_eq!(g.untraceable().len(), 1);
        assert_eq!(g.untraceable()[0].id, "c2");
    }

    #[test]
    fn missing_measurement_is_not_a_pass() {
        assert!(Level::NotAssessed.is_evidence_of_absence());
        assert!(Level::Unknown.is_evidence_of_absence());
        assert!(!Level::Supported.is_evidence_of_absence());
    }
}