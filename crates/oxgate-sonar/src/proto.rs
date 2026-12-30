//! Prost definitions matching SonarSource/sonarqube tag `25.1.0.102122`
//! (`sonar-scanner-protocol/src/main/protobuf/scanner_report.proto` and `constants.proto`).

use prost::{Enumeration, Message, Oneof};
use std::collections::BTreeMap;

// constants.proto -> enum Severity
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Enumeration)]
#[repr(i32)]
pub enum Severity {
    UnsetSeverity = 0,
    Info = 1,
    Minor = 2,
    Major = 3,
    Critical = 4,
    Blocker = 5,
}

// scanner_report.proto -> Metadata.BranchType
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Enumeration)]
#[repr(i32)]
pub enum BranchType {
    Unset = 0,
    Branch = 1,
    PullRequest = 2,
}

#[derive(Clone, PartialEq, Message)]
pub struct Metadata {
    #[prost(int64, tag = "1")]
    pub analysis_date: i64,
    #[prost(string, tag = "3")]
    pub project_key: String,
    #[prost(int32, tag = "5")]
    pub root_component_ref: i32,
    #[prost(bool, tag = "6")]
    pub cross_project_duplication_activated: bool,
    #[prost(btree_map = "string, message", tag = "7")]
    pub qprofiles_per_language: BTreeMap<String, QProfile>,
    #[prost(btree_map = "string, message", tag = "8")]
    pub plugins_by_key: BTreeMap<String, Plugin>,
    #[prost(string, tag = "9")]
    pub branch_name: String,
    #[prost(enumeration = "BranchType", tag = "10")]
    pub branch_type: i32,
    #[prost(string, tag = "11")]
    pub reference_branch_name: String,
    #[prost(string, tag = "12")]
    pub relative_path_from_scm_root: String,
    #[prost(string, tag = "13")]
    pub scm_revision_id: String,
    #[prost(string, tag = "14")]
    pub pull_request_key: String,
    #[prost(string, tag = "16")]
    pub project_version: String,
    #[prost(string, tag = "17")]
    pub build_string: String,
    #[prost(string, tag = "18")]
    pub target_branch_name: String,
    #[prost(string, tag = "21")]
    pub new_code_reference_branch: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct QProfile {
    #[prost(string, tag = "1")]
    pub key: String,
    #[prost(string, tag = "2")]
    pub name: String,
    #[prost(string, tag = "3")]
    pub language: String,
    #[prost(int64, tag = "4")]
    pub rules_updated_at: i64,
}

#[derive(Clone, PartialEq, Message)]
pub struct Plugin {
    #[prost(string, tag = "1")]
    pub key: String,
    #[prost(int64, tag = "2")]
    pub updated_at: i64,
}

#[derive(Clone, PartialEq, Message)]
pub struct ContextProperty {
    #[prost(string, tag = "1")]
    pub key: String,
    #[prost(string, tag = "2")]
    pub value: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Enumeration)]
#[repr(i32)]
pub enum ComponentType {
    Unset = 0,
    Project = 1,
    Module = 2,
    Directory = 3,
    File = 4,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Enumeration)]
#[repr(i32)]
pub enum FileStatus {
    Unavailable = 0,
    Same = 1,
    Changed = 2,
    Added = 3,
}

#[derive(Clone, PartialEq, Message)]
pub struct Component {
    #[prost(int32, tag = "1")]
    pub r#ref: i32,
    #[prost(string, tag = "3")]
    pub name: String,
    #[prost(enumeration = "ComponentType", tag = "4")]
    pub r#type: i32,
    #[prost(bool, tag = "5")]
    pub is_test: bool,
    #[prost(string, tag = "6")]
    pub language: String,
    #[prost(int32, repeated, packed = "true", tag = "7")]
    pub child_ref: Vec<i32>,
    #[prost(string, tag = "10")]
    pub key: String,
    #[prost(int32, tag = "11")]
    pub lines: i32,
    #[prost(string, tag = "12")]
    pub description: String,
    #[prost(enumeration = "FileStatus", tag = "13")]
    pub status: i32,
    #[prost(string, tag = "14")]
    pub project_relative_path: String,
    #[prost(bool, tag = "15")]
    pub marked_as_unchanged: bool,
    #[prost(string, tag = "16")]
    pub old_relative_file_path: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct Measure {
    #[prost(string, tag = "1")]
    pub metric_key: String,
    #[prost(oneof = "MeasureValue", tags = "2, 3, 4, 5, 6")]
    pub value: Option<MeasureValue>,
}

#[derive(Clone, PartialEq, Oneof)]
pub enum MeasureValue {
    #[prost(message, tag = "2")]
    BooleanValue(BoolValue),
    #[prost(message, tag = "3")]
    IntValue(IntValue),
    #[prost(message, tag = "4")]
    LongValue(LongValue),
    #[prost(message, tag = "5")]
    DoubleValue(DoubleValue),
    #[prost(message, tag = "6")]
    StringValue(StringValue),
}

#[derive(Clone, PartialEq, Message)]
pub struct BoolValue {
    #[prost(bool, tag = "1")]
    pub value: bool,
    #[prost(string, tag = "2")]
    pub data: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct IntValue {
    #[prost(int32, tag = "1")]
    pub value: i32,
    #[prost(string, tag = "2")]
    pub data: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct LongValue {
    #[prost(int64, tag = "1")]
    pub value: i64,
    #[prost(string, tag = "2")]
    pub data: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct DoubleValue {
    #[prost(double, tag = "1")]
    pub value: f64,
    #[prost(string, tag = "2")]
    pub data: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct StringValue {
    #[prost(string, tag = "1")]
    pub value: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct TextRange {
    #[prost(int32, tag = "1")]
    pub start_line: i32,
    #[prost(int32, tag = "2")]
    pub end_line: i32,
    #[prost(int32, tag = "3")]
    pub start_offset: i32,
    #[prost(int32, tag = "4")]
    pub end_offset: i32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Enumeration)]
#[repr(i32)]
pub enum IssueType {
    Unset = 0,
    CodeSmell = 1,
    Bug = 2,
    Vulnerability = 3,
    SecurityHotspot = 4,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Enumeration)]
#[repr(i32)]
pub enum SoftwareQuality {
    UnknownImpactQuality = 0,
    Maintainability = 1,
    Reliability = 2,
    Security = 3,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Enumeration)]
#[repr(i32)]
pub enum ImpactSeverity {
    UnknownImpactSeverity = 0,
    Low = 1,
    Medium = 2,
    High = 3,
    Info = 4,
    Blocker = 5,
}

#[derive(Clone, PartialEq, Message)]
pub struct Impact {
    #[prost(enumeration = "SoftwareQuality", tag = "1")]
    pub software_quality: i32,
    #[prost(enumeration = "ImpactSeverity", tag = "2")]
    pub severity: i32,
}

#[derive(Clone, PartialEq, Message)]
pub struct ExternalIssue {
    #[prost(string, tag = "1")]
    pub engine_id: String,
    #[prost(string, tag = "2")]
    pub rule_id: String,
    #[prost(string, tag = "3")]
    pub msg: String,
    #[prost(enumeration = "Severity", optional, tag = "4")]
    pub severity: Option<i32>,
    #[prost(int64, tag = "5")]
    pub effort: i64,
    #[prost(message, optional, tag = "6")]
    pub text_range: Option<TextRange>,
    #[prost(enumeration = "IssueType", optional, tag = "8")]
    pub r#type: Option<i32>,
    #[prost(message, repeated, tag = "10")]
    pub impacts: Vec<Impact>,
    #[prost(string, optional, tag = "11")]
    pub clean_code_attribute: Option<String>,
}

#[derive(Clone, PartialEq, Message)]
pub struct AdHocRule {
    #[prost(string, tag = "1")]
    pub engine_id: String,
    #[prost(string, tag = "2")]
    pub rule_id: String,
    #[prost(string, tag = "3")]
    pub name: String,
    #[prost(string, tag = "4")]
    pub description: String,
    #[prost(enumeration = "Severity", optional, tag = "5")]
    pub severity: Option<i32>,
    #[prost(enumeration = "IssueType", optional, tag = "6")]
    pub r#type: Option<i32>,
    #[prost(string, optional, tag = "7")]
    pub clean_code_attribute: Option<String>,
    #[prost(message, repeated, tag = "8")]
    pub default_impacts: Vec<Impact>,
}

#[derive(Clone, PartialEq, Message)]
pub struct Duplicate {
    #[prost(int32, tag = "1")]
    pub other_file_ref: i32,
    #[prost(message, optional, tag = "2")]
    pub range: Option<TextRange>,
}

#[derive(Clone, PartialEq, Message)]
pub struct Duplication {
    #[prost(message, optional, tag = "1")]
    pub origin_position: Option<TextRange>,
    #[prost(message, repeated, tag = "2")]
    pub duplicate: Vec<Duplicate>,
}

#[derive(Clone, PartialEq, Message)]
pub struct LineCoverage {
    #[prost(int32, tag = "1")]
    pub line: i32,
    #[prost(int32, tag = "2")]
    pub conditions: i32,
    #[prost(oneof = "HasHits", tags = "3")]
    pub has_hits: Option<HasHits>,
    #[prost(oneof = "HasCoveredConditions", tags = "5")]
    pub has_covered_conditions: Option<HasCoveredConditions>,
}

#[derive(Clone, PartialEq, Oneof)]
pub enum HasHits {
    #[prost(bool, tag = "3")]
    Hits(bool),
}

#[derive(Clone, PartialEq, Oneof)]
pub enum HasCoveredConditions {
    #[prost(int32, tag = "5")]
    CoveredConditions(i32),
}
