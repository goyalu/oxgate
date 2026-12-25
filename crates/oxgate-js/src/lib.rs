pub mod complexity;
pub mod rules;
pub mod tokens;

use crate::complexity::compute_program_complexity;
use crate::rules::{RULES, lookup_rule};
use crate::tokens::{CpdToken, tokenize_for_cpd};
use oxc_allocator::Allocator;
use oxc_ast::ast::{
    Argument, AssignmentExpression, AssignmentTarget, BinaryOperator, BindingPattern,
    BlockStatement, CallExpression, ConditionalExpression, DoWhileStatement, Expression,
    ForInStatement, ForOfStatement, ForStatement, Function, IfStatement, LogicalExpression,
    LogicalOperator, NewExpression, RegExpLiteral, ReturnStatement, Statement, StringLiteral,
    SwitchStatement, TemplateLiteral, TryStatement, WhileStatement,
};
use oxc_ast_visit::{Visit, walk};
use oxc_parser::{ParseOptions, Parser};
use oxc_semantic::SemanticBuilder;
use oxc_span::{ContentEq, GetSpan, SourceType, Span as OxcSpan};
use oxc_syntax::symbol::SymbolId;
use oxgate_core::{Finding, LineIndex, Severity, Span};
use rustc_hash::FxHashMap;
use std::path::Path;

pub use rules::RuleMeta;

#[derive(Debug, Clone)]
pub struct JsAnalyzerConfig {
    pub max_cognitive_complexity: u32,
    pub rule_overrides: FxHashMap<String, String>,
    pub emit_cpd_tokens: bool,
    pub normalize_cpd_identifiers: bool,
}

impl Default for JsAnalyzerConfig {
    fn default() -> Self {
        Self {
            max_cognitive_complexity: 15,
            rule_overrides: FxHashMap::default(),
            emit_cpd_tokens: true,
            normalize_cpd_identifiers: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FunctionComplexityInfo {
    pub name: String,
    pub score: u32,
    pub header_span: Span,
    pub body_span: Span,
}

#[derive(Debug, Default)]
pub struct JsAnalysisOutput {
    pub findings: Vec<Finding>,
    pub cpd_tokens: Vec<CpdToken>,
    pub function_complexities: Vec<FunctionComplexityInfo>,
    pub functions_analyzed: usize,
    pub max_cognitive_complexity: u32,
}

fn span_from_oxc(line_index: &LineIndex, s: OxcSpan) -> Span {
    let (sl, sc) = line_index.line_col(s.start as usize);
    let (el, ec) = line_index.line_col(s.end as usize);
    Span { start_line: sl, start_col: sc, end_line: el, end_col: ec }
}

/// Parse a JS/TS source and return Cognitive Complexity measurements for all top-level functions.
pub fn analyze_js_complexity(rel_path: &str, source: &str) -> Option<Vec<FunctionComplexityInfo>> {
    let source_type = SourceType::from_path(rel_path).unwrap_or_default();
    let allocator = Allocator::default();
    let parsed = Parser::new(&allocator, source, source_type).parse();
    if !parsed.diagnostics.is_empty() && parsed.program.body.is_empty() {
        return None;
    }
    let line_index = LineIndex::new(source);
    let complexities = compute_program_complexity(&parsed.program);
    Some(
        complexities
            .into_iter()
            .map(|fc| FunctionComplexityInfo {
                name: fc.name,
                score: fc.score,
                header_span: span_from_oxc(&line_index, fc.header_span),
                body_span: span_from_oxc(&line_index, fc.body_span),
            })
            .collect(),
    )
}

struct AstAnchorCollector {
    positions: Vec<u32>,
}

impl AstAnchorCollector {
    fn record(&mut self, span: OxcSpan) {
        self.positions.push(span.start);
        self.positions.push(span.end);
    }
}

impl<'a> Visit<'a> for AstAnchorCollector {
    fn visit_statement(&mut self, stmt: &Statement<'a>) {
        self.record(stmt.span());
        walk::walk_statement(self, stmt);
    }

    fn visit_expression(&mut self, expr: &Expression<'a>) {
        self.record(expr.span());
        walk::walk_expression(self, expr);
    }

    fn visit_binding_identifier(&mut self, ident: &oxc_ast::ast::BindingIdentifier<'a>) {
        self.record(ident.span);
    }
}

fn normalized_comments(
    source: &str,
    program: &oxc_ast::ast::Program<'_>,
) -> Vec<(String, usize, bool)> {
    if program.comments.is_empty() {
        return Vec::new();
    }
    let mut collector = AstAnchorCollector { positions: Vec::new() };
    collector.visit_program(program);
    collector.positions.sort_unstable();

    program
        .comments
        .iter()
        .map(|c| {
            let content = c.content_span();
            let c_start = (content.start as usize).min(source.len());
            let c_end = (content.end as usize).min(source.len());
            let body = normalize_ws(source.get(c_start..c_end).unwrap_or(""));

            let start = (c.span.start as usize).min(source.len());
            let line_start = source[..start].rfind('\n').map_or(0, |nl| nl + 1);
            let is_inline = !source[line_start..start].trim().is_empty();

            // Position relative to AST node boundaries is invariant to line wrapping,
            // indentation, semicolons, trailing commas, and redundant parentheses, while
            // reliably detecting when a comment is relocated to a different statement.
            let slot = collector.positions.partition_point(|&pos| pos <= c.span.start);
            (body, slot, is_inline)
        })
        .collect()
}

/// Return `true` when `base_source` and `head_source` parse to the exact same semantic AST
/// (ignoring whitespace, newlines, quote style, semicolons, trailing commas, and redundant
/// grouping parentheses) and preserve the same normalized comment sequence.
///
/// Comment additions, removals, or text edits (such as removing `// oxgate-ignore`, `// NOSONAR`,
/// or linter/coverage directives) return `false` so newly exposed findings remain classified as
/// new code. Returns `false` if either source has syntax errors.
pub fn is_formatting_only_js_change(rel_path: &str, base_source: &str, head_source: &str) -> bool {
    if base_source == head_source {
        return true;
    }
    let source_type = SourceType::from_path(rel_path).unwrap_or_default();
    let opts = ParseOptions { preserve_parens: false, ..ParseOptions::default() };

    let base_alloc = Allocator::default();
    let base_ret = Parser::new(&base_alloc, base_source, source_type).with_options(opts).parse();
    if !base_ret.diagnostics.is_empty() {
        return false;
    }

    let head_alloc = Allocator::default();
    let head_ret = Parser::new(&head_alloc, head_source, source_type).with_options(opts).parse();
    if !head_ret.diagnostics.is_empty() {
        return false;
    }

    base_ret.program.content_eq(&head_ret.program)
        && normalized_comments(base_source, &base_ret.program)
            == normalized_comments(head_source, &head_ret.program)
}

pub fn is_js_ts_file(path: &Path) -> bool {
    matches!(
        path.extension().and_then(|e| e.to_str()),
        Some("js" | "mjs" | "cjs" | "jsx" | "ts" | "mts" | "cts" | "tsx")
    )
}

/// Parse and analyze a single JS/TS file in one pass using Oxc.
pub fn analyze_js_file(
    rel_path: &str,
    package: Option<&str>,
    source: &str,
    is_test_file: bool,
    cfg: &JsAnalyzerConfig,
) -> JsAnalysisOutput {
    let mut output = JsAnalysisOutput::default();
    if cfg.emit_cpd_tokens && !is_test_file {
        output.cpd_tokens = tokenize_for_cpd(source, cfg.normalize_cpd_identifiers);
    }

    let source_type = SourceType::from_path(rel_path).unwrap_or_default();
    let allocator = Allocator::default();
    let parsed = Parser::new(&allocator, source, source_type).parse();
    if !parsed.diagnostics.is_empty() && parsed.program.body.is_empty() {
        return output;
    }

    let line_index = LineIndex::new(source);
    let mut ctx = LintContext {
        rel_path,
        package,
        source,
        line_index: &line_index,
        is_test_file,
        cfg,
        findings: Vec::new(),
    };

    // 1. Cognitive Complexity (S3776) — production code only (matching SonarJS defaults).
    if !is_test_file {
        let complexities = compute_program_complexity(&parsed.program);
        output.functions_analyzed = complexities.len();
        output.function_complexities.reserve(complexities.len());
        for fc in complexities {
            if fc.score > output.max_cognitive_complexity {
                output.max_cognitive_complexity = fc.score;
            }
            output.function_complexities.push(FunctionComplexityInfo {
                name: fc.name.clone(),
                score: fc.score,
                header_span: span_from_oxc(&line_index, fc.header_span),
                body_span: span_from_oxc(&line_index, fc.body_span),
            });
            if fc.score > cfg.max_cognitive_complexity {
                ctx.report(
                    "js/cognitive-complexity",
                    fc.header_span,
                    format!(
                        "Refactor function '{}' to reduce its Cognitive Complexity from {} to the {} allowed.",
                        fc.name, fc.score, cfg.max_cognitive_complexity
                    ),
                    Some("Extract cohesive helper functions or use early returns to flatten nesting.".into()),
                );
            }
        }
    }

    // 2. AST Visitor for Sonar-way bugs, code smells, and security hotspots.
    let mut visitor = AstRuleVisitor {
        ctx: &mut ctx,
        try_depth: 0,
        async_fn_depth: 0,
        promise_reject_names: Vec::new(),
    };
    visitor.visit_program(&parsed.program);

    // 3. Semantic pass for unused local variables (S1481).
    if !is_test_file && ctx.is_enabled("js/no-unused-vars") {
        let semantic_ret = SemanticBuilder::new().with_build_nodes(true).build(&parsed.program);
        let scoping = semantic_ret.semantic.scoping();
        let nodes = semantic_ret.semantic.nodes();
        for sym_id in scoping.symbol_ids() {
            let flags = scoping.symbol_flags(sym_id);
            // Check local variables (skip imports/types/functions/catch bindings).
            if !flags.is_variable() || flags.is_catch_variable() {
                continue;
            }
            // Skip function parameters (many callbacks legitimately leave earlier params unused).
            let decl_node = nodes.get_node(scoping.symbol_declaration(sym_id));
            if matches!(
                decl_node.kind(),
                oxc_ast::AstKind::FormalParameter(_) | oxc_ast::AstKind::FormalParameterRest(_)
            ) {
                continue;
            }
            // Skip destructured object properties that have a sibling `...rest` element
            // (matches ESLint `ignoreRestSiblings: true`, Oxlint, and SonarJS S1481).
            if let oxc_ast::AstKind::VariableDeclarator(decl) = decl_node.kind()
                && is_object_rest_sibling(&decl.id, sym_id)
            {
                continue;
            }
            let scope_id = scoping.symbol_scope_id(sym_id);
            if scope_id == scoping.root_scope_id() {
                // Skip top-level module bindings (may be exported or ambient).
                continue;
            }
            let name = scoping.symbol_name(sym_id);
            if name.starts_with('_') {
                continue;
            }
            let has_read =
                scoping.get_resolved_references(sym_id).any(|r| r.is_read() || r.is_type());
            if !has_read {
                let span = scoping.symbol_span(sym_id);
                ctx.report(
                    "js/no-unused-vars",
                    span,
                    format!("Remove the unused local variable '{name}'."),
                    Some("Prefix with '_' if intentionally ignored.".into()),
                );
            }
        }
    }

    output.findings = ctx.findings;
    output
}

struct LintContext<'a> {
    rel_path: &'a str,
    package: Option<&'a str>,
    source: &'a str,
    line_index: &'a LineIndex,
    is_test_file: bool,
    cfg: &'a JsAnalyzerConfig,
    findings: Vec<Finding>,
}

impl<'a> LintContext<'a> {
    fn resolve_severity(&self, rule_id: &str) -> Option<Severity> {
        let meta = lookup_rule(rule_id)?;
        let override_val = self
            .cfg
            .rule_overrides
            .get(meta.id)
            .or_else(|| self.cfg.rule_overrides.get(meta.sonar_id));
        match override_val.map(String::as_str) {
            Some("off" | "disabled") => None,
            Some("error") => Some(Severity::Error),
            Some("warn" | "warning") => Some(Severity::Warning),
            Some("info") => Some(Severity::Info),
            _ => Some(meta.default_severity),
        }
    }

    fn is_enabled(&self, rule_id: &str) -> bool {
        self.resolve_severity(rule_id).is_some()
    }

    fn span_of(&self, s: OxcSpan) -> Span {
        span_from_oxc(self.line_index, s)
    }

    fn slice(&self, s: OxcSpan) -> &'a str {
        let start = (s.start as usize).min(self.source.len());
        let end = (s.end as usize).min(self.source.len());
        self.source.get(start..end).unwrap_or("")
    }

    fn report(&mut self, rule_id: &str, span: OxcSpan, message: String, help: Option<String>) {
        let Some(meta) = lookup_rule(rule_id) else {
            return;
        };
        let Some(severity) = self.resolve_severity(rule_id) else {
            return;
        };
        self.findings.push(Finding {
            rule_id: meta.id.to_string(),
            sonar_id: Some(meta.sonar_id.to_string()),
            category: meta.category,
            severity,
            message,
            file: self.rel_path.to_string(),
            package: self.package.map(ToString::to_string),
            span: self.span_of(span),
            is_new: false,
            engine: "oxgate-js".to_string(),
            help,
        });
    }
}

struct AstRuleVisitor<'a, 'b> {
    ctx: &'b mut LintContext<'a>,
    try_depth: u32,
    async_fn_depth: u32,
    promise_reject_names: Vec<String>,
}

impl<'a> AstRuleVisitor<'a, '_> {
    fn check_non_error_rejection(&mut self, call: &CallExpression<'a>) {
        if self.ctx.is_test_file {
            return;
        }
        let is_promise_reject = match &call.callee {
            Expression::StaticMemberExpression(m) => {
                matches!(&m.object, Expression::Identifier(id) if id.name == "Promise")
                    && m.property.name == "reject"
            }
            Expression::Identifier(id) => {
                self.promise_reject_names.iter().any(|r| r == id.name.as_str())
            }
            _ => false,
        };
        if !is_promise_reject {
            return;
        }
        let Some(first_arg) = call.arguments.first() else {
            return;
        };
        let Some(expr) = first_arg.as_expression() else {
            return;
        };
        if is_definitely_non_error(expr) {
            self.ctx.report(
                "js/prefer-error-rejection",
                call.span,
                "Expected the Promise rejection reason to be an Error.".into(),
                Some("Pass `new Error(...)` instead of a primitive or plain object.".into()),
            );
        }
    }

    fn check_one_iteration_loop(&mut self, span: OxcSpan, body: &Statement<'a>) {
        if self.ctx.is_test_file {
            return;
        }
        let stmts = match body {
            Statement::BlockStatement(b) => b.body.as_slice(),
            other => std::slice::from_ref(other),
        };
        let Some(last) = stmts.last() else {
            return;
        };
        if matches!(
            last,
            Statement::ReturnStatement(_)
                | Statement::ThrowStatement(_)
                | Statement::BreakStatement(_)
        ) && !stmts.iter().any(contains_continue_or_conditional_jump)
        {
            self.ctx.report(
                "js/no-one-iteration-loop",
                span,
                "Refactor this loop to do more than one iteration.".into(),
                Some("The loop body unconditionally exits on the first iteration.".into()),
            );
        }
    }
}

fn is_direct_binding(pattern: &BindingPattern<'_>, target: SymbolId) -> bool {
    match pattern {
        BindingPattern::BindingIdentifier(id) => id.symbol_id.get() == Some(target),
        BindingPattern::AssignmentPattern(assign) => is_direct_binding(&assign.left, target),
        _ => false,
    }
}

fn is_object_rest_sibling(pattern: &BindingPattern<'_>, target: SymbolId) -> bool {
    match pattern {
        BindingPattern::BindingIdentifier(_) => false,
        BindingPattern::ObjectPattern(obj) => {
            if obj.rest.is_some()
                && obj.properties.iter().any(|p| is_direct_binding(&p.value, target))
            {
                return true;
            }
            obj.properties.iter().any(|p| is_object_rest_sibling(&p.value, target))
                || obj.rest.as_ref().is_some_and(|r| is_object_rest_sibling(&r.argument, target))
        }
        BindingPattern::ArrayPattern(arr) => {
            arr.elements.iter().flatten().any(|el| is_object_rest_sibling(el, target))
                || arr.rest.as_ref().is_some_and(|r| is_object_rest_sibling(&r.argument, target))
        }
        BindingPattern::AssignmentPattern(assign) => is_object_rest_sibling(&assign.left, target),
    }
}

fn is_definitely_non_error(expr: &Expression<'_>) -> bool {
    matches!(
        expr,
        Expression::StringLiteral(_)
            | Expression::NumericLiteral(_)
            | Expression::BooleanLiteral(_)
            | Expression::NullLiteral(_)
            | Expression::TemplateLiteral(_)
            | Expression::ObjectExpression(_)
            | Expression::ArrayExpression(_)
    ) || matches!(expr, Expression::Identifier(id) if id.name == "undefined")
}

fn contains_continue_or_conditional_jump(stmt: &Statement<'_>) -> bool {
    matches!(
        stmt,
        Statement::ContinueStatement(_)
            | Statement::IfStatement(_)
            | Statement::SwitchStatement(_)
            | Statement::TryStatement(_)
    )
}

fn normalize_ws(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn has_nested_quantifier(pattern: &str) -> bool {
    // Detect classic ReDoS nested quantifiers like (a+)+, (\w*)+, (.+)*, (a|aa)+
    let bytes = pattern.as_bytes();
    let mut group_has_quantifier: Vec<bool> = Vec::new();
    let mut in_char_class = false;
    let mut i = 0;

    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' {
            i += 2;
            continue;
        }
        if in_char_class {
            if b == b']' {
                in_char_class = false;
            }
            i += 1;
            continue;
        }
        match b {
            b'[' => in_char_class = true,
            b'(' => group_has_quantifier.push(false),
            b')' => {
                if let Some(inner_q) = group_has_quantifier.pop() {
                    let next_is_q = matches!(bytes.get(i + 1), Some(b'+' | b'*' | b'{'));
                    if inner_q && next_is_q {
                        return true;
                    }
                    if (inner_q || next_is_q)
                        && let Some(parent) = group_has_quantifier.last_mut()
                    {
                        *parent = true;
                    }
                }
            }
            b'+' | b'*' => {
                if let Some(top) = group_has_quantifier.last_mut() {
                    *top = true;
                }
            }
            _ => {}
        }
        i += 1;
    }
    false
}

fn is_insecure_http_url(s: &str) -> bool {
    let trimmed = s.trim();
    let Some(rest) = trimmed.strip_prefix("http://") else {
        return false;
    };
    if rest.is_empty() {
        return false;
    }
    let host = rest.split(['/', ':', '?', '#']).next().unwrap_or("").to_ascii_lowercase();
    // Allow loopback, TEST-NET, XML/SVG namespaces, and schema URIs.
    if host.is_empty()
        || host == "localhost"
        || host == "127.0.0.1"
        || host == "0.0.0.0"
        || host == "[::1]"
        || host.starts_with("192.0.2.")
        || matches!(host.rsplit('.').next(), Some("local" | "test" | "example"))
        || host == "example.com"
        || host == "www.w3.org"
        || host == "schemas.xmlsoap.org"
        || host == "purl.org"
    {
        return false;
    }
    host.contains('.')
}

impl<'a> Visit<'a> for AstRuleVisitor<'a, '_> {
    fn visit_function(&mut self, func: &Function<'a>, flags: oxc_syntax::scope::ScopeFlags) {
        let prev_try = self.try_depth;
        self.try_depth = 0;
        if func.r#async {
            self.async_fn_depth += 1;
        }
        walk::walk_function(self, func, flags);
        if func.r#async {
            self.async_fn_depth -= 1;
        }
        self.try_depth = prev_try;
    }

    fn visit_arrow_function_expression(
        &mut self,
        arrow: &oxc_ast::ast::ArrowFunctionExpression<'a>,
    ) {
        let prev_try = self.try_depth;
        self.try_depth = 0;
        if arrow.r#async {
            self.async_fn_depth += 1;
        }
        walk::walk_arrow_function_expression(self, arrow);
        if arrow.r#async {
            self.async_fn_depth -= 1;
        }
        self.try_depth = prev_try;
    }

    fn visit_try_statement(&mut self, stmt: &TryStatement<'a>) {
        self.try_depth += 1;
        self.visit_block_statement(&stmt.block);
        self.try_depth -= 1;
        if let Some(ref handler) = stmt.handler {
            self.visit_catch_clause(handler);
        }
        if let Some(ref finalizer) = stmt.finalizer {
            self.visit_block_statement(finalizer);
        }
    }

    fn visit_return_statement(&mut self, stmt: &ReturnStatement<'a>) {
        if !self.ctx.is_test_file
            && self.async_fn_depth > 0
            && self.try_depth == 0
            && let Some(Expression::AwaitExpression(_)) = stmt.argument
        {
            self.ctx.report(
                "js/no-return-await",
                stmt.span,
                "Redundant use of 'await' on a return value.".into(),
                Some("Return the Promise directly unless inside a try/catch block.".into()),
            );
        }
        walk::walk_return_statement(self, stmt);
    }

    fn visit_if_statement(&mut self, stmt: &IfStatement<'a>) {
        // S1066: Collapsible `if` statements.
        if !self.ctx.is_test_file && stmt.alternate.is_none() {
            let inner_if = match &stmt.consequent {
                Statement::IfStatement(inner) => Some(inner.as_ref()),
                Statement::BlockStatement(block) if block.body.len() == 1 => match &block.body[0] {
                    Statement::IfStatement(inner) => Some(inner.as_ref()),
                    _ => None,
                },
                _ => None,
            };
            if let Some(inner) = inner_if
                && inner.alternate.is_none()
            {
                self.ctx.report(
                    "js/collapsible-if",
                    inner.span,
                    "Merge this 'if' statement with the enclosing one.".into(),
                    Some("Combine conditions using '&&'.".into()),
                );
            }
        }

        // S1871: Identical `if` and `else` branches.
        if !self.ctx.is_test_file
            && let Some(ref alt) = stmt.alternate
            && !matches!(alt, Statement::IfStatement(_))
        {
            let a = normalize_ws(self.ctx.slice(stmt.consequent.span()));
            let b = normalize_ws(self.ctx.slice(alt.span()));
            if !a.is_empty() && a != "{}" && a == b {
                self.ctx.report(
                    "js/no-identical-branches",
                    alt.span(),
                    "This branch duplicates the preceding 'if' branch.".into(),
                    None,
                );
            }
        }

        walk::walk_if_statement(self, stmt);
    }

    fn visit_conditional_expression(&mut self, expr: &ConditionalExpression<'a>) {
        if !self.ctx.is_test_file {
            let a = normalize_ws(self.ctx.slice(expr.consequent.span()));
            let b = normalize_ws(self.ctx.slice(expr.alternate.span()));
            if !a.is_empty() && a == b {
                self.ctx.report(
                    "js/no-identical-branches",
                    expr.span,
                    "Both branches of this ternary expression return the same value.".into(),
                    None,
                );
            }
        }
        walk::walk_conditional_expression(self, expr);
    }

    fn visit_switch_statement(&mut self, stmt: &SwitchStatement<'a>) {
        let mut seen: rustc_hash::FxHashSet<String> = rustc_hash::FxHashSet::default();
        for case in &stmt.cases {
            if let Some(ref test) = case.test {
                let key = normalize_ws(self.ctx.slice(test.span()));
                if !seen.insert(key.clone()) {
                    self.ctx.report(
                        "js/no-duplicate-case",
                        test.span(),
                        format!("Duplicate switch case label '{key}'."),
                        None,
                    );
                }
            }
        }
        walk::walk_switch_statement(self, stmt);
    }

    fn visit_block_statement(&mut self, block: &BlockStatement<'a>) {
        // S1763: Unreachable statements after return/throw/break/continue.
        let mut terminated = false;
        for stmt in &block.body {
            if terminated {
                if !matches!(stmt, Statement::FunctionDeclaration(_)) {
                    self.ctx.report(
                        "js/no-unreachable",
                        stmt.span(),
                        "Remove this unreachable code.".into(),
                        None,
                    );
                }
                break;
            }
            if matches!(
                stmt,
                Statement::ReturnStatement(_)
                    | Statement::ThrowStatement(_)
                    | Statement::BreakStatement(_)
                    | Statement::ContinueStatement(_)
            ) {
                terminated = true;
            }
        }
        walk::walk_block_statement(self, block);
    }

    fn visit_for_statement(&mut self, stmt: &ForStatement<'a>) {
        self.check_one_iteration_loop(stmt.span, &stmt.body);
        walk::walk_for_statement(self, stmt);
    }

    fn visit_for_in_statement(&mut self, stmt: &ForInStatement<'a>) {
        self.check_one_iteration_loop(stmt.span, &stmt.body);
        walk::walk_for_in_statement(self, stmt);
    }

    fn visit_for_of_statement(&mut self, stmt: &ForOfStatement<'a>) {
        self.check_one_iteration_loop(stmt.span, &stmt.body);
        walk::walk_for_of_statement(self, stmt);
    }

    fn visit_while_statement(&mut self, stmt: &WhileStatement<'a>) {
        self.check_one_iteration_loop(stmt.span, &stmt.body);
        walk::walk_while_statement(self, stmt);
    }

    fn visit_do_while_statement(&mut self, stmt: &DoWhileStatement<'a>) {
        self.check_one_iteration_loop(stmt.span, &stmt.body);
        walk::walk_do_while_statement(self, stmt);
    }

    fn visit_logical_expression(&mut self, expr: &LogicalExpression<'a>) {
        // S6582: Prefer optional chaining (`a && a.b`).
        if !self.ctx.is_test_file && expr.operator == LogicalOperator::And {
            let lhs_ident = match &expr.left {
                Expression::Identifier(id) => Some(id.name.as_str()),
                Expression::BinaryExpression(bin)
                    if matches!(
                        bin.operator,
                        BinaryOperator::Inequality | BinaryOperator::StrictInequality
                    ) && (matches!(bin.right, Expression::NullLiteral(_))
                        || matches!(&bin.right, Expression::Identifier(u) if u.name == "undefined")) =>
                {
                    match &bin.left {
                        Expression::Identifier(id) => Some(id.name.as_str()),
                        _ => None,
                    }
                }
                _ => None,
            };
            if let Some(name) = lhs_ident {
                let rhs_matches = match &expr.right {
                    Expression::StaticMemberExpression(m) => {
                        matches!(&m.object, Expression::Identifier(id) if id.name == name)
                    }
                    Expression::ComputedMemberExpression(m) => {
                        matches!(&m.object, Expression::Identifier(id) if id.name == name)
                    }
                    _ => false,
                };
                if rhs_matches {
                    self.ctx.report(
                        "js/prefer-optional-chain",
                        expr.span,
                        "Prefer using an optional chain expression instead, as it's more concise and easier to read.".into(),
                        Some(format!("Replace with `{name}?.…`.")),
                    );
                }
            }
        }
        walk::walk_logical_expression(self, expr);
    }

    fn visit_new_expression(&mut self, expr: &NewExpression<'a>) {
        if let Expression::Identifier(id) = &expr.callee {
            // S1523: `new Function(...)`
            if id.name == "Function" && !self.ctx.is_test_file {
                self.ctx.report(
                    "js/no-eval",
                    expr.span,
                    "Make sure that dynamic code execution via 'new Function()' is safe.".into(),
                    None,
                );
            }
            // S6325: `new RegExp("static", "flags")`
            if id.name == "RegExp"
                && !self.ctx.is_test_file
                && !expr.arguments.is_empty()
                && expr.arguments.len() <= 2
                && expr
                    .arguments
                    .iter()
                    .all(|a| matches!(a.as_expression(), Some(Expression::StringLiteral(_))))
            {
                self.ctx.report(
                    "js/prefer-regex-literal",
                    expr.span,
                    "Use a regular expression literal instead of the 'RegExp' constructor.".into(),
                    None,
                );
            }
            // Track `new Promise((resolve, reject) => ...)` reject identifier for S6671.
            if id.name == "Promise"
                && let Some(arg) = expr.arguments.first().and_then(Argument::as_expression)
            {
                let reject_name = match arg {
                    Expression::ArrowFunctionExpression(a) => a.params.items.get(1),
                    Expression::FunctionExpression(f) => f.params.items.get(1),
                    _ => None,
                }
                .and_then(|param| match &param.pattern {
                    oxc_ast::ast::BindingPattern::BindingIdentifier(ident) => {
                        Some(ident.name.to_string())
                    }
                    _ => None,
                });
                if let Some(rname) = reject_name {
                    self.promise_reject_names.push(rname);
                    walk::walk_new_expression(self, expr);
                    self.promise_reject_names.pop();
                    return;
                }
            }
        }
        walk::walk_new_expression(self, expr);
    }

    fn visit_call_expression(&mut self, call: &CallExpression<'a>) {
        self.check_non_error_rejection(call);

        // S1523: `eval(...)`, `setTimeout("...", ...)`, `setInterval("...", ...)`
        if !self.ctx.is_test_file {
            if let Expression::Identifier(id) = &call.callee {
                if id.name == "eval" {
                    self.ctx.report(
                        "js/no-eval",
                        call.span,
                        "Make sure that using 'eval()' is safe here.".into(),
                        None,
                    );
                } else if matches!(id.name.as_str(), "setTimeout" | "setInterval")
                    && matches!(
                        call.arguments.first().and_then(Argument::as_expression),
                        Some(Expression::StringLiteral(_) | Expression::TemplateLiteral(_))
                    )
                {
                    self.ctx.report(
                        "js/no-eval",
                        call.span,
                        format!("Avoid passing a code string to '{}()'.", id.name),
                        Some("Pass a function callback instead of a string.".into()),
                    );
                }
            }

            if let Expression::StaticMemberExpression(m) = &call.callee {
                let prop = m.property.name.as_str();
                // S2871: `.sort()` / `.toSorted()` without compareFn
                if matches!(prop, "sort" | "toSorted") && call.arguments.is_empty() {
                    self.ctx.report(
                        "js/array-sort-compare",
                        call.span,
                        format!("Provide a compare function to '.{prop}()' to avoid unexpected lexicographical sorting."),
                        None,
                    );
                }
                // S4790: Weak hash `createHash('md5'|'sha1')` or `subtle.digest('SHA-1', ...)`
                if matches!(prop, "createHash" | "digest")
                    && let Some(Expression::StringLiteral(s)) =
                        call.arguments.first().and_then(Argument::as_expression)
                    && let Some(raw) = s.value.as_str()
                {
                    let algo = raw.to_ascii_lowercase();
                    if matches!(algo.as_str(), "md5" | "sha1" | "sha-1") {
                        self.ctx.report(
                            "js/no-weak-hash",
                            call.span,
                            format!("Make sure this weak hash algorithm ('{raw}') is not used in a security context."),
                            Some("Prefer SHA-256 or SHA-512.".into()),
                        );
                    }
                }
                // S5148: `document.write(...)`
                if (prop == "write" || prop == "writeln")
                    && matches!(&m.object, Expression::Identifier(id) if id.name == "document")
                {
                    self.ctx.report(
                        "js/no-dom-xss",
                        call.span,
                        format!(
                            "Avoid 'document.{prop}()' which can introduce DOM XSS vulnerabilities."
                        ),
                        None,
                    );
                }
            }
        }

        walk::walk_call_expression(self, call);
    }

    fn visit_assignment_expression(&mut self, expr: &AssignmentExpression<'a>) {
        if !self.ctx.is_test_file
            && let AssignmentTarget::StaticMemberExpression(m) = &expr.left
            && matches!(m.property.name.as_str(), "innerHTML" | "outerHTML")
        {
            self.ctx.report(
                "js/no-dom-xss",
                expr.span,
                format!("Assigning directly to '.{}' can introduce DOM XSS.", m.property.name),
                Some("Use '.textContent' or sanitize HTML explicitly.".into()),
            );
        }
        walk::walk_assignment_expression(self, expr);
    }

    fn visit_reg_exp_literal(&mut self, lit: &RegExpLiteral<'a>) {
        if !self.ctx.is_test_file && has_nested_quantifier(lit.regex.pattern.text.as_str()) {
            self.ctx.report(
                "js/no-redos-regex",
                lit.span,
                "This regular expression contains nested quantifiers and may be vulnerable to ReDoS.".into(),
                None,
            );
        }
    }

    fn visit_string_literal(&mut self, lit: &StringLiteral<'a>) {
        if !self.ctx.is_test_file
            && let Some(raw) = lit.value.as_str()
            && is_insecure_http_url(raw)
        {
            self.ctx.report(
                "js/no-insecure-http",
                lit.span,
                "Using cleartext 'http://' protocol is insecure; prefer 'https://'.".into(),
                None,
            );
        }
    }

    fn visit_template_literal(&mut self, lit: &TemplateLiteral<'a>) {
        if !self.ctx.is_test_file
            && let Some(first) = lit.quasis.first()
            && is_insecure_http_url(first.value.raw.as_str())
        {
            self.ctx.report(
                "js/no-insecure-http",
                lit.span,
                "Using cleartext 'http://' protocol is insecure; prefer 'https://'.".into(),
                None,
            );
        }
        walk::walk_template_literal(self, lit);
    }
}

pub fn all_rules() -> &'static [RuleMeta] {
    RULES
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_sonar_rules_and_exact_cognitive_complexity() {
        let code = r"
function complexFn(items, mode) {
    let unusedLocal = 42;
    let total = 0;
    for (const item of items) {
        if (item.active) {
            if (item.kind === 'a') {
                total += mode && item.x || item.y ? 1 : 2;
            } else if (item.kind === 'b') {
                while (item.n > 0) {
                    try {
                        total += complexFn([], mode);
                    } catch (e) {
                        if (e) {
                            total -= 1;
                        }
                    }
                }
            } else {
                total += 3;
            }
        }
    }
    return total;
}

async function badAsync(p) {
    return await p;
}

function badReject() {
    return Promise.reject('boom');
}

function badSort(arr) {
    return arr.sort();
}

function badNestedIf(a, b) {
    if (a) {
        if (b) {
            return 1;
        }
    }
    return 0;
}

function badRegex() {
    const r = new RegExp('abc', 'i');
    const redos = /(a+)+$/;
    return [r, redos];
}
";
        let cfg = JsAnalyzerConfig::default();
        let out = analyze_js_file("packages/demo/src/index.js", Some("demo"), code, false, &cfg);
        let ids: Vec<&str> = out.findings.iter().map(|f| f.rule_id.as_str()).collect();
        assert!(ids.contains(&"js/cognitive-complexity"), "got: {ids:?}");
        assert!(ids.contains(&"js/collapsible-if"), "got: {ids:?}");
        assert!(ids.contains(&"js/no-unused-vars"), "got: {ids:?}");
        assert!(ids.contains(&"js/no-return-await"), "got: {ids:?}");
        assert!(ids.contains(&"js/prefer-error-rejection"), "got: {ids:?}");
        assert!(ids.contains(&"js/array-sort-compare"), "got: {ids:?}");
        assert!(ids.contains(&"js/prefer-regex-literal"), "got: {ids:?}");
        assert!(ids.contains(&"js/no-redos-regex"), "got: {ids:?}");

        // Cognitive complexity finding must be anchored to the function header line, not the whole body.
        let cc = out.findings.iter().find(|f| f.rule_id == "js/cognitive-complexity").unwrap();
        assert_eq!(cc.span.start_line, 2);
        assert_eq!(cc.span.end_line, 2);
        let fc = out.function_complexities.iter().find(|f| f.name == "complexFn").unwrap();
        assert_eq!(fc.header_span, cc.span);
        assert!(fc.body_span.end_line > fc.header_span.end_line);
    }

    #[test]
    fn unused_vars_exempts_object_rest_siblings_but_flags_others() {
        let code = r"
export function transform(obj, list) {
    const { drop, renamed: ignored = 1, ...keep } = obj;
    const [{ omit, ...retained }] = list;
    const { a, unusedNoRest } = obj;
    const { dropped, ...unusedRest } = obj;
    return [keep, retained, a];
}
";
        let cfg = JsAnalyzerConfig::default();
        let out = analyze_js_file("src/transform.js", Some("demo"), code, false, &cfg);
        let unused: Vec<&str> = out
            .findings
            .iter()
            .filter(|f| f.rule_id == "js/no-unused-vars")
            .map(|f| f.message.as_str())
            .collect();
        assert!(
            unused.iter().all(|m| !m.contains("'drop'")
                && !m.contains("'ignored'")
                && !m.contains("'omit'")
                && !m.contains("'dropped'")),
            "rest siblings should be exempt, got: {unused:?}"
        );
        assert!(
            unused.iter().any(|m| m.contains("'unusedNoRest'")),
            "destructured prop without rest should still be flagged, got: {unused:?}"
        );
        assert!(
            unused.iter().any(|m| m.contains("'unusedRest'")),
            "unused rest binding itself should still be flagged, got: {unused:?}"
        );
    }

    #[test]
    fn detects_formatting_only_js_changes_via_ast_equivalence() {
        let base = r"
const x = a ?
    b ? 'yes' : 'no'
    : (
        items.map(item => {
            return item.id;
        })
    );
";
        let reformatted = r#"
const x = a
    ? (b ? "yes" : "no")
    : items.map((item) => {
          return item.id
      })
"#;
        assert!(is_formatting_only_js_change("src/a.js", base, reformatted));

        // Precedence-changing parentheses must NOT be treated as formatting-only.
        assert!(!is_formatting_only_js_change(
            "src/a.js",
            "const n = a + b * c;",
            "const n = (a + b) * c;"
        ));
        // Real logic change must NOT be treated as formatting-only.
        assert!(!is_formatting_only_js_change(
            "src/a.js",
            "const n = a ? 1 : 2;",
            "const n = a ? 1 : 3;"
        ));
        // Syntax error must conservatively return false.
        assert!(!is_formatting_only_js_change("src/a.js", "const n = 1;", "const n = ;"));
        // Removing or changing a suppression comment must NOT be treated as formatting-only.
        assert!(!is_formatting_only_js_change(
            "src/a.js",
            "const out = arr.sort(); // oxgate-ignore S2871\n",
            "const out = arr.sort();\n"
        ));
        // Relocating a suppression comment to a different statement must NOT be formatting-only.
        assert!(!is_formatting_only_js_change(
            "src/a.js",
            "export function f(arr) {\n  return arr.sort(); // oxgate-ignore S2871\n}\n",
            "export function f(arr) { // oxgate-ignore S2871\n  return arr.sort();\n}\n"
        ));
        // Re-indenting an unchanged comment IS still formatting-only.
        assert!(is_formatting_only_js_change(
            "src/a.js",
            "  // keep note\n  const out = arr.sort();\n",
            "// keep note\nconst out = arr.sort()\n"
        ));
        // Line-wrapping a statement before its trailing comment IS still formatting-only.
        assert!(is_formatting_only_js_change(
            "src/a.js",
            "const out = arr.sort(); // oxgate-ignore S2871\n",
            "const out =\n    arr.sort(); // oxgate-ignore S2871\n"
        ));
        // Moving an inline suppression onto its own line before the next statement is NOT formatting-only.
        assert!(!is_formatting_only_js_change(
            "src/a.js",
            "arr.sort(); // oxgate-ignore S2871\nother.sort();\n",
            "arr.sort();\n// oxgate-ignore S2871\nother.sort();\n"
        ));
    }

    #[test]
    fn complexity_names_class_and_object_methods_stably() {
        let code = r"
class Worker {
    handleRequest(x) { return x ? 1 : 2; }
    #privateStep(x) { return x ? 1 : 2; }
    arrowField = (x) => (x ? 1 : 2);
}
const handlers = {
    onEvent(x) { return x ? 1 : 2; },
    onArrow: (x) => (x ? 1 : 2),
};
";
        let fns = analyze_js_complexity("src/worker.js", code).unwrap();
        let names: Vec<&str> = fns.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(
            names,
            vec!["handleRequest", "#privateStep", "arrowField", "onEvent", "onArrow"]
        );
    }

    #[test]
    fn method_calling_same_named_external_fn_is_not_counted_as_recursion_and_computed_keys_are_analyzed()
     {
        // `render()` inside class method `render` calls a separate lexical function (not recursion),
        // so 15 complexity points stays at 15 (does NOT cross default threshold of 15).
        // Meanwhile the IIFE arrow inside the computed method key has score 16 and MUST be reported.
        let code = r"
function render() { return 0; }
class View {
    render(a, b, c, d, e) {
        render();
        if (a) {
            if (b) {
                if (c) {
                    if (d) {
                        if (e) {
                            return 1;
                        }
                    }
                }
            }
        }
        return 0;
    }

    [(() => {
        let n = 0;
        if (a) {
            if (b) {
                if (c) {
                    if (d) {
                        if (e) {
                            n += 1;
                        }
                    }
                }
            }
        }
        if (a) { n += 2; }
        return n;
    })()]() {
        return 1;
    }
}
";
        let cfg = JsAnalyzerConfig::default();
        let out = analyze_js_file("src/view.js", Some("demo"), code, false, &cfg);
        let render_fn = out
            .function_complexities
            .iter()
            .find(|f| f.name == "render" && f.header_span.start_line == 4)
            .unwrap();
        assert_eq!(render_fn.score, 15, "bare external render() must not add recursion penalty");
        let cc_findings: Vec<&Finding> =
            out.findings.iter().filter(|f| f.rule_id == "js/cognitive-complexity").collect();
        assert_eq!(
            cc_findings.len(),
            1,
            "only computed-key arrow should exceed 15: {cc_findings:?}"
        );
        assert!(cc_findings[0].message.contains("from 16 to"));
    }
}
