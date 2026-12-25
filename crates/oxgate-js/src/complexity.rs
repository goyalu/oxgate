//! Exact SonarQube Cognitive Complexity (S3776) calculation on Oxc AST.
//!
//! Implements the rules from G. Ann Campbell's "Cognitive Complexity: A new way of
//! measuring understandability":
//! - Structural increments (+1 + current nesting): `if`, `switch`, `for`, `for..in`,
//!   `for..of`, `while`, `do..while`, `catch`, conditional ternary `? :`
//! - Hybrid increments (+1, no nesting penalty, increases nesting inside): `else if`, `else`
//! - Fundamental increments (+1, no nesting penalty): labeled `break`/`continue`,
//!   each homogeneous sequence of logical binary operators (`&&`, `||`, `??`),
//!   direct recursion to the enclosing function's own name
//! - Nesting increases for nested functions/arrows/classes (contributing to the
//!   outermost top-level function's score, matching SonarJS S3776!).

use oxc_ast::ast::{
    ArrowFunctionExpression, BreakStatement, CallExpression, CatchClause, ConditionalExpression,
    ContinueStatement, DoWhileStatement, Expression, ForInStatement, ForOfStatement, ForStatement,
    Function, IfStatement, LogicalExpression, LogicalOperator, MethodDefinition, ObjectProperty,
    Program, PropertyDefinition, PropertyKey, Statement, SwitchStatement, VariableDeclarator,
    WhileStatement,
};
use oxc_ast_visit::{Visit, walk};
use oxc_span::Span as OxcSpan;

#[derive(Debug, Clone)]
pub struct FunctionComplexity {
    pub name: String,
    pub header_span: OxcSpan,
    pub body_span: OxcSpan,
    pub score: u32,
}

/// Compute Cognitive Complexity for every top-level (and class-method / object-method)
/// function in a program, matching SonarJS S3776 semantics.
pub fn compute_program_complexity(program: &Program<'_>) -> Vec<FunctionComplexity> {
    let mut finder = TopLevelFinder {
        source: program.source_text,
        results: Vec::new(),
        current_var_name: None,
        current_member_name: None,
    };
    finder.visit_program(program);
    finder.results
}

fn property_key_name(key: &PropertyKey<'_>) -> Option<String> {
    if let PropertyKey::PrivateIdentifier(id) = key {
        return Some(format!("#{}", id.name));
    }
    key.static_name().and_then(|name| name.as_str().map(ToString::to_string))
}

fn first_line_span(source: &str, span: OxcSpan) -> OxcSpan {
    let start = (span.start as usize).min(source.len());
    let end = (span.end as usize).min(source.len());
    let slice = &source[start..end];
    let rel_end =
        slice.find('\n').map_or(slice.len(), |nl| slice[..nl].trim_end_matches('\r').len());
    OxcSpan::new(span.start, span.start.saturating_add(rel_end as u32))
}

struct TopLevelFinder<'a> {
    source: &'a str,
    results: Vec<FunctionComplexity>,
    current_var_name: Option<String>,
    /// Display-only name for class/object properties (NOT a lexical recursion binding).
    current_member_name: Option<String>,
}

impl TopLevelFinder<'_> {
    fn measure_fn(
        &mut self,
        name: String,
        recursion_name: Option<String>,
        header_span: OxcSpan,
        body_span: OxcSpan,
        f: &Function<'_>,
    ) {
        if f.body.is_none() {
            return;
        }
        let mut calc = ComplexityCalc { score: 0, nesting: 0, fn_name: recursion_name };
        if let Some(ref body) = f.body {
            calc.visit_function_body(body);
        }
        self.results.push(FunctionComplexity { name, header_span, body_span, score: calc.score });
    }

    fn measure_arrow(
        &mut self,
        name: String,
        recursion_name: Option<String>,
        header_span: OxcSpan,
        body_span: OxcSpan,
        a: &ArrowFunctionExpression<'_>,
    ) {
        let mut calc = ComplexityCalc { score: 0, nesting: 0, fn_name: recursion_name };
        calc.visit_arrow_function_body(&a.body);
        self.results.push(FunctionComplexity { name, header_span, body_span, score: calc.score });
    }
}

impl<'a> Visit<'a> for TopLevelFinder<'a> {
    fn visit_variable_declarator(&mut self, decl: &VariableDeclarator<'a>) {
        let prev_var = self.current_var_name.take();
        let prev_member = self.current_member_name.take();
        if let oxc_ast::ast::BindingPattern::BindingIdentifier(id) = &decl.id {
            self.current_var_name = Some(id.name.to_string());
        }
        walk::walk_variable_declarator(self, decl);
        self.current_var_name = prev_var;
        self.current_member_name = prev_member;
    }

    fn visit_method_definition(&mut self, def: &MethodDefinition<'a>) {
        // Visit decorators and computed property keys first so executable functions inside them
        // are still analyzed independently without inheriting enclosing names.
        let prev_var = self.current_var_name.take();
        let prev_member = self.current_member_name.take();
        for decorator in &def.decorators {
            self.visit_decorator(decorator);
        }
        if def.computed {
            self.visit_property_key(&def.key);
        }
        self.current_var_name = prev_var;
        self.current_member_name = prev_member;

        let name = property_key_name(&def.key).unwrap_or_else(|| "<anonymous>".to_string());
        let header_span = first_line_span(self.source, def.span);
        // Class methods do not create a bare lexical binding for their method name: a bare call
        // `render()` inside `class C { render() { render(); } }` invokes an outer function, not
        // `this.render()`. Only an explicit `func.id` (if any) binds lexically.
        let recursion_name = def.value.id.as_ref().map(|id| id.name.to_string());
        self.measure_fn(name, recursion_name, header_span, def.span, &def.value);
        // Do not recurse into method body: nested functions are folded into this method's score.
    }

    fn visit_property_definition(&mut self, def: &PropertyDefinition<'a>) {
        let prev_var = self.current_var_name.take();
        let prev_member = self.current_member_name.take();
        for decorator in &def.decorators {
            self.visit_decorator(decorator);
        }
        if def.computed {
            self.visit_property_key(&def.key);
        }
        if let Some(val) = &def.value {
            if matches!(
                val,
                Expression::FunctionExpression(_) | Expression::ArrowFunctionExpression(_)
            ) {
                self.current_member_name = property_key_name(&def.key);
            }
            self.visit_expression(val);
        }
        self.current_var_name = prev_var;
        self.current_member_name = prev_member;
    }

    fn visit_object_property(&mut self, prop: &ObjectProperty<'a>) {
        let prev_var = self.current_var_name.take();
        let prev_member = self.current_member_name.take();
        if prop.computed {
            self.visit_property_key(&prop.key);
        }
        if matches!(
            &prop.value,
            Expression::FunctionExpression(_) | Expression::ArrowFunctionExpression(_)
        ) {
            self.current_member_name = property_key_name(&prop.key);
        }
        self.visit_expression(&prop.value);
        self.current_var_name = prev_var;
        self.current_member_name = prev_member;
    }

    fn visit_function(&mut self, func: &Function<'a>, _flags: oxc_syntax::scope::ScopeFlags) {
        let lexical_name = func
            .id
            .as_ref()
            .map(|id| id.name.to_string())
            .or_else(|| self.current_var_name.clone());
        let display_name = lexical_name
            .clone()
            .or_else(|| self.current_member_name.clone())
            .unwrap_or_else(|| "<anonymous>".to_string());
        let header_span =
            func.id.as_ref().map_or_else(|| first_line_span(self.source, func.span), |id| id.span);
        self.measure_fn(display_name, lexical_name, header_span, func.span, func);
        // Do not recurse: nested functions are folded into their enclosing function's S3776 score.
    }

    fn visit_arrow_function_expression(&mut self, arrow: &ArrowFunctionExpression<'a>) {
        let lexical_name = self.current_var_name.clone();
        let display_name = lexical_name
            .clone()
            .or_else(|| self.current_member_name.clone())
            .unwrap_or_else(|| "<anonymous>".to_string());
        let header_span = first_line_span(self.source, arrow.span);
        self.measure_arrow(display_name, lexical_name, header_span, arrow.span, arrow);
        // Do not recurse into nested arrows (accounted for in parent score).
    }
}

struct ComplexityCalc {
    score: u32,
    nesting: u32,
    fn_name: Option<String>,
}

impl ComplexityCalc {
    fn add_structural(&mut self) {
        self.score += 1 + self.nesting;
    }

    fn visit_if_chain(&mut self, stmt: &IfStatement<'_>, is_else_if: bool) {
        if is_else_if {
            self.score += 1; // hybrid increment: +1, no nesting penalty
        } else {
            self.add_structural();
        }
        self.visit_expression(&stmt.test);
        self.nesting += 1;
        self.visit_statement(&stmt.consequent);
        self.nesting -= 1;

        if let Some(ref alt) = stmt.alternate {
            match alt {
                Statement::IfStatement(else_if) => self.visit_if_chain(else_if, true),
                other => {
                    self.score += 1; // `else` hybrid increment
                    self.nesting += 1;
                    self.visit_statement(other);
                    self.nesting -= 1;
                }
            }
        }
    }

    fn count_logical_chain(
        &mut self,
        expr: &LogicalExpression<'_>,
        parent_op: Option<LogicalOperator>,
    ) {
        if parent_op != Some(expr.operator) {
            self.score += 1;
        }
        match &expr.left {
            Expression::LogicalExpression(left) => {
                self.count_logical_chain(left, Some(expr.operator));
            }
            other => self.visit_expression(other),
        }
        match &expr.right {
            Expression::LogicalExpression(right) => {
                self.count_logical_chain(right, Some(expr.operator));
            }
            other => self.visit_expression(other),
        }
    }
}

impl<'a> Visit<'a> for ComplexityCalc {
    fn visit_if_statement(&mut self, stmt: &IfStatement<'a>) {
        self.visit_if_chain(stmt, false);
    }

    fn visit_switch_statement(&mut self, stmt: &SwitchStatement<'a>) {
        self.add_structural();
        self.visit_expression(&stmt.discriminant);
        self.nesting += 1;
        for case in &stmt.cases {
            self.visit_switch_case(case);
        }
        self.nesting -= 1;
    }

    fn visit_for_statement(&mut self, stmt: &ForStatement<'a>) {
        self.add_structural();
        if let Some(ref init) = stmt.init {
            self.visit_for_statement_init(init);
        }
        if let Some(ref test) = stmt.test {
            self.visit_expression(test);
        }
        if let Some(ref update) = stmt.update {
            self.visit_expression(update);
        }
        self.nesting += 1;
        self.visit_statement(&stmt.body);
        self.nesting -= 1;
    }

    fn visit_for_in_statement(&mut self, stmt: &ForInStatement<'a>) {
        self.add_structural();
        self.visit_for_statement_left(&stmt.left);
        self.visit_expression(&stmt.right);
        self.nesting += 1;
        self.visit_statement(&stmt.body);
        self.nesting -= 1;
    }

    fn visit_for_of_statement(&mut self, stmt: &ForOfStatement<'a>) {
        self.add_structural();
        self.visit_for_statement_left(&stmt.left);
        self.visit_expression(&stmt.right);
        self.nesting += 1;
        self.visit_statement(&stmt.body);
        self.nesting -= 1;
    }

    fn visit_while_statement(&mut self, stmt: &WhileStatement<'a>) {
        self.add_structural();
        self.visit_expression(&stmt.test);
        self.nesting += 1;
        self.visit_statement(&stmt.body);
        self.nesting -= 1;
    }

    fn visit_do_while_statement(&mut self, stmt: &DoWhileStatement<'a>) {
        self.add_structural();
        self.nesting += 1;
        self.visit_statement(&stmt.body);
        self.nesting -= 1;
        self.visit_expression(&stmt.test);
    }

    fn visit_catch_clause(&mut self, clause: &CatchClause<'a>) {
        self.add_structural();
        self.nesting += 1;
        walk::walk_catch_clause(self, clause);
        self.nesting -= 1;
    }

    fn visit_conditional_expression(&mut self, expr: &ConditionalExpression<'a>) {
        self.add_structural();
        self.visit_expression(&expr.test);
        self.nesting += 1;
        self.visit_expression(&expr.consequent);
        self.visit_expression(&expr.alternate);
        self.nesting -= 1;
    }

    fn visit_logical_expression(&mut self, expr: &LogicalExpression<'a>) {
        self.count_logical_chain(expr, None);
    }

    fn visit_break_statement(&mut self, stmt: &BreakStatement<'a>) {
        if stmt.label.is_some() {
            self.score += 1;
        }
    }

    fn visit_continue_statement(&mut self, stmt: &ContinueStatement<'a>) {
        if stmt.label.is_some() {
            self.score += 1;
        }
    }

    fn visit_call_expression(&mut self, call: &CallExpression<'a>) {
        if let Some(ref target) = self.fn_name
            && let Expression::Identifier(id) = &call.callee
            && id.name.as_str() == target
        {
            self.score += 1; // direct recursion
        }
        walk::walk_call_expression(self, call);
    }

    fn visit_function(&mut self, func: &Function<'a>, _flags: oxc_syntax::scope::ScopeFlags) {
        // Nested function increases nesting level (Sonar S3776 whitepaper).
        self.nesting += 1;
        if let Some(ref body) = func.body {
            self.visit_function_body(body);
        }
        self.nesting -= 1;
    }

    fn visit_arrow_function_expression(&mut self, arrow: &ArrowFunctionExpression<'a>) {
        self.nesting += 1;
        self.visit_arrow_function_body(&arrow.body);
        self.nesting -= 1;
    }
}
