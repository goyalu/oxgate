//! Fast single-pass Oxc AST extractor for imports, re-exports, exports, dynamic imports,
//! `require()`, `vi.mock()`, `import.meta.glob()`, and Svelte/Vue `<script>` blocks.

use oxc_allocator::Allocator;
use oxc_ast::ast::{
    Argument, AssignmentExpression, AssignmentTarget, BindingPattern, CallExpression, Declaration,
    ExportAllDeclaration, ExportDeclaration, ExportDefaultDeclaration, ExportFromDeclaration,
    ExportNamedDeclaration, Expression, ImportDeclaration, ImportDeclarationSpecifier,
    ImportExpression, ModuleExportName, ObjectPropertyKind, PropertyKey, StringLiteral,
    TSExternalModuleReference,
};
use oxc_ast_visit::{Visit, walk};
use oxc_parser::Parser;
use oxc_span::SourceType;
use oxgate_core::LineIndex;
use std::path::Path;

#[derive(Debug, Clone)]
pub struct ImportRef {
    pub specifier: String,
    pub line: u32,
    pub imported_names: Vec<String>,
    pub uses_namespace: bool,
}

#[derive(Debug, Clone)]
pub struct ExportDecl {
    pub name: String,
    pub line: u32,
}

#[derive(Debug, Clone)]
pub struct ReExportStar {
    pub specifier: String,
    pub line: u32,
}

#[derive(Debug, Clone)]
pub struct ReExportNamed {
    pub specifier: String,
    pub orig_name: String,
    pub exported_name: String,
    pub line: u32,
}

#[derive(Debug, Clone, Default)]
pub struct ParsedFile {
    pub imports: Vec<ImportRef>,
    pub exports: Vec<ExportDecl>,
    pub re_exports_star: Vec<ReExportStar>,
    pub re_exports_named: Vec<ReExportNamed>,
    pub glob_patterns: Vec<String>,
    /// String literals collected ONLY when parsing a config file (e.g. `vitest.config.js`, `.storybook/main.js`).
    pub config_strings: Vec<String>,
    /// Environments declared via `@vitest-environment <env>` / `@jest-environment <env>` comments.
    pub docblock_envs: Vec<String>,
    /// Whether this file uses CommonJS `module.exports` / `exports.*`.
    pub is_cjs_module: bool,
    /// Whether this file is a `.svelte` or `.vue` component (implicit default export).
    pub is_sfc: bool,
    /// Whether an SFC `<style lang="scss|sass|less">` preprocessor was detected.
    pub style_langs: Vec<String>,
}

pub fn is_analyzable_source(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    if name.ends_with(".d.ts") || name.ends_with(".d.mts") || name.ends_with(".d.cts") {
        return false;
    }
    matches!(
        path.extension().and_then(|e| e.to_str()),
        Some("js" | "mjs" | "cjs" | "jsx" | "ts" | "mts" | "cts" | "tsx" | "svelte" | "vue")
    )
}

pub fn is_sfc_file(path: &Path) -> bool {
    matches!(path.extension().and_then(|e| e.to_str()), Some("svelte" | "vue"))
}

#[derive(Debug, Clone)]
struct ScriptBlock<'a> {
    content: &'a str,
    line_offset: u32,
    is_ts: bool,
    is_module_script: bool,
}

/// Extract all `<script ...>...</script>` blocks from `.svelte` or `.vue` files,
/// accurately tracking 1-indexed starting line numbers and skipping HTML comments.
fn extract_sfc_scripts(source: &str) -> Vec<ScriptBlock<'_>> {
    let mut blocks = Vec::new();
    let bytes = source.as_bytes();
    let len = bytes.len();
    let mut i = 0;

    while i < len {
        // Skip HTML comments `<!-- ... -->`
        if bytes[i..].starts_with(b"<!--") {
            if let Some(end_rel) = source[i + 4..].find("-->") {
                i += 4 + end_rel + 3;
            } else {
                break;
            }
            continue;
        }

        if bytes[i] == b'<'
            && i + 7 <= len
            && bytes[i + 1..i + 7].eq_ignore_ascii_case(b"script")
            && matches!(bytes.get(i + 7), Some(b'>' | b' ' | b'\t' | b'\r' | b'\n' | b'/'))
        {
            // Find end of opening `<script ...>` tag (respecting quoted attributes).
            let mut j = i + 7;
            let mut quote: Option<u8> = None;
            while j < len {
                let b = bytes[j];
                if let Some(q) = quote {
                    if b == q {
                        quote = None;
                    }
                } else if b == b'"' || b == b'\'' {
                    quote = Some(b);
                } else if b == b'>' {
                    break;
                }
                j += 1;
            }
            if j >= len {
                break;
            }
            let open_tag = &source[i..=j];
            // Self-closing `<script ... />` has no body.
            if open_tag.ends_with("/>") {
                i = j + 1;
                continue;
            }

            let content_start = j + 1;
            // Find closing `</script>` (case-insensitive)
            let mut k = content_start;
            let mut content_end = None;
            while k + 9 <= len {
                if bytes[k] == b'<'
                    && bytes[k + 1] == b'/'
                    && bytes[k + 2..k + 8].eq_ignore_ascii_case(b"script")
                {
                    // Verify optional whitespace then `>`
                    let mut m = k + 8;
                    while m < len && bytes[m].is_ascii_whitespace() {
                        m += 1;
                    }
                    if m < len && bytes[m] == b'>' {
                        content_end = Some((k, m + 1));
                        break;
                    }
                }
                k += 1;
            }

            let Some((end_idx, next_i)) = content_end else {
                break;
            };

            let tag_lower = open_tag.to_ascii_lowercase();
            let is_ts = tag_lower.contains("lang=\"ts\"")
                || tag_lower.contains("lang='ts'")
                || tag_lower.contains("lang=\"typescript\"")
                || tag_lower.contains("lang='typescript'");
            // Svelte 5 `<script module>` or Svelte 4 `<script context="module">`
            let is_module_script = tag_lower.contains("context=\"module\"")
                || tag_lower.contains("context='module'")
                || has_standalone_attr(&tag_lower, "module");

            let line_offset =
                source[..content_start].bytes().filter(|&b| b == b'\n').count() as u32;

            blocks.push(ScriptBlock {
                content: &source[content_start..end_idx],
                line_offset,
                is_ts,
                is_module_script,
            });
            i = next_i;
            continue;
        }
        i += 1;
    }

    blocks
}

fn has_standalone_attr(tag_lower: &str, attr: &str) -> bool {
    let bytes = tag_lower.as_bytes();
    let needle = attr.as_bytes();
    let mut start = 0;
    while let Some(pos) = tag_lower[start..].find(attr) {
        let abs = start + pos;
        let before_ok = abs == 0 || bytes[abs - 1].is_ascii_whitespace();
        let after_idx = abs + needle.len();
        let after_ok = after_idx >= bytes.len()
            || bytes[after_idx].is_ascii_whitespace()
            || bytes[after_idx] == b'>';
        if before_ok && after_ok {
            return true;
        }
        start = abs + needle.len();
    }
    false
}

fn extract_docblock_envs(source: &str) -> Vec<String> {
    let mut envs = Vec::new();
    // Only scan top ~4KB for vitest/jest environment pragmas (respecting UTF-8 char boundaries).
    let mut end = source.len().min(4096);
    while end > 0 && !source.is_char_boundary(end) {
        end -= 1;
    }
    let head = &source[..end];
    for marker in ["@vitest-environment", "@jest-environment"] {
        let mut rest = head;
        while let Some(pos) = rest.find(marker) {
            let after = &rest[pos + marker.len()..];
            if let Some(tok) = after.split_whitespace().next() {
                let clean =
                    tok.trim_matches(|c: char| !c.is_alphanumeric() && c != '-' && c != '/');
                if !clean.is_empty() {
                    envs.push(clean.to_string());
                }
            }
            rest = after;
        }
    }
    envs
}

/// Parse a JS/TS/JSX/TSX/Svelte/Vue source file and collect imports, exports, and references.
pub fn parse_source_file(rel_path: &str, source: &str, is_config_file: bool) -> ParsedFile {
    let mut result =
        ParsedFile { docblock_envs: extract_docblock_envs(source), ..ParsedFile::default() };

    let path = Path::new(rel_path);
    if is_sfc_file(path) {
        result.is_sfc = true;
        // Every Svelte/Vue component implicitly exports a default component.
        result.exports.push(ExportDecl { name: "default".into(), line: 1 });

        // Detect `<style lang="scss|sass|less">` for CSS preprocessor dependency tracking.
        let lower_head = source.to_ascii_lowercase();
        for (needle, lang) in [
            ("lang=\"scss\"", "scss"),
            ("lang='scss'", "scss"),
            ("lang=\"sass\"", "sass"),
            ("lang='sass'", "sass"),
            ("lang=\"less\"", "less"),
            ("lang='less'", "less"),
        ] {
            if lower_head.contains(needle) {
                result.style_langs.push(lang.to_string());
            }
        }

        let is_svelte = path.extension().and_then(|e| e.to_str()) == Some("svelte");
        for block in extract_sfc_scripts(source) {
            let st = if block.is_ts { SourceType::ts() } else { SourceType::mjs() };
            // In Svelte, only `<script module>` / `<script context="module">` declares module exports;
            // instance `<script>` `export let` declares component props, not imported module exports.
            let collect_exports = !is_svelte || block.is_module_script;
            parse_script_chunk(
                block.content,
                st,
                block.line_offset,
                is_config_file,
                collect_exports,
                &mut result,
            );
        }
        return result;
    }

    let source_type = SourceType::from_path(rel_path).unwrap_or_else(|_| SourceType::mjs());
    parse_script_chunk(source, source_type, 0, is_config_file, true, &mut result);
    result
}

fn parse_script_chunk(
    source: &str,
    source_type: SourceType,
    line_offset: u32,
    is_config_file: bool,
    collect_exports: bool,
    out: &mut ParsedFile,
) {
    let allocator = Allocator::default();
    let parsed = Parser::new(&allocator, source, source_type).parse();
    if !parsed.diagnostics.is_empty() && parsed.program.body.is_empty() {
        return;
    }

    let line_index = LineIndex::new(source);
    let mut visitor = DepsAstVisitor {
        line_index: &line_index,
        line_offset,
        is_config_file,
        collect_exports,
        out,
    };
    visitor.visit_program(&parsed.program);
}

fn module_export_name_str(name: &ModuleExportName<'_>) -> Option<String> {
    match name {
        ModuleExportName::IdentifierName(id) => Some(id.name.as_str().to_string()),
        ModuleExportName::IdentifierReference(id) => Some(id.name.as_str().to_string()),
        ModuleExportName::StringLiteral(s) => s.value.as_str().map(ToString::to_string),
    }
}

fn static_string_expr(expr: &Expression<'_>) -> Option<String> {
    match expr {
        Expression::StringLiteral(s) => s.value.as_str().map(ToString::to_string),
        Expression::TemplateLiteral(t) if t.expressions.is_empty() && t.quasis.len() == 1 => t
            .quasis
            .first()
            .and_then(|q| q.value.cooked.as_ref().and_then(|c| c.as_str()))
            .map(ToString::to_string),
        Expression::ParenthesizedExpression(p) => static_string_expr(&p.expression),
        _ => None,
    }
}

fn collect_binding_names(pattern: &BindingPattern<'_>, names: &mut Vec<(String, usize)>) {
    match pattern {
        BindingPattern::BindingIdentifier(id) => {
            names.push((id.name.as_str().to_string(), id.span.start as usize));
        }
        BindingPattern::ObjectPattern(obj) => {
            for prop in &obj.properties {
                collect_binding_names(&prop.value, names);
            }
            if let Some(ref rest) = obj.rest {
                collect_binding_names(&rest.argument, names);
            }
        }
        BindingPattern::ArrayPattern(arr) => {
            for elem in arr.elements.iter().flatten() {
                collect_binding_names(elem, names);
            }
            if let Some(ref rest) = arr.rest {
                collect_binding_names(&rest.argument, names);
            }
        }
        BindingPattern::AssignmentPattern(assign) => {
            collect_binding_names(&assign.left, names);
        }
    }
}

struct DepsAstVisitor<'a> {
    line_index: &'a LineIndex,
    line_offset: u32,
    is_config_file: bool,
    collect_exports: bool,
    out: &'a mut ParsedFile,
}

impl DepsAstVisitor<'_> {
    fn line_of(&self, offset: u32) -> u32 {
        let (ln, _) = self.line_index.line_col(offset as usize);
        ln + self.line_offset
    }
}

impl<'a> Visit<'a> for DepsAstVisitor<'_> {
    fn visit_import_declaration(&mut self, decl: &ImportDeclaration<'a>) {
        if let Some(spec) = decl.source.value.as_str() {
            let line = self.line_of(decl.span.start);
            let mut imported_names = Vec::new();
            let mut uses_namespace = false;

            if let Some(ref specifiers) = decl.specifiers {
                for s in specifiers {
                    match s {
                        ImportDeclarationSpecifier::ImportSpecifier(named) => {
                            if let Some(orig) = module_export_name_str(&named.imported) {
                                imported_names.push(orig);
                            }
                        }
                        ImportDeclarationSpecifier::ImportDefaultSpecifier(_) => {
                            imported_names.push("default".to_string());
                        }
                        ImportDeclarationSpecifier::ImportNamespaceSpecifier(_) => {
                            uses_namespace = true;
                        }
                    }
                }
            }

            self.out.imports.push(ImportRef {
                specifier: spec.to_string(),
                line,
                imported_names,
                uses_namespace,
            });
        }
        walk::walk_import_declaration(self, decl);
    }

    fn visit_export_default_declaration(&mut self, decl: &ExportDefaultDeclaration<'a>) {
        if self.collect_exports {
            self.out.exports.push(ExportDecl {
                name: "default".to_string(),
                line: self.line_of(decl.span.start),
            });
        }
        walk::walk_export_default_declaration(self, decl);
    }

    fn visit_export_declaration(&mut self, decl: &ExportDeclaration<'a>) {
        if self.collect_exports {
            match &decl.declaration {
                Declaration::VariableDeclaration(v) => {
                    let mut names = Vec::new();
                    for d in &v.declarations {
                        collect_binding_names(&d.id, &mut names);
                    }
                    for (name, offset) in names {
                        self.out
                            .exports
                            .push(ExportDecl { name, line: self.line_of(offset as u32) });
                    }
                }
                Declaration::FunctionDeclaration(f) => {
                    if let Some(ref id) = f.id {
                        self.out.exports.push(ExportDecl {
                            name: id.name.as_str().to_string(),
                            line: self.line_of(id.span.start),
                        });
                    }
                }
                Declaration::ClassDeclaration(c) => {
                    if let Some(ref id) = c.id {
                        self.out.exports.push(ExportDecl {
                            name: id.name.as_str().to_string(),
                            line: self.line_of(id.span.start),
                        });
                    }
                }
                Declaration::TSTypeAliasDeclaration(t) => {
                    self.out.exports.push(ExportDecl {
                        name: t.id.name.as_str().to_string(),
                        line: self.line_of(t.id.span.start),
                    });
                }
                Declaration::TSInterfaceDeclaration(i) => {
                    self.out.exports.push(ExportDecl {
                        name: i.id.name.as_str().to_string(),
                        line: self.line_of(i.id.span.start),
                    });
                }
                Declaration::TSEnumDeclaration(e) => {
                    self.out.exports.push(ExportDecl {
                        name: e.id.name.as_str().to_string(),
                        line: self.line_of(e.id.span.start),
                    });
                }
                Declaration::TSNamespaceDeclaration(m) => {
                    self.out.exports.push(ExportDecl {
                        name: m.id.name.as_str().to_string(),
                        line: self.line_of(m.id.span.start),
                    });
                }
                _ => {}
            }
        }
        walk::walk_export_declaration(self, decl);
    }

    fn visit_export_named_declaration(&mut self, decl: &ExportNamedDeclaration<'a>) {
        if self.collect_exports {
            for s in &decl.specifiers {
                if let Some(exported) = module_export_name_str(&s.exported) {
                    self.out
                        .exports
                        .push(ExportDecl { name: exported, line: self.line_of(s.span.start) });
                }
            }
        }
        walk::walk_export_named_declaration(self, decl);
    }

    fn visit_export_from_declaration(&mut self, decl: &ExportFromDeclaration<'a>) {
        let line = self.line_of(decl.span.start);
        if let Some(spec) = decl.source.value.as_str() {
            let mut imported_names = Vec::new();
            for s in &decl.specifiers {
                if let (Some(orig), Some(exported)) =
                    (module_export_name_str(&s.local), module_export_name_str(&s.exported))
                {
                    imported_names.push(orig.clone());
                    if self.collect_exports {
                        self.out.exports.push(ExportDecl {
                            name: exported.clone(),
                            line: self.line_of(s.span.start),
                        });
                        self.out.re_exports_named.push(ReExportNamed {
                            specifier: spec.to_string(),
                            orig_name: orig,
                            exported_name: exported,
                            line: self.line_of(s.span.start),
                        });
                    }
                }
            }
            self.out.imports.push(ImportRef {
                specifier: spec.to_string(),
                line,
                imported_names,
                uses_namespace: false,
            });
        }
        walk::walk_export_from_declaration(self, decl);
    }

    fn visit_export_all_declaration(&mut self, decl: &ExportAllDeclaration<'a>) {
        if let Some(spec) = decl.source.value.as_str() {
            let line = self.line_of(decl.span.start);
            if let Some(ref exported) = decl.exported {
                // `export * as ns from './x'`
                if self.collect_exports
                    && let Some(name) = module_export_name_str(exported)
                {
                    self.out.exports.push(ExportDecl { name, line });
                }
                self.out.imports.push(ImportRef {
                    specifier: spec.to_string(),
                    line,
                    imported_names: Vec::new(),
                    uses_namespace: true,
                });
            } else {
                // `export * from './x'`
                self.out.re_exports_star.push(ReExportStar { specifier: spec.to_string(), line });
                self.out.imports.push(ImportRef {
                    specifier: spec.to_string(),
                    line,
                    imported_names: Vec::new(),
                    uses_namespace: false,
                });
            }
        }
        walk::walk_export_all_declaration(self, decl);
    }

    fn visit_import_expression(&mut self, expr: &ImportExpression<'a>) {
        if let Some(spec) = static_string_expr(&expr.source) {
            self.out.imports.push(ImportRef {
                specifier: spec,
                line: self.line_of(expr.span.start),
                imported_names: Vec::new(),
                uses_namespace: true,
            });
        }
        walk::walk_import_expression(self, expr);
    }

    fn visit_ts_external_module_reference(&mut self, ext: &TSExternalModuleReference<'a>) {
        if let Some(spec) = ext.expression.value.as_str() {
            self.out.imports.push(ImportRef {
                specifier: spec.to_string(),
                line: self.line_of(ext.span.start),
                imported_names: Vec::new(),
                uses_namespace: true,
            });
        }
        walk::walk_ts_external_module_reference(self, ext);
    }

    fn visit_call_expression(&mut self, call: &CallExpression<'a>) {
        let first_str =
            call.arguments.first().and_then(Argument::as_expression).and_then(static_string_expr);

        // `require('spec')`
        if let Expression::Identifier(id) = &call.callee
            && id.name == "require"
            && let Some(spec) = first_str.clone()
        {
            self.out.imports.push(ImportRef {
                specifier: spec,
                line: self.line_of(call.span.start),
                imported_names: Vec::new(),
                uses_namespace: true,
            });
        }

        if let Expression::StaticMemberExpression(m) = &call.callee {
            let prop = m.property.name.as_str();

            // `require.resolve('spec')`
            if prop == "resolve"
                && matches!(&m.object, Expression::Identifier(id) if id.name == "require")
                && let Some(spec) = first_str.clone()
            {
                self.out.imports.push(ImportRef {
                    specifier: spec,
                    line: self.line_of(call.span.start),
                    imported_names: Vec::new(),
                    uses_namespace: true,
                });
            }

            // `import.meta.resolve('spec')` and `import.meta.glob(...)`
            if matches!(&m.object, Expression::ImportMeta(_)) {
                if prop == "resolve"
                    && let Some(spec) = first_str.clone()
                {
                    self.out.imports.push(ImportRef {
                        specifier: spec,
                        line: self.line_of(call.span.start),
                        imported_names: Vec::new(),
                        uses_namespace: true,
                    });
                } else if prop == "glob"
                    && let Some(arg) = call.arguments.first().and_then(Argument::as_expression)
                {
                    match arg {
                        Expression::ArrayExpression(arr) => {
                            for el in &arr.elements {
                                if let Some(expr) = el.as_expression()
                                    && let Some(pat) = static_string_expr(expr)
                                {
                                    self.out.glob_patterns.push(pat);
                                }
                            }
                        }
                        other => {
                            if let Some(pat) = static_string_expr(other) {
                                self.out.glob_patterns.push(pat);
                            }
                        }
                    }
                }
            }

            // `vi.mock('spec', ...)`, `vi.importActual('spec')`, `jest.mock('spec', ...)`, etc.
            if matches!(
                &m.object,
                Expression::Identifier(id) if matches!(id.name.as_str(), "vi" | "jest")
            ) && matches!(
                prop,
                "mock"
                    | "doMock"
                    | "unmock"
                    | "doUnmock"
                    | "importActual"
                    | "importMock"
                    | "requireActual"
                    | "requireMock"
            ) && let Some(spec) = first_str
            {
                self.out.imports.push(ImportRef {
                    specifier: spec,
                    line: self.line_of(call.span.start),
                    imported_names: Vec::new(),
                    uses_namespace: true,
                });
            }
        }

        walk::walk_call_expression(self, call);
    }

    fn visit_assignment_expression(&mut self, expr: &AssignmentExpression<'a>) {
        if self.collect_exports
            && let AssignmentTarget::StaticMemberExpression(m) = &expr.left
        {
            let line = self.line_of(expr.span.start);
            if matches!(&m.object, Expression::Identifier(id) if id.name == "module")
                && m.property.name == "exports"
            {
                self.out.is_cjs_module = true;
                self.out.exports.push(ExportDecl { name: "default".to_string(), line });
                if let Expression::ObjectExpression(obj) = &expr.right {
                    for prop in &obj.properties {
                        if let ObjectPropertyKind::ObjectProperty(p) = prop {
                            let key = match &p.key {
                                PropertyKey::StaticIdentifier(id) => {
                                    Some(id.name.as_str().to_string())
                                }
                                PropertyKey::StringLiteral(s) => {
                                    s.value.as_str().map(ToString::to_string)
                                }
                                _ => None,
                            };
                            if let Some(name) = key {
                                self.out
                                    .exports
                                    .push(ExportDecl { name, line: self.line_of(p.span.start) });
                            }
                        }
                    }
                }
            } else if matches!(&m.object, Expression::Identifier(id) if id.name == "exports") {
                self.out.is_cjs_module = true;
                self.out
                    .exports
                    .push(ExportDecl { name: m.property.name.as_str().to_string(), line });
            } else if let Expression::StaticMemberExpression(inner) = &m.object
                && matches!(&inner.object, Expression::Identifier(id) if id.name == "module")
                && inner.property.name == "exports"
            {
                self.out.is_cjs_module = true;
                self.out
                    .exports
                    .push(ExportDecl { name: m.property.name.as_str().to_string(), line });
            }
        }
        walk::walk_assignment_expression(self, expr);
    }

    fn visit_string_literal(&mut self, lit: &StringLiteral<'a>) {
        if self.is_config_file
            && let Some(raw) = lit.value.as_str()
        {
            let trimmed = raw.trim();
            if !trimmed.is_empty() && trimmed.len() <= 200 {
                self.out.config_strings.push(trimmed.to_string());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_multiple_svelte_script_blocks_and_distinguishes_module_exports() {
        let svelte = r#"<!-- <script>import ignored from 'ghost-pkg';</script> -->
<script module lang="ts">
  import { fmt } from './fmt';
  export const sharedHelper = (x: number) => fmt(x);
</script>

<script lang="ts">
  import Icon from '@iconify/svelte';
  import { onMount } from 'svelte';
  export let label: string;
  onMount(() => console.log(Icon, label));
</script>

<div>{label}</div>
"#;
        let parsed = parse_source_file("src/Icon.svelte", svelte, false);
        assert!(parsed.is_sfc);
        let specs: Vec<&str> = parsed.imports.iter().map(|i| i.specifier.as_str()).collect();
        assert!(specs.contains(&"./fmt"), "got {specs:?}");
        assert!(specs.contains(&"@iconify/svelte"), "got {specs:?}");
        assert!(specs.contains(&"svelte"), "got {specs:?}");
        assert!(!specs.contains(&"ghost-pkg"), "HTML comment should be ignored");

        let export_names: Vec<&str> = parsed.exports.iter().map(|e| e.name.as_str()).collect();
        assert!(export_names.contains(&"default"));
        assert!(export_names.contains(&"sharedHelper"));
        assert!(
            !export_names.contains(&"label"),
            "instance prop export let is not a module export"
        );
    }

    #[test]
    fn parses_static_dynamic_require_and_vi_mock_references() {
        let src = r"
import def, { a as b } from './mod';
import * as ns from './ns';
export { x } from './re';
export * from './barrel';
const dyn = await import('dynamic-pkg');
const cjs = require('cjs-pkg');
vi.mock('mocked-pkg');
const actual = await vi.importActual('./actual');
export function myFn() { return [def, b, ns, dyn, cjs, actual]; }
export const { p, q } = { p: 1, q: 2 };
";
        let parsed = parse_source_file("src/test.ts", src, false);
        let specs: Vec<&str> = parsed.imports.iter().map(|i| i.specifier.as_str()).collect();
        for want in [
            "./mod",
            "./ns",
            "./re",
            "./barrel",
            "dynamic-pkg",
            "cjs-pkg",
            "mocked-pkg",
            "./actual",
        ] {
            assert!(specs.contains(&want), "missing {want} in {specs:?}");
        }
        assert!(parsed.imports.iter().find(|i| i.specifier == "./ns").unwrap().uses_namespace);
        let exports: Vec<&str> = parsed.exports.iter().map(|e| e.name.as_str()).collect();
        assert!(exports.contains(&"myFn"));
        assert!(exports.contains(&"p"));
        assert!(exports.contains(&"q"));
        assert!(exports.contains(&"x"));
        assert_eq!(parsed.re_exports_star.len(), 1);
    }

    #[test]
    fn handles_multibyte_utf8_at_docblock_boundary_and_in_svelte_templates() {
        // Put 3-byte UTF-8 box-drawing char '─' straddling byte 4096 inside a header comment
        let mut js = format!("// {}", "a".repeat(4092));
        js.push_str("───\nexport const ok = 1;\n");
        let parsed_js = parse_source_file("src/utf8.js", &js, false);
        assert_eq!(parsed_js.exports.len(), 1);

        // Put '<' followed immediately by multi-byte UTF-8 chars in Svelte template
        let svelte = "<script>\nimport x from 'pkg-a';\n</script>\n<p>{a < −1} • {b </· c}</p>\n";
        let parsed_sv = parse_source_file("src/Utf8.svelte", svelte, false);
        assert_eq!(parsed_sv.imports.len(), 1);
        assert_eq!(parsed_sv.imports[0].specifier, "pkg-a");
    }
}
