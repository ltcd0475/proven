use crate::ast_graph::{build_repo_graph_parallel, extract_scoped_context, read_bounded_source_file};
use crate::models::{
    AttendedNode, ImpactDependent, ImpactPredictionResult, RepoGraph, SubgraphAttentionResult,
    TriageEngineer, TriageFile, TriageResult,
};
use regex::Regex;
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::Path;

pub struct CodeGraphRAG;

impl CodeGraphRAG {
    pub fn relation_weight(rel: &str) -> f64 {
        match rel.to_lowercase().as_str() {
            "calls" => 0.85,
            "instantiates" => 0.80,
            "defines" => 0.75,
            "uses" => 0.70,
            "modifies" | "co-change" => 0.60,
            "imports" => 0.50,
            _ => 0.55,
        }
    }

    pub fn generate_rationale(relation: &str, hop: usize, node_type: &str) -> String {
        let rel = relation.to_lowercase();
        if rel.contains("call") {
            if hop == 1 {
                return "Direct callee; high execution failure blast radius".to_string();
            }
            return format!(
                "Transitive call dependency (hop {}); potential regression propagation",
                hop
            );
        }
        if rel.contains("use") || node_type == "Class" {
            return "Shared state or data model container; concurrency & dirty state sensitive"
                .to_string();
        }
        if rel.contains("co-change") || rel.contains("modifies") {
            return format!(
                "Historical co-change correlation (hop {}); high commit coupling",
                hop
            );
        }
        if rel.contains("instantiate") {
            return "Direct class instantiation; lifecycle and constructor dependency".to_string();
        }
        format!("Structural dependency (hop {}) via relation '{}'", hop, relation)
    }

    pub fn extract_subgraph_attention(
        repo_path: &Path,
        target_id: &str,
        hops: usize,
        top_k: usize,
        mode: &str,
    ) -> SubgraphAttentionResult {
        let clean_target = target_id.trim().to_string();
        let graph = build_repo_graph_parallel(repo_path);

        let resolved_id = Self::resolve_node_id(&graph, &clean_target);
        let mut attended_nodes = Vec::new();
        let mut total_subgraph_nodes = 0;
        let mut engine_used = "topological_ppr".to_string();

        if let Some(root_id) = resolved_id {
            let mut visited: HashSet<String> = HashSet::new();
            visited.insert(root_id.clone());

            let mut scores: HashMap<String, (f64, usize, String, String)> = HashMap::new();
            let mut queue: VecDeque<(String, usize, f64, Vec<String>)> = VecDeque::new();
            queue.push_back((root_id.clone(), 0, 1.0, vec![root_id.clone()]));

            while let Some((curr_id, curr_hop, curr_w, curr_path)) = queue.pop_front() {
                if curr_hop >= hops {
                    continue;
                }

                for edge in &graph.edges {
                    if edge.src == curr_id && edge.dst != root_id {
                        if let Some(dst_node) = graph.nodes.get(&edge.dst)
                            && matches!(
                                dst_node.node_type.as_str(),
                                "Function" | "Class" | "File"
                            ) {
                                let w = Self::relation_weight(&edge.relation);
                                let decayed = curr_w * w * 0.75_f64.powi(curr_hop as i32);
                                let mut next_path = curr_path.clone();
                                next_path.push(format!("--({})--> {}", edge.relation, edge.dst));

                                let entry = scores.entry(edge.dst.clone()).or_insert((
                                    0.0,
                                    curr_hop + 1,
                                    edge.relation.clone(),
                                    next_path.join(" "),
                                ));
                                entry.0 += decayed;

                                if !visited.contains(&edge.dst) && curr_hop + 1 < hops {
                                    visited.insert(edge.dst.clone());
                                    queue.push_back((
                                        edge.dst.clone(),
                                        curr_hop + 1,
                                        decayed,
                                        next_path,
                                    ));
                                }
                            }
                    } else if edge.dst == curr_id && edge.src != root_id
                        && let Some(src_node) = graph.nodes.get(&edge.src)
                            && matches!(
                                src_node.node_type.as_str(),
                                "Function" | "Class" | "File"
                            ) {
                                let w = Self::relation_weight(&edge.relation);
                                let decayed = curr_w * w * 0.75_f64.powi(curr_hop as i32);
                                let mut next_path =
                                    vec![format!("{} --({})-->", edge.src, edge.relation)];
                                next_path.extend(curr_path.clone());

                                let entry = scores.entry(edge.src.clone()).or_insert((
                                    0.0,
                                    curr_hop + 1,
                                    edge.relation.clone(),
                                    next_path.join(" "),
                                ));
                                entry.0 += decayed;

                                if !visited.contains(&edge.src) && curr_hop + 1 < hops {
                                    visited.insert(edge.src.clone());
                                    queue.push_back((
                                        edge.src.clone(),
                                        curr_hop + 1,
                                        decayed,
                                        next_path,
                                    ));
                                }
                            }
                }
            }

            total_subgraph_nodes = scores.len();
            let mut ranked: Vec<(String, f64, usize, String, String)> = scores
                .into_iter()
                .map(|(k, (sc, h, r, p))| (k, sc.clamp(0.05, 1.0), h, r, p))
                .collect();
            ranked.sort_by(|a, b| {
                b.1.partial_cmp(&a.1)
                    .unwrap_or(std::cmp::Ordering::Equal)
                    .then_with(|| a.0.cmp(&b.0))
            });

            for (node_id, attn, hop, rel, path) in ranked.into_iter().take(top_k) {
                let ntype = graph
                    .nodes
                    .get(&node_id)
                    .map(|n| n.node_type.clone())
                    .unwrap_or_else(|| "Function".to_string());
                attended_nodes.push(AttendedNode {
                    symbol: node_id,
                    node_type: ntype.clone(),
                    attention_score: (attn * 100.0).round() / 100.0,
                    hop_distance: hop,
                    relation: rel.clone(),
                    path,
                    semantic_rationale: Self::generate_rationale(&rel, hop, &ntype),
                });
            }
        }

        if attended_nodes.is_empty() && hops > 0 && !clean_target.is_empty() {
            let ctx = extract_scoped_context(repo_path, Some(&clean_target), None, false);
            for (idx, callee) in ctx.callees.iter().take(top_k).enumerate() {
                let score = (0.90 - (idx as f64 * 0.08)).max(0.10);
                attended_nodes.push(AttendedNode {
                    symbol: format!("FUNC:{}", callee),
                    node_type: "Function".to_string(),
                    attention_score: (score * 100.0).round() / 100.0,
                    hop_distance: 1,
                    relation: "calls".to_string(),
                    path: format!("{} --(calls)--> {}", clean_target, callee),
                    semantic_rationale: "Direct callee (hop 1); high failure blast radius"
                        .to_string(),
                });
            }
            total_subgraph_nodes = attended_nodes.len();
            engine_used = "ast_heuristic".to_string();
        }

        let target_label = clean_target
            .replace("FUNC:", "")
            .replace("CLASS:", "")
            .replace("FILE:", "");
        let prompt_block = Self::render_prompt_block(&clean_target, &attended_nodes, 120);
        let ascii_tree =
            Self::format_attention_tree(&target_label, &engine_used, hops, &attended_nodes);

        SubgraphAttentionResult {
            target_id: clean_target,
            target_label,
            hops,
            mode: mode.to_string(),
            engine: engine_used,
            total_subgraph_nodes,
            attended_nodes,
            prompt_block,
            ascii_tree,
        }
    }

    pub fn build_prompt_from_scoped(
        target_id: &str,
        callees: &[String],
        max_tokens: usize,
    ) -> String {
        let mut nodes = Vec::new();
        for (idx, callee) in callees.iter().take(3).enumerate() {
            let score = (0.90 - (idx as f64 * 0.08)).max(0.10);
            nodes.push(AttendedNode {
                symbol: format!("FUNC:{}", callee),
                node_type: "Function".to_string(),
                attention_score: score,
                hop_distance: 1,
                relation: "calls".to_string(),
                path: format!("{} --(calls)--> {}", target_id, callee),
                semantic_rationale: "Direct callee; high execution failure blast radius"
                    .to_string(),
            });
        }
        Self::render_prompt_block(target_id, &nodes, max_tokens)
    }

    pub fn build_prompt_with_neighbors(
        repo_path: &Path,
        target_id: &str,
        callers: &[String],
        callees: &[String],
        max_tokens: usize,
    ) -> String {
        let mut seen: HashSet<String> = HashSet::new();
        let target_clean = target_id
            .trim()
            .strip_prefix("FUNC:")
            .or_else(|| target_id.trim().strip_prefix("CLASS:"))
            .or_else(|| target_id.trim().strip_prefix("FILE:"))
            .unwrap_or(target_id.trim())
            .to_string();
        seen.insert(target_id.trim().to_string());
        seen.insert(target_clean.clone());

        let normalize_fn_sym = |s: &str| -> String {
            let t = s.trim();
            if t.starts_with("FUNC:") || t.starts_with("CLASS:") || t.starts_with("FILE:") {
                t.to_string()
            } else {
                format!("FUNC:{}", t)
            }
        };

        let mut caller_nodes = Vec::new();
        for (idx, caller) in callers.iter().enumerate() {
            let sym = normalize_fn_sym(caller);
            let bare = sym.strip_prefix("FUNC:").unwrap_or(&sym).to_string();
            if seen.insert(sym.clone()) && seen.insert(bare) {
                let score = (0.94 - (idx as f64 * 0.05)).max(0.20);
                caller_nodes.push(AttendedNode {
                    symbol: sym.clone(),
                    node_type: "Function".to_string(),
                    attention_score: score,
                    hop_distance: 1,
                    relation: "called_by".to_string(),
                    path: format!("{} --(calls)--> {}", sym, target_id),
                    semantic_rationale: "Direct caller (hop 1)".to_string(),
                });
            }
        }

        let mut callee_nodes = Vec::new();
        for (idx, callee) in callees.iter().enumerate() {
            let sym = normalize_fn_sym(callee);
            let bare = sym.strip_prefix("FUNC:").unwrap_or(&sym).to_string();
            if seen.insert(sym.clone()) && seen.insert(bare) {
                let score = (0.86 - (idx as f64 * 0.05)).max(0.20);
                callee_nodes.push(AttendedNode {
                    symbol: sym.clone(),
                    node_type: "Function".to_string(),
                    attention_score: score,
                    hop_distance: 1,
                    relation: "calls".to_string(),
                    path: format!("{} --(calls)--> {}", target_id, sym),
                    semantic_rationale: "Direct callee (hop 1)".to_string(),
                });
            }
        }

        // Collect 2-hop neighbors from the repository graph
        let mut two_hop_nodes = Vec::new();
        let graph = build_repo_graph_parallel(repo_path);
        if let Some(root_id) = Self::resolve_node_id(&graph, target_id) {
            seen.insert(root_id.clone());
            let mut visited: HashSet<String> = HashSet::new();
            visited.insert(root_id.clone());
            let mut queue: VecDeque<(String, usize, f64, String)> = VecDeque::new();
            queue.push_back((root_id.clone(), 0, 1.0, root_id.clone()));

            let mut hop2_candidates: Vec<(String, f64, String, String, String)> = Vec::new();
            while let Some((curr_id, curr_hop, curr_w, curr_path)) = queue.pop_front() {
                if curr_hop >= 2 {
                    continue;
                }
                for edge in &graph.edges {
                    let is_dep = matches!(
                        edge.relation.to_ascii_lowercase().as_str(),
                        "calls" | "imports" | "uses" | "instantiates"
                    );
                    if !is_dep {
                        continue;
                    }
                    let next_opt = if edge.src == curr_id && edge.dst != root_id {
                        Some((edge.dst.clone(), format!("{} --({})--> {}", curr_path, edge.relation, edge.dst)))
                    } else if edge.dst == curr_id && edge.src != root_id {
                        Some((edge.src.clone(), format!("{} --({})--> {}", edge.src, edge.relation, curr_path)))
                    } else {
                        None
                    };
                    if let Some((next_id, next_path)) = next_opt
                        && let Some(next_node) = graph.nodes.get(&next_id)
                        && matches!(next_node.node_type.as_str(), "Function" | "Class" | "File")
                    {
                        let w = Self::relation_weight(&edge.relation);
                        let decayed = curr_w * w * 0.75_f64.powi(curr_hop as i32);
                        if curr_hop + 1 == 2 {
                            hop2_candidates.push((
                                next_id.clone(),
                                decayed,
                                edge.relation.clone(),
                                next_path.clone(),
                                next_node.node_type.clone(),
                            ));
                        }
                        if visited.insert(next_id.clone()) && curr_hop + 1 < 2 {
                            queue.push_back((next_id, curr_hop + 1, decayed, next_path));
                        }
                    }
                }
            }

            hop2_candidates.sort_by(|a, b| {
                b.1.partial_cmp(&a.1)
                    .unwrap_or(std::cmp::Ordering::Equal)
                    .then_with(|| a.0.cmp(&b.0))
            });
            for (sym, score, rel, path, ntype) in hop2_candidates {
                let bare = sym
                    .strip_prefix("FUNC:")
                    .or_else(|| sym.strip_prefix("CLASS:"))
                    .or_else(|| sym.strip_prefix("FILE:"))
                    .unwrap_or(&sym)
                    .to_string();
                if seen.insert(sym.clone()) && seen.insert(bare) {
                    two_hop_nodes.push(AttendedNode {
                        symbol: sym,
                        node_type: ntype,
                        attention_score: score.clamp(0.10, 0.75),
                        hop_distance: 2,
                        relation: rel,
                        path,
                        semantic_rationale: "2-hop neighbor".to_string(),
                    });
                }
            }
        }

        // Balance callers, callees, and 2-hop neighbors within the 120-token budget
        let mut combined = Vec::new();
        if let Some(c) = caller_nodes.first().cloned() {
            combined.push(c);
        }
        if let Some(c) = callee_nodes.first().cloned() {
            combined.push(c);
        }
        if let Some(n) = two_hop_nodes.first().cloned() {
            combined.push(n);
        }
        for n in caller_nodes
            .into_iter()
            .skip(1)
            .chain(callee_nodes.into_iter().skip(1))
            .chain(two_hop_nodes.into_iter().skip(1))
        {
            if combined.len() >= 5 {
                break;
            }
            combined.push(n);
        }

        Self::render_prompt_block(target_id, &combined, max_tokens)
    }

    pub fn render_prompt_block(
        target_id: &str,
        attended_nodes: &[AttendedNode],
        max_tokens: usize,
    ) -> String {
        if attended_nodes.is_empty() {
            return String::new();
        }
        let max_chars = max_tokens * 4;
        let mut lines = vec![
            "### CODE GRAPHRAG (Topological Attention Context)".to_string(),
            format!("Target: `{}`", target_id),
        ];
        let mut current_len = lines.join("\n").len();
        for node in attended_nodes.iter().take(5) {
            let line = format!(
                "- **[Attn: {:.2}]** `{}` ({} | {})",
                node.attention_score, node.symbol, node.relation, node.semantic_rationale
            );
            if current_len + 1 + line.len() <= max_chars {
                current_len += 1 + line.len();
                lines.push(line);
            }
        }
        let full = lines.join("\n");
        if full.len() > max_chars {
            full.chars().take(max_chars).collect()
        } else {
            full
        }
    }

    pub fn format_attention_tree(
        target_label: &str,
        engine: &str,
        hops: usize,
        attended: &[AttendedNode],
    ) -> String {
        let mut lines = vec![format!(
            "Target: {} (Root) [Engine: {}, Hops: {}]",
            target_label, engine, hops
        )];
        if attended.is_empty() {
            lines.push("  +-- (No multi-hop dependencies found in graph)".to_string());
            return lines.join("\n");
        }
        for (idx, item) in attended.iter().enumerate() {
            let is_last = idx + 1 == attended.len();
            let connector = if is_last { "+--" } else { "|--" };
            let pct = (item.attention_score * 100.0).round() as i32;
            lines.push(format!(
                "  {} [Attn: {}%] --({})--> {}",
                connector, pct, item.relation, item.symbol
            ));
            let indent = if is_last { "      " } else { "  |   " };
            lines.push(format!("{}Rationale: {}", indent, item.semantic_rationale));
        }
        lines.join("\n")
    }

    fn resolve_node_id(graph: &RepoGraph, query: &str) -> Option<String> {
        let q_trim = query.trim();
        if q_trim.is_empty() {
            return None;
        }
        if graph.nodes.contains_key(q_trim) {
            return Some(q_trim.to_string());
        }
        let clean = q_trim
            .strip_prefix("FUNC:")
            .or_else(|| q_trim.strip_prefix("CLASS:"))
            .or_else(|| q_trim.strip_prefix("FILE:"))
            .unwrap_or(q_trim)
            .trim();
        let short = clean.split('.').next_back().unwrap_or(clean).trim();
        if clean.is_empty() || short.is_empty() {
            return None;
        }

        for exact_cand in [
            format!("FUNC:{}", clean),
            format!("CLASS:{}", clean),
            format!("FILE:{}", clean),
            format!("FUNC:{}", short),
            format!("CLASS:{}", short),
        ] {
            if graph.nodes.contains_key(&exact_cand) {
                return Some(exact_cand);
            }
        }

        let mut sorted_ids: Vec<&String> = graph.nodes.keys().collect();
        sorted_ids.sort();

        for id in sorted_ids {
            if id.eq_ignore_ascii_case(q_trim)
                || id.ends_with(&format!(":{}", clean))
                || id.ends_with(&format!(".{}", short))
                || id.ends_with(&format!(":{}", short))
            {
                return Some(id.clone());
            }
        }
        None
    }

    fn is_incoming_dependency_relation(rel: &str) -> bool {
        matches!(
            rel.trim().to_ascii_lowercase().as_str(),
            "calls" | "imports" | "uses" | "instantiates"
        )
    }

    pub fn predict_impact(repo_path: &Path, target_symbol: &str, mode: &str) -> ImpactPredictionResult {
        let project = repo_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("default")
            .to_string();
        let clean_target = target_symbol.trim().to_string();
        let graph = build_repo_graph_parallel(repo_path);
        let resolved_id = Self::resolve_node_id(&graph, &clean_target);
        let effective_target = resolved_id.clone().unwrap_or(clean_target);

        let mut direct_dependents = Vec::new();
        let mut latent_risk_candidates = Vec::new();

        if let Some(root_id) = resolved_id {
            let max_hops = 3usize;
            let mut visited_min_hop: HashMap<String, usize> = HashMap::new();
            visited_min_hop.insert(root_id.clone(), 0);

            let mut scores: HashMap<String, (f64, usize, String, String)> = HashMap::new();
            let mut queue: VecDeque<(String, usize, f64, String)> = VecDeque::new();
            queue.push_back((root_id.clone(), 0, 1.0, root_id.clone()));

            while let Some((curr_id, curr_hop, curr_w, curr_path)) = queue.pop_front() {
                if curr_hop >= max_hops {
                    continue;
                }
                for edge in &graph.edges {
                    if edge.dst != curr_id || edge.src == root_id {
                        continue;
                    }
                    if !Self::is_incoming_dependency_relation(&edge.relation) {
                        continue;
                    }
                    let Some(src_node) = graph.nodes.get(&edge.src) else {
                        continue;
                    };
                    if !matches!(src_node.node_type.as_str(), "Function" | "Class" | "File") {
                        continue;
                    }
                    let next_hop = curr_hop + 1;
                    let w = Self::relation_weight(&edge.relation);
                    let decayed = curr_w * w * 0.75_f64.powi(curr_hop as i32);
                    let next_path = format!("{} --({})--> {}", edge.src, edge.relation, curr_path);

                    let entry = scores.entry(edge.src.clone()).or_insert((
                        0.0,
                        next_hop,
                        edge.relation.clone(),
                        next_path.clone(),
                    ));
                    entry.0 += decayed;
                    if next_hop < entry.1 {
                        entry.1 = next_hop;
                        entry.2 = edge.relation.clone();
                        entry.3 = next_path.clone();
                    }

                    let prev_best_hop = visited_min_hop.get(&edge.src).copied().unwrap_or(usize::MAX);
                    if next_hop < prev_best_hop {
                        visited_min_hop.insert(edge.src.clone(), next_hop);
                        if next_hop < max_hops {
                            queue.push_back((edge.src.clone(), next_hop, decayed, next_path));
                        }
                    }
                }
            }

            let mut ranked: Vec<(String, f64, usize, String, String)> = scores
                .into_iter()
                .map(|(k, (sc, h, r, p))| (k, sc.clamp(0.05, 1.0), h, r, p))
                .collect();
            ranked.sort_by(|a, b| {
                b.1.partial_cmp(&a.1)
                    .unwrap_or(std::cmp::Ordering::Equal)
                    .then_with(|| a.0.cmp(&b.0))
            });

            for (node_id, attn, hop, rel, path) in ranked.into_iter().take(10) {
                let ntype = graph
                    .nodes
                    .get(&node_id)
                    .map(|n| n.node_type.clone())
                    .unwrap_or_else(|| "Function".to_string());
                let dep = ImpactDependent {
                    symbol: node_id,
                    node_type: ntype,
                    score: (attn * 100.0).round() / 100.0,
                    relation: rel,
                    path,
                };
                if hop <= 1 {
                    direct_dependents.push(dep);
                } else {
                    latent_risk_candidates.push(dep);
                }
            }
        }

        let target_type = if effective_target.starts_with("CLASS:") {
            "Class".to_string()
        } else if effective_target.starts_with("FILE:") {
            "File".to_string()
        } else {
            "Function".to_string()
        };

        ImpactPredictionResult {
            status: "success".to_string(),
            project,
            target: effective_target,
            target_type,
            mode: mode.to_string(),
            direct_impact_count: direct_dependents.len(),
            direct_dependents,
            latent_risk_candidates,
            warnings: Vec::new(),
        }
    }

    pub fn triage_bug(
        repo_path: &Path,
        query: &str,
        max_devs: usize,
        max_files: usize,
    ) -> TriageResult {
        let project = repo_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("default")
            .to_string();
        let graph = build_repo_graph_parallel(repo_path);

        let terms: Vec<String> = match Regex::new(r"[A-Za-z_]{3,}") {
            Ok(word_re) => word_re
                .find_iter(&query.to_lowercase())
                .map(|m| m.as_str().to_string())
                .filter(|w| !matches!(w.as_str(), "the" | "and" | "for" | "with" | "bug" | "fix"))
                .collect(),
            Err(_) => Vec::new(),
        };

        let mut file_scores: Vec<(String, f64, f64, f64)> = Vec::new();
        for node in graph.nodes.values() {
            if node.node_type == "File" {
                let rel = node.name.clone();
                let abs_p = repo_path.join(&rel);
                let content = read_bounded_source_file(&abs_p)
                    .unwrap_or_default()
                    .to_lowercase();
                let hits = terms.iter().filter(|t| content.contains(t.as_str())).count();
                let path_hits = terms
                    .iter()
                    .filter(|t| rel.to_lowercase().contains(t.as_str()))
                    .count();

                let denom = (terms.len() as f64 * 1.5).max(3.0);
                let lex = ((hits * 2 + path_hits) as f64 / denom).min(1.0);
                let sem = ((path_hits * 2 + hits) as f64 / denom).min(1.0);
                let combined = 0.55 * sem + 0.45 * lex;
                file_scores.push((rel, combined, sem, lex));
            }
        }
        file_scores.sort_by(|a, b| {
            b.1.partial_cmp(&a.1)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.0.cmp(&b.0))
        });
        file_scores.truncate(max_files);

        let mut commit_to_dev: HashMap<String, String> = HashMap::new();
        for e in &graph.edges {
            if e.relation == "authored_by" {
                commit_to_dev.insert(e.dst.clone(), e.src.replace("DEV:", ""));
            }
        }

        let mut dev_touches: HashMap<String, HashMap<String, usize>> = HashMap::new();
        for e in &graph.edges {
            if e.relation == "modifies"
                && let Some(dev) = commit_to_dev.get(&e.src) {
                    let f = e.dst.replace("FILE:", "");
                    *dev_touches
                        .entry(dev.clone())
                        .or_default()
                        .entry(f)
                        .or_insert(0) += 1;
                }
        }

        let top_file_set: HashSet<String> = file_scores.iter().map(|x| x.0.clone()).collect();
        let mut dev_ranked: Vec<(String, f64, f64, f64, String)> = Vec::new();

        for (dev, f_map) in dev_touches {
            let total_touches: usize = f_map.values().sum();
            let direct_touches: usize = f_map
                .iter()
                .filter(|(f, _)| top_file_set.contains(*f))
                .map(|(_, c)| *c)
                .collect::<Vec<_>>()
                .into_iter()
                .sum();
            let git_score = ((direct_touches * 2 + total_touches) as f64 / 20.0).min(1.0);
            let sem_score = if top_file_set.is_empty() {
                0.0
            } else {
                let overlap = f_map.keys().filter(|f| top_file_set.contains(*f)).count();
                overlap as f64 / top_file_set.len() as f64
            };
            let final_score = 0.65 * git_score + 0.35 * sem_score;
            let mut ev_list: Vec<(&String, &usize)> = f_map.iter().collect();
            ev_list.sort_by(|a, b| b.1.cmp(a.1).then_with(|| a.0.cmp(b.0)));
            let ev_str = ev_list
                .into_iter()
                .take(3)
                .map(|(f, c)| format!("{} ({})", f, c))
                .collect::<Vec<_>>()
                .join(", ");
            dev_ranked.push((
                dev,
                final_score,
                git_score,
                sem_score,
                format!("Direct: {}", ev_str),
            ));
        }
        dev_ranked.sort_by(|a, b| {
            b.1.partial_cmp(&a.1)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.0.cmp(&b.0))
        });
        dev_ranked.truncate(max_devs);

        let top_engineers = dev_ranked
            .into_iter()
            .enumerate()
            .map(|(idx, (dev, fin, git, sem, ev))| TriageEngineer {
                rank: idx + 1,
                developer: dev,
                final_score: (fin * 10000.0).round() / 10000.0,
                git_score: (git * 10000.0).round() / 10000.0,
                sem_score: (sem * 10000.0).round() / 10000.0,
                evidence: ev,
            })
            .collect();

        let related_files = file_scores
            .into_iter()
            .enumerate()
            .map(|(idx, (f, rel, sem, lex))| TriageFile {
                rank: idx + 1,
                file: f,
                relevance: (rel * 10000.0).round() / 10000.0,
                semantic_score: (sem * 10000.0).round() / 10000.0,
                lexical_score: (lex * 10000.0).round() / 10000.0,
            })
            .collect();

        TriageResult {
            status: "success".to_string(),
            project,
            query: query.to_string(),
            top_engineers,
            related_files,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::tempdir;

    #[test]
    fn test_predict_impact_incoming_only_and_neighbor_prompt() {
        let dir = tempdir().expect("tempdir");
        let repo = dir.path();
        fs::create_dir_all(repo.join("src")).expect("mkdir");
        fs::write(
            repo.join("src/flow.py"),
            r#"def leaf(x: int) -> int:
    return x + 1

def mid(x: int) -> int:
    return leaf(x)

def top(x: int) -> int:
    return mid(x)
"#,
        )
        .expect("write flow");

        let impact = CodeGraphRAG::predict_impact(repo, "FUNC:mid", "deterministic");
        let direct_syms: Vec<&str> = impact
            .direct_dependents
            .iter()
            .map(|d| d.symbol.as_str())
            .collect();
        let latent_syms: Vec<&str> = impact
            .latent_risk_candidates
            .iter()
            .map(|d| d.symbol.as_str())
            .collect();
        assert!(direct_syms.contains(&"FUNC:top"), "direct={:?}", direct_syms);
        assert!(!direct_syms.contains(&"FUNC:leaf"), "callee must not be direct dependent: {:?}", direct_syms);
        assert!(!direct_syms.iter().any(|s| s.starts_with("FILE:")), "defines edge must be excluded: {:?}", direct_syms);
        assert!(latent_syms.is_empty() || !latent_syms.contains(&"FUNC:leaf"));

        let leaf_impact = CodeGraphRAG::predict_impact(repo, "FUNC:leaf", "deterministic");
        assert!(leaf_impact.direct_dependents.iter().any(|d| d.symbol == "FUNC:mid"));
        assert!(leaf_impact.latent_risk_candidates.iter().any(|d| d.symbol == "FUNC:top"));

        let prompt = CodeGraphRAG::build_prompt_with_neighbors(
            repo,
            "FUNC:mid",
            &["FUNC:top".to_string()],
            &["leaf".to_string()],
            120,
        );
        assert!(prompt.contains("FUNC:top"), "prompt={}", prompt);
        assert!(prompt.contains("FUNC:leaf"), "prompt={}", prompt);
        assert!(prompt.len() <= 480, "len={}", prompt.len());
    }
}
