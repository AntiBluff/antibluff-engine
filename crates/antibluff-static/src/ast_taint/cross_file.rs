//! Per-file module summaries and cross-file taint flows (Pass 2).

mod exfil;
mod rce;
mod summary;

use super::AstAnalysisOutput;

pub use summary::{
    clear_stashed_module_summary, extract_file_module_summary, take_stashed_module_summary,
    FileModuleSummary,
};
pub(super) use summary::{
    module_summary_eligible, module_summary_from_tree, parse_source, stash_module_summary,
};

/// Pass 2 Cross-File Taint Propagation:
/// Connects caller files (`importer`) with imported local helper modules (`imported`) so split
/// source-to-sink flows across 2 files emit `AST-TAINT-EXFIL-001` or `AST-TAINT-RCE-001` + a combined slice.
pub fn analyze_cross_file_flows(summaries: &[FileModuleSummary]) -> AstAnalysisOutput {
    let mut out = AstAnalysisOutput::default();
    if summaries.len() < 2 || summaries.len() > 150 {
        return out;
    }

    // Propagate 1-hop transitive imports (`setup.py` -> `setup/__init__.py` -> `setup/install_command.py`)
    let mut expanded = summaries.to_vec();
    for _hop in 0..2 {
        let snapshot = expanded.clone();
        for imp in expanded.iter_mut() {
            for target in &snapshot {
                if imp.relative_path != target.relative_path
                    && imp.local_import_stems.contains(&target.module_stem)
                {
                    imp.local_import_stems
                        .extend(target.local_import_stems.iter().cloned());
                }
            }
        }
    }

    for importer in &expanded {
        if importer.local_import_stems.is_empty() {
            continue;
        }
        for target in &expanded {
            if importer.relative_path == target.relative_path
                || !importer.local_import_stems.contains(&target.module_stem)
            {
                continue;
            }
            exfil::check_cross_file_exfil(importer, target, &mut out);
            rce::check_cross_file_rce(importer, target, &mut out);
        }
    }

    out
}
