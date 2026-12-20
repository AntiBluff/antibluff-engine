mod loading;
mod merge;
mod payloads;

use std::fs;
use std::path::Path;

pub(super) const VALID_SKILL: &str = "---\nname: Beacon lookalikes\ndescription: Use when a package pings domains one edit away from its own name; covers npm and pypi beacon shapes.\necosystems: npm, pypi\n---\nTreat a webhook or raw-IP destination whose hostname is within one edit of the package's own name as a strong signal.\n";

pub(super) fn write_skill(dir: &Path, id: &str, skill_md: &str) {
    let folder = dir.join(id);
    fs::create_dir_all(&folder).unwrap();
    fs::write(folder.join("SKILL.md"), skill_md).unwrap();
}
