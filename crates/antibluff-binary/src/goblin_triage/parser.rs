use anyhow::Result;
use goblin::mach::{cputype::get_arch_name_from_types, Mach, SingleArch};
use goblin::Object;
use std::collections::BTreeSet;

pub(super) struct ParsedBinary {
    pub format: String,
    pub architectures: Vec<String>,
    pub is_stripped: bool,
    pub has_rwx_segments: bool,
    pub is_adhoc_signed: bool,
    pub max_section_entropy: f64,
    pub max_entropy_section_name: String,
    pub imports: BTreeSet<String>,
}

pub(super) fn parse_binary(bytes: &[u8]) -> Result<ParsedBinary> {
    let mut parsed = ParsedBinary {
        format: "UnknownBinary".to_string(),
        architectures: Vec::new(),
        is_stripped: false,
        has_rwx_segments: false,
        is_adhoc_signed: false,
        max_section_entropy: 0.0,
        max_entropy_section_name: String::new(),
        imports: BTreeSet::new(),
    };

    match Object::parse(bytes)? {
        Object::Mach(mach) => match mach {
            Mach::Binary(macho) => {
                parsed.format = "Mach-O".to_string();
                inspect_macho(&macho, bytes, &mut parsed);
            }
            Mach::Fat(fat) => {
                parsed.format = "Mach-O Universal (Fat)".to_string();
                for idx in 0..fat.narches {
                    if let Ok(SingleArch::MachO(macho)) = fat.get(idx) {
                        inspect_macho(&macho, bytes, &mut parsed);
                    }
                }
            }
        },
        Object::Elf(elf) => inspect_elf(&elf, bytes, &mut parsed),
        Object::PE(pe) => inspect_pe(&pe, bytes, &mut parsed),
        _ => {}
    }

    Ok(parsed)
}

fn inspect_macho(macho: &goblin::mach::MachO<'_>, bytes: &[u8], parsed: &mut ParsedBinary) {
    let arch_name = get_arch_name_from_types(macho.header.cputype(), macho.header.cpusubtype())
        .unwrap_or("macho_unknown")
        .to_string();
    if !parsed.architectures.contains(&arch_name) {
        parsed.architectures.push(arch_name);
    }

    if let Some((sig_off, sig_size)) = find_macho_code_signature(macho) {
        let start = sig_off as usize;
        let end = start.saturating_add(sig_size as usize);
        if end <= bytes.len() && is_superblob_adhoc(&bytes[start..end]) {
            parsed.is_adhoc_signed = true;
        }
    }

    if let Ok(imps) = macho.imports() {
        for imp in imps {
            parsed.imports.insert(imp.name.to_string());
        }
    }

    // Modern macOS ARM64 Mach-O binaries use LC_DYLD_CHAINED_FIXUPS, where undefined external symbols
    // appear in the symbol table (`N_UNDF` = 0x0) rather than legacy dyld bind opcodes.
    let mut sym_count = 0usize;
    for sym_res in macho.symbols() {
        sym_count += 1;
        if let Ok((name, nlist)) = sym_res {
            if nlist.is_undefined() && !name.is_empty() {
                parsed.imports.insert(name.to_string());
            }
        }
    }
    if sym_count == 0 {
        parsed.is_stripped = true;
    }

    for seg in &macho.segments {
        if (seg.initprot & 0x7) == 0x7 {
            parsed.has_rwx_segments = true;
        }
        if let Ok(sections) = seg.sections() {
            for (sec, data) in sections {
                let ent = shannon_entropy(data);
                if ent > parsed.max_section_entropy {
                    parsed.max_section_entropy = ent;
                    parsed.max_entropy_section_name = format!(
                        "{}:{}",
                        String::from_utf8_lossy(&sec.segname).trim_end_matches('\0'),
                        String::from_utf8_lossy(&sec.sectname).trim_end_matches('\0')
                    );
                }
            }
        }
    }
}

fn find_macho_code_signature(macho: &goblin::mach::MachO<'_>) -> Option<(u32, u32)> {
    use goblin::mach::load_command::CommandVariant;
    for lc in &macho.load_commands {
        if let CommandVariant::CodeSignature(cs) = lc.command {
            return Some((cs.dataoff, cs.datasize));
        }
    }
    None
}

/// Check whether a Mach-O embedded signature SuperBlob contains a CodeDirectory with `CS_ADHOC` (0x2).
fn is_superblob_adhoc(sig: &[u8]) -> bool {
    const CSMAGIC_EMBEDDED_SIGNATURE: u32 = 0xfade_0cc0;
    const CSMAGIC_CODEDIRECTORY: u32 = 0xfade_0c02;
    const CS_ADHOC: u32 = 0x2;

    if sig.len() < 12 {
        return false;
    }
    let magic = u32::from_be_bytes([sig[0], sig[1], sig[2], sig[3]]);
    if magic != CSMAGIC_EMBEDDED_SIGNATURE {
        return false;
    }
    let count = u32::from_be_bytes([sig[8], sig[9], sig[10], sig[11]]) as usize;
    let index_end = 12usize.saturating_add(count.saturating_mul(8));
    if index_end > sig.len() {
        return false;
    }
    for i in 0..count {
        let base = 12 + i * 8;
        let offset = u32::from_be_bytes([sig[base + 4], sig[base + 5], sig[base + 6], sig[base + 7]])
            as usize;
        if offset.saturating_add(16) <= sig.len() {
            let blob_magic = u32::from_be_bytes([
                sig[offset],
                sig[offset + 1],
                sig[offset + 2],
                sig[offset + 3],
            ]);
            if blob_magic == CSMAGIC_CODEDIRECTORY {
                let flags = u32::from_be_bytes([
                    sig[offset + 12],
                    sig[offset + 13],
                    sig[offset + 14],
                    sig[offset + 15],
                ]);
                return (flags & CS_ADHOC) != 0;
            }
        }
    }
    false
}

fn inspect_elf(elf: &goblin::elf::Elf<'_>, bytes: &[u8], parsed: &mut ParsedBinary) {
    parsed.format = "ELF".to_string();
    parsed
        .architectures
        .push(format!("elf_machine_{}", elf.header.e_machine));
    parsed.is_stripped = elf.syms.is_empty();

    for ph in &elf.program_headers {
        if (ph.p_flags & 0x7) == 0x7 {
            parsed.has_rwx_segments = true;
        }
    }

    for sh in &elf.section_headers {
        let start = sh.sh_offset as usize;
        let end = start.saturating_add(sh.sh_size as usize);
        if end <= bytes.len() && end > start {
            let ent = shannon_entropy(&bytes[start..end]);
            let name = elf.shdr_strtab.get_at(sh.sh_name).unwrap_or("");
            if ent > parsed.max_section_entropy {
                parsed.max_section_entropy = ent;
                parsed.max_entropy_section_name = name.to_string();
            }
        }
    }

    for sym in elf.dynsyms.iter() {
        if sym.is_import() {
            if let Some(name) = elf.dynstrtab.get_at(sym.st_name) {
                if !name.is_empty() {
                    parsed.imports.insert(name.to_string());
                }
            }
        }
    }
}

fn inspect_pe(pe: &goblin::pe::PE<'_>, bytes: &[u8], parsed: &mut ParsedBinary) {
    parsed.format = if pe.is_64 {
        "PE32+ (64-bit)".to_string()
    } else {
        "PE32".to_string()
    };
    parsed
        .architectures
        .push(format!("pe_machine_0x{:x}", pe.header.coff_header.machine));

    for section in &pe.sections {
        // IMAGE_SCN_MEM_EXECUTE (0x20000000) | IMAGE_SCN_MEM_READ (0x40000000) | IMAGE_SCN_MEM_WRITE (0x80000000)
        if (section.characteristics & 0xE000_0000) == 0xE000_0000 {
            parsed.has_rwx_segments = true;
        }
        let start = section.pointer_to_raw_data as usize;
        let end = start.saturating_add(section.size_of_raw_data as usize);
        if end <= bytes.len() && end > start {
            let ent = shannon_entropy(&bytes[start..end]);
            let name = String::from_utf8_lossy(&section.name)
                .trim_end_matches('\0')
                .to_string();
            if ent > parsed.max_section_entropy {
                parsed.max_section_entropy = ent;
                parsed.max_entropy_section_name = name;
            }
        }
    }

    for imp in &pe.imports {
        parsed.imports.insert(imp.name.to_string());
    }
}

fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let len = data.len() as f64;
    let mut ent = 0.0;
    for &c in &counts {
        if c > 0 {
            let p = (c as f64) / len;
            ent -= p * p.log2();
        }
    }
    ent
}
