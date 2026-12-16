use flate2::read::GzDecoder;
use sha2::{Digest, Sha256};
use snm_app::oui::{OuiInput, build_pack};
use std::error::Error;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

const INPUTS: &[InputSpec] = &[
    InputSpec {
        file: "oui.csv",
        registry: "MA-L",
        url: "https://standards-oui.ieee.org/oui/oui.csv",
        hex_digits: 6,
        prefix_bits: 24,
    },
    InputSpec {
        file: "mam.csv",
        registry: "MA-M",
        url: "https://standards-oui.ieee.org/oui28/mam.csv",
        hex_digits: 7,
        prefix_bits: 28,
    },
    InputSpec {
        file: "oui36.csv",
        registry: "MA-S",
        url: "https://standards-oui.ieee.org/oui36/oui36.csv",
        hex_digits: 9,
        prefix_bits: 36,
    },
    InputSpec {
        file: "iab.csv",
        registry: "IAB",
        url: "https://standards-oui.ieee.org/iab/iab.csv",
        hex_digits: 9,
        prefix_bits: 36,
    },
];

struct InputSpec {
    file: &'static str,
    registry: &'static str,
    url: &'static str,
    hex_digits: usize,
    prefix_bits: u8,
}

struct Args {
    input_dir: PathBuf,
    output_dir: PathBuf,
    check: bool,
}

struct InputReport {
    spec: &'static InputSpec,
    sha256: String,
    rows: usize,
}

fn main() -> Result<(), Box<dyn Error>> {
    let args = Args::parse()?;
    let mut entries = Vec::new();
    let mut reports = Vec::new();
    for spec in INPUTS {
        let path = args.input_dir.join(spec.file);
        let bytes = read_input_csv(&path).map_err(|err| format!("{}: {err}", path.display()))?;
        let sha256 = hex_sha256(&bytes);
        let rows = parse_registry_csv(&bytes, spec, &mut entries)
            .map_err(|err| format!("{}: {err}", path.display()))?;
        reports.push(InputReport { spec, sha256, rows });
    }
    let entries = coalesce_duplicate_entries(entries);
    let entry_count = entries.len();
    let pack = build_pack(entries)?;
    let pack_sha256 = hex_sha256(&pack);
    let manifest = manifest(&reports, entry_count, pack.len(), &pack_sha256);
    if args.check {
        let existing_pack = fs::read(args.output_dir.join("oui.pack"))
            .map_err(|err| format!("output oui.pack cannot be read for checking: {err}"))?;
        let existing_manifest = fs::read(args.output_dir.join("oui-manifest.tsv"))
            .map_err(|err| format!("output oui-manifest.tsv cannot be read for checking: {err}"))?;
        if existing_pack != pack {
            return Err("output oui.pack does not match the pinned registry inputs".into());
        }
        if existing_manifest != manifest.as_bytes() {
            return Err("output oui-manifest.tsv does not match the pinned registry inputs".into());
        }
        println!(
            "OUI pack check passed: {} entries, {} compressed bytes, sha256 {pack_sha256}",
            entry_count,
            pack.len()
        );
        return Ok(());
    }
    fs::create_dir_all(&args.output_dir)?;
    let compressed_len = pack.len();
    fs::write(args.output_dir.join("oui.pack"), pack)?;
    fs::write(args.output_dir.join("oui-manifest.tsv"), manifest)?;
    println!(
        "wrote {} entries as {} compressed bytes",
        entry_count, compressed_len
    );
    Ok(())
}

impl Args {
    fn parse() -> Result<Self, Box<dyn Error>> {
        let mut input_dir = PathBuf::from("oui-sources");
        let mut output_dir = PathBuf::from("crates/snm-app/assets/oui");
        let mut check = false;
        let mut args = std::env::args().skip(1);
        while let Some(arg) = args.next() {
            match arg.as_str() {
                "--input-dir" => {
                    input_dir =
                        PathBuf::from(args.next().ok_or("--input-dir requires a directory")?);
                }
                "--output-dir" => {
                    output_dir =
                        PathBuf::from(args.next().ok_or("--output-dir requires a directory")?);
                }
                "--check" => check = true,
                "--help" | "-h" => {
                    println!(
                        "usage: oui-builder [--input-dir oui-sources] [--output-dir crates/snm-app/assets/oui] [--check]\n\
                         inputs: oui.csv, mam.csv, oui36.csv and iab.csv from the pinned IEEE URLs"
                    );
                    std::process::exit(0);
                }
                other => return Err(format!("unknown argument {other:?}").into()),
            }
        }
        Ok(Self {
            input_dir,
            output_dir,
            check,
        })
    }
}

fn read_input_csv(path: &Path) -> Result<Vec<u8>, Box<dyn Error>> {
    const MAX_INPUT_BYTES: u64 = 16 * 1024 * 1024;
    if path.exists() {
        let bytes = fs::read(path)?;
        if bytes.len() as u64 > MAX_INPUT_BYTES {
            return Err("uncompressed registry CSV exceeds the input size bound".into());
        }
        return Ok(bytes);
    }
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("registry.csv");
    let compressed_name = format!("{file_name}.gz");
    let compressed_path = path.with_file_name(compressed_name);
    let compressed = fs::read(&compressed_path).map_err(|err| {
        format!(
            "neither {} nor {} is readable: {err}",
            path.display(),
            compressed_path.display()
        )
    })?;
    let mut bytes = Vec::new();
    GzDecoder::new(compressed.as_slice())
        .take(MAX_INPUT_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_INPUT_BYTES {
        return Err("compressed registry CSV exceeds the input size bound".into());
    }
    Ok(bytes)
}

fn coalesce_duplicate_entries(entries: Vec<OuiInput>) -> Vec<OuiInput> {
    let mut by_key = std::collections::BTreeMap::<(u64, u8), Vec<String>>::new();
    for entry in entries {
        by_key
            .entry((entry.prefix, entry.prefix_bits))
            .or_default()
            .push(entry.vendor);
    }
    by_key
        .into_iter()
        .map(|((prefix, prefix_bits), mut vendors)| {
            vendors.sort();
            vendors.dedup();
            let vendor = if vendors.len() == 1 {
                vendors.remove(0)
            } else {
                format!("multiple IEEE registrants: {}", vendors.join(" / "))
            };
            OuiInput {
                prefix,
                prefix_bits,
                vendor,
            }
        })
        .collect()
}

fn parse_registry_csv(
    bytes: &[u8],
    spec: &InputSpec,
    entries: &mut Vec<OuiInput>,
) -> Result<usize, Box<dyn Error>> {
    let mut reader = csv::ReaderBuilder::new()
        .has_headers(true)
        .from_reader(bytes);
    let mut rows = 0usize;
    for result in reader.records() {
        let record = result?;
        if record.len() != 4 {
            return Err(
                format!("row {} has {} columns instead of 4", rows + 2, record.len()).into(),
            );
        }
        let registry = record.get(0).unwrap_or_default().trim();
        if registry != spec.registry {
            return Err(format!(
                "row {} registry {registry:?} does not match expected {:?}",
                rows + 2,
                spec.registry
            )
            .into());
        }
        let assignment = record
            .get(1)
            .unwrap_or_default()
            .trim()
            .to_ascii_uppercase();
        if assignment.len() != spec.hex_digits
            || !assignment
                .chars()
                .all(|character| character.is_ascii_hexdigit())
        {
            return Err(format!("row {} has invalid assignment {assignment:?}", rows + 2).into());
        }
        let prefix = u64::from_str_radix(&assignment, 16)?;
        let vendor = normalize_vendor(record.get(2).unwrap_or_default());
        if vendor.is_empty() {
            return Err(format!("row {} has an empty organization name", rows + 2).into());
        }
        entries.push(OuiInput {
            prefix,
            prefix_bits: spec.prefix_bits,
            vendor,
        });
        rows += 1;
    }
    if rows == 0 {
        return Err("registry CSV contains no assignments".into());
    }
    Ok(rows)
}

fn normalize_vendor(input: &str) -> String {
    let normalized = input.split_whitespace().collect::<Vec<_>>().join(" ");
    if normalized.eq_ignore_ascii_case("private") {
        "IEEE private registrant".into()
    } else {
        normalized
    }
}

fn manifest(
    reports: &[InputReport],
    entry_count: usize,
    compressed_bytes: usize,
    pack_sha256: &str,
) -> String {
    let mut output = String::from(
        "field\tvalue\nformat\tSNMOUI01\nsource\tIEEE Registration Authority public MAC registry CSV listings\nterms\tIEEE does not assert copyright in the OUI Public Listing or restrict distribution; see NOTICES.md\n",
    );
    for report in reports {
        output.push_str(&format!(
            "input\t{}\t{}\tsha256:{}\trows:{}\n",
            report.spec.file, report.spec.url, report.sha256, report.rows
        ));
    }
    output.push_str(&format!(
        "input-rows\t{}\nentries\t{entry_count}\ncompressed-bytes\t{compressed_bytes}\nsha256\t{pack_sha256}\n",
        reports.iter().map(|report| report.rows).sum::<usize>()
    ));
    output
}

fn hex_sha256(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}
