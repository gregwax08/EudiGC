use aes::Aes128;
use aes::cipher::{BlockEncrypt, KeyInit, generic_array::GenericArray};
use garble_lang::{GarbleProgram, circuit::Circuit, circuit::Gate};
use rand::{Rng, SeedableRng, rngs::StdRng};
use std::{collections::HashMap, error::Error, fs, process::exit, time::Instant};

// The runner: compiles a Garble program (garble_lang 0.6.1), counts its gates and evaluates any number of input groups
// after a single compile:
//   - AND, XOR and NOT gates are counted separately (only AND gates cost something in a garbled circuit)
//   - --garble: every input group is also garbled and evaluated for real (privacy-free garbling for the
//     zero-knowledge protocol JKO13, fixed-key AES), both parties in this one process, without network and without
//     oblivious transfer, and compared with the plaintext result
//   - the peak memory of the process, after compiling and at the end
//
// Usage: eudi-gc <program.garble.rs> [--garble] [rp wallet [rp wallet ...]]
// (rp = the input of party 0, the relying party; wallet = the input of party 1)
// An input is a Garble literal (e.g. "42u32") or @path to a file containing one. Without inputs it only compiles
// (count only). The last line is "JSON {...}" with all numbers, for the Python scripts.
fn main() -> Result<(), Box<dyn Error>> {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let garble = take_flag(&mut args, "--garble");
    let Some(path) = args.first().cloned() else {
        eprintln!("usage: eudi-gc <program.garble.rs> [--garble] [input | @file ...]");
        exit(2);
    };
    let src = fs::read_to_string(&path)?;

    let start = Instant::now();
    // compile_with_constants instead of compile: compile() in garble_lang 0.6.1 forgets the values of consts
    let prg = match garble_lang::compile_with_constants(&src, HashMap::new()) {
        Ok(prg) => prg,
        Err(e) => {
            eprintln!("{}", e.prettify(&src));
            exit(1);
        }
    };
    let compile_s = start.elapsed().as_secs_f64();
    let peak_compile = peak_memory_mb();
    let (and, xor, not) = count_gates(&prg.circuit);
    let input_bits = &prg.circuit.input_gates;
    let output_bits = prg.circuit.output_gates.len();
    println!(
        "compiled in {:.3}s: {} gates, {} AND, {} XOR, {} NOT, input bits per party {:?}, output bits {}",
        compile_s,
        prg.circuit.gates.len(),
        and,
        xor,
        not,
        input_bits,
        output_bits
    );

    let inputs = &args[1..];
    let parties = prg.main.params.len();
    if inputs.len() % parties != 0 {
        let expected: Vec<String> = prg.main.params.iter().map(|p| format!("{}: {}", p.name, p.ty)).collect();
        eprintln!("expected a multiple of {} inputs: {}", parties, expected.join(", "));
        exit(2);
    }

    let mut evals = vec![];
    for group in inputs.chunks(parties) {
        // the inputs as bits, one Vec per party (the same bits the evaluator of garble_lang would use)
        let start = Instant::now();
        let mut bits = vec![];
        for (party, input) in group.iter().enumerate() {
            let literal = match input.strip_prefix('@') {
                Some(file) => fs::read_to_string(file)?,
                None => input.clone(),
            };
            match prg.parse_arg(party, literal.trim()) {
                Ok(arg) => bits.push(arg.as_bits()),
                Err(e) => {
                    eprintln!("input {} ({}) can't be read: {:?}", party, prg.main.params[party].name, e);
                    exit(2);
                }
            }
        }
        let parse_s = start.elapsed().as_secs_f64();

        // plaintext evaluation: no garbling, every gate on plain bits
        let start = Instant::now();
        let output = prg.circuit.eval(&bits);
        let eval_s = start.elapsed().as_secs_f64();
        let result = show_output(&prg, &output);
        println!("evaluated in {:.3}s (inputs parsed in {:.3}s): {}", eval_s, parse_s, result);
        let mut json = format!(
            "{{\"parse_s\": {:.6}, \"eval_s\": {:.6}, \"result\": \"{}\"",
            parse_s,
            eval_s,
            escape(&result)
        );

        if garble {
            let g = garble_and_evaluate(&prg.circuit, &bits);
            let garbled_result = show_output(&prg, &g.output);
            // every output label must be one of the two labels of its wire, and decode to the plaintext output
            let same = g.valid && g.output == output;
            println!(
                "garbled in {:.3}s ({}), evaluated garbled in {:.3}s, garbled tables {} bytes: {} (same as plaintext: {})",
                g.garble_s, SCHEME, g.eval_s, g.table_bytes, garbled_result, same
            );
            json += &format!(
                ", \"garble\": {{\"scheme\": \"{}\", \"garble_s\": {:.6}, \"eval_s\": {:.6}, \"table_bytes\": {}, \
                 \"result\": \"{}\", \"same\": {}}}",
                SCHEME,
                g.garble_s,
                g.eval_s,
                g.table_bytes,
                escape(&garbled_result),
                same
            );
        }
        evals.push(json + "}");
    }

    let peak = peak_memory_mb();
    match peak {
        Some(mb) => println!("peak memory: {:.1} MB", mb),
        None => println!("peak memory: n/a"),
    }
    println!(
        "JSON {{\"compile_s\": {:.6}, \"gates\": {}, \"and\": {}, \"xor\": {}, \"not\": {}, \"input_bits\": {:?}, \
         \"output_bits\": {}, \"peak_mb_compile\": {}, \"peak_mb\": {}, \"evals\": [{}]}}",
        compile_s,
        prg.circuit.gates.len(),
        and,
        xor,
        not,
        input_bits,
        output_bits,
        json_number(peak_compile),
        json_number(peak),
        evals.join(", ")
    );
    Ok(())
}

// removes the flag from the arguments; true if it was there
fn take_flag(args: &mut Vec<String>, flag: &str) -> bool {
    let before = args.len();
    args.retain(|a| a != flag);
    args.len() != before
}

// Counts AND, XOR and NOT gates in circuit
fn count_gates(circuit: &Circuit) -> (usize, usize, usize) {
    let (mut and, mut xor, mut not) = (0, 0, 0);
    for gate in &circuit.gates {
        match gate {
            Gate::And(_, _) => and += 1,
            Gate::Xor(_, _) => xor += 1,
            Gate::Not(_) => not += 1,
        }
    }
    (and, xor, not)
}

// The output bits as a Garble literal (e.g. "true"), or the panic if the circuit panicked
fn show_output(prg: &GarbleProgram, bits: &[bool]) -> String {
    match prg.parse_output(bits) {
        Ok(literal) => literal.to_string(),
        Err(e) => format!("panic: {:?}", e),
    }
}

// The garbling scheme, also written into the JSON (the Python side checks it against its size model)
const SCHEME: &str = "privacy-free";
// One 128-bit ciphertext per AND gate
const TABLE_BYTES_PER_AND: usize = 16;

struct Garbled {
    output: Vec<bool>,
    // every output label is one of the two labels of its wire
    valid: bool,
    garble_s: f64,
    eval_s: f64,
    table_bytes: usize,
}

// Privacy-free garbling (Frederiksen, Nielsen, Orlandi, Eurocrypt 2015), in the half-gates form of Zahur, Rosulek,
// Evans (Eurocrypt 2015), for the zero-knowledge protocol of Jawurek, Kerschbaum, Orlandi (CCS 2013, JKO13): the
// relying party garbles, the wallet evaluates and proves that the circuit outputs true. The wallet knows every input (its
// own and the relying party's, which are public in JKO13), so it knows the value of every wire and the garbled circuit
// doesn't have to hide them. Then every AND gate c = a AND b is one "evaluator half gate" (the evaluator knows b):
// ONE 128-bit ciphertext (16 bytes) per AND gate; XOR and NOT stay free (free XOR):
//   garbler:   C0 = H(B0, j),  T = H(B0, j) ^ H(B0 ^ delta, j) ^ A0
//   evaluator: b = 0: C = H(B, j) = C0;  b = 1: C = H(B, j) ^ T ^ A = C0 ^ (a ? delta : 0)
// The hash is fixed-key AES with a linear map sigma, after Guo, Katz, Wang, Yu (S&P 2020), j = the number of the
// AND gate. What this measures: the computation of both sides and the real size of the garbled tables. What it leaves
// out: sending the tables, the committing oblivious transfers that give the wallet the labels of its input bits, the
// commitment to the output label, the opening of the garbler's randomness and the wallet's check of the garbled
// circuit (a second garbling).
fn garble_and_evaluate(circuit: &Circuit, inputs: &[Vec<bool>]) -> Garbled {
    let mut rng = StdRng::from_entropy();
    // the AES key is fixed and public, only the labels are secret
    let cipher = Aes128::new(&GenericArray::from([0x45u8; 16]));
    // the global offset: the 1-label of every wire is its 0-label XOR delta (not 0)
    let delta: u128 = rng.r#gen::<u128>() | 1;
    let num_inputs: usize = circuit.input_gates.iter().sum();
    let num_wires = num_inputs + circuit.gates.len();

    // garbler: the 0-label of every wire, and the ciphertext of every AND gate
    let start = Instant::now();
    let mut zero = vec![0u128; num_wires];
    for label in zero.iter_mut().take(num_inputs) {
        *label = rng.r#gen();
    }
    let mut tables: Vec<u128> = Vec::new();
    for (i, gate) in circuit.gates.iter().enumerate() {
        zero[num_inputs + i] = match *gate {
            Gate::Xor(a, b) => zero[a] ^ zero[b],
            Gate::Not(a) => zero[a] ^ delta,
            Gate::And(a, b) => {
                let j = tables.len() as u128;
                let hb0 = hash(&cipher, zero[b], j);
                tables.push(hb0 ^ hash(&cipher, zero[b] ^ delta, j) ^ zero[a]);
                hb0
            }
        };
    }
    let garble_s = start.elapsed().as_secs_f64();

    // evaluator: one label per input wire, taken from the garbler here. In JKO13 the wallet gets the labels of its
    // bits by committing oblivious transfer; the relying party's inputs are public, so no labels are sent for them (both
    // sides know the values; constant labels would do). The wallet also knows the value of every input wire
    let mut labels = vec![0u128; num_wires];
    let mut values = vec![false; num_wires];
    let mut w = 0;
    for party in inputs {
        for &bit in party {
            labels[w] = zero[w] ^ if bit { delta } else { 0 };
            values[w] = bit;
            w += 1;
        }
    }
    let start = Instant::now();
    let mut k: usize = 0;
    for (i, gate) in circuit.gates.iter().enumerate() {
        let (label, value) = match *gate {
            Gate::Xor(a, b) => (labels[a] ^ labels[b], values[a] ^ values[b]),
            Gate::Not(a) => (labels[a], !values[a]),
            Gate::And(a, b) => {
                let h = hash(&cipher, labels[b], k as u128);
                let label = if values[b] { h ^ tables[k] ^ labels[a] } else { h };
                k += 1;
                (label, values[a] & values[b])
            }
        };
        labels[num_inputs + i] = label;
        values[num_inputs + i] = value;
    }
    let eval_s = start.elapsed().as_secs_f64();

    // decoding: the label of every output wire against both labels of the wire (in JKO13 the relying party accepts if the
    // label the wallet opens is the 1-label of the result wire)
    let mut valid = true;
    let output = circuit
        .output_gates
        .iter()
        .map(|&o| {
            let one = labels[o] == zero[o] ^ delta;
            valid &= one || labels[o] == zero[o];
            one
        })
        .collect();
    Garbled { output, valid, garble_s, eval_s, table_bytes: tables.len() * TABLE_BYTES_PER_AND }
}

// H(x, i) = AES_k(sigma(x) ^ i) ^ sigma(x) ^ i with sigma(x_hi || x_lo) = (x_hi ^ x_lo) || x_hi
fn hash(cipher: &Aes128, x: u128, tweak: u128) -> u128 {
    let (hi, lo) = ((x >> 64) as u64, x as u64);
    let input = ((((hi ^ lo) as u128) << 64) | hi as u128) ^ tweak;
    let mut block = GenericArray::from(input.to_le_bytes());
    cipher.encrypt_block(&mut block);
    u128::from_le_bytes(block.into()) ^ input
}

// The peak working set of this process (Windows keeps the maximum itself), in MB
#[cfg(windows)]
fn peak_memory_mb() -> Option<f64> {
    #[repr(C)]
    #[derive(Default)]
    struct ProcessMemoryCounters {
        cb: u32,
        page_fault_count: u32,
        peak_working_set_size: usize,
        working_set_size: usize,
        quota_peak_paged_pool_usage: usize,
        quota_paged_pool_usage: usize,
        quota_peak_non_paged_pool_usage: usize,
        quota_non_paged_pool_usage: usize,
        pagefile_usage: usize,
        peak_pagefile_usage: usize,
    }
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetCurrentProcess() -> isize;
        fn K32GetProcessMemoryInfo(process: isize, counters: *mut ProcessMemoryCounters, cb: u32) -> i32;
    }
    let mut counters = ProcessMemoryCounters {
        cb: std::mem::size_of::<ProcessMemoryCounters>() as u32,
        ..Default::default()
    };
    let ok = unsafe { K32GetProcessMemoryInfo(GetCurrentProcess(), &mut counters, counters.cb) };
    if ok == 0 {
        return None;
    }
    Some(counters.peak_working_set_size as f64 / (1024.0 * 1024.0))
}

// On Linux: VmHWM ("high water mark") in /proc/self/status
#[cfg(not(windows))]
fn peak_memory_mb() -> Option<f64> {
    let status = fs::read_to_string("/proc/self/status").ok()?;
    let line = status.lines().find(|l| l.starts_with("VmHWM:"))?;
    let kb: f64 = line.split_whitespace().nth(1)?.parse().ok()?;
    Some(kb / 1024.0)
}

fn json_number(x: Option<f64>) -> String {
    match x {
        Some(v) => format!("{:.1}", v),
        None => "null".to_string(),
    }
}

// String safety inside json
fn escape(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', " ")
}
