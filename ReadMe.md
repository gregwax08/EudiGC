# EudiGC: the age check of an EUDI Wallet credential in a garbled circuit

The prototype of the bachelor thesis "Garbled Circuits: An Underexplored Approach for the EUDI Wallet". A wallet proves
to a relying party that its holder is at least 18; the relying party learns only yes or no. The circuit outputs 1 only
if all four checks hold:

1. **Age and validity**: at least 18 today, and the credential is within its validity period.
2. **Presentation**: the issuer issued the credential (*batch*: Merkle batch issuance, or *direct*: its ES256 signature).
3. **Device binding**: the device key in the credential signed this session's message (ECDSA).
4. **Revocation**: the credential is not revoked (three Merkle trees, a status list or an RSA accumulator).

The prototype compiles these circuits (garble_lang 0.6.1), runs them next to a Python reference, garbles them and counts
their AND gates, which decide the size of a garbled circuit.

## Setup

Needs Rust 1.85 or newer, Python 3.11 or newer (no packages), and about 2.5 GB of free RAM. From the project root:

    cargo build --release

On Linux, write `python3` instead of `py -3.12` below.

## Commands

    py -3.12 py/eudigc.py test            all tests (about 10 minutes)
    py -3.12 py/eudigc.py run             the whole protocol as one circuit, at small test sizes
    py -3.12 py/eudigc.py run --real      the blocks of the protocol at the size of the thesis, one by one, and their sum (about 3 minutes)
    py -3.12 py/eudigc.py run --real --no-device
                                          the checks except the device binding as one circuit at the size of the
                                          thesis, compared with the sum of its blocks (about 3 minutes)
    py -3.12 py/eudigc.py block <name>    one block alone (also with --real)
    py -3.12 py/eudigc.py table           every number of the thesis, written to results/ (about 10 minutes)

`run` takes `--presentation` and `--revocation` for the other configurations, `--help` lists the blocks. Run one command
at a time. `test --only unit` (or `blocks`, `negative`, `protocol`) runs one group of the tests. For other numbers of credentials or revocations see [SCENARIOS.md](SCENARIOS.md).

For every compiled circuit, `run` and `block` show the test wallets: `python` is the expected result, `circuit` the
result of the circuit. In the whole protocol `valid` and `exactly_18` must pass; `minor`, `forged`, `wrong_key`,
`revoked` and the others must fail the check they break. `stale_iat` only fails with `direct`: only the key binding JWT
has an `iat`. A block alone rejects only the wallets that break its own check.
With `--no-device`, `wrong_key`, `replay` and `wrong_client` pass, because only the device binding rejects them.

The whole protocol does not fit into the RAM of a laptop as one circuit at the size of the thesis, because of the device
binding. The other three checks of the final protocol do: `run --real --no-device` compiles them as one circuit with
983,349 AND gates, exactly the sum of the three blocks plus the 2 AND gates that combine their results. It also needs about 2 GB of free RAM. With `direct`,
`statuslist` or `accumulator` it prints only the sum and `NOT RUN`.

## The numbers of the thesis

80 million credentials, 1 % revoked, P-256. Each number comes from one command:

| | AND gates | | command |
|---|--:|---|---|
| **Final protocol** (batch + indexed tree) | **68,651,443** | sum | `run --real` |
| Age and validity | 567 | measured | `block age --real` |
| Merkle batch issuance | 510,775 | measured | `block batch --real` |
| ES256 (direct solution) | 67,733,058 | counted | `block direct --real` |
| Device binding, minimal message | 67,668,093 | counted | `block device --real` |
| Device binding, key binding JWT | 67,800,073 | counted | `block device-kbjwt --real` |
| Indexed tree | 472,005 | measured | `block indexedtree --real` |
| Tree over the valid credentials | 629,180 | measured | `block validtree --real` |
| Sparse tree | 721,151 | measured | `block sparsetree --real` |
| Status list | 80,000,014 | counted | `block statuslist --real` |
| RSA accumulator (3072 bits) | 323,417,113 | counted | `block accumulator --real` |

- **Measured**: the circuit is compiled, evaluated for all test wallets and garbled.
- **Counted**: the circuit is too big for the RAM of a laptop. Its parts are compiled alone and multiplied by how often
  they are used, or its gates are counted from its structure. Compared with smaller circuits that do
  compile, the counted AND gates are exact or at most 1.1 % too high.

`table` computes all of this in one go and writes two files: `results/scenario_80M_1pct.md` with the blocks, their times
and all ten configurations with their communication, and `results/model_checks.md` with the comparison of the counts.
The AND gates are the same in every run, the times are not.

## What is not implemented

The prototype is about the circuits. It has no network and no real secure element (the device key is a test key), and it
does not run the messages of JKO13 such as the oblivious transfers; their cost is calculated. The wallet's checks before
it approves and the signatures on the revocation data happen outside the circuit and are left out.

## Sources

The code implements published algorithms; the comments name the source where each one is used.

| | |
|---|---|
| Circuit language and compiler | [garble_lang](https://crates.io/crates/garble_lang) 0.6.1 (SINE e.V., MIT license), used as a dependency |
| SHA-256 | NIST FIPS 180-4 |
| ECDSA, curve P-256 | NIST FIPS 186-5, NIST SP 800-186 |
| Zero-knowledge from garbled circuits (JKO13) | Jawurek, Kerschbaum, Orlandi, CCS 2013 |
| Privacy-free garbling, half gates, free XOR | Frederiksen, Nielsen, Orlandi, Eurocrypt 2015; Zahur, Rosulek, Evans, Eurocrypt 2015; Kolesnikov, Schneider, ICALP 2008 |
| Hash from fixed-key AES | Guo, Katz, Wang, Yu, IEEE S&P 2020 |
| Adder and multiplexer with one AND gate per bit | Kolesnikov, Sadeghi, Schneider, CANS 2009; Kolesnikov, Schneider, ICALP 2008 |
| Big-number products | Karatsuba, Ofman, 1962 |
| Key binding JWT | RFC 9901 |
| Status list | Token Status List, draft-ietf-oauth-status-list |
| RSA accumulator | Camenisch, Lysyanskaya, CRYPTO 2002 |
| Sparse Merkle tree | Dahlberg, Pulls, Peeters, NordSec 2016 |
| Indexed Merkle tree | Tzialla, Kothapalli, Parno, Setty, ePrint 2021/1263; Aztec documentation |

## Where to find what

To follow the circuit from the thesis to the code, start with `run` and open
`generated/combined_fast_batch_indexedtree.garble.rs`: the function `main` at its end calls the four checks with the same
credential and combines their results. Each `check_*` function comes from the block of the same name.

| | |
|---|---|
| `py/block_*.py`, `garble/` | the blocks: circuit, inputs and Python reference |
| `py/protocol.py` | the four checks as one circuit |
| `py/world.py` | the test wallets |
| `py/table.py`, `py/components.py` | the tables and the counted numbers |
| `src/main.rs` | compiles, counts, evaluates and garbles a circuit |
| `results/` | the tables, after `table` |
| `generated/` | every circuit as readable Garble code, after a run |
