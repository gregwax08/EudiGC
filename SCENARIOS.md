# Running another scenario

The thesis uses 80 million credentials, of which 1 % are revoked. To try other numbers, change them in the section
`[real]` of `eudigc.toml` and save the file:

```toml
[real]
credentials = 100_000_000     # issued credentials
revoked_share = 0.1           # share of them that is revoked: 0.1 = 10 %, 0.01 = 1 %, 0.001 = 0.1 %
```

Then run one of these:

    py -3.12 py/eudigc.py run --real              the final protocol
    py -3.12 py/eudigc.py block batch --real      one block
    py -3.12 py/eudigc.py table                   everything

`table` writes a file per scenario, for example `results/scenario_100M_10pct.md`, so scenarios don't overwrite each
other. `test`, and `run` and `block` without `--real`, don't use these numbers.

## What changes

| number | what it changes |
|---|---|
| `credentials` | batch issuance (tree depth and number of roots), status list, tree over the valid credentials, accumulator (longer primes above 98 million) |
| `revoked_share` | only the depth of the indexed tree |

All other sizes follow from these two. Age, device binding, ES256 and the sparse tree stay the same, which is why the
total of the final protocol hardly moves.

## Other sizes

These are also in `[real]`:

- `handle_bits`: the length of a revocation handle and so the depth of the sparse tree. At most 32, and there must be more
  handles than credentials.
- `rsa_bits`: the modulus of the RSA accumulator.

A size that normally follows from the others can be fixed by adding it to the section, for example `batch_depth = 17` or
`indexedtree_depth = 24`. The names are listed under `DEFAULTS` in `py/config.py`. The names of the result files only
contain the credentials and the revoked share, so after a change of another size `table` overwrites the file.
