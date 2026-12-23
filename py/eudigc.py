# EudiGC command line: the age check of an EUDI Wallet credential in a garbled circuit (thesis chapters 5-8).
# Run from the project root
#
#   py -3.12 py/eudigc.py test                                                  all tests
#   py -3.12 py/eudigc.py run [--presentation P] [--revocation R] [--real]      the whole protocol
#   py -3.12 py/eudigc.py run --real --no-device                                three checks as one real-size circuit
#   py -3.12 py/eudigc.py block <name> [--real]                                 one block alone
#   py -3.12 py/eudigc.py table                                                 every number of the thesis -> results/
#
# Without --real the sizes are small ([fast] in eudigc.toml) and everything is compiled and run. --real uses the
# scenario in [real]; blocks that don't fit into the RAM are counted instead.

import argparse
import sys

import config
import runner
import report
from blocks import REGISTRY, block_names, load_all, variant

load_all()


def cmd_test(args):
    import tests
    return tests.main(args.only)


def cmd_run(args):
    params = config.params_for("real" if args.real else "fast")
    if args.real:
        import table
        return table.run_real(args.presentation, args.revocation, params, device=not args.no_device)
    import protocol
    result = protocol.run_config(args.presentation, args.revocation, params, verbose=True,
                                 with_device=not args.no_device)
    return result.get("correct") is True


def cmd_block(args):
    import execute
    params = config.params_for("real" if args.real else "fast")
    bid, block_params = variant(args.name, params)
    print(f"== block {args.name} ({REGISTRY[bid].title}), {params['preset']} sizes ==")
    result = execute.run_block(bid, block_params)
    if result["sizes"]:
        print("  sizes: " + ", ".join(f"{k} {v}" for k, v in result["sizes"].items()))
    print(report.show_result(result))
    return result.get("correct") is True or "analytic" in result


def cmd_table(args):
    import table
    runner.REUSE = args.reuse
    return table.main()


def main():
    choice = config.default_choice()
    lines = []
    for name in block_names():
        bid, extra = variant(name, {})
        lines.append(f"  {name:<13} {REGISTRY[bid].title}" + (" (the key binding JWT)" if extra else ""))
    parser = argparse.ArgumentParser(
        prog="eudigc", formatter_class=argparse.RawDescriptionHelpFormatter,
        description="The age check of an EUDI Wallet credential in a garbled circuit (thesis chapters 5-8).",
        epilog="blocks:\n" + "\n".join(lines))
    sub = parser.add_subparsers(dest="command", required=True)
    real_help = "the scenario of the thesis ([real] in eudigc.toml) instead of small test sizes"

    p = sub.add_parser("test", help="all tests (small sizes)")
    p.add_argument("--only", choices=["unit", "blocks", "negative", "protocol"] + list(REGISTRY),
                   help="one group of tests, or one block")
    p = sub.add_parser("run", help="the whole protocol")
    p.add_argument("--presentation", choices=config.PRESENTATIONS, default=choice["presentation"])
    p.add_argument("--revocation", choices=config.REVOCATIONS, default=choice["revocation"])
    p.add_argument("--real", action="store_true", help=real_help)
    p.add_argument("--no-device", action="store_true",
                   help="without the device binding; then --real also compiles the other three checks as one circuit, "
                        "if it fits into the RAM")
    p = sub.add_parser("block", help="one block alone")
    p.add_argument("name", choices=block_names())
    p.add_argument("--real", action="store_true", help=real_help)
    p = sub.add_parser("table", help="every number of the thesis, written to results/")
    p.add_argument("--reuse", action="store_true",
                   help="continue an interrupted table: reuse stored results of byte-identical circuits")
    args = parser.parse_args()
    ok = {"test": cmd_test, "run": cmd_run, "block": cmd_block, "table": cmd_table}[args.command](args)
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
