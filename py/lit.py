# Garble literals for the inputs, e.g. "[1779033703u32, ...]" or "([true, false], 5u32)".

def u32(x):
    return f"{x}u32"


def u8s(data):
    # bytes as [u8; n]
    return "[" + ", ".join(f"{b}u8" for b in data) + "]"


def u32s(ws):
    return "[" + ", ".join(f"{w}u32" for w in ws) + "]"


def u32s_list(list_of_words):
    # e.g. a path: [[u32; 8]; depth]
    return "[" + ", ".join(u32s(ws) for ws in list_of_words) + "]"


def bools(values):
    return "[" + ", ".join("true" if v else "false" for v in values) + "]"


def bits(x, width):
    # an unsigned number as [bool; width], lowest bit first (the order of the generated big-number code)
    if x < 0 or x >= 2 ** width:
        raise ValueError(f"{x} doesn't fit into {width} bits")
    return bools((x >> i) & 1 for i in range(width))


def signed_bits(x, width):
    # a signed number in two's complement as [bool; width], lowest bit first
    if not -(2 ** (width - 1)) <= x < 2 ** (width - 1):
        raise ValueError(f"{x} doesn't fit into {width} signed bits")
    return bits(x % 2 ** width, width)

