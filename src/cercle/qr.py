"""Minimal QR (byte mode, versions 1–4, ECC L) for the mirror pairing payload."""

from __future__ import annotations

# Version → (data codewords, ecc codewords). ECC L, one block.
_SPEC = {
    1: (19, 7),
    2: (34, 10),
    3: (55, 15),
    4: (80, 20),
}
_ALIGN = {1: (), 2: (6, 18), 3: (6, 22), 4: (6, 26)}

_EXP = [0] * 512
_LOG = [0] * 256


def _init_gf() -> None:
    x = 1
    for i in range(255):
        _EXP[i] = x
        _LOG[x] = i
        x <<= 1
        if x & 0x100:
            x ^= 0x11D
    for i in range(255, 512):
        _EXP[i] = _EXP[i - 255]


_init_gf()


def _gf_mul(a: int, b: int) -> int:
    if a == 0 or b == 0:
        return 0
    return _EXP[_LOG[a] + _LOG[b]]


def _rs_generator(nsym: int) -> list[int]:
    g = [1]
    for i in range(nsym):
        nxt = [0] * (len(g) + 1)
        for j, c in enumerate(g):
            nxt[j] ^= _gf_mul(c, _EXP[i])
            nxt[j + 1] ^= c
        g = nxt
    return g


def _rs_encode(data: list[int], nsym: int) -> list[int]:
    gen = _rs_generator(nsym)
    ecc = [0] * nsym
    for b in data:
        factor = b ^ ecc[0]
        ecc = ecc[1:] + [0]
        for i, g in enumerate(gen[1:]):
            ecc[i] ^= _gf_mul(factor, g)
    return ecc


def _bits(n: int, width: int) -> list[int]:
    return [(n >> (width - 1 - i)) & 1 for i in range(width)]


def _choose_version(nbytes: int) -> int:
    need = 2 + nbytes + 1  # mode + length + terminator padding at least
    for v, (data, _) in _SPEC.items():
        if data - 2 >= nbytes:
            return v
        _ = need
    raise ValueError("payload_too_long")


def _encode_data(payload: bytes, version: int) -> list[int]:
    data_cw, _ = _SPEC[version]
    bits: list[int] = []
    bits += [0, 1, 0, 0]  # byte mode
    bits += _bits(len(payload), 8)
    for b in payload:
        bits += _bits(b, 8)
    bits += [0, 0, 0, 0]
    while len(bits) % 8:
        bits.append(0)
    words = []
    for i in range(0, len(bits), 8):
        n = 0
        for b in bits[i : i + 8]:
            n = (n << 1) | b
        words.append(n)
    pad = (0xEC, 0x11)
    i = 0
    while len(words) < data_cw:
        words.append(pad[i % 2])
        i += 1
    return words[:data_cw]


def _size(version: int) -> int:
    return 21 + 4 * (version - 1)


def _in_finder(x: int, y: int, n: int) -> bool:
    return (x <= 8 and y <= 8) or (x >= n - 8 and y <= 8) or (x <= 8 and y >= n - 8)


def _in_timing(x: int, y: int) -> bool:
    return x == 6 or y == 6


def _align_centers(version: int) -> list[tuple[int, int]]:
    pos = _ALIGN[version]
    out = []
    for a in pos:
        for b in pos:
            if (a, b) in {(6, 6), (6, pos[-1] if pos else 6), (pos[-1] if pos else 6, 6)}:
                continue
            out.append((a, b))
    return out


def _in_align(x: int, y: int, version: int) -> bool:
    for cx, cy in _align_centers(version):
        if abs(x - cx) <= 2 and abs(y - cy) <= 2:
            return True
    return False


def _reserved(x: int, y: int, n: int, version: int) -> bool:
    if _in_finder(x, y, n):
        return True
    if _in_timing(x, y):
        return True
    if _in_align(x, y, version):
        return True
    if x == 8 and (y <= 8 or y >= n - 8):
        return True
    if y == 8 and (x <= 8 or x >= n - 8):
        return True
    return False


def _place_finder(grid: list[list[int | None]], ox: int, oy: int) -> None:
    for dy in range(-1, 8):
        for dx in range(-1, 8):
            x, y = ox + dx, oy + dy
            if not (0 <= x < len(grid) and 0 <= y < len(grid)):
                continue
            if dx in (-1, 7) or dy in (-1, 7):
                grid[y][x] = 0
            elif dx in (0, 6) or dy in (0, 6):
                grid[y][x] = 1
            elif 2 <= dx <= 4 and 2 <= dy <= 4:
                grid[y][x] = 1
            else:
                grid[y][x] = 0


def _place_align(grid: list[list[int | None]], cx: int, cy: int) -> None:
    for dy in range(-2, 3):
        for dx in range(-2, 3):
            m = max(abs(dx), abs(dy))
            grid[cy + dy][cx + dx] = 1 if m in {0, 2} else 0


def _mask_fn(mask: int, x: int, y: int) -> bool:
    if mask == 0:
        return (x + y) % 2 == 0
    if mask == 1:
        return y % 2 == 0
    if mask == 2:
        return x % 3 == 0
    if mask == 3:
        return (x + y) % 3 == 0
    if mask == 4:
        return (y // 2 + x // 3) % 2 == 0
    if mask == 5:
        return ((x * y) % 2) + ((x * y) % 3) == 0
    if mask == 6:
        return (((x * y) % 2) + ((x * y) % 3)) % 2 == 0
    return (((x + y) % 2) + ((x * y) % 3)) % 2 == 0


def _bch_format(fmt: int) -> int:
    d = fmt << 10
    g = 0b10100110111
    for i in range(14, 9, -1):
        if d & (1 << i):
            d ^= g << (i - 10)
    return ((fmt << 10) | d) ^ 0x5412


def _place_format(grid: list[list[int | None]], bits: int) -> None:
    n = len(grid)
    seq = [(bits >> (14 - i)) & 1 for i in range(15)]
    # horizontal near top-left, then right
    coords_h = [(8, 0), (8, 1), (8, 2), (8, 3), (8, 4), (8, 5), (8, 7), (8, 8)] + [
        (7, 8),
        (5, 8),
        (4, 8),
        (3, 8),
        (2, 8),
        (1, 8),
        (0, 8),
    ]
    # copy around other finders
    coords_h2 = [(n - 1 - i, 8) for i in range(8)] + [(8, n - 8 + i) for i in range(8)]
    # standard placement (ISO/IEC 18004)
    pos_a = [
        (8, 0),
        (8, 1),
        (8, 2),
        (8, 3),
        (8, 4),
        (8, 5),
        (8, 7),
        (8, 8),
        (7, 8),
        (5, 8),
        (4, 8),
        (3, 8),
        (2, 8),
        (1, 8),
        (0, 8),
    ]
    pos_b = [
        (n - 1, 8),
        (n - 2, 8),
        (n - 3, 8),
        (n - 4, 8),
        (n - 5, 8),
        (n - 6, 8),
        (n - 7, 8),
        (8, n - 8),
        (8, n - 7),
        (8, n - 6),
        (8, n - 5),
        (8, n - 4),
        (8, n - 3),
        (8, n - 2),
        (8, n - 1),
    ]
    _ = (coords_h, coords_h2)
    for i, (x, y) in enumerate(pos_a):
        grid[y][x] = seq[i]
    for i, (x, y) in enumerate(pos_b):
        grid[y][x] = seq[i]
    grid[n - 8][8] = 1  # dark module


def _fill_data(grid: list[list[int | None]], bits: list[int], version: int, mask: int) -> None:
    n = len(grid)
    i = 0
    upward = True
    x = n - 1
    while x > 0:
        if x == 6:
            x -= 1
        ys = range(n - 1, -1, -1) if upward else range(n)
        for y in ys:
            for dx in (0, -1):
                xx = x + dx
                if grid[y][xx] is not None:
                    continue
                bit = bits[i] if i < len(bits) else 0
                i += 1
                if _mask_fn(mask, xx, y):
                    bit ^= 1
                grid[y][xx] = bit
        upward = not upward
        x -= 2


def _penalty(grid: list[list[int]]) -> int:
    n = len(grid)
    score = 0
    for y in range(n):
        run = 1
        for x in range(1, n):
            if grid[y][x] == grid[y][x - 1]:
                run += 1
            else:
                if run >= 5:
                    score += 3 + (run - 5)
                run = 1
        if run >= 5:
            score += 3 + (run - 5)
    for x in range(n):
        run = 1
        for y in range(1, n):
            if grid[y][x] == grid[y - 1][x]:
                run += 1
            else:
                if run >= 5:
                    score += 3 + (run - 5)
                run = 1
        if run >= 5:
            score += 3 + (run - 5)
    for y in range(n - 1):
        for x in range(n - 1):
            if grid[y][x] == grid[y][x + 1] == grid[y + 1][x] == grid[y + 1][x + 1]:
                score += 3
    dark = sum(sum(row) for row in grid)
    percent = abs((dark * 100) // (n * n) - 50) // 5
    score += percent * 10
    return score


def matrix(payload: str) -> list[list[int]]:
    raw = payload.encode("utf-8")
    version = _choose_version(len(raw))
    data = _encode_data(raw, version)
    _, nsym = _SPEC[version]
    ecc = _rs_encode(data, nsym)
    bits: list[int] = []
    for b in data + ecc:
        bits += _bits(b, 8)
    n = _size(version)
    best = None
    best_score = 10**9
    for mask in range(8):
        grid: list[list[int | None]] = [[None] * n for _ in range(n)]
        _place_finder(grid, 0, 0)
        _place_finder(grid, n - 7, 0)
        _place_finder(grid, 0, n - 7)
        for cx, cy in _align_centers(version):
            _place_align(grid, cx, cy)
        for i in range(n):
            if grid[6][i] is None:
                grid[6][i] = i % 2 == 0
            if grid[i][6] is None:
                grid[i][6] = i % 2 == 0
        _place_format(grid, _bch_format((0b01 << 3) | mask))
        _fill_data(grid, bits, version, mask)
        done = [[int(c or 0) for c in row] for row in grid]
        score = _penalty(done)
        if score < best_score:
            best_score = score
            best = done
    assert best is not None
    return best


def svg(payload: str, *, module: int = 8, margin: int = 4) -> str:
    g = matrix(payload)
    n = len(g)
    dim = (n + 2 * margin) * module
    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {dim} {dim}"'
        f' width="{dim}" height="{dim}" shape-rendering="crispEdges">'
        f'<rect width="{dim}" height="{dim}" fill="#fff"/>'
    ]
    for y, row in enumerate(g):
        for x, bit in enumerate(row):
            if not bit:
                continue
            px = (x + margin) * module
            py = (y + margin) * module
            parts.append(f'<rect x="{px}" y="{py}" width="{module}" height="{module}" fill="#1b2033"/>')
    parts.append("</svg>")
    return "".join(parts)
