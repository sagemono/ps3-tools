#!/usr/bin/env python3
import os
import struct
import sys

# addys for 4.93 CEX
RK_ADDR      = 0x108
CTR_ADDR     = 0x1B8
IN_TABLES    = 0x8019D60
ROUND_TABLES = 0x801AD60
OUT_TABLES   = 0x8042D60
COMPONENTS   = 0x8044138
LV1LDR_IDS   = {1: "lv1ldr", 0xF: "lv1ldr_2"}


class Elf:
    def __init__(self, path):
        self.d = open(path, "rb").read()
        if self.d[:4] != b"\x7fELF":
            sys.exit("%s: decryp lv0 first" % path)
        phoff, = struct.unpack_from(">Q", self.d, 0x20)
        phentsize, phnum = struct.unpack_from(">HH", self.d, 0x36)
        self.segs = []
        for i in range(phnum):
            p_type, _, off, vaddr, _, filesz = struct.unpack_from(">IIQQQQ", self.d, phoff + i * phentsize)
            if p_type == 1:
                self.segs.append((vaddr, off, filesz))

    def read(self, addr, n):
        for vaddr, off, filesz in self.segs:
            if vaddr <= addr and addr + n <= vaddr + filesz:
                return self.d[off + addr - vaddr:off + addr - vaddr + n]
        sys.exit("address 0x%x not in a PT_LOAD segment" % addr)


class Lv0Aes:
    def __init__(self, elf):
        self.rk = struct.unpack(">44I", elf.read(RK_ADDR, 176))
        self.ctr = int.from_bytes(elf.read(CTR_ADDR, 16), "big")
        self.tin = [elf.read(IN_TABLES + 256 * i, 256) for i in range(16)]
        self.tr = [[struct.unpack(">256I", elf.read(ROUND_TABLES + 1024 * (16 * r + j), 1024)) 
                    for j in range(16)] for r in range(10)]
        self.tout = [elf.read(OUT_TABLES + 256 * i, 256) for i in range(16)]

    @staticmethod
    def _round(T, a0, a1, a2, a3, k0, k1, k2, k3):
        return (T[0][a0 >> 24] ^ T[5][(a1 >> 16) & 255] ^ T[10][(a2 >> 8) & 255] ^ T[15][a3 & 255] ^ k0,
                T[4][a1 >> 24] ^ T[9][(a2 >> 16) & 255] ^ T[14][(a3 >> 8) & 255] ^ T[3][a0 & 255] ^ k1,
                T[8][a2 >> 24] ^ T[13][(a3 >> 16) & 255] ^ T[2][(a0 >> 8) & 255] ^ T[7][a1 & 255] ^ k2,
                T[12][a3 >> 24] ^ T[1][(a0 >> 16) & 255] ^ T[6][(a1 >> 8) & 255] ^ T[11][a2 & 255] ^ k3)

    def encrypt_block(self, b):
        rk, tin = self.rk, self.tin
        s = [((tin[4 * w][b[4 * w]] << 24) | (tin[4 * w + 1][b[4 * w + 1]] << 16) |
              (tin[4 * w + 2][b[4 * w + 2]] << 8) | tin[4 * w + 3][b[4 * w + 3]]) ^ rk[w]
             for w in range(4)]
        k, rnd = 0, 0
        while True:
            t = self._round(self.tr[rnd], *s, *rk[k + 4:k + 8])
            rnd += 1
            k += 8
            if rnd == 9:
                break
            s = self._round(self.tr[rnd], *t, *rk[k:k + 4])
            rnd += 1
        T = self.tr[9]
        t0, t1, t2, t3 = t
        s0 = ((T[0][t0 >> 24] & 0xFF) ^ (T[5][(t1 >> 16) & 255] & 0xFF000000) ^
              (T[10][(t2 >> 8) & 255] & 0xFF0000) ^ (T[15][t3 & 255] & 0xFF00) ^ rk[k])
        s1 = ((T[4][t1 >> 24] & 0xFF) ^ (T[9][(t2 >> 16) & 255] & 0xFF000000) ^
              (T[14][(t3 >> 8) & 255] & 0xFF0000) ^ (T[3][t0 & 255] & 0xFF00) ^ rk[k + 1])
        s2 = ((T[8][t2 >> 24] & 0xFF) ^ (T[13][(t3 >> 16) & 255] & 0xFF000000) ^
              (T[2][(t0 >> 8) & 255] & 0xFF0000) ^ (T[7][t1 & 255] & 0xFF00) ^ rk[k + 2])
        s3 = ((T[12][t3 >> 24] & 0xFF) ^ (T[1][(t0 >> 16) & 255] & 0xFF000000) ^
              (T[6][(t1 >> 8) & 255] & 0xFF0000) ^ (T[11][t2 & 255] & 0xFF00) ^ rk[k + 3])
        out = bytearray(16)
        for w, (v, tbl) in enumerate(((s3, 12), (s0, 0), (s1, 4), (s2, 8))):
            for j in range(4):
                out[4 * w + j] = self.tout[tbl + j][(v >> (24 - 8 * j)) & 255]
        return out

    def ctr_crypt(self, data):
        data = bytearray(data)
        ctr = self.ctr
        for i in range(0, len(data), 16):
            ks = self.encrypt_block(ctr.to_bytes(16, "big"))
            for j in range(min(16, len(data) - i)):
                data[i + j] ^= ks[j]
            ctr = (ctr + 1) & ((1 << 128) - 1)
        return bytes(data)

def main():
    if len(sys.argv) not in (2, 3):
        sys.exit(__doc__)
    elf = Elf(sys.argv[1])
    outdir = sys.argv[2] if len(sys.argv) == 3 else "."
    aes = Lv0Aes(elf)
    for i in range(8):
        cid, _, start, end, size = struct.unpack(">IIQQQ", elf.read(COMPONENTS + 32 * i, 32))
        if end - start != size:
            sys.exit("no embedded component table at 0x%x (not 4.93?)" % COMPONENTS)
        if cid not in LV1LDR_IDS:
            continue
        plain = aes.ctr_crypt(elf.read(start, size))
        name = LV1LDR_IDS[cid]
        path = os.path.join(outdir, name + ".self")
        open(path, "wb").write(plain)
        print("%s: 0x%x bytes at 0x%x -> %s (%s)" % (name, size, start, path,
              "SCE header OK" if plain[:4] == b"SCE\0" else "no SCE header, check addresses?"))


if __name__ == "__main__":
    main()
