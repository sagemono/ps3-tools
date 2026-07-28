# sagemono 2026

import struct
import sys
import os
import shutil

STOCK_TB_CLK = 79800000
SAMPLE_RATE = 48000
DMA_TIMEOUT_HZ = 100000

STOCK_DEC_COUNT = 1662      # 79800000 / 48000
STOCK_DMA_TIMEOUT = 798     # 79800000 / 100000
STOCK_DMA_TIMEOUT_2 = 798   # second DMA timeout (same value, different register)

def encode_spu_il(rt, imm16):
    imm16_u = imm16 & 0xFFFF
    return (0x081 << 23) | (imm16_u << 7) | (rt & 0x7F)

def decode_spu_il(word):
    op9 = (word >> 23) & 0x1FF
    if op9 != 0x081:
        return None
    imm16 = (word >> 7) & 0xFFFF
    rt = word & 0x7F
    imm16_s = imm16 if imm16 < 0x8000 else imm16 - 0x10000
    return rt, imm16_s

STOCK_DEC_BYTES = struct.pack('>I', encode_spu_il(18, STOCK_DEC_COUNT))   # il $r18, 1662
STOCK_DMA_BYTES = struct.pack('>I', encode_spu_il(7, STOCK_DMA_TIMEOUT))  # il $r7, 798
STOCK_DMA2_BYTES = struct.pack('>I', encode_spu_il(17, STOCK_DMA_TIMEOUT_2))  # il $r17, 798
DEC_CONTEXT_PRE = bytes([0x01, 0xA0, 0x04, 0x14])  # rdch $r20, ch8
DMA_CONTEXT_POST = bytes([0x40, 0x82, 0x00, 0x06])  # il $r6, 1024
DMA2_CONTEXT_POST = bytes([0x40, 0x80, 0x11, 0x16])  # il $r22, 34

def compute_tb_clk(ref_clk_mhz):
    raw = ref_clk_mhz * 1000000
    corrected = raw - raw // 400 
    if ref_clk_mhz < 483:
        refdiv = 5
    else:
        refdiv = 6
    return corrected // refdiv, refdiv

def parse_frequency(freq_str):
    s = freq_str.lower().strip()
    if s.endswith('ghz'):
        cell_ghz = float(s[:-3])
        return int(cell_ghz * 1000 / 8)  # CELL = ref_clk * 8
    elif s.endswith('mhz'):
        return int(s[:-3])
    else:
        val = float(s)
        if val < 10:  # assume GHz
            return int(val * 1000 / 8)
        else:
            return int(val)

def find_spe_program_3(data):
    matches = []
    for off in range(len(data) - 16):
        if data[off:off+4] == DEC_CONTEXT_PRE:
            for delta in range(4, 16, 4):
                if off + delta + 4 <= len(data) and data[off+delta:off+delta+4] == STOCK_DEC_BYTES:
                    matches.append((off, off + delta))
                    break
    return matches

def find_dma_timeout(data, spe_base, spe_size):
    region_start = spe_base
    region_end = spe_base + spe_size
    
    matches = []
    for off in range(region_start, min(region_end, len(data) - 16), 4):
        if data[off:off+4] == STOCK_DMA_BYTES:
            for delta in range(4, 16, 4):
                if off + delta + 4 <= len(data) and data[off+delta:off+delta+4] == DMA_CONTEXT_POST:
                    matches.append(off)
                    break
    return matches

def find_dma_timeout_2(data, spe_base, spe_size):
    region_start = spe_base
    region_end = spe_base + spe_size
    
    matches = []
    for off in range(region_start, min(region_end, len(data) - 16), 4):
        if data[off:off+4] == STOCK_DMA2_BYTES:
            for delta in range(4, 12, 4):
                if off + delta + 4 <= len(data) and data[off+delta:off+delta+4] == DMA2_CONTEXT_POST:
                    matches.append(off)
                    break
    return matches

def print_freq_table():
    print("Supported frequencies:\n")
    print(f"  {'ref_clk':>8s}  {'CELL':>6s}  {'RefDiv':>6s}  {'tb_clk':>12s}  {'dec_count':>10s}  {'dma_timeout':>12s}")
    print(f"  {'--------':>8s}  {'------':>6s}  {'------':>6s}  {'------------':>12s}  {'----------':>10s}  {'------------':>12s}")
    
    freqs = [400, 425, 450, 460, 470, 475, 480, 483, 490, 500]
    for ref in freqs:
        tb, rd = compute_tb_clk(ref)
        cell = ref * 8 / 1000
        dec = round(tb / SAMPLE_RATE)
        dma = round(tb / DMA_TIMEOUT_HZ)
        marker = " (stock)" if ref == 400 else ""
        print(f"  {ref:>5d}MHz  {cell:>5.1f}G  /{rd:<5d}  {tb:>12d}  {dec:>10d}  {dma:>12d}{marker}")

def main():
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(1)
    
    elf_path = sys.argv[1]
    
    if len(sys.argv) < 3:
        print(__doc__)
        sys.exit(1)
    
    if sys.argv[2] == '--list':
        print_freq_table()
        sys.exit(0)
    
    if sys.argv[2] == '--restore':
        bak = elf_path + '.bak_spu2'
        if os.path.exists(bak):
            shutil.copy2(bak, elf_path)
            print(f"Restored from {bak}")
        else:
            print(f"No backup found at {bak}")
        sys.exit(0)
    
    ref_clk = parse_frequency(sys.argv[2])
    tb_clk, refdiv = compute_tb_clk(ref_clk)
    cell_ghz = ref_clk * 8 / 1000
    
    new_dec_count = round(tb_clk / SAMPLE_RATE)
    new_dma_timeout = round(tb_clk / DMA_TIMEOUT_HZ)
    
    print(f"Target: ref_clk={ref_clk}MHz  CELL={cell_ghz:.1f}GHz  RefDiv={refdiv}")
    print(f"  tb_clk = {tb_clk} Hz")
    print(f"  dec_count:   {STOCK_DEC_COUNT} -> {new_dec_count}  ({tb_clk}/{SAMPLE_RATE})")
    print(f"  dma_timeout: {STOCK_DMA_TIMEOUT} -> {new_dma_timeout}  ({tb_clk}/{DMA_TIMEOUT_HZ})")
    
    if ref_clk == 400:
        print("\nStock frequency selected -- no patch needed.")
        sys.exit(0)
    
    with open(elf_path, 'rb') as f:
        data = bytearray(f.read())
    
    print(f"\nLoaded {len(data)} bytes from {elf_path}")
    
    dec_matches = find_spe_program_3(data)
    if not dec_matches:
        print("ERROR: Could not find SPU2 timing constant (il $r18, 1662).")
        print("       Is this a decrypted ps2_emu.elf?")
        sys.exit(1)
    
    if len(dec_matches) > 1:
        print(f"WARNING: Found {len(dec_matches)} matches for dec_count pattern:")
        for rdch_off, il_off in dec_matches:
            print(f"  rdch at file offset 0x{rdch_off:X}, il at 0x{il_off:X}")
        print("Using first match.")
    
    rdch_off, dec_off = dec_matches[0]
    spe_base_est = dec_off - 0x0168
    print(f"  Found dec_count at file offset 0x{dec_off:X} (est SPE base: 0x{spe_base_est:X})")
    
    dma_matches = find_dma_timeout(data, spe_base_est, 0x14000)
    if not dma_matches:
        print("WARNING: Could not find DMA timeout constant (il $r7, 798).")
        print("         Only patching dec_count.")
        dma_off = None
    else:
        dma_off = dma_matches[0]
        print(f"  Found dma_timeout at file offset 0x{dma_off:X} (LS 0x{dma_off - spe_base_est:04X})")
    
    dma2_matches = find_dma_timeout_2(data, spe_base_est, 0x14000)
    if not dma2_matches:
        print("WARNING: Could not find second DMA timeout constant (il $r17, 798).")
        dma2_off = None
    else:
        dma2_off = dma2_matches[0]
        print(f"  Found dma_timeout_2 at file offset 0x{dma2_off:X} (LS 0x{dma2_off - spe_base_est:04X})")
        cur_dec = struct.unpack_from('>I', data, dec_off)[0]
    dec_info = decode_spu_il(cur_dec)
    if dec_info is None or dec_info[0] != 18 or dec_info[1] != STOCK_DEC_COUNT:
        print(f"ERROR: Unexpected bytes at dec_count offset: 0x{cur_dec:08X}")
        sys.exit(1)
    
    if dma_off:
        cur_dma = struct.unpack_from('>I', data, dma_off)[0]
        dma_info = decode_spu_il(cur_dma)
        if dma_info is None or dma_info[0] != 7 or dma_info[1] != STOCK_DMA_TIMEOUT:
            print(f"WARNING: Unexpected bytes at dma_timeout offset: 0x{cur_dma:08X}")
            dma_off = None
    
    if dma2_off:
        cur_dma2 = struct.unpack_from('>I', data, dma2_off)[0]
        dma2_info = decode_spu_il(cur_dma2)
        if dma2_info is None or dma2_info[0] != 17 or dma2_info[1] != STOCK_DMA_TIMEOUT_2:
            print(f"WARNING: Unexpected bytes at dma_timeout_2 offset: 0x{cur_dma2:08X}")
            dma2_off = None
    
    bak = elf_path + '.bak_spu2'
    if not os.path.exists(bak):
        shutil.copy2(elf_path, bak)
        print(f"\n  Backup saved to {bak}")
    
    new_dec_word = encode_spu_il(18, new_dec_count)
    new_dec_bytes = struct.pack('>I', new_dec_word)
    data[dec_off:dec_off+4] = new_dec_bytes
    print(f"\n  Patched dec_count: 0x{cur_dec:08X} -> 0x{new_dec_word:08X}")
    print(f"    il $r18, {STOCK_DEC_COUNT} -> il $r18, {new_dec_count}")
    
    patches_applied = 1
    if dma_off:
        new_dma_word = encode_spu_il(7, new_dma_timeout)
        new_dma_bytes = struct.pack('>I', new_dma_word)
        data[dma_off:dma_off+4] = new_dma_bytes
        print(f"  Patched dma_timeout: 0x{cur_dma:08X} -> 0x{new_dma_word:08X}")
        print(f"    il $r7, {STOCK_DMA_TIMEOUT} -> il $r7, {new_dma_timeout}")
        patches_applied += 1
    if dma2_off:
        new_dma2_word = encode_spu_il(17, new_dma_timeout)
        new_dma2_bytes = struct.pack('>I', new_dma2_word)
        data[dma2_off:dma2_off+4] = new_dma2_bytes
        print(f"  Patched dma_timeout_2: 0x{cur_dma2:08X} -> 0x{new_dma2_word:08X}")
        print(f"    il $r17, {STOCK_DMA_TIMEOUT_2} -> il $r17, {new_dma_timeout}")
        patches_applied += 1
    
    out_path = elf_path.replace('.elf', '_patched.elf')
    if out_path == elf_path:
        out_path = elf_path + '.patched'
    with open(out_path, 'wb') as f:
        f.write(data)
    
    print(f"\n  Wrote patched ELF to {out_path}")
    print(f"  {patches_applied} patch(es) applied.")

if __name__ == '__main__':
    main()