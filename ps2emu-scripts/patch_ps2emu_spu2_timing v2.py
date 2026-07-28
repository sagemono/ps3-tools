# sagemono 2026

import struct
import sys
import os
import shutil

STOCK_TB_CLK = 79800000
SAMPLE_RATE = 48000
DMA_TIMEOUT_HZ = 100000

STOCK_DEC_COUNT = 1662
STOCK_DMA_TIMEOUT = 798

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

def decode_spu_rdch(word):
    op11 = (word >> 21) & 0x7FF
    if op11 != 0x00D:
        return None
    ra = (word >> 7) & 0x7F
    rt = word & 0x7F
    return rt, ra

def compute_tb_clk(ref_clk_mhz):
    raw = ref_clk_mhz * 1000000
    corrected = raw - raw // 400
    refdiv = 5 if ref_clk_mhz < 483 else 6
    return corrected // refdiv, refdiv

def parse_frequency(freq_str):
    s = freq_str.lower().strip()
    if s.endswith('ghz'):
        cell_ghz = float(s[:-3])
        return int(cell_ghz * 1000 / 8)
    elif s.endswith('mhz'):
        return int(s[:-3])
    else:
        val = float(s)
        if val < 10:
            return int(val * 1000 / 8)
        else:
            return int(val)

def find_all_il_1662(data):
    matches = []
    for off in range(0, len(data) - 3, 4):
        word = struct.unpack_from('>I', data, off)[0]
        il_info = decode_spu_il(word)
        if il_info and il_info[1] == STOCK_DEC_COUNT:
            rt = il_info[0]
            has_rdch_context = False
            for delta in range(-32, 8, 4):
                check = off + delta
                if 0 <= check < len(data) - 3 and check != off:
                    cword = struct.unpack_from('>I', data, check)[0]
                    rdch = decode_spu_rdch(cword)
                    if rdch and rdch[1] == 8:
                        has_rdch_context = True
                        break
            # and accept if preceded by stop (init ctx)
            if not has_rdch_context and off >= 4:
                prev_word = struct.unpack_from('>I', data, off - 4)[0]
                if prev_word == 0x00000000 or prev_word == 0x00000001:
                    has_rdch_context = True
            
            if has_rdch_context:
                matches.append((off, rt))
    return matches

def find_all_il_798(data, search_regions=None):
    matches = []
    for off in range(0, len(data) - 3, 4):
        word = struct.unpack_from('>I', data, off)[0]
        il_info = decode_spu_il(word)
        if il_info and il_info[1] == STOCK_DMA_TIMEOUT:
            rt = il_info[0]
            is_offset_sequence = False
            for delta in [-4, 4]:
                adj_off = off + delta
                if 0 <= adj_off < len(data) - 3:
                    adj_word = struct.unpack_from('>I', data, adj_off)[0]
                    adj_il = decode_spu_il(adj_word)
                    if adj_il and abs(adj_il[1] - STOCK_DMA_TIMEOUT) == 4:
                        is_offset_sequence = True
                        break
            if is_offset_sequence:
                continue
            
            has_dma_context = False
            for delta in range(4, 84, 4):
                check = off + delta
                if 0 <= check < len(data) - 3:
                    cword = struct.unpack_from('>I', data, check)[0]
                    rdch = decode_spu_rdch(cword)
                    if rdch and rdch[1] == 8:
                        has_dma_context = True
                        break
            
            if not has_dma_context:
                for delta in range(4, 12, 4):
                    check = off + delta
                    if 0 <= check < len(data) - 3:
                        cword = struct.unpack_from('>I', data, check)[0]
                        cil = decode_spu_il(cword)
                        if cil and cil[1] == 34:
                            has_dma_context = True
                            break
            
            if has_dma_context:
                matches.append((off, rt))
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
    if len(sys.argv) < 3:
        print(__doc__)
        sys.exit(1)
    
    elf_path = sys.argv[1]
    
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
    print(f"  dec_count:   {STOCK_DEC_COUNT} -> {new_dec_count}")
    print(f"  dma_timeout: {STOCK_DMA_TIMEOUT} -> {new_dma_timeout}")
    
    if ref_clk == 400:
        print("\ndefault selected. bailing out")
        sys.exit(0)
    
    with open(elf_path, 'rb') as f:
        data = bytearray(f.read())
    
    emu_name = os.path.basename(elf_path).lower()
    if 'netemu' in emu_name:
        emu_type = 'ps2_netemu'
    elif 'gxemu' in emu_name:
        emu_type = 'ps2_gxemu'
    else:
        emu_type = 'ps2_emu'
    
    print(f"\nLoaded {len(data)} bytes from {elf_path} (detected: {emu_type})")
    
    dec_matches = find_all_il_1662(data)
    if not dec_matches:
        print("ERROR: Could not find SPU2 timing constant (il $rN, 1662).")
        print("       Is this a decrypted ps2_emu/netemu/gxemu ELF?")
        sys.exit(1)
    
    print(f"\n  Found {len(dec_matches)} dec_count site(s):")
    for off, rt in dec_matches:
        print(f"    file offset 0x{off:X}: il $r{rt}, {STOCK_DEC_COUNT}")
    
    dma_matches = find_all_il_798(data)
    if dma_matches:
        print(f"  Found {len(dma_matches)} dma_timeout site(s):")
        for off, rt in dma_matches:
            print(f"    file offset 0x{off:X}: il $r{rt}, {STOCK_DMA_TIMEOUT}")
    else:
        print(f"  No DMA timeout constants found")
    
    bak = elf_path + '.bak_spu2'
    if not os.path.exists(bak):
        shutil.copy2(elf_path, bak)
        print(f"\n  Backup saved to {bak}")
    
    patches_applied = 0
    
    for off, rt in dec_matches:
        cur_word = struct.unpack_from('>I', data, off)[0]
        new_word = encode_spu_il(rt, new_dec_count)
        data[off:off+4] = struct.pack('>I', new_word)
        print(f"\n  Patched: 0x{cur_word:08X} -> 0x{new_word:08X} at offset 0x{off:X}")
        print(f"    il $r{rt}, {STOCK_DEC_COUNT} -> il $r{rt}, {new_dec_count}")
        patches_applied += 1
    
    for off, rt in dma_matches:
        cur_word = struct.unpack_from('>I', data, off)[0]
        new_word = encode_spu_il(rt, new_dma_timeout)
        data[off:off+4] = struct.pack('>I', new_word)
        print(f"\n  Patched: 0x{cur_word:08X} -> 0x{new_word:08X} at offset 0x{off:X}")
        print(f"    il $r{rt}, {STOCK_DMA_TIMEOUT} -> il $r{rt}, {new_dma_timeout}")
        patches_applied += 1
    
    out_path = elf_path.replace('.elf', '_patched.elf')
    if out_path == elf_path:
        out_path = elf_path + '.patched'
    with open(out_path, 'wb') as f:
        f.write(data)
    
    print(f"\n  Wrote patched ELF to {out_path}")
    print(f"  {patches_applied} patch(es) applied.")
    print(f"\nRe-sign with 'scetool --sce-type SELF --self-type LV2 --compress-data TRUE --skip-sections FALSE --self-add-shdrs TRUE --key-revision 00 --template STOCK_EMU.self --encrypt PATCHED_EMU.elf PATCHED_EMU.self'")

if __name__ == '__main__':
    main()