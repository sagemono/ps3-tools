#!/usr/bin/env python3

# dec_count = 1662  (= 79,800,000 / 48,000)  -- sample period in ticks
# dma_timeout = 798 (= 79,800,000 / 100,000)  -- 10us DMA timeout (ps2_emu only)

#usg:
#  python patch_ps2emu_spu2_timing.py <emu_base.elf> <ref_clk_mhz|cell_ghz>
#  python patch_ps2emu_spu2_timing.py <emu_base.elf> --list
#  python patch_ps2emu_spu2_timing.py <emu_base.elf> --restore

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

PPC_NOP = 0x60000000  # ori r0, r0, 0 (PPC nop)

def encode_spu_il(rt, imm16):
    imm16_u = imm16 & 0xFFFF
    return (0x081 << 23) | (imm16_u << 7) | (rt & 0x7F)

def decode_ppc_lis(word):
    opcode = (word >> 26) & 0x3F
    rd = (word >> 21) & 0x1F
    ra = (word >> 16) & 0x1F
    imm16 = word & 0xFFFF
    if opcode == 15 and ra == 0:  # addis with rA=0 = lis
        return rd, imm16
    return None

def decode_ppc_ori(word):
    opcode = (word >> 26) & 0x3F
    rs = (word >> 21) & 0x1F
    ra = (word >> 16) & 0x1F
    imm16 = word & 0xFFFF
    if opcode == 24:
        return rs, ra, imm16
    return None

def is_ppc_cmpd(word):
    opcode = (word >> 26) & 0x3F
    l_bit = (word >> 21) & 1
    xo = (word >> 1) & 0x3FF
    if opcode == 31 and l_bit == 1 and xo == 0:
        return True
    return False

def is_ppc_bne(word):
    opcode = (word >> 26) & 0x3F
    bo = (word >> 21) & 0x1F
    bi = (word >> 16) & 0x1F
    if opcode == 16 and (bo & 0x1C) == 0x04 and (bi & 0x3) == 0x2:
        return True
    return False

def find_ppe_tb_clk_gate(data):
    matches = []
    
    for off in range(0, len(data) - 24, 4):
        word = struct.unpack_from('>I', data, off)[0]
        lis_info = decode_ppc_lis(word)
        if not lis_info or lis_info[1] != 0x04C1:
            continue
        
        lis_rd = lis_info[0]
        
        # search 4 matching ori within 12 bytes
        for ori_delta in range(4, 16, 4):
            ori_off = off + ori_delta
            if ori_off + 4 > len(data):
                break
            ori_word = struct.unpack_from('>I', data, ori_off)[0]
            ori_info = decode_ppc_ori(ori_word)
            if not ori_info:
                continue
            if ori_info[0] != lis_rd or ori_info[1] != lis_rd or ori_info[2] != 0xA6C0:
                continue
            
            # found lis+ori pair constructing 79.8M in rN!
            # now check if cmpd follows within 8 bytes
            for cmp_delta in range(4, 12, 4):
                cmp_off = ori_off + cmp_delta
                if cmp_off + 4 > len(data):
                    break
                cmp_word = struct.unpack_from('>I', data, cmp_off)[0]
                if not is_ppc_cmpd(cmp_word):
                    continue
                
                # then check if bne follows within 4 bytes
                bne_off = cmp_off + 4
                if bne_off + 4 > len(data):
                    break
                bne_word = struct.unpack_from('>I', data, bne_off)[0]
                if not is_ppc_bne(bne_word):
                    continue
                
                # found!
                target_rel = bne_word & 0xFFFC
                if target_rel & 0x8000:
                    target_rel -= 0x10000
                desc = (f"lis r{lis_rd}, 0x04C1 at 0x{off:X} + " f"ori at 0x{ori_off:X} + " f"cmpd at 0x{cmp_off:X} + " f"bne at 0x{bne_off:X} (target: {target_rel:+d})")
                matches.append((bne_off, desc))
            break  # only check first matching ori per lis
    
    return matches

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
            # look for rdch ch8 within 32 bytes before or 4 bytes after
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
            # reject sequential LS offset patterns (these r false positives)
            # check if adjacent il instructions have values +/- 4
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
            
            # look 4 rdch ch8 within 80 bytes after
            has_dma_context = False
            for delta in range(4, 84, 4):
                check = off + delta
                if 0 <= check < len(data) - 3:
                    cword = struct.unpack_from('>I', data, check)[0]
                    rdch = decode_spu_rdch(cword)
                    if rdch and rdch[1] == 8:
                        has_dma_context = True
                        break
            
            # plus check for il rN, 34 within 8 bytes (init ctx)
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
    print("supported frequencies:\n")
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
            print(f"restored from {bak}")
        else:
            print(f"no backup found at {bak}, gl")
        sys.exit(0)
    
    ref_clk = parse_frequency(sys.argv[2])
    tb_clk, refdiv = compute_tb_clk(ref_clk)
    cell_ghz = ref_clk * 8 / 1000
    
    new_dec_count = round(tb_clk / SAMPLE_RATE)
    new_dma_timeout = round(tb_clk / DMA_TIMEOUT_HZ)
    
    print(f"target: ref_clk={ref_clk}MHz  cell={cell_ghz:.1f}GHz  RefDiv={refdiv}")
    print(f"  tb_clk = {tb_clk} Hz")
    print(f"  dec_count:   {STOCK_DEC_COUNT} -> {new_dec_count}")
    print(f"  dma_timeout: {STOCK_DMA_TIMEOUT} -> {new_dma_timeout}")
    
    if ref_clk == 400:
        print("\nStock frequency selected, bailing out")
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
        print(f"  No DMA timeout constants found (normal for netemu/gxemu)")
    
    # find PPE init gate (netemu/gxemu only. ps2_emu doesnt have this)
    gate_matches = find_ppe_tb_clk_gate(data)
    if gate_matches:
        print(f"  Found {len(gate_matches)} PPE init gate(s):")
        for bne_off, desc in gate_matches:
            print(f"    {desc}")
    else:
        print(f"  No PPE init gate found (normal for ps2_emu)")
    
    bak = elf_path + '.bak_spu2'
    if not os.path.exists(bak):
        shutil.copy2(elf_path, bak)
        print(f"\n  Backup saved to {bak}")
    
    patches_applied = 0
    
    # Patch PPE init gate (NOP the bne to allow startup with non-stock tb_clk)
    for bne_off, desc in gate_matches:
        cur_word = struct.unpack_from('>I', data, bne_off)[0]
        data[bne_off:bne_off+4] = struct.pack('>I', PPC_NOP)
        print(f"\n  Patched PPE init gate: 0x{cur_word:08X} -> 0x{PPC_NOP:08X} at offset 0x{bne_off:X}")
        print(f"    bne <retry_loop> -> nop  (bypass tb_clk validation)")
        patches_applied += 1
    
    out_path = elf_path.replace('.elf', '_patched.elf')
    if out_path == elf_path:
        out_path = elf_path + '.patched'
    with open(out_path, 'wb') as f:
        f.write(data)
    
    print(f"\n  Wrote patched ELF to {out_path}")
    print(f"  {patches_applied} patch(es) applied.")
    print(f"\nRe-sign with scetool using the original .self as --template")

if __name__ == '__main__':
    main()