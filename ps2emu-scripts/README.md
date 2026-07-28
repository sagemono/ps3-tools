# ps2emu-scripts

## these are PoC scripts that patch the hardcoded timbase values in various ps2 emulators

### ps2emu for the A/B models with full HW backwards compatability is fully fixed.

netemu and gxemu are currently not working. anyhow, you can attempt to fix these scripts to add gxemu/netemu support yourself, if you so choose to do such an undertaking. you can look at the source to see what methods i initially attemped.

the emulators need to be resigned after patching/modification with scetool:
```
scetool --sce-type SELF --self-type LV2 --compress-data TRUE --skip-sections FALSE --self-add-shdrs TRUE --key-revision 00 --template STOCK_EMU.self --encrypt PATCHED_EMU.elf PATCHED_EMU.self
```