/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Static AArch64 EL0 linker script matching Pixel-OS 64 KiB MMU granule & W^X */
ENTRY(_start)

PHDRS
{
    text PT_LOAD FLAGS(5); /* R | X */
    data PT_LOAD FLAGS(6); /* R | W */
}

SECTIONS
{
    . = 0x40040000;
    .text : ALIGN(0x10000) {
        *(.text.start)
        *(.text .text.*)
        *(.rodata .rodata.*)
    } :text

    . = ALIGN(0x10000);
    .data : ALIGN(0x10000) {
        *(.data .data.*)
    } :data
    .bss (NOLOAD) : {
        *(.bss .bss.* COMMON)
    } :data

    /DISCARD/ : {
        *(.comment)
        *(.note*)
        *(.eh_frame*)
        *(.ARM.*)
        *(.dynamic)
        *(.dynsym)
        *(.dynstr)
        *(.rela*)
        *(.got*)
        *(.plt*)
        *(.init_array*)
        *(.fini_array*)
    }
}
