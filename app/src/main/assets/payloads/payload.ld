/* Linker script for BK7231 proper payload */

MEMORY
{
    /* Payload is loaded at this address in RAM */
    RAM (rwx) : ORIGIN = 0x43E800, LENGTH = 0x1000
}

SECTIONS
{
    .text :
    {
        *(.text*)
        *(.rodata*)
    } > RAM

    .data :
    {
        *(.data*)
    } > RAM

    .bss :
    {
        *(.bss*)
        *(COMMON)
    } > RAM

    /DISCARD/ :
    {
        *(.comment)
        *(.note*)
        *(.ARM.*)
    }
}

ENTRY(main)
