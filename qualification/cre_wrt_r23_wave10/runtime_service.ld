/* Independently authored offline fixture link layout, not a radio image. */
ENTRY(rdte_runtime_preview)
PHDRS { fixture PT_LOAD FLAGS(5); }
SECTIONS {
 . = 0x10000;
 .text : { *(.text*) *(.rodata*) } :fixture
 /DISCARD/ : { *(.ARM.exidx*) *(.ARM.extab*) *(.note*) *(.comment*) *(.ARM.attributes) }
}
