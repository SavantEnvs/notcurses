// Pixel graphics on a terminal that identifies as kitty (XTVERSION) and
// accepts the kitty graphics protocol: the same harness as fuzz_pty_sixel.c,
// but ncvisual_blit(NCBLIT_PIXEL) goes through kitty.c (base64 RGBA chunking,
// wipe/rebuild, animation) instead of the sixel encoder.
#define NC_PIXEL_REPLIES "\x1b_Gi=1;OK\x1b\\" "\x1bP>|kitty(0.32.2)\x1b\\" "\x1b[1;1R\x1b[?62;22c"
#include "fuzz_pty_sixel.c"
