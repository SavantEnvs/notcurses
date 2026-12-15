// Terminal replies and keyboard input through a real tty: the fuzz input is
// everything the "terminal" sends, followed by a string terminator (ending any
// DCS/OSC/APC string the input left open), a cursor position report and
// and a primary device attributes reply (notcurses_core_init waits for one
// before it returns). Init parses the
// replies to its capability queries (XTGETTCAP, DA1/DA2/XTVERSION,
// XTSMGRAPHICS, kitty keyboard/graphics, cursor and palette reports) in in.c
// and automaton.c, and termdesc.c picks terminal heuristics from them; any
// remaining bytes are read back as input events.
#include "nc_pty.h"

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size){
  static const char da1[] = "\x1b\\\x1b[1;1R\x1b[?62;22c";
  if(size > NC_PTY_MAX_INPUT) return -1;
  uint8_t buf[NC_PTY_MAX_INPUT + sizeof(da1)];
  memcpy(buf, data, size);
  memcpy(buf + size, da1, sizeof(da1) - 1);
  nc_pty p;
  if(nc_pty_start(&p, buf, size + sizeof(da1) - 1)) return 0;
  if(p.nc){
    ncinput ni;
    for(size_t i = 0 ; i < size + 1 ; ++i){
      if(notcurses_get_nblock(p.nc, &ni) == 0) break;
    }
  }
  nc_pty_finish(&p);
  return 0;
}
