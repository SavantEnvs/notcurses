// Terminal input decoding: the fuzz input is what the "terminal" sends on
// stdin. A notcurses context is created with stdin redirected to the input
// and every event is read with notcurses_get_nblock() until EOF. Reaches
// in.c (UTF-8, CSI/SS3 keys, kitty keyboard protocol, SGR mouse, bracketed
// paste) and the automaton.c escape trie.
//
// notcurses reads its input fd at init, so each input gets its own context
// (init + stop); notcurses allows only one context per process at a time.
#include <fcntl.h>
#include <unistd.h>
#include "nc_fuzz_common.h"

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size){
  static int saved_stdin = -2;
  if(saved_stdin == -2){
    saved_stdin = dup(STDIN_FILENO);
    setenv("TERM", "xterm-256color", 0);
  }
  const char* tmp = getenv("TMPDIR");
  char path[4096];
  snprintf(path, sizeof(path), "%s/nc-input-XXXXXX", tmp && *tmp ? tmp : "/tmp");
  int fd = mkstemp(path);
  if(fd < 0) return 0;
  unlink(path);
  size_t off = 0;
  while(off < size){
    ssize_t w = write(fd, data + off, size - off);
    if(w <= 0) break;
    off += (size_t)w;
  }
  lseek(fd, 0, SEEK_SET);
  dup2(fd, STDIN_FILENO);
  close(fd);
  FILE* out = fopen("/dev/null", "w");
  notcurses_options opts = {
    .loglevel = NCLOGLEVEL_SILENT,
    .flags = NCOPTION_SUPPRESS_BANNERS | NCOPTION_NO_ALTERNATE_SCREEN |
             NCOPTION_INHIBIT_SETLOCALE | NCOPTION_NO_QUIT_SIGHANDLERS |
             NCOPTION_NO_WINCH_SIGHANDLER | NCOPTION_NO_CLEAR_BITMAPS,
  };
  struct notcurses* nc = notcurses_core_init(&opts, out);
  if(nc){
    notcurses_mice_enable(nc, NCMICE_ALL_EVENTS);
    ncinput ni;
    // each input byte yields at most one event; the bound keeps a stuck
    // reader from spinning forever without hiding a real hang inside notcurses
    for(size_t i = 0 ; i < size + 64 ; ++i){
      uint32_t id = notcurses_get_blocking(nc, &ni);
      if(id == (uint32_t)-1 || id == NCKEY_EOF){
        break;
      }
    }
    notcurses_stop(nc);
    fclose(out);
  }else{
    fclose(out);
  }
  dup2(saved_stdin, STDIN_FILENO);
  return 0;
}
