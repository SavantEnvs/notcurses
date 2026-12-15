// Direct mode: an ncdirect context on a pty (the "terminal" answers the
// init queries), driven by a fuzz op stream: UTF-8 text with channels,
// aligned printf, EGCs, styles, colors, cursor moves, interpolated lines and
// boxes built from fuzz wide characters. Reaches direct.c and its shared
// terminal-output paths.
#include <notcurses/direct.h>
#include <wchar.h>
#include "nc_pty.h"

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size){
  static const char replies[] = "\x1b[1;1R\x1b[?62;22c";
  int master, slave;
  struct winsize ws = { .ws_row = 24, .ws_col = 80, .ws_xpixel = 640, .ws_ypixel = 240 };
  setenv("TERM", "xterm-256color", 0);
  if(openpty(&master, &slave, NULL, NULL, &ws)) return 0;
  struct termios t;
  if(tcgetattr(slave, &t) == 0){ cfmakeraw(&t); tcsetattr(slave, TCSANOW, &t); }
  nc_pty_write(master, replies, sizeof(replies) - 1);
  pthread_t drain;
  pthread_create(&drain, NULL, nc_pty_drain, &master);
  int saved_stdin = dup(STDIN_FILENO);
  dup2(slave, STDIN_FILENO);
  FILE* out = fdopen(dup(slave), "w");
  struct ncdirect* nc = ncdirect_core_init(NULL, out, NCDIRECT_OPTION_INHIBIT_SETLOCALE |
                                                     NCDIRECT_OPTION_NO_QUIT_SIGHANDLERS |
                                                     NCDIRECT_OPTION_DRAIN_INPUT);
  if(nc){
    fz_t f = { data, size };
    int ops = 0;
    while(f.n && ops++ < 64){
      uint8_t op = fz_u8(&f) % 9;
      switch(op){
        case 0: { char* s = fz_str(&f, 255); ncdirect_putstr(nc, fz_u64(&f), s); free(s); break; }
        // negative coordinates make direct mode ask the terminal for the cursor
        // position (direct.c cursor_yx_get), a reply this fake terminal never
        // sends, so moves use absolute coordinates
        case 1: { char* s = fz_str(&f, 255); int y = fz_u8(&f) % 30;
                  ncdirect_printf_aligned(nc, y, (ncalign_e)(fz_u8(&f) % 4), "%s", s); free(s); break; }
        case 2: { char* s = fz_str(&f, 8); ncdirect_putegc(nc, fz_u64(&f), s, NULL); free(s); break; }
        case 3: ncdirect_set_styles(nc, fz_u16(&f)); ncdirect_set_fg_rgb(nc, fz_u32(&f)); ncdirect_set_bg_rgb(nc, fz_u32(&f)); break;
        case 4: ncdirect_cursor_move_yx(nc, fz_u8(&f) % 30, fz_u8(&f) % 90); break;
        case 5: { char* s = fz_str(&f, 8); ncdirect_hline_interp(nc, s, fz_u8(&f) % 100, fz_u64(&f), fz_u64(&f)); free(s); break; }
        case 6: { char* s = fz_str(&f, 8); ncdirect_vline_interp(nc, s, fz_u8(&f) % 30, fz_u64(&f), fz_u64(&f)); free(s); break; }
        case 7: { wchar_t w[6]; for(int i = 0 ; i < 6 ; ++i) w[i] = (wchar_t)(fz_u32(&f) % 0x110000);
                  ncdirect_box(nc, fz_u64(&f), fz_u64(&f), fz_u64(&f), fz_u64(&f), w,
                               fz_u8(&f) % 30, fz_u8(&f) % 90, fz_u16(&f)); break; }
        case 8: ncdirect_rounded_box(nc, fz_u64(&f), fz_u64(&f), fz_u64(&f), fz_u64(&f),
                                     fz_u8(&f) % 30, fz_u8(&f) % 90, fz_u16(&f)); break;
      }
    }
    ncdirect_stop(nc);
  }
  fclose(out);
  dup2(saved_stdin, STDIN_FILENO);
  close(saved_stdin);
  close(slave);
  pthread_join(drain, NULL);
  close(master);
  return 0;
}
