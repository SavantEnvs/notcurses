// tfman (ncman): the man page viewer's own main(), renamed to tfman_main with
// -Dmain=tfman_main when src/man/main.c is compiled for this harness, run on
// the fuzz input as a man page file: `tfman -q <file>` parses troff/mdoc
// (gzip-compressed pages too) and renders the page to a notcurses plane.
#include <fcntl.h>
#include <getopt.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

int tfman_main(int argc, char** argv);

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size){
  static int saved_stdout = -2;
  static int devnull = -1;
  if(saved_stdout == -2){
    setenv("TERM", "xterm-256color", 0);
    saved_stdout = dup(STDOUT_FILENO);
    devnull = open("/dev/null", O_WRONLY);
  }
  const char* tmp = getenv("TMPDIR");
  char path[4096];
  snprintf(path, sizeof(path), "%s/nc-man-XXXXXX", tmp && *tmp ? tmp : "/tmp");
  int fd = mkstemp(path);
  if(fd < 0) return 0;
  size_t off = 0;
  while(off < size){
    ssize_t w = write(fd, data + off, size - off);
    if(w <= 0) break;
    off += (size_t)w;
  }
  close(fd);
  char a0[] = "tfman", a1[] = "-q";
  char* argv[] = { a0, a1, path, NULL };
  optind = 0; // full getopt reset (glibc) for the next parse
  fflush(stdout);
  dup2(devnull, STDOUT_FILENO); // the page is "rendered" to /dev/null
  tfman_main(3, argv);
  fflush(stdout);
  dup2(saved_stdout, STDOUT_FILENO);
  unlink(path);
  return 0;
}
