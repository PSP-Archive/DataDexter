#include "utils.h"
#include <pspkernel.h>

static int exitcb(int a, int b, void *c) {
  done = 1;
  return 0;
}

static int cbthread(SceSize a, void *b) {
  sceKernelRegisterExitCallback(sceKernelCreateCallback("ex", exitcb, NULL));
  sceKernelSleepThreadCB();
  return 0;
}

void setupcb(void) {
  int t = sceKernelCreateThread("cb", cbthread, 0x11, 0xFA0, 0, 0);
  if (t >= 0)
    sceKernelStartThread(t, 0, 0);
}
