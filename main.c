/*
 * this program is licensed under the gpl-v2 license
 * https://www.gnu.org/licenses/old-licenses/gpl-2.0.en.html
 *
 * lodepng is licensed under the zlib license
 * https://opensource.org/licenses/Zlib
 *
 * uses code from psp_pspident licensed under MIT
 * https://opensource.org/licenses/MIT
 *
 * IF YOU PAID FOR THIS YOU'VE GOTTEN SCAMMED
 */

#include "main.h"
#include "hwdetect.h"
#include "libs/libpspexploit.h"
#include "libs/lodepng.h"
#include "utils.h"
#include <pspdebug.h>
#include <pspdisplay.h>
#include <pspge.h>
#include <pspiofilemgr.h>
#include <pspkernel.h>
#include <psppower.h>
#include <psprtc.h>
#include <psputility.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define printf pspDebugScreenPrintf

PSP_MODULE_INFO("DataDexter", 0, 1, 0);
PSP_MAIN_THREAD_ATTR(THREAD_ATTR_USER);
PSP_HEAP_SIZE_KB(-1024);

extern const char build_date[], build_num[];

int done = 0;
static int storsel, barx, bary, rcnt, fw[3];
static u32 confirm = PSP_CTRL_CIRCLE;
static u32 xs[4] = {0xACE1u, 0xDEADBEEF, 0x12345678, 0xCAFEBABE};
static unsigned char buf[CHUNK];
static char tdir[32];
static char *stor[] = {"ms0:", "ef0:"};
static const char *cfmstr = "O";
static u64 stor_total, stor_free;
static u32 stor_cluster;
static double lat, iops;
static result res[20];

/* cbthread/exitcb/setupcb moved to utils.c */

static void getstorinfo(const char *dev) {
  u32 buf[5] = {0};
  u32 *pbuf = buf;
  stor_total = stor_free = 0;
  stor_cluster = 0;
  if (sceIoDevctl(dev, 0x02425818, &pbuf, sizeof(pbuf), NULL, 0) >= 0) {
    stor_total = (u64)buf[0] * buf[3] * buf[4];
    stor_free = (u64)buf[1] * buf[3] * buf[4];
    stor_cluster = buf[3] * buf[4];
  }
}

static void waitbtn(void) {
  SceCtrlData p;
  int pressed = 0;
  while (!done) {
    sceCtrlPeekBufferPositive(&p, 1);
    if (p.Buttons & PSP_CTRL_SELECT) {
      done = 1;
      break;
    }
    if ((p.Buttons & confirm) && !pressed) {
      pressed = 1;
    }
    if (!(p.Buttons & confirm) && pressed) {
      break;
    }
    sceKernelDelayThread(10000);
  }
}

static u64 gett(void) {
  u64 t;
  sceRtcGetCurrentTick(&t);
  return t;
}
static double toms(u64 t) {
  return (double)t * 1000.0 / (double)sceRtcGetTickResolution();
}

static void drawbar(int cur, int max) {
  int filled, pct;

  if (max <= 0) {
    pct = 0;
    filled = 0;
  } else {
    pct = (int)(((long long)cur * 100) / max);
    if (cur > 0 && pct == 0)
      pct = 1;
    if (pct < 0)
      pct = 0;
    if (pct > 100)
      pct = 100;

    filled = (int)(((long long)cur * 27) / max);
    if (filled < 0)
      filled = 0;
    if (filled > 27)
      filled = 27;
  }

  pspDebugScreenSetXY(barx, bary);
  printf("[");
  for (int i = 0; i < 27; i++)
    printf(i < filled ? "=" : " ");
  printf("] %3d%%", pct);
  pspDebugScreenSetXY(barx, bary + 1);
  printf("                           ");
  pspDebugScreenSetXY(barx, bary);
}

static u32 xorshift128(void) {
  u32 t = xs[3] ^ (xs[3] << 11);
  t ^= t >> 8;
  xs[3] = xs[2];
  xs[2] = xs[1];
  xs[1] = xs[0];
  xs[0] = t ^ xs[0] ^ (xs[0] >> 19);
  return xs[0];
}

static void initbuf(void) {
  u32 *p = (u32 *)buf;
  int i;
  for (i = 0; i < CHUNK / 4; i += 8) {
    p[i] = xorshift128();
    p[i + 1] = xorshift128();
    p[i + 2] = xorshift128();
    p[i + 3] = xorshift128();
    p[i + 4] = xorshift128();
    p[i + 5] = xorshift128();
    p[i + 6] = xorshift128();
    p[i + 7] = xorshift128();
  }
}

static int sio(const char *path, int size, int pbase, int pmax, int iswrite) {
  SceUID fd;
  int tot, c, n, ticks;
  fd = sceIoOpen(path,
                 iswrite
                     ? (PSP_O_WRONLY | PSP_O_CREAT | PSP_O_TRUNC | PSP_O_NBLOCK)
                     : (PSP_O_RDONLY | PSP_O_NBLOCK),
                 0777);
  if (fd < 0) {
    pspDebugScreenSetTextColor(COL_RED);
    printf("ERR:open(%d) ", fd);
    pspDebugScreenSetTextColor(COL_WHT);
    return -1;
  }
  tot = 0;
  ticks = 0;
  while (tot < size) {
    if (++ticks >= 60) {
      scePowerTick(0);
      ticks = 0;
    }
    c = (size - tot > CHUNK) ? CHUNK : (size - tot);
    if (iswrite)
      n = sceIoWrite(fd, buf, c);
    else
      n = sceIoRead(fd, buf, c);
    if (n < 0) {
      pspDebugScreenSetTextColor(COL_RED);
      printf("ERR:%s(%d) ", iswrite ? "write" : "read", n);
      pspDebugScreenSetTextColor(COL_WHT);
      sceIoClose(fd);
      return -1;
    }
    if (n == 0)
      break;
    tot += n;
    if (pmax)
      drawbar(pbase + tot, pmax);
  }
  sceIoClose(fd);
  return tot;
}

static void accesstest(void) {
  char path[48];
  double tots[40] = {0};
  double sum = 0;
  SceUID fd;
  int i, j;
  printf("  4K RND ");
  barx = pspDebugScreenGetX();
  bary = pspDebugScreenGetY();
  sprintf(path, "%s/acc.tmp", tdir);
  fd = sceIoOpen(path, PSP_O_WRONLY | PSP_O_CREAT | PSP_O_TRUNC, 0777);
  if (fd < 0) {
    pspDebugScreenSetTextColor(COL_RED);
    printf("ERR:create(%d)\n", fd);
    pspDebugScreenSetTextColor(COL_WHT);
    return;
  }
  for (i = 0; i < 256; i++)
    sceIoWrite(fd, buf, 4096);
  sceIoClose(fd);
  sceIoSync(stor[storsel], 0);
  sceKernelDcacheWritebackInvalidateAll();
  for (j = 0; j < 3; j++) {
    for (i = 0; i < 40; i++) {
      drawbar(i, 40);
      u64 t1 = gett();
      fd = sceIoOpen(path, PSP_O_RDWR, 0777);
      if (fd >= 0) {
        int off = (xorshift128() % 256) * 4096;
        sceIoLseek(fd, off, PSP_SEEK_SET);
        sceIoRead(fd, buf, 4096);
        sceIoLseek(fd, off, PSP_SEEK_SET);
        sceIoWrite(fd, buf, 4096);
        sceIoClose(fd);
      }
      tots[i] += toms(gett() - t1);
    }
  }
  sceIoRemove(path);
  for (i = 0; i < 40; i++)
    tots[i] /= 3.0;
  for (i = 0; i < 40; i++)
    sum += tots[i];
  lat = sum / 40.0 / 2.0;
  iops = 2000.0 / lat;
  pspDebugScreenSetXY(barx, bary);
  pspDebugScreenSetTextColor(COL_LGR);
  printf("Latency:%5.1fms  IOPS:%5.0f                \n", lat, iops);
  pspDebugScreenSetTextColor(COL_WHT);
}

static void runtest(int sz, int iskb) {
  result *r = &res[rcnt];
  int size = iskb ? (sz << 10) : (sz << 20);
  char path[48];
  double div = iskb ? 1024.0 : 1.0;
  double write_sum = 0, read_sum = 0;

  r->size = sz;
  r->ok = 0;
  r->iskb = iskb;
  sprintf(path, "%s/t%s%d.tmp", tdir, iskb ? "k" : "", sz);
  printf("  %4d%c  ", sz, iskb ? 'K' : 'M');

  if (!iskb) {
    barx = pspDebugScreenGetX();
    bary = pspDebugScreenGetY();
  }

  for (int j = 0; j < 3; j++) {
    u64 start = gett();
    if (sio(path, size, 0, iskb ? 0 : size * 2, 1) != size) {
      pspDebugScreenSetTextColor(COL_RED);
      printf("FAILED\n");
      pspDebugScreenSetTextColor(COL_WHT);
      rcnt++;
      return;
    }
    sceIoSync(stor[storsel], 0);
    write_sum += (double)sz / div / (toms(gett() - start) / 1000.0);

    u64 t3 = gett();
    if (sio(path, size, iskb ? 0 : size, iskb ? 0 : size * 2, 0) != size) {
      pspDebugScreenSetTextColor(COL_RED);
      printf("Write:%5.1f  Read:FAIL\n", r->ws);
      pspDebugScreenSetTextColor(COL_WHT);
      sceIoRemove(path);
      rcnt++;
      return;
    }
    read_sum += (double)sz / div / (toms(gett() - t3) / 1000.0);
  }

  sceIoRemove(path);
  r->ws = write_sum / 3.0;
  r->rs = read_sum / 3.0;
  r->ok = 1;
  rcnt++;

  if (!iskb) {
    pspDebugScreenSetXY(barx, bary);
    printf("                           ");
    pspDebugScreenSetXY(barx, bary);
  }
  pspDebugScreenSetTextColor(COL_LGR);
  printf("Write:%5.1f  Read:%5.1f MB/s      \n", r->ws, r->rs);
  pspDebugScreenSetTextColor(COL_WHT);
  sceKernelDelayThread(1000000);
}

static void savescr(const char *path) {
  u32 *vram = (u32 *)((u32)sceGeEdramGetAddr() | 0x44000000);
  unsigned char *image = malloc(480 * 272 * 4);
  int x, y;
  if (!image)
    return;
  for (y = 0; y < 272; y++) {
    u32 *row = vram + y * 512;
    for (x = 0; x < 480; x++) {
      int idx = (y * 480 + x) * 4;
      image[idx + 0] = (row[x] >> 0) & 0xFF;
      image[idx + 1] = (row[x] >> 8) & 0xFF;
      image[idx + 2] = (row[x] >> 16) & 0xFF;
      image[idx + 3] = 0xFF;
    }
  }
  lodepng_encode32_file(path, image, 480, 272);
  free(image);
}

static void saveres(void) {
  char out[1280], sp[64];
  char *p = out;
  SceUID fd;
  int i;

  p += sprintf(p, "=== DataDexter Report ===\nBuild: %s (#%s)\n\n", build_date,
               build_num);
  p += sprintf(p,
               "--- System Info ---\nModel: %s\nFirmware: %d.%d%d\nCPU: %d "
               "MHz\nStorage: %s",
               hw_model, fw[0], fw[1], fw[2], scePowerGetCpuClockFrequency(),
               stor[storsel]);
  if (stor_total > 0) {
    p += sprintf(p, " (%.1fGB free / %.1fGB)", (double)stor_free / GB_DIV,
                 (double)stor_total / GB_DIV);
    if (stor_cluster > 0)
      p += sprintf(p, " %luKB clusters", stor_cluster / 1024);
  }
  p += sprintf(p, "\n");
  p += sprintf(p, "\n--- Results ---\n4K Random: %.1f ms (%.0f IOPS)\n\n", lat,
               iops);

  for (i = 0; i < rcnt; i++) {
    if (res[i].ok)
      p += sprintf(p, "[%d%s] Write: %.2f MB/s  Read: %.2f MB/s\n", res[i].size,
                   res[i].iskb ? "KB" : "MB", res[i].ws, res[i].rs);
    else
      p += sprintf(p, "[%d%s] FAIL\n", res[i].size, res[i].iskb ? "KB" : "MB");
  }

  sprintf(sp, "%s/dd_reports", stor[storsel]);
  fd = sceIoDopen(sp);

  if (fd < 0)
    sceIoMkdir(sp, 0777);
  else
    sceIoDclose(fd);

  sprintf(sp, "%s/dd_reports/dd-report.txt", stor[storsel]);
  fd = sceIoOpen(sp, PSP_O_WRONLY | PSP_O_CREAT | PSP_O_TRUNC, 0777);
  if (fd >= 0) {
    int wr = sceIoWrite(fd, out, strlen(out));
    sceIoClose(fd);
    if (wr > 0) {
      sprintf(sp, "%s/dd_reports/dd-report.png", stor[storsel]);
      savescr(sp);
      printf("saved to:\n%s/dd_reports/\n", stor[storsel]);
      printf("Exiting...\n");
      sceKernelDelayThread(3000000);
    } else {
      pspDebugScreenSetTextColor(COL_RED);
      printf("write err(%d)\n", wr);
      pspDebugScreenSetTextColor(COL_WHT);
    }
  } else {
    pspDebugScreenSetTextColor(COL_RED);
    printf("save fail(%d)\n", fd);
    pspDebugScreenSetTextColor(COL_WHT);
  }
}

int read_firmware_version(char *out, int outlen) {
  char buf[1024];
  SceUID fd = sceIoOpen("flash0:/vsh/etc/version.txt", PSP_O_RDONLY, 0777);
  if (fd < 0) {
    out[0] = '\0';
    return -1;
  }
  int r = sceIoRead(fd, buf, sizeof(buf) - 1);
  sceIoClose(fd);
  if (r <= 0) {
    out[0] = '\0';
    return -1;
  }
  buf[r] = '\0';
  char *p = strstr(buf, "release:");
  if (p) {
    p += strlen("release:");
    char *q = strchr(p, ':');
    if (!q)
      q = strchr(p, '\n');
    if (!q)
      q = p + strlen(p);
    int len = q - p;
    if (len > outlen - 1)
      len = outlen - 1;
    memcpy(out, p, len);
    out[len] = '\0';
    return 0;
  }
  out[0] = '\0';
  return -1;
}

static void sysinfo(void) {
  if (storsel < 0 || storsel >= sizeof(stor) / sizeof(stor[0]) ||
      stor[storsel] == NULL) {
    printf("ERROR: Invalid storage selection\n");
    return;
  }

  hwdetect_run();
  getstorinfo(stor[storsel]);

  char fwver[32];
  if (read_firmware_version(fwver, sizeof(fwver)) != 0) {
    strcpy(fwver, "Unknown");
  }
  printf("System: %s FW:%s CPU:%dMHz\n", hw_model, fwver,
         scePowerGetCpuClockFrequency());
  printf("Storage: %s", stor[storsel]);

  if (stor_total > 0) {
    printf(" (%.1fGB free / %.1fGB)", (double)stor_free / GB_DIV,
           (double)stor_total / GB_DIV);
    if (stor_cluster > 0) {
      printf(" %luKB clusters", stor_cluster / 1024);
    }
  }
  printf("\n\n");
}

int main(int argc, char *argv[]) {
  static const int kbsz[] = {4, 16, 64, 256, 512, 1024};
  static const int mbsz[] = {4, 8, 16, 32, 64, 128};
  char cpath[48];
  int i, v, mkret;
  u32 seed;

  scePowerSetClockFrequency(333, 333, 166);

  pspDebugScreenInit();
  pspDebugScreenSetTextColor(COL_ORG);
  printf("\n=== DataDexter ===\n");
  pspDebugScreenSetTextColor(COL_GRY);
  printf("by Koutsie [|] Site: the-sauna.icu/DataDexter/\nbuild: #%s at %s \n",
         build_num, build_date);
  int r = pspXploitInitKernelExploit();
  if (r != 0) {
    pspDebugScreenSetTextColor(COL_RED);
    printf("Kernel exploit init failed (%d)\n", r);
    sceKernelDelayThread(4000000);
    sceKernelExitGame();
    return 1;
  }
  r = pspXploitDoKernelExploit();
  if (r != 0) {
    pspDebugScreenSetTextColor(COL_RED);
    printf("Kernel exploit failed (%d)\n", r);
    sceKernelDelayThread(4000000);
    sceKernelExitGame();
    return 1;
  }
  pspDebugScreenSetTextColor(COL_GRY);
  sysinfo();
  pspDebugScreenSetTextColor(COL_LGR);
  printf("Ready to rumble!\n");

  setupcb();
  // sceCtrlSetSamplingCycle(0);
  // sceCtrlSetSamplingMode(PSP_CTRL_MODE_ANALOG);

  seed = (u32)sceKernelLibcTime(NULL) | 1;
  xs[0] = seed;
  xs[1] = seed ^ 0xDEADBEEF;
  xs[2] = seed ^ 0x12345678;
  xs[3] = seed ^ 0xCAFEBABE;
  initbuf();

  v = sceKernelDevkitVersion();
  fw[0] = (v >> 24) & 0xFF;
  fw[1] = (v >> 16) & 0xFF;
  fw[2] = (v >> 8) & 0xFF;

  sceUtilityGetSystemParamInt(9, &v);
  if (v == 1) {
    confirm = PSP_CTRL_CROSS;
    cfmstr = "X";
  }

  pspDebugScreenSetTextColor(COL_RED);
  printf("This tool writes about 760~ MB of data to your Memory Card!\n");
  pspDebugScreenSetTextColor(COL_WHT);
  printf("%s to start, SELECT to quit\n\n", cfmstr);
  waitbtn();

  if (stor[storsel] == NULL) {
    pspDebugScreenSetTextColor(COL_RED);
    printf("ERROR: Invalid storage device\n");
    pspDebugScreenSetTextColor(COL_WHT);
    sceKernelDelayThread(50000);
    sceKernelExitGame();
    return 1;
  }

  sprintf(tdir, "%s/DDTmp", stor[storsel]);
  if (strlen(tdir) >= sizeof(tdir)) {
    pspDebugScreenSetTextColor(COL_RED);
    printf("ERROR: Temporary directory path too long\n");
    pspDebugScreenSetTextColor(COL_WHT);
    sceKernelDelayThread(50000);
    sceKernelExitGame();
    return 1;
  }

  mkret = sceIoMkdir(tdir, 0777);
  if (mkret < 0 && mkret != (int)0x80010011) {
    pspDebugScreenSetTextColor(COL_RED);
    printf("ERROR: Cannot create temp dir (%d)\nCheck storage and try again.\n",
           mkret);
    pspDebugScreenSetTextColor(COL_WHT);
    printf("HOME to exit\n");
    while (!done)
      sceDisplayWaitVblankStart();
    sceKernelDelayThread(50000);
    sceKernelExitGame();
    return 1;
  }

  pspDebugScreenSetTextColor(COL_ORG);
  printf("--- Read/Write ---\n\n");
  pspDebugScreenSetTextColor(COL_WHT);

  for (i = 0; i < 6 && !done; i++)
    runtest(kbsz[i], 1);

  for (i = 0; i < 6 && !done; i++)
    runtest(mbsz[i], 0);

  if (!done) {
    pspDebugScreenSetTextColor(COL_ORG);
    printf("\n--- Random Access ---\n\n");
    pspDebugScreenSetTextColor(COL_WHT);
    accesstest();
  }

  for (i = 0; i < 6; i++) {
    sprintf(cpath, "%s/tk%d.tmp", tdir, kbsz[i]);
    sceIoRemove(cpath);
  }
  for (i = 0; i < 6; i++) {
    sprintf(cpath, "%s/t%d.tmp", tdir, mbsz[i]);
    sceIoRemove(cpath);
  }
  sprintf(cpath, "%s/acc.tmp", tdir);
  sceIoRemove(cpath);
  sceIoRmdir(tdir);

  pspDebugScreenSetTextColor(COL_LGR);
  printf("\ndone! ");
  pspDebugScreenSetTextColor(COL_GRY);
  printf("%s=save SELECT=quit\n", cfmstr);
  waitbtn();

  if (!done) {
    pspDebugScreenSetTextColor(COL_WHT);
    saveres();
  }
  printf("Done.\n");
  sceKernelDelayThread(10000);
  sceKernelExitGame();
  return 0;
}
