/*
 * Muse Gadget for PS Vita - Phase 2 hello-world
 *
 * Purpose: prove the whole chain works on real hardware:
 *   VitaSDK build -> .vpk -> VitaShell install -> launch -> input -> exit.
 * No network, no credentials, no Muse protocol yet (that is Phase 3).
 *
 * Controls:
 *   CROSS (X)  increment the counter (proves button input)
 *   START      exit back to LiveArea
 */

#include <stdio.h>
#include <psp2/ctrl.h>
#include <psp2/kernel/processmgr.h>
#include <vita2d.h>

#define SCREEN_W 960
#define SCREEN_H 544

int main(int argc, char *argv[])
{
    (void)argc;
    (void)argv;

    vita2d_init();
    vita2d_set_clear_color(RGBA8(0x10, 0x10, 0x18, 0xFF));

    vita2d_pgf *font = vita2d_load_default_pgf();

    sceCtrlSetSamplingMode(SCE_CTRL_MODE_ANALOG);

    int counter = 0;
    unsigned int prev_buttons = 0;

    while (1) {
        SceCtrlData pad;
        sceCtrlPeekBufferPositive(0, &pad, 1);

        if (pad.buttons & SCE_CTRL_START)
            break;

        /* Count CROSS presses on the rising edge only. */
        if ((pad.buttons & SCE_CTRL_CROSS) && !(prev_buttons & SCE_CTRL_CROSS))
            counter++;
        prev_buttons = pad.buttons;

        vita2d_start_drawing();
        vita2d_clear_screen();

        /* Accent bar */
        vita2d_draw_rectangle(0, 0, SCREEN_W, 8, RGBA8(0x8B, 0x5C, 0xF6, 0xFF));

        vita2d_pgf_draw_text(font, 60, 110, RGBA8(0xFF, 0xFF, 0xFF, 0xFF), 1.6f,
                             "Muse Gadget - PS Vita");
        vita2d_pgf_draw_text(font, 60, 165, RGBA8(0xC4, 0xB5, 0xFD, 0xFF), 1.1f,
                             "Phase 2 hello-world: toolchain OK");

        char line[96];
        snprintf(line, sizeof(line), "CROSS pressed: %d", counter);
        vita2d_pgf_draw_text(font, 60, 250, RGBA8(0xFF, 0xFF, 0xFF, 0xFF), 1.1f, line);

        vita2d_pgf_draw_text(font, 60, 460, RGBA8(0x9C, 0xA3, 0xAF, 0xFF), 0.9f,
                             "Press X to count, START to exit");

        vita2d_end_drawing();
        vita2d_swap_buffers();
    }

    vita2d_free_pgf(font);
    vita2d_fini();
    sceKernelExitProcess(0);
    return 0;
}
